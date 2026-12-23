//! A member of the cluster (docs/design/m16-cluster.md §4–§8): its shard
//! groups, their ticks, the members and the shard map it knows, and the
//! membership changes and leadership moves its leaderships make. Shard 0's
//! group is the metadata group: its log carries the cluster's records.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use kronik_core::env::{BoxFuture, Env, OpenMode};
use kronik_core::ids::{ActorRef, Lsn};
use kronik_log::{LogConfig, Stop};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

use crate::group::{BeforeWrite, FollowerLog, Group, GroupConfig, GroupStatus, Outbox};
use crate::raft::{self, Base, Envelope, Membership, NodeId, Role};
use crate::wire::{self, GroupId, WireMessage};

/// The metadata group, and the shard of a single node's actors.
pub const SHARD_0: GroupId = 0;

/// The LSN through which `<data>/cluster/members` covers shard 0's log,
/// kept apart from the book so a commit that does not change the book does
/// not rewrite it (#1175).
pub const COVERAGE_FILE: &str = "members-lsn";
const COVERAGE_MAGIC: [u8; 4] = *b"KMLS";
const COVERAGE_VERSION: u32 = 1;
const COVERAGE_LEN: usize = 20;
/// How long a leader passes over a voter that it has asked to take a shard
/// over, and that did not (#1999).
const ASK_AGAIN: Duration = Duration::from_secs(10);
/// The seconds of commits that a shard's load covers (ADR 0206).
const LOAD_WINDOW: usize = if cfg!(test) { 3 } else { 60 };

/// How a member reaches the others.
pub trait Network: Send + Sync + 'static {
    fn send(&self, to: NodeId, msg: WireMessage);
    fn set_address(&self, id: NodeId, addr: String);
    /// [`Outbox::recall`], over the messages queued for every member.
    fn recall(&self, group: GroupId, first: Lsn, last: Lsn) -> BoxFuture<'static, ()>;
    /// [`Outbox::withdraw_timeout_now`], over the messages queued for every
    /// member.
    fn withdraw_timeout_now(&self, group: GroupId);
}

/// What a member opens a shard's group with.
pub struct ShardSetup {
    pub log: LogConfig,
    /// Entries known to be committed (a node's applied index).
    pub committed: Lsn,
    pub before_write: Option<BeforeWrite>,
    pub follower_log: Option<Arc<dyn FollowerLog>>,
}

pub struct MemberConfig {
    pub id: NodeId,
    /// `<data>/cluster`.
    pub dir: PathBuf,
    /// The cluster's number of shards (`ClusterShards`).
    pub shards: u32,
    pub recovered_through: Option<Lsn>,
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
    /// Shard 0's configuration records by LSN: those of epochs above the
    /// last barrier's, and the latest deployment of each kind
    /// ([`Book::raise_barrier`]).
    configs: BTreeMap<Lsn, Record>,
    /// The book covers shard 0's log through here at least: a book taken
    /// from a leader with a snapshot.
    floor: Lsn,
    /// Set by tests that pause a copy of the book. A lookup must not be
    /// waiting on the book's lock while this runs (#1175).
    #[cfg(test)]
    copy_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Clone for Book {
    fn clone(&self) -> Self {
        #[cfg(test)]
        self.pause_copy();
        Self {
            members: self.members.clone(),
            shards: self.shards,
            pinned: self.pinned.clone(),
            barrier: self.barrier.clone(),
            configs: self.configs.clone(),
            floor: self.floor,
            #[cfg(test)]
            copy_hook: self.copy_hook.clone(),
        }
    }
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
            #[cfg(test)]
            copy_hook: None,
        })
    }

    #[cfg(test)]
    fn pause_copy(&self) {
        if let Some(hook) = &self.copy_hook {
            hook();
        }
    }

    /// Moves the barrier up and drops the configuration records of its
    /// epoch and before: every shard's log holds them, so none is copied
    /// again (#2039). The latest deployment of each kind stays for
    /// [`Member::routes`].
    fn raise_barrier(&mut self, barrier: pb::ClusterBarrier) {
        if (self.barrier.as_ref()).is_some_and(|old| old.epoch >= barrier.epoch) {
            return;
        }
        let routed = routed_deployments(
            self.configs
                .iter()
                .filter_map(|(&lsn, r)| Some((lsn, deployment(r)?))),
        );
        self.configs.retain(|lsn, r| {
            routed.contains(lsn) || config_epoch(r).is_some_and(|e| e > barrier.epoch)
        });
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
        #[cfg(test)]
        self.pause_copy();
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

    /// Folds `record` into the book. `false` when it changes nothing: the
    /// coverage watermark still advances, and the book file stays (#1175).
    fn take(&mut self, lsn: Lsn, record: &Record) -> bool {
        if lsn <= self.floor {
            return false;
        }
        if config_epoch(record).is_some() {
            self.configs.insert(lsn, record.clone());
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
                self.members.insert(m.node, m.clone());
            }
            pb::cluster_meta::Change::Shards(s) => self.shards = s.count,
            pb::cluster_meta::Change::Pinned(p) => {
                self.pinned.extend(p.actors.iter().map(|a| ActorRef {
                    kind: a.kind.clone(),
                    key: a.key.clone(),
                }));
            }
            pb::cluster_meta::Change::Barrier(b) => self.raise_barrier(b.clone()),
            // The token store and the keystore are copied before the entry
            // is written. The book keeps nothing of either.
            pb::cluster_meta::Change::Tokens(_) | pb::cluster_meta::Change::Keys(_) => {
                return false;
            }
        }
        true
    }
}

/// Whether `record` can change the book. Anything else only moves the LSN
/// the saved book covers.
/// Whether `Book::take` folds `record` in. The same match, so a new
/// `ClusterMeta` change fails to compile in both places.
fn record_writes_book(record: &Record) -> bool {
    if config_epoch(record).is_some() {
        return true;
    }
    match record {
        Record::ClusterMeta(pb::ClusterMeta {
            change: Some(change),
        }) => match change {
            pb::cluster_meta::Change::Member(_)
            | pb::cluster_meta::Change::Shards(_)
            | pb::cluster_meta::Change::Pinned(_)
            | pb::cluster_meta::Change::Barrier(_) => true,
            pb::cluster_meta::Change::Tokens(_) | pb::cluster_meta::Change::Keys(_) => false,
        },
        _ => false,
    }
}

fn deployment(record: &Record) -> Option<&pb::Deployment> {
    match record {
        Record::Deployment(d) => Some(d),
        _ => record
            .rebase_switch()?
            .1
            .deployment
            .as_ref()
            .filter(|d| !d.verified_shards.is_empty()),
    }
}

/// The epoch of a configuration record the other shards copy from shard 0.
pub fn config_epoch(record: &Record) -> Option<u64> {
    match record {
        Record::Deployment(_) | Record::StateRebase(_) => deployment(record).map(|d| d.epoch),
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

/// Refuses a membership record's audit that `kronik cluster join` or `leave`
/// would not have sent: a blank reason, a token id other than
/// `unix:uid=<n>`, or either longer than an `AuditEvent`'s (4096 and 1024
/// bytes). A durable record is not checked again, so this runs before one is
/// proposed (#1559).
pub fn check_audit(audit: &pb::Audit) -> Result<(), String> {
    if audit.reason.trim().is_empty() {
        return Err("the command's audit needs a reason".into());
    }
    if audit.reason.len() > 4096 {
        return Err(format!(
            "the reason is {} bytes; at most 4096 are allowed",
            audit.reason.len()
        ));
    }
    let uid = audit.token_id.strip_prefix("unix:uid=").unwrap_or_default();
    if audit.token_id.len() > 1024 || uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return Err("the command's audit needs the token id unix:uid=<n>".into());
    }
    Ok(())
}

fn routed_deployments<'a>(
    records: impl Iterator<Item = (Lsn, &'a pb::Deployment)>,
) -> BTreeSet<Lsn> {
    let mut latest = BTreeMap::new();
    for (lsn, d) in records {
        for version in &d.kinds {
            latest.insert(version.kind.as_str(), lsn);
        }
    }
    latest.into_values().collect()
}

/// Routes of the latest deployment of each kind, in kind order.
fn routes_of<'a>(records: impl IntoIterator<Item = &'a Record>) -> Vec<(String, String)> {
    let mut kinds: BTreeMap<&str, &[pb::Route]> = BTreeMap::new();
    for record in records {
        let Some(d) = deployment(record) else {
            continue;
        };
        for version in &d.kinds {
            match version.manifest.as_ref() {
                Some(manifest) => {
                    kinds.insert(version.kind.as_str(), manifest.routes.as_slice());
                }
                None => {
                    kinds.remove(version.kind.as_str());
                }
            }
        }
    }
    kinds
        .into_values()
        .flat_map(|routes| {
            routes
                .iter()
                .map(|route| (route.method.clone(), route.pattern.clone()))
        })
        .collect()
}

/// A duplicate address is a refusal, not a failed proposal. The caller
/// must not issue another certificate for the existing id.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AddError {
    #[error("address belongs to member {0}")]
    AddressInUse(NodeId),
    #[error("{0}")]
    Failed(String),
}

impl From<String> for AddError {
    fn from(reason: String) -> Self {
        Self::Failed(reason)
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
    /// Readers clone this `Arc` and drop the lock. The book is never cloned
    /// or encoded while the lock is held, so shard lookup does not wait for
    /// a save (#1175).
    book: Mutex<Arc<Book>>,
    /// Bumped when the in-memory book changes. [`Self::saved_gen`] catches
    /// up only after that book is written to `members`, so a failed save
    /// cannot advance the coverage watermark past the change (#1175).
    content_gen: AtomicU64,
    saved_gen: AtomicU64,
    /// The LSN through which the book has read shard 0's log: its task reads
    /// the records after they have committed.
    read: AtomicU64,
    /// The LSN through which the saved book covers shard 0's log; held
    /// while the file is replaced.
    saved: tokio::sync::Mutex<Lsn>,
    changes: tokio::sync::Mutex<()>,
    removal_confirmed: AtomicBool,
    /// Signalled when the book changes, and each time its task has read the
    /// log, further or not.
    pub changed: tokio::sync::Notify,
    /// Signalled by a join that waits for the book to read further.
    asked: tokio::sync::Notify,
    /// The shards that this member does not take over from a leader that
    /// hands them over ([`Member::decline_transfers`]).
    declined: Mutex<std::collections::BTreeSet<GroupId>>,
}

struct NetOutbox(Arc<dyn Network>);

impl Outbox for NetOutbox {
    fn send(&self, group: GroupId, env: Envelope, entries: Bytes) {
        let to = env.to;
        self.0.send(to, wire::encode(group, &env, entries));
    }

    fn recall(&self, group: GroupId, first: Lsn, last: Lsn) -> BoxFuture<'static, ()> {
        self.0.recall(group, first, last)
    }

    fn withdraw_timeout_now(&self, group: GroupId) {
        self.0.withdraw_timeout_now(group);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The book as of this instant. The lock is not held after it returns.
fn current_book(book: &Mutex<Arc<Book>>) -> Arc<Book> {
    Arc::clone(&lock(book))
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
        if let Some(through) = cfg.recovered_through
            && (file.applied < through || file.shards != cfg.shards || file.members.is_empty())
        {
            return Err("STORAGE_CORRUPT: missing or stale recovered membership book".into());
        }
        let covered = covered_through(env, &cfg.dir, file.applied).await?;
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
                (s == SHARD_0).then_some(covered),
                false,
                outbox.clone(),
            )
            .await?;
            groups.push(Mutex::new(group));
        }
        let mut book = Book::from_file(file)?;
        book.floor = covered;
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
            book: Mutex::new(Arc::new(book)),
            content_gen: AtomicU64::new(0),
            saved_gen: AtomicU64::new(0),
            read: AtomicU64::new(covered),
            saved: tokio::sync::Mutex::new(covered),
            changes: tokio::sync::Mutex::new(()),
            removal_confirmed: AtomicBool::new(false),
            changed: tokio::sync::Notify::new(),
            asked: tokio::sync::Notify::new(),
            declined: Mutex::default(),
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
                Some((group, env, _))
                    if matches!(env.msg, raft::Msg::TimeoutNow { .. })
                        && !self.takes_over_from(from) =>
                {
                    tracing::info!(shard = group, from, "drained: the shard stays there");
                }
                Some((group, env, _))
                    if matches!(env.msg, raft::Msg::TimeoutNow { .. })
                        && lock(&self.declined).contains(&group) =>
                {
                    tracing::debug!(
                        shard = group,
                        from,
                        "this member would refuse the shard: it stays there"
                    );
                }
                Some((group, env, entries)) => match self.group(group) {
                    Some(g) => g.deliver(env, entries),
                    None => tracing::debug!(group, from, "a message for a shard that is not here"),
                },
                None => tracing::debug!(from, "an unknown Raft message"),
            }
        }
    }

    /// Whether this member declines to take `shard` over when its leader
    /// hands it over, because it would refuse to run it on its engine (ADR
    /// 0203, ADR 0212). The leader keeps the shard, and hands it to another
    /// voter or asks again later. An election still makes this member the
    /// shard's leader when no other can be.
    pub fn decline_transfers(&self, shard: GroupId, declined: bool) {
        let mut set = lock(&self.declined);
        if declined {
            set.insert(shard);
        } else {
            set.remove(&shard);
        }
    }

    /// A drained member takes a shard only from one that leaves for good. Any
    /// other that hands it one has not read the drain yet (#1999).
    fn takes_over_from(&self, from: NodeId) -> bool {
        let members = self.members();
        let is = |id, f: fn(&pb::ClusterMember) -> bool| members.get(&id).is_some_and(f);
        !is(self.id, |m| m.drained()) || is(from, |m| m.removed)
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
    pub async fn restart(&self, shard: GroupId, follower_only: bool) -> Result<(), String> {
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
            follower_only,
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
    pub fn fatal(&self) -> Option<Stop> {
        self.groups.iter().enumerate().find_map(|(s, g)| {
            let status = lock(g).status();
            if s != 0 && status.restartable() {
                return None;
            }
            Some(status.fatal?.map(|m| format!("shard {s}: {m}")))
        })
    }

    pub fn members(&self) -> BTreeMap<NodeId, pb::ClusterMember> {
        current_book(&self.book).members.clone()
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
        current_book(&self.book).members.get(&leader).cloned()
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
        let book = current_book(&self.book);
        if book.pinned.contains(actor) {
            return SHARD_0;
        }
        kronik_core::ids::shard_of(actor, self.shards())
    }

    /// The actors pinned to shard 0, in actor order, once the book has
    /// read through shard 0's current commit.
    pub async fn committed_pins(&self) -> Vec<String> {
        self.read_through(self.meta().commit()).await;
        current_book(&self.book)
            .pinned
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The last configuration barrier committed on shard 0.
    pub fn barrier(&self) -> Option<pb::ClusterBarrier> {
        current_book(&self.book).barrier.clone()
    }

    /// The epoch of the last barrier: every shard has its configuration.
    pub fn barrier_epoch(&self) -> u64 {
        current_book(&self.book)
            .barrier
            .as_ref()
            .map_or(0, |b| b.epoch)
    }

    /// Shard 0's committed configuration records of epochs above `epoch`,
    /// in log order: what a shard at `epoch` copies next. Refused below the
    /// last barrier's epoch, whose records the book no longer has: every
    /// shard's log holds them, and a member behind that catches up from
    /// the shard's group, by its log or a snapshot (#2039).
    pub fn configs_after(&self, epoch: u64) -> Result<Vec<Record>, String> {
        let book = current_book(&self.book);
        let barrier = book.barrier.as_ref().map_or(0, |b| b.epoch);
        if epoch < barrier {
            return Err(format!(
                "the shard is at configuration epoch {epoch}, below the barrier's {barrier}: \
                 its own group has the records up to that"
            ));
        }
        Ok(book
            .configs
            .values()
            .filter(|r| config_epoch(r).is_some_and(|e| e > epoch))
            .cloned()
            .collect())
    }

    /// Deployed routes, the latest deployment of each kind. A deployment this
    /// member has not read yet is absent until it has.
    pub fn routes(&self) -> Vec<(String, String)> {
        routes_of(current_book(&self.book).configs.values())
    }

    /// The highest configuration epoch of shard 0 this member has read.
    pub fn config_epoch(&self) -> u64 {
        current_book(&self.book).epoch()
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
    /// a learner; each shard promotes a selected learner after catch-up.
    /// Returns a fresh id. An address still in use must leave before it can
    /// join again. Only on the leader of shard 0.
    pub async fn add(
        &self,
        address: String,
        gateway: String,
        audit: Option<pb::Audit>,
    ) -> Result<NodeId, AddError> {
        self.add_labeled(address, gateway, BTreeMap::new(), audit)
            .await
    }

    pub async fn add_labeled(
        &self,
        address: String,
        gateway: String,
        labels: BTreeMap<String, String>,
        audit: Option<pb::Audit>,
    ) -> Result<NodeId, AddError> {
        audit.as_ref().map_or(Ok(()), check_audit)?;
        // One at a time, from the choice of the id to its record and the
        // learner: joins that overlap do not choose the same id (#1172).
        let _one = self.changes.lock().await;
        let status = self.read_members().await?;
        let members = status.membership.members();
        let node = {
            let book = current_book(&self.book);
            // An address proves nothing about the disk behind it. Even a
            // learner on shard 0 may already vote on another shard (#1869).
            if let Some(m) = book
                .members
                .values()
                .find(|m| m.address == address && !m.removed)
            {
                return Err(AddError::AddressInUse(m.node));
            }
            // Removed members stay in the book: never reuse an id.
            let ids = book.members.keys().chain(&members).chain([&self.id]);
            ids.copied().max().unwrap_or(0) + 1
        };
        self.record(pb::cluster_meta::Change::Member(pb::ClusterMember {
            node,
            address,
            gateway,
            labels,
            audit,
            ..Default::default()
        }))
        .await?;
        let mut next = status.membership;
        next.learners.insert(node);
        change(&self.meta(), next).await?;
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

    /// Waits until the book has every member recorded so far, and returns
    /// shard 0's status. Under the `changes` lock, on shard 0's ready leader.
    async fn read_members(&self) -> Result<GroupStatus, String> {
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

    /// Marks `node` removed; the leaders take it out of their shards. The
    /// record keeps `audit`, the leaving command's, in place of the one that
    /// added the member. A member already removed is not recorded again:
    /// `kronik cluster leave` asks until its own book has read the removal,
    /// and each record would be a `cluster.leave` line of the audit (#1196).
    pub async fn remove(&self, node: NodeId, audit: Option<pb::Audit>) -> Result<(), String> {
        audit.as_ref().map_or(Ok(()), check_audit)?;
        let _one = self.changes.lock().await;
        self.read_through(self.meta().commit()).await;
        let mut member = current_book(&self.book)
            .members
            .get(&node)
            .cloned()
            .ok_or_else(|| format!("member {node} is unknown"))?;
        if member.removed {
            return Ok(());
        }
        member.removed = true;
        member.audit = audit;
        self.meta()
            .propose(Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Member(member)),
            }))
            .await
            .map(|_| ())
    }

    /// Drains `node`, so that it leads no shard another voter can lead, or
    /// ends its drain. The record keeps `audit`, the command's. A member that
    /// is so already is not recorded again. Only on the leader of shard 0.
    pub async fn drain(&self, node: NodeId, drained: bool, audit: pb::Audit) -> Result<(), String> {
        check_audit(&audit)?;
        let _one = self.changes.lock().await;
        self.read_members().await?;
        let mut member = self
            .members()
            .remove(&node)
            .filter(|m| !m.removed)
            .ok_or_else(|| format!("member {node} is not in the cluster"))?;
        if member.drained() == drained {
            return Ok(());
        }
        member.drained = Some(drained);
        member.audit = Some(audit);
        self.record(pb::cluster_meta::Change::Member(member))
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

    pub fn confirm_own_removal(&self) {
        self.removal_confirmed.store(true, Ordering::Release);
    }

    /// Whether this member was removed from the cluster (`cluster leave`).
    pub fn is_removed(&self) -> bool {
        self.removal_confirmed.load(Ordering::Acquire)
            || current_book(&self.book)
                .members
                .get(&self.id)
                .is_some_and(|m| m.removed)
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
            if let Some((lsn, r)) = record {
                self.apply(lsn, r);
            }
            let delivered = meta.delivered();
            while let Some((lsn, r)) = meta.try_committed() {
                self.apply(lsn, r);
            }
            // Before the save: a join waits for the book, not for its file.
            self.read.fetch_max(delivered, Ordering::AcqRel);
            self.changed.notify_waiters();
            let mut saved = self.saved.lock().await;
            // The book file holds the pinned actors and the configuration.
            // Shard 0's commit index moves on every turn, and rewriting the
            // file to name that index cloned it under the lock `shard_of`
            // takes (#1175). The index lives in `members-lsn` instead. That
            // watermark is read only beside a book file, so the first time
            // there is none the book itself is written; later commits of an
            // unchanged book rewrite the watermark alone. A generation the
            // file has not caught keeps the watermark back: a failed save
            // must not claim the change is covered.
            let generation = self.content_gen.load(Ordering::Acquire);
            let write_book = if generation != self.saved_gen.load(Ordering::Acquire) {
                true
            } else if delivered > *saved {
                match self.env.fs.exists(self.dir.join("members")).await {
                    Ok(present) => !present,
                    Err(e) => {
                        tracing::warn!(error = %e, "saving how far the members book covers");
                        continue;
                    }
                }
            } else {
                false
            };
            if write_book {
                // `generation` is the book this file is built from. A later
                // change leaves `saved_gen` behind it, and the next pass writes
                // again.
                let file = current_book(&self.book).to_file(delivered);
                match self.save_book(&mut saved, file).await {
                    Ok(()) => {
                        self.saved_gen.fetch_max(generation, Ordering::Release);
                    }
                    Err(e) => tracing::warn!(error = %e, "saving the cluster's members"),
                }
            } else if delivered > *saved
                && let Err(e) = self.save_coverage(&mut saved, delivered).await
            {
                tracing::warn!(error = %e, "saving how far the members book covers");
            }
        }
    }

    async fn save_book(&self, saved: &mut Lsn, file: BookFile) -> Result<(), String> {
        let path = self.dir.join("members");
        wire::save_file(&self.env, &path, &file.encode_to_vec())
            .await
            .map_err(|e| e.to_string())?;
        // The watermark follows the book. A crash between the two leaves
        // the book file's `applied`, which a restart takes when it is ahead.
        let applied = file.applied.max(*saved);
        self.save_coverage(saved, applied).await
    }

    /// Writes the coverage watermark and then records it. Never moves the
    /// saved LSN backwards: a follower trims shard 0's log to it.
    async fn save_coverage(&self, saved: &mut Lsn, applied: Lsn) -> Result<(), String> {
        let applied = applied.max(*saved);
        let path = self.dir.join(COVERAGE_FILE);
        wire::save_file(&self.env, &path, &encode_coverage(applied))
            .await
            .map_err(|e| e.to_string())?;
        *saved = applied;
        Ok(())
    }

    /// The book as a file, which covers shard 0's log through the LSN the
    /// saved one does: for a member that installs a snapshot of shard 0.
    pub async fn book(&self) -> Vec<u8> {
        let saved = *self.saved.lock().await;
        current_book(&self.book).to_file(saved).encode_to_vec()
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
                #[cfg(test)]
                let book = {
                    let mut book = book;
                    book.copy_hook = mine.copy_hook.clone();
                    book
                };
                *mine = Arc::new(book);
                // The file is not this book until `save_book` below, and a
                // change applied on top of it has to be written too.
                self.content_gen.fetch_add(1, Ordering::Release);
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
        // Copy the book outside the lock. A reader (`shard_of`,
        // `barrier_epoch`) holds the lock only to clone an `Arc`, including
        // while this copy or a later encode runs (#1175). A snapshot install
        // can replace the book between the copy and the swap; retry against
        // the book that is there now rather than copying under the lock.
        loop {
            let current = current_book(&self.book);
            if lsn <= current.floor || !record_writes_book(&record) {
                return false;
            }
            let mut next = Book::clone(&current);
            if !next.take(lsn, &record) {
                return false;
            }
            {
                let mut guard = lock(&self.book);
                if !Arc::ptr_eq(&*guard, &current) {
                    continue;
                }
                *guard = Arc::new(next);
            }
            self.content_gen.fetch_add(1, Ordering::Release);
            self.observe_member(&record);
            return true;
        }
    }

    /// Pauses inside a copy of the book. Tests use it to show that a shard
    /// lookup does not wait for that copy (#1175).
    #[cfg(test)]
    fn set_copy_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        let mut guard = lock(&self.book);
        Arc::make_mut(&mut *guard).copy_hook = Some(hook);
    }

    fn observe_member(&self, record: &Record) {
        let Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(m)),
        }) = record
        else {
            return;
        };
        if m.node != self.id && !m.removed {
            self.net.set_address(m.node, m.address.clone());
        }
        tracing::info!(
            member = m.node,
            address = %m.address,
            removed = m.removed,
            drained = m.drained(),
            "cluster member"
        );
    }

    fn leads(&self, shard: GroupId) -> bool {
        self.group(shard).is_some_and(|g| g.status().leads())
    }

    /// The upkeep of the shards this member leads, every second: members the
    /// book names join as learners, the selected voters catch up and take
    /// over, removed members leave, and a shard moves to its preferred leader
    /// unless that leader would then carry more than this member does. The
    /// most loaded member hands one shard to a less loaded voter (ADR 0206).
    /// A member that leaves or is drained hands its shards over, a drained one
    /// shard 0 last: losing it restarts the member (ADR 0201). A transfer
    /// holds the shard's appends until it is done or given up, so a voter that
    /// did not take the shard over is passed over for [`ASK_AGAIN`].
    async fn manage(&self) {
        let mut moved_at = Duration::ZERO;
        let mut asked = BTreeMap::<(GroupId, NodeId), Duration>::new();
        let mut relieved = BTreeMap::<GroupId, Duration>::new();
        let mut load = Load::default();
        loop {
            self.env.clock.sleep(Duration::from_secs(1)).await;
            self.read_through(self.meta().commit()).await;
            let members = self.members();
            let placement = Placement::new(&members);
            let drained = members.get(&self.id).is_some_and(|m| m.drained());
            let leaving = self.is_removed();
            let book: Vec<_> = members.into_values().collect();
            let commits = self.groups.iter().map(|g| {
                let status = lock(g).status();
                (status.commit, status.leader)
            });
            load.observe(self.id, commits);
            load.export(&book);
            let mut led = Vec::new();
            for s in 0..self.shards() {
                let Some(g) = self.group(s) else { continue };
                let status = g.status();
                if !status.leads() {
                    asked.retain(|(shard, _), _| *shard != s);
                    continue;
                }
                if !status.ready || status.transferring || status.membership_index > status.commit {
                    continue;
                }
                let now = self.env.clock.monotonic();
                let mut able = status.clone();
                able.peers.retain(|p| {
                    let at = asked.get(&(s, p.id));
                    at.is_none_or(|at| now >= *at + ASK_AGAIN)
                });
                let others_first =
                    drained && s == SHARD_0 && (1..self.shards()).any(|s| self.leads(s));
                // Until a voter that is staying can take over, we must still
                // remove other departing members and bring learners to a
                // vote. Only the new leader can remove us (#1739, #1827).
                if (leaving || drained && !others_first)
                    && let Some(to) = handover_target(s, &able, &book, leaving)
                {
                    tracing::info!(shard = s, to, leaving, "handing over the shard");
                    g.transfer_leadership(to);
                    asked.insert((s, to), now);
                    continue;
                }
                let voters = placement.voters(s);
                if let Some(next) = next_membership(self.id, &status, &book, voters.as_ref()) {
                    let _one = self.changes.lock().await;
                    self.read_through(self.meta().commit()).await;
                    if !current_book(&self.book).members.values().eq(&book) {
                        led.clear();
                        break;
                    }
                    let latest = g.status();
                    if !latest.leads()
                        || latest.term != status.term
                        || latest.membership_index != status.membership_index
                        || next_membership(self.id, &latest, &book, voters.as_ref()).as_ref()
                            != Some(&next)
                    {
                        continue;
                    }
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
                if leaving || drained || now < moved_at + Duration::from_secs(1) {
                    continue;
                }
                led.push((s, able, voters));
            }
            let now = self.env.clock.monotonic();
            let window = Duration::from_secs(LOAD_WINDOW as u64);
            let rested = |s: GroupId| relieved.get(&s).is_none_or(|at| now >= *at + window);
            if let Some((s, to, after)) = next_move(self.id, &led, &book, &load, rested)
                && let Some(g) = self.group(s)
            {
                if let Some(after) = after {
                    let (mine, moved) = (load.of(self.id), load.shard(s));
                    tracing::info!(
                        shard = s,
                        to,
                        mine,
                        moved,
                        after,
                        "moving the shard to a less loaded member"
                    );
                    relieved.insert(s, now);
                } else {
                    tracing::info!(shard = s, to, "moving the shard to its preferred leader");
                }
                g.transfer_leadership(to);
                asked.insert((s, to), now);
                moved_at = now;
            }
        }
    }
}

/// The one move of an upkeep among the shards that member `me` leads, each
/// with its status and the voters that the zones select: a shard, its next
/// leader, and for a move to a less loaded member the higher of the two
/// loads after it (ADR 0206). An idle shard goes to its preferred leader
/// first. A busy one goes there when that member would not carry more than
/// `me` does, unless a shard that has `rested` can relieve `me`.
fn next_move(
    me: NodeId,
    led: &[(GroupId, GroupStatus, Option<BTreeSet<NodeId>>)],
    book: &[pb::ClusterMember],
    load: &Load,
    rested: impl Fn(GroupId) -> bool,
) -> Option<(GroupId, NodeId, Option<u64>)> {
    let (mut home, mut relief) = (None, None::<(GroupId, NodeId, u64)>);
    for (s, status, voters) in led {
        let placed = voters
            .as_ref()
            .is_none_or(|want| *want == status.membership.voters);
        let mut able = status.clone();
        let prefers = placement_target(*s, &mut able, book, voters.as_ref())
            .filter(|to| *to != me && !(placed && load.keeps(*s, me, *to)));
        match prefers {
            Some(to) if !(placed && load.busy(*s)) => return Some((*s, to, None)),
            Some(to) => home = home.or(Some((*s, to, None))),
            None => {}
        }
        if placed
            && rested(*s)
            && let Some((to, after)) = load.relief(me, *s, &able, book)
            && relief.is_none_or(|(_, _, least)| after < least)
        {
            relief = Some((*s, to, after));
        }
    }
    relief.map(|(s, to, after)| (s, to, Some(after))).or(home)
}

/// The log records that each shard committed over the last [`LOAD_WINDOW`]
/// seconds on this member's replica, and each member's sum over the shards
/// it leads (ADR 0206).
#[derive(Debug, Default)]
struct Load {
    /// Each shard's commit index at the last upkeeps, a window of them.
    seen: Vec<VecDeque<Lsn>>,
    /// Whether this member has led a shard since it started.
    led: bool,
    shards: Vec<u64>,
    leaders: Vec<Option<NodeId>>,
    members: BTreeMap<NodeId, u64>,
}

impl Load {
    /// Takes each shard's commit index and leader, in the shards' order.
    /// Until member `me` first leads a shard its replicas were catching
    /// up, so its figures start again then.
    fn observe(&mut self, me: NodeId, shards: impl Iterator<Item = (Lsn, Option<NodeId>)>) {
        let shards: Vec<_> = shards.collect();
        if !self.led && shards.iter().any(|(_, leader)| *leader == Some(me)) {
            self.led = true;
            self.seen.clear();
        }
        self.shards.clear();
        self.leaders.clear();
        self.members.clear();
        for (s, (commit, leader)) in shards.into_iter().enumerate() {
            if self.seen.len() == s {
                self.seen.push(VecDeque::new());
            }
            let seen = &mut self.seen[s];
            seen.push_back(commit);
            if seen.len() > LOAD_WINDOW + 1 {
                seen.pop_front();
            }
            let load = commit.saturating_sub(seen[0]);
            self.shards.push(load);
            self.leaders.push(leader);
            if let Some(leader) = leader {
                *self.members.entry(leader).or_default() += load;
            }
        }
    }

    /// The seconds that the figures cover: a window, or less after a start.
    fn seconds(&self) -> u64 {
        self.seen.first().map_or(0, |seen| seen.len() as u64 - 1)
    }

    /// A member hands no shard to a less loaded one before its figures
    /// cover a window.
    fn cold(&self) -> bool {
        !self.led || self.seconds() < LOAD_WINDOW as u64
    }

    fn shard(&self, shard: GroupId) -> u64 {
        self.shards.get(shard as usize).copied().unwrap_or(0)
    }

    fn of(&self, member: NodeId) -> u64 {
        self.members.get(&member).copied().unwrap_or(0)
    }

    /// Whether `shard` committed a record a second or more. Under that it
    /// moves as an idle shard does.
    fn busy(&self, shard: GroupId) -> bool {
        let load = self.shard(shard);
        load > 0 && load >= self.seconds()
    }

    /// Whether `shard` stays with its leader `from` although it prefers
    /// `to`: with it, `to` would carry more than `from` does now.
    fn keeps(&self, shard: GroupId, from: NodeId, to: NodeId) -> bool {
        self.busy(shard) && self.of(to) + self.shard(shard) > self.of(from)
    }

    /// The voter that takes `shard` off `me`, the most loaded member, and
    /// the higher of their two loads after that. The least loaded of the
    /// voters that can lead it, when it carries over 10 % less than `me`
    /// and, with the shard, still at least 5 % less than `me` does now.
    ///
    /// Or in exchange: the voter then carries about what `me` does, and
    /// leads a smaller busy shard that its own upkeep hands back by this
    /// rule, after which each is at least 5 % below what `me` carries now.
    fn relief(
        &self,
        me: NodeId,
        shard: GroupId,
        status: &GroupStatus,
        book: &[pb::ClusterMember],
    ) -> Option<(NodeId, u64)> {
        let (mine, load) = (self.of(me), self.shard(shard));
        let most = !self.members.values().any(|l| *l > mine);
        if self.cold() || shard == SHARD_0 || !self.busy(shard) || !most {
            return None;
        }
        let (theirs, to) = status
            .peers
            .iter()
            .filter(|p| can_lead(p, status, book, false))
            .map(|p| (self.of(p.id), p.id))
            .min()?;
        let after = theirs + load;
        if (mine - theirs) * 10 <= mine {
            return None;
        }
        if after * 20 <= mine * 19 {
            return Some((to, after.max(mine - load)));
        }
        let returns = |back: GroupId| {
            let net = load.saturating_sub(self.shard(back));
            back != SHARD_0
                && self.leaders.get(back as usize) == Some(&Some(to))
                && self.busy(back)
                && net * 20 >= mine
                && (theirs + net) * 20 <= mine * 19
                && (mine - net) * 20 <= after * 18
        };
        let exchange = after * 20 <= mine * 21 && (0..self.shards.len() as GroupId).any(returns);
        exchange.then_some((to, mine))
    }

    /// Sets `kronik_cluster_member_load` to the load of each member of
    /// `book`.
    fn export(&self, book: &[pb::ClusterMember]) {
        let members: Vec<(String, f64)> = book
            .iter()
            .filter(|m| !m.removed)
            .map(|m| (m.node.to_string(), self.of(m.node) as f64))
            .collect();
        let series: Vec<_> = members
            .iter()
            .map(|(id, load)| ([("member", id.as_str())], *load))
            .collect();
        kronik_metrics::set_all("kronik_cluster_member_load", &series);
    }
}

/// Whether voter `p` of a shard can take it over now: it stays in the
/// cluster, is drained or not as `drained` says, and has every committed
/// entry.
fn can_lead(
    p: &raft::PeerStatus,
    status: &GroupStatus,
    book: &[pb::ClusterMember],
    drained: bool,
) -> bool {
    p.active
        && p.matched >= status.commit
        && status.membership.voters.contains(&p.id)
        && book
            .iter()
            .any(|m| m.node == p.id && !m.removed && m.drained() == drained)
}

/// Who takes over a shard of a member that is `leaving`, or else drained: a
/// voter that stays, is not drained and has every committed entry. Two
/// departing voters must not hand the shard back and forth. A drained member
/// asks the voter that is to keep the shard first (#1999). Keep the old
/// tie-break (last peer) otherwise. A member that leaves for good hands over
/// to a drained voter when no other is ready.
fn handover_target(
    shard: GroupId,
    status: &GroupStatus,
    book: &[pb::ClusterMember],
    leaving: bool,
) -> Option<NodeId> {
    let ready = |drained| {
        status
            .peers
            .iter()
            .rfind(|p| can_lead(p, status, book, drained))
            .map(|p| p.id)
    };
    if leaving {
        return ready(false).or_else(|| ready(true));
    }
    preferred_leader(shard, status, book).or_else(|| ready(false))
}

/// A shard's preferred leader: the `shard mod n`-th of its voters, when it is
/// active and has every committed entry. The others share the shards of a
/// voter that is drained or leaves, and keep their own. Shard 0 stays where
/// it is: a member that loses it restarts.
fn preferred_leader(
    shard: GroupId,
    status: &GroupStatus,
    book: &[pb::ClusterMember],
) -> Option<NodeId> {
    if shard == SHARD_0 {
        return None;
    }
    let voters: Vec<NodeId> = status.membership.voters.iter().copied().collect();
    let (shard, n) = (shard as usize, voters.len());
    let goes = |id: &NodeId| {
        book.iter()
            .any(|m| m.node == *id && (m.removed || m.drained()))
    };
    let mut want = *voters.get(shard.checked_rem(n)?)?;
    if goes(&want) {
        let stay: Vec<NodeId> = voters.into_iter().filter(|id| !goes(id)).collect();
        want = *stay.get((shard / n).checked_rem(stay.len())?)?;
    }
    if status.leader == Some(want) {
        return None;
    }
    let peer = status.peers.iter().find(|p| p.id == want)?;
    (peer.active && peer.matched >= status.commit).then_some(want)
}

pub struct Placement {
    zones: Vec<Vec<NodeId>>,
}

impl Placement {
    pub fn new(book: &BTreeMap<NodeId, pb::ClusterMember>) -> Self {
        let mut zones = BTreeMap::<&str, Vec<NodeId>>::new();
        for member in book.values().filter(|m| !m.removed) {
            if let Some(zone) = member.labels.get("zone").filter(|z| !z.is_empty()) {
                zones.entry(zone).or_default().push(member.node);
            }
        }
        Self {
            zones: zones.into_values().collect(),
        }
    }

    pub fn voters(&self, shard: GroupId) -> Option<BTreeSet<NodeId>> {
        let n = self.zones.len();
        if n < 3 {
            return None;
        }
        let start = 3 * shard as usize;
        Some(
            (start..start + 3)
                .map(|slot| {
                    let members = &self.zones[slot % n];
                    members[slot / n % members.len()]
                })
                .collect(),
        )
    }
}

fn placement_target(
    shard: GroupId,
    status: &mut GroupStatus,
    book: &[pb::ClusterMember],
    voters: Option<&BTreeSet<NodeId>>,
) -> Option<NodeId> {
    if let Some(want) = voters
        && *want != status.membership.voters
    {
        if !want.is_subset(&status.membership.voters) || want.contains(&status.leader?) {
            return None;
        }
        status.peers.retain(|p| want.contains(&p.id));
        return handover_target(shard, status, book, false);
    }
    preferred_leader(shard, status, book)
}

fn next_membership(
    me: NodeId,
    status: &GroupStatus,
    book: &[pb::ClusterMember],
    voters: Option<&BTreeSet<NodeId>>,
) -> Option<Membership> {
    let current = &status.membership;
    let mut next = current.clone();
    let members = current.members();
    let removed: BTreeSet<NodeId> = book.iter().filter(|m| m.removed).map(|m| m.node).collect();
    if let Some(gone) = current.learners.intersection(&removed).next() {
        next.learners.remove(gone);
        return Some(next);
    }
    // A heartbeat makes a learner active even while it fetches its first
    // entries. Require a real match in this term: on a short log, promoting
    // at zero can time out and restart that fetch every term (#1871).
    // Even on a short log, require the configuration that names it: a
    // replacement must have the prefix through its predecessor's removal.
    let ready = |p: &raft::PeerStatus| {
        p.active
            && p.matched > 0
            && p.matched >= status.membership_index
            && status.commit.saturating_sub(p.matched) <= 64
    };
    let ready_voter = |id: NodeId| id == me || status.peers.iter().any(|p| p.id == id && ready(p));
    let can_drop = |id: NodeId| {
        id != me
            && current
                .voters
                .iter()
                .filter(|&&n| n != id && ready_voter(n))
                .count()
                >= current.voters.len().div_ceil(2)
    };
    if voters.is_none()
        && let Some(gone) = current
            .voters
            .intersection(&removed)
            .find(|&&id| can_drop(id))
    {
        next.voters.remove(gone);
        return Some(next);
    }
    if let Some(caught_up) = status.peers.iter().find(|p| {
        current.learners.contains(&p.id)
            && voters.is_none_or(|want| want.contains(&p.id))
            && ready(p)
            && book.iter().any(|m| m.node == p.id && !m.removed)
    }) {
        next.learners.remove(&caught_up.id);
        next.voters.insert(caught_up.id);
        return Some(next);
    }
    if let Some(want) = voters
        && want.is_subset(&current.voters)
        && want.iter().filter(|&&id| ready_voter(id)).count() > want.len() / 2
        && let Some(spare) = current
            .voters
            .difference(want)
            .find(|&&id| can_drop(id) && book.iter().any(|m| m.node == id))
    {
        next.voters.remove(spare);
        if !removed.contains(spare) {
            next.learners.insert(*spare);
        }
        return Some(next);
    }
    if let Some(new) = book
        .iter()
        .find(|m| !m.removed && !members.contains(&m.node))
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
    follower_only: bool,
    outbox: Arc<dyn Outbox>,
) -> Result<Group, String> {
    let mut rc = raft::Config::new(id, env.clock.wall_ms() ^ id ^ u64::from(s));
    rc.election_ticks = 10;
    rc.follower_only = follower_only;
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
            follower_log: setup.follower_log,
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

pub fn recovery_book(
    positions: &[Lsn],
    pinned: &BTreeSet<ActorRef>,
    barrier: Option<pb::ClusterBarrier>,
    deployments: &[(Lsn, pb::Deployment)],
) -> Result<Vec<u8>, String> {
    let Some(&applied) = positions.first() else {
        return Err("recovery needs a shard map".into());
    };
    let epoch = barrier.as_ref().map_or(0, |b| b.epoch);
    for (lsn, deployment) in deployments {
        if *lsn > applied || deployment.epoch > epoch {
            return Err("deployment beyond the recovered configuration".into());
        }
    }
    if let Some(b) = &barrier
        && (b.epoch == 0
            || b.lsns.len() != positions.len()
            || b.source_lsn != b.lsns[0]
            || b.lsns.iter().zip(positions).any(|(l, p)| *l == 0 || l > p))
    {
        return Err("barrier beyond the recovered shard positions".into());
    }
    let routed = routed_deployments(deployments.iter().map(|(lsn, d)| (*lsn, d)));
    Ok(BookFile {
        applied,
        shards: positions.len() as u32,
        pinned: pinned.iter().map(ActorRef::to_pb).collect(),
        barrier,
        configs: deployments
            .iter()
            .filter(|(lsn, _)| routed.contains(lsn))
            .map(|(lsn, d)| ConfigEntry {
                lsn: *lsn,
                kind: u32::from(kronik_proto::kind::DEPLOYMENT),
                record: if d.cause() == pb::DeploymentCause::Rollback
                    && !d.verified_shards.is_empty()
                {
                    let mut route = d.clone();
                    route.verified_shards.clear();
                    route.encode_to_vec()
                } else {
                    d.encode_to_vec()
                },
            })
            .collect(),
        ..Default::default()
    }
    .encode_to_vec())
}

pub fn recovered_members(
    seed: &[u8],
    positions: &[Lsn],
    members: Vec<pb::ClusterMember>,
) -> Result<Vec<u8>, String> {
    let mut file = BookFile::decode(seed).map_err(|e| format!("recovery book: {e}"))?;
    if !file.members.is_empty()
        || file.shards as usize != positions.len()
        || positions.first() != Some(&file.applied)
    {
        return Err("recovery book does not match the shard map".into());
    }
    file.members = members;
    Ok(file.encode_to_vec())
}

/// The pinned actors that a `members` file holds, for an offline command
/// that asks which shard an actor is on.
pub fn pinned_in(book: &[u8]) -> Result<Vec<pb::ActorRef>, String> {
    BookFile::decode(book)
        .map(|file| file.pinned)
        .map_err(|e| format!("the membership book does not decode: {e}"))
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

fn encode_coverage(applied: Lsn) -> [u8; COVERAGE_LEN] {
    let mut bytes = [0u8; COVERAGE_LEN];
    bytes[..4].copy_from_slice(&COVERAGE_MAGIC);
    bytes[4..8].copy_from_slice(&COVERAGE_VERSION.to_le_bytes());
    bytes[8..16].copy_from_slice(&applied.to_le_bytes());
    let crc = crc32c::crc32c(&bytes[..16]);
    bytes[16..].copy_from_slice(&crc.to_le_bytes());
    bytes
}

fn decode_coverage(bytes: &[u8]) -> Result<Lsn, String> {
    if bytes.len() != COVERAGE_LEN {
        return Err(format!("members-lsn is {} bytes", bytes.len()));
    }
    if bytes[..4] != COVERAGE_MAGIC {
        return Err("members-lsn has another format".into());
    }
    let version = u32::from_le_bytes(
        bytes[4..8]
            .try_into()
            .map_err(|_| String::from("members-lsn version"))?,
    );
    if version != COVERAGE_VERSION {
        return Err(format!("members-lsn has version {version}"));
    }
    let crc = u32::from_le_bytes(
        bytes[16..20]
            .try_into()
            .map_err(|_| String::from("members-lsn crc"))?,
    );
    if crc != crc32c::crc32c(&bytes[..16]) {
        return Err("members-lsn fails its CRC".into());
    }
    bytes[8..16]
        .try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| String::from("members-lsn lsn"))
}

async fn load_coverage(env: &Env, path: &std::path::Path) -> Result<Option<Lsn>, String> {
    if !env
        .fs
        .exists(path.to_path_buf())
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(None);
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
    decode_coverage(&bytes)
        .map(Some)
        .map_err(|e| format!("STORAGE_CORRUPT: {}: {e}", path.display()))
}

/// The LSN a restart's book covers: the later of the book file and the
/// watermark. A directory with no book file ignores a stray watermark.
async fn covered_through(
    env: &Env,
    dir: &std::path::Path,
    file_applied: Lsn,
) -> Result<Lsn, String> {
    if !env
        .fs
        .exists(dir.join("members"))
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(file_applied);
    }
    let marked = load_coverage(env, &dir.join(COVERAGE_FILE)).await?;
    Ok(marked.unwrap_or(file_applied).max(file_applied))
}

#[cfg(test)]
mod tests {
    use std::sync::Weak;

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

    fn drained(node: NodeId) -> pb::ClusterMember {
        pb::ClusterMember {
            drained: Some(true),
            ..member(node, false)
        }
    }

    fn deployment(kind: &str, routes: &[(&str, &str)]) -> Record {
        Record::Deployment(pb::Deployment {
            epoch: 1,
            cause: pb::DeploymentCause::Deploy as i32,
            kinds: vec![pb::KindVersion {
                kind: kind.into(),
                code_hash: vec![1; 32],
                manifest: Some(pb::Manifest {
                    routes: routes
                        .iter()
                        .map(|(method, pattern)| pb::Route {
                            method: (*method).into(),
                            pattern: (*pattern).into(),
                        })
                        .collect(),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        })
    }

    #[test]
    fn routes_follow_the_latest_deployment_of_each_kind() {
        let first = deployment("room", &[("SSE", "/room/{key}/events")]);
        let other = deployment("chat", &[("WEBSOCKET", "/chat/{key}/ws")]);
        let kept = deployment("board", &[("SSE", "/board/{key}/events")]);
        let replaced = deployment("room", &[("GET", "/room/{key}/members")]);
        let gone = Record::Deployment(pb::Deployment {
            kinds: vec![pb::KindVersion {
                kind: "chat".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(
            routes_of([&first, &other, &kept, &replaced, &gone]),
            vec![
                ("SSE".into(), "/board/{key}/events".into()),
                ("GET".into(), "/room/{key}/members".into()),
            ]
        );
    }

    #[tokio::test]
    async fn reads_the_v0_6_5_members_book() {
        let bytes =
            kronik_proto::unhex(include_str!("../tests/fixtures/v0.6.5/members.hex").trim())
                .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("members");
        std::fs::write(&path, bytes).unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let file = load_book(&env, &path).await.unwrap();
        assert_eq!(file.configs.len(), 1);
        assert_eq!(
            file.configs[0].kind,
            u32::from(kronik_proto::kind::PRIVACY_MODE)
        );
        let book = Book::from_file(file).unwrap();
        assert_eq!(book.floor, 42);
        assert_eq!(book.shards, 2);
        let member = pb::ClusterMember {
            node: 7,
            address: "192.0.2.7:7500".into(),
            labels: [("zone".into(), "west".into())].into(),
            removed: true,
            gateway: "192.0.2.7:7600".into(),
            audit: None,
            drained: None,
        };
        assert_eq!(book.members, [(7, member)].into());
        assert_eq!(
            book.pinned,
            [ActorRef::new("counter", "primary").unwrap()].into()
        );
        assert_eq!(
            book.barrier,
            Some(pb::ClusterBarrier {
                source_lsn: 31,
                lsns: vec![31, 26],
                epoch: 4,
            })
        );
        let record = Record::PrivacyMode(pb::PrivacyMode {
            epoch: 5,
            mode: pb::PrivacyState::On as i32,
            reseal_requested: true,
            ..Default::default()
        });
        assert_eq!(book.configs, [(37, record)].into());
    }

    fn deployed(epoch: u64, kind: &str, routes: &[(&str, &str)]) -> Record {
        let mut record = deployment(kind, routes);
        if let Record::Deployment(d) = &mut record {
            d.epoch = epoch;
        }
        record
    }

    /// The book keeps a record, an erased subject's too, no longer than the
    /// shards need it, and the latest deployment of each kind for the routes
    /// (#2039).
    #[test]
    fn a_barrier_drops_the_records_every_shard_holds() {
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
            configs: [
                (5, mode),
                (6, deployed(2, "room", &[("SSE", "/room/{key}/events")])),
                (7, deployed(3, "chat", &[("WEBSOCKET", "/chat/{key}/ws")])),
                (8, deployed(4, "room", &[("GET", "/room/{key}/members")])),
                (9, erasure(5)),
                (10, erasure(6)),
            ]
            .into(),
            ..Book::default()
        };
        let routes = routes_of(book.configs.values());
        let barrier = |epoch| pb::ClusterBarrier {
            epoch,
            ..Default::default()
        };
        assert_eq!(book.epoch(), 6);
        book.raise_barrier(barrier(5));
        assert_eq!(book.configs.keys().copied().collect::<Vec<_>>(), [7, 8, 10]);
        assert_eq!(routes_of(book.configs.values()), routes);
        book.raise_barrier(barrier(4));
        assert_eq!(book.barrier, Some(barrier(5)));
        book.raise_barrier(barrier(6));
        assert_eq!(book.configs.keys().copied().collect::<Vec<_>>(), [7, 8]);
        assert_eq!(routes_of(book.configs.values()), routes);
        assert_eq!(book.epoch(), 6);
    }

    /// A secret refreshed every hour is one configuration epoch an hour.
    /// Behind each barrier, the `members` file and the book that shard 0's
    /// snapshot listing serves hold only what comes after it and the routes:
    /// they stop growing, and a shard copies from the barrier on (#2039).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_members_book_stops_growing_behind_its_barriers() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let leader = alone(dir.path(), &[1]).await;
        leader.meta().wait_for(|s| s.ready).await;
        let sse = deployed(1, "room", &[("SSE", "/room/{key}/events")]);
        leader.meta().propose(sse).await.unwrap();
        let refreshed = |version: u64| {
            Record::SecretVersion(pb::SecretVersion {
                name: "token".into(),
                version,
                version_hash: vec![version as u8; 16],
                backend: "file".into(),
                source_version: version.to_string(),
                audit: Some(audit("refresh")),
                r#ref: "token".into(),
                binding: "file".into(),
                canonical_ref: "token".into(),
                phase: pb::secret_version::Phase::Active as i32,
                hash_revision: 1,
                epoch: version,
                ..Default::default()
            })
        };
        let mut sizes = BTreeSet::new();
        let mut previous = leader.meta().propose(refreshed(9)).await.unwrap();
        for epoch in 10..40 {
            let lsn = leader.meta().propose(refreshed(epoch)).await.unwrap();
            let barrier = pb::ClusterBarrier {
                epoch: epoch - 1,
                source_lsn: previous,
                lsns: vec![previous],
            };
            previous = lsn;
            leader
                .record(pb::cluster_meta::Change::Barrier(barrier))
                .await
                .unwrap();
            settled(&leader, dir.path()).await;
            let saved = load_book(&env, &dir.path().join("members")).await.unwrap();
            let listed = BookFile::decode(&leader.book().await[..]).unwrap();
            for file in [saved, listed] {
                let book = Book::from_file(file).unwrap();
                let epochs: Vec<_> = book.configs.values().filter_map(config_epoch).collect();
                assert_eq!(epochs, [1, epoch]);
            }
            sizes.insert(std::fs::metadata(dir.path().join("members")).unwrap().len());
        }
        assert_eq!(sizes.len(), 1, "the members file took the sizes {sizes:?}");
        assert_eq!(
            leader.routes(),
            [("SSE".to_owned(), "/room/{key}/events".to_owned())]
        );
        let copied = leader.configs_after(38).unwrap();
        assert_eq!(
            copied.iter().filter_map(config_epoch).collect::<Vec<_>>(),
            [39]
        );
        assert!(
            leader
                .configs_after(37)
                .unwrap_err()
                .contains("below the barrier's 38")
        );
    }

    #[test]
    fn placement_rotates_zones_then_members_and_excludes_retired_ids() {
        let labeled = |id, zone: &str| pb::ClusterMember {
            labels: [("zone".to_owned(), zone.to_owned())].into(),
            ..member(id, false)
        };
        let mut book = BTreeMap::from([
            (1, labeled(1, "b")),
            (2, labeled(2, "a")),
            (3, member(3, false)),
            (4, labeled(4, "a")),
            (5, labeled(5, "c")),
        ]);
        book.get_mut(&1).unwrap().drained = Some(true);
        let placement = Placement::new(&book);
        assert_eq!(placement.voters(0), Some([1, 2, 5].into()));
        assert_eq!(placement.voters(1), Some([1, 4, 5].into()));
        assert_eq!(placement.voters(2), placement.voters(0));
        book.insert(6, labeled(6, "d"));
        let placement = Placement::new(&book);
        for (s, ids) in [[1, 2, 5], [1, 4, 6], [2, 5, 6], [1, 5, 6]]
            .into_iter()
            .enumerate()
        {
            assert_eq!(placement.voters(s as u32), Some(ids.into()));
        }
        book.get_mut(&5).unwrap().removed = true;
        assert_eq!(Placement::new(&book).voters(1), Some([1, 4, 6].into()));
        book.remove(&6);
        assert_eq!(Placement::new(&book).voters(0), None);
    }

    #[test]
    fn placement_promotes_before_demoting_and_then_stops() {
        let book = [1, 2, 3, 4, 5].map(|id| member(id, false));
        let want = [1, 2, 4].into();
        let next = |s: &GroupStatus| next_membership(1, s, &book, Some(&want));
        let mut s = status(
            &[1, 2, 3],
            &[4, 5],
            &[(2, 100), (3, 100), (4, 79), (5, 100)],
        );
        s.membership_index = 80;
        assert_eq!(next(&s), None);
        s.peers[2].matched = 80;
        s.peers[2].active = false;
        assert_eq!(next(&s), None);
        s.peers[2].active = true;
        s.membership = next(&s).unwrap();
        assert_eq!(s.membership.voters, [1, 2, 3, 4].into());
        assert_eq!(s.membership.learners, [5].into());
        s.membership_index = 100;
        s.peers[0].active = false;
        assert_eq!(next(&s), None);
        s.peers[2].matched = 100;
        s.membership = next(&s).unwrap();
        assert_eq!(s.membership.voters, want);
        assert_eq!(s.membership.learners, [3, 5].into());
        assert_eq!(next(&s), None);
    }

    #[test]
    fn retirement_needs_a_surviving_majority_with_or_without_three_zones() {
        let book = [
            member(1, false),
            member(2, false),
            member(3, true),
            member(4, false),
        ];
        let want = [1, 2, 4].into();
        for voters in [None, Some(&want)] {
            let mut s = status(&[1, 2, 3], &[4], &[(3, 100), (4, 0)]);
            let next = |s: &GroupStatus| next_membership(1, s, &book, voters);
            assert_eq!(next(&s), None);
            s.peers[1].matched = 100;
            s.membership = next(&s).unwrap();
            assert_eq!(s.membership.voters, [1, 2, 3, 4].into());
            s.membership = next(&s).unwrap();
            assert_eq!(s.membership.voters, want);
            assert!(s.membership.learners.is_empty());
            assert_eq!(next(&s), None);
        }
    }

    #[test]
    fn an_unselected_leader_hands_over_even_shard_zero_before_demotion() {
        let book = [
            member(1, false),
            member(2, false),
            drained(3),
            member(4, false),
        ];
        let want = [2, 3, 4].into();
        let mut s = status(&[1, 2, 3, 4], &[], &[(2, 100), (3, 100), (4, 99)]);
        assert_eq!(next_membership(1, &s, &book, Some(&want)), None);
        for shard in [SHARD_0, 3] {
            assert_eq!(placement_target(shard, &mut s, &book, Some(&want)), Some(2));
        }
        s.leader = Some(2);
        assert_eq!(placement_target(SHARD_0, &mut s, &book, Some(&want)), None);
        let next = next_membership(2, &s, &book, Some(&want)).unwrap();
        assert_eq!(next.voters, want);
        assert_eq!(next.learners, [1].into());
    }

    #[test]
    fn a_shard_follows_the_book_one_change_at_a_time() {
        let book = [member(1, false), member(2, false), member(3, false)];
        let s = status(&[1, 2], &[], &[(2, 100)]);
        let next = next_membership(1, &s, &book, None).unwrap();
        assert_eq!(next.learners, [3].into());
        // A learner at most 64 entries behind becomes a voter.
        let s = status(&[1, 2], &[3], &[(2, 100), (3, 36)]);
        let next = next_membership(1, &s, &book, None).unwrap();
        assert_eq!((next.voters, next.learners), ([1, 2, 3].into(), [].into()));
        // #1869: even within that window it needs the configuration
        // that added it, after any previous voter at its address left.
        let mut s = status(&[1, 2], &[3], &[(2, 100), (3, 36)]);
        s.membership_index = 37;
        assert_eq!(next_membership(1, &s, &book, None), None);
        s.membership_index = 36;
        assert_eq!(
            next_membership(1, &s, &book, None).unwrap().voters,
            [1, 2, 3].into()
        );
        let s = status(&[1, 2], &[3], &[(2, 100), (3, 35)]);
        assert_eq!(next_membership(1, &s, &book, None), None);
        let book = [member(1, false), member(2, true), member(3, false)];
        let s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        let next = next_membership(1, &s, &book, None).unwrap();
        assert_eq!(next.voters, [1, 3].into());
        let book = [member(1, false), member(2, false), member(3, false)];
        let s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        assert_eq!(next_membership(1, &s, &book, None), None);
    }

    /// #1827: the highest id is leaving too. The voter that stays must
    /// have every entry that has committed. The transfer waits for those in
    /// flight, which a busy shard is never without (#1999).
    #[test]
    fn a_departing_leader_hands_over_only_to_a_ready_voter_that_stays() {
        let book = [member(1, false), member(2, true), member(3, true)];
        let mut s = status(&[1, 2, 3], &[], &[(1, 100), (3, 100)]);
        s.leader = Some(2);
        assert_eq!(handover_target(1, &s, &book, true), Some(1));
        s.peers[0].active = false;
        assert_eq!(handover_target(1, &s, &book, true), None);
        s.peers[0].active = true;
        s.last = 101;
        assert_eq!(handover_target(1, &s, &book, true), Some(1));
        s.commit = 101;
        assert_eq!(handover_target(1, &s, &book, true), None);
    }

    /// #1999: a drained leader hands over to a ready voter that is not
    /// drained, and otherwise keeps the shard. A member that leaves for
    /// good prefers such a voter, but a drained one is better than none.
    #[test]
    fn only_a_member_that_leaves_hands_over_to_a_drained_voter() {
        let book = [member(1, false), drained(2), drained(3)];
        let mut s = status(&[1, 2, 3], &[], &[(1, 100), (3, 100)]);
        s.leader = Some(2);
        for shard in 0..6 {
            assert_eq!(handover_target(shard, &s, &book, false), Some(1));
            assert_eq!(handover_target(shard, &s, &book, true), Some(1));
        }
        s.peers[0].active = false;
        for shard in 0..6 {
            assert_eq!(handover_target(shard, &s, &book, false), None);
            assert_eq!(handover_target(shard, &s, &book, true), Some(3));
        }
    }

    /// #1999: a drained leader spreads its shards as they stay: the voter
    /// that is to keep a shard gets it at once, if it is ready.
    #[test]
    fn a_drained_leader_hands_over_to_the_voter_that_keeps_the_shard() {
        let book = [member(1, false), drained(2), member(3, false)];
        let mut s = status(&[1, 2, 3], &[], &[(1, 100), (3, 100)]);
        s.leader = Some(2);
        assert_eq!(handover_target(1, &s, &book, false), Some(1));
        assert_eq!(handover_target(4, &s, &book, false), Some(3));
        s.peers[0].matched = 99;
        assert_eq!(handover_target(1, &s, &book, false), Some(3));
        assert_eq!(handover_target(SHARD_0, &s, &book, false), Some(3));
    }

    /// #1999: nor does it hand a shard to a voter that is leaving, which
    /// could only hand it on, or back.
    #[test]
    fn a_drained_leader_hands_no_shard_to_a_voter_that_leaves() {
        let book = [drained(1), member(2, true), member(3, false)];
        let mut s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        for shard in 0..6 {
            assert_eq!(handover_target(shard, &s, &book, false), Some(3));
        }
        s.peers[1].active = false;
        for shard in 0..6 {
            assert_eq!(handover_target(shard, &s, &book, false), None);
        }
    }

    /// #1827: neither voter is staying. The leader can remove the other
    /// voter, promote the learner and hand over, but never remove itself.
    #[test]
    fn two_departing_voters_make_way_for_a_learner() {
        let book = [member(1, true), member(2, true), member(3, false)];
        let mut s = status(&[1, 2], &[3], &[(2, 100), (3, 100)]);
        assert_eq!(handover_target(1, &s, &book, true), None);
        s.membership = next_membership(1, &s, &book, None).unwrap();
        assert_eq!(s.membership.voters, [1].into());
        assert_eq!(s.membership.learners, [3].into());
        assert_eq!(handover_target(1, &s, &book, true), None);
        s.membership = next_membership(1, &s, &book, None).unwrap();
        assert_eq!(s.membership.voters, [1, 3].into());
        assert_eq!(handover_target(1, &s, &book, true), Some(3));
        assert_eq!(next_membership(1, &s, &book, None), None);
        assert_eq!(
            next_membership(3, &s, &book, None).unwrap().voters,
            [3].into()
        );
    }

    /// A member alone until connected to its peers.
    struct Link {
        from: NodeId,
        peers: Mutex<Vec<Weak<Member>>>,
        /// A shard, and the member to which its `TimeoutNow` (kind 9) is lost.
        lost: Mutex<Option<(GroupId, NodeId)>>,
    }

    impl Link {
        fn new(from: NodeId) -> Arc<Self> {
            Arc::new(Self {
                from,
                peers: Mutex::default(),
                lost: Mutex::default(),
            })
        }

        fn connect(&self, peer: &Arc<Member>) {
            lock(&self.peers).push(Arc::downgrade(peer));
        }
    }

    impl Network for Link {
        fn send(&self, to: NodeId, msg: WireMessage) {
            if msg.kind == 9 && *lock(&self.lost) == Some((msg.group, to)) {
                return;
            }
            let peers = lock(&self.peers).clone();
            if let Some(peer) = peers.iter().filter_map(Weak::upgrade).find(|p| p.id == to) {
                peer.receive(self.from, vec![msg]);
            }
        }
        fn set_address(&self, _id: NodeId, _addr: String) {}
        fn recall(&self, _group: GroupId, _first: Lsn, _last: Lsn) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
        fn withdraw_timeout_now(&self, _group: GroupId) {}
    }

    async fn alone(dir: &std::path::Path, voters: &[NodeId]) -> Arc<Member> {
        open_member(Env::real(tokio::runtime::Handle::current()), dir, voters)
            .await
            .unwrap()
    }

    async fn alone_on(env: Env, dir: &std::path::Path, voters: &[NodeId]) -> Arc<Member> {
        open_member(env, dir, voters).await.unwrap()
    }

    async fn open_member(
        env: Env,
        dir: &std::path::Path,
        voters: &[NodeId],
    ) -> Result<Arc<Member>, String> {
        open_shards(env, dir, voters, 1).await
    }

    /// A member of `shards` shards, each with its own log under `dir`.
    async fn open_shards(
        env: Env,
        dir: &std::path::Path,
        voters: &[NodeId],
        shards: u32,
    ) -> Result<Arc<Member>, String> {
        write_states(&env, dir, voters, shards).await;
        let cfg = member_config(1, dir, shards, Duration::from_millis(10), None);
        Member::start(&env, cfg, Link::new(1)).await
    }

    async fn write_states(env: &Env, dir: &std::path::Path, voters: &[NodeId], shards: u32) {
        std::fs::create_dir_all(dir).unwrap();
        for s in 0..shards {
            let state = state_file(dir, s);
            if !state.exists() {
                let p = raft::Persistent {
                    configs: vec![(0, Membership::voters(voters.iter().copied()))],
                    ..Default::default()
                };
                wire::save_state(env, &state, &p).await.unwrap();
            }
        }
    }

    /// Members 1 to 3 of `shards` shards, connected, each a voter on all.
    async fn three_connected(
        dir: &std::path::Path,
        shards: u32,
    ) -> (Vec<Arc<Member>>, Vec<Arc<Link>>) {
        let env = Env::real(tokio::runtime::Handle::current());
        let ids = [1, 2, 3];
        let book = initial_book(ids.map(|id| member(id, false)).to_vec(), shards, Vec::new());
        let (mut links, mut members) = (Vec::new(), Vec::new());
        for id in ids {
            let dir = dir.join(id.to_string());
            write_states(&env, &dir, &ids, shards).await;
            std::fs::write(dir.join("members"), &book).unwrap();
            let cfg = member_config(id, &dir, shards, Duration::from_millis(100), None);
            let link = Link::new(id);
            members.push(Member::start(&env, cfg, link.clone()).await.unwrap());
            links.push(link);
        }
        for link in &links {
            members.iter().for_each(|m| link.connect(m));
        }
        (members, links)
    }

    fn member_config(
        id: NodeId,
        dir: &std::path::Path,
        shards: u32,
        tick: Duration,
        before_write: Option<BeforeWrite>,
    ) -> MemberConfig {
        let dir_of_logs = dir.to_owned();
        MemberConfig {
            id,
            dir: dir.to_owned(),
            shards,
            recovered_through: None,
            tick,
            shard: Arc::new(move |s| ShardSetup {
                log: LogConfig::new(
                    match s {
                        SHARD_0 => dir_of_logs.join("log"),
                        s => dir_of_logs.join(format!("log-{s}")),
                    },
                    "main".to_owned(),
                ),
                committed: 0,
                before_write: before_write.clone(),
                follower_log: None,
            }),
        }
    }

    /// #1400: a lost leadership of a shard above 0 stops that shard's group
    /// and the member opens it again as a follower, in the same process;
    /// shard 0's ends the member, whose service manager restarts it.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_shard_0s_lost_leadership_ends_the_member() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let member = open_shards(env, dir.path(), &[1], 2).await.unwrap();
        let shard_1 = member.group(1).unwrap();
        let leader = shard_1.wait_for(GroupStatus::leads).await;
        shard_1.stop();
        let stopped = shard_1.wait_for(|s| s.fatal.is_some()).await;
        assert!(stopped.stopped_while_leading(leader.term));
        assert_eq!(stopped.live_leader, None);
        assert_eq!(member.fatal(), None);
        member.restart(1, false).await.unwrap();
        let reopened = member.group(1).unwrap();
        assert!(reopened.status().fatal.is_none());
        reopened.wait_for(|s| s.role == Some(Role::Leader)).await;

        settled(&member, dir.path()).await;
        let shard_0 = member.group(SHARD_0).unwrap();
        shard_0.stop();
        assert!(shard_0.wait_for(|s| s.fatal.is_some()).await.restartable());
        let why = member.fatal().expect("shard 0's stop ends the member");
        assert!(why.is_lost_leadership(), "{why}");
        assert!(why.to_string().starts_with("shard 0: "), "{why}");
        assert!(member.restart(SHARD_0, false).await.is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reopening_as_follower_only_leaves_other_shards_eligible() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let member = open_shards(env, dir.path(), &[1], 3).await.unwrap();
        let shard = member.group(1).unwrap();
        let leader = shard.wait_for(GroupStatus::leads).await;
        shard.stop();
        let stopped = shard.wait_for(|s| s.fatal.is_some()).await;
        let state = state_file(dir.path(), 1);
        let saved = std::fs::read(&state).unwrap();
        std::fs::write(&state, []).unwrap();
        assert!(member.restart(1, true).await.is_err());
        assert_eq!(member.group(1).unwrap().status(), stopped);
        assert_eq!(member.fatal(), None);

        std::fs::write(state, saved).unwrap();
        member.restart(1, true).await.unwrap();
        let follower = member.group(1).unwrap();
        for _ in 0..30 {
            follower.tick();
        }
        follower.stop();
        let end = follower.wait_for(|s| s.fatal.is_some()).await;
        assert_eq!((end.role, end.term), (Some(Role::Follower), leader.term));
        member.group(2).unwrap().wait_for(GroupStatus::leads).await;
    }

    async fn saved_through(dir: &std::path::Path, lsn: Lsn) -> BookFile {
        let env = Env::real(tokio::runtime::Handle::current());
        loop {
            let file = load_book(&env, &dir.join("members")).await.unwrap();
            let covered = covered_through(&env, dir, file.applied).await.unwrap();
            if covered >= lsn {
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

    #[test]
    fn a_recovered_route_from_a_rebase_does_not_require_another_switch() {
        let Record::Deployment(mut d) = deployed(3, "room", &[("GET", "/rooms")]) else {
            unreachable!()
        };
        d.cause = pb::DeploymentCause::Rollback as i32;
        d.verified_shards = vec![3, 5];
        d.verified_through_lsn = 3;
        let barrier = pb::ClusterBarrier {
            source_lsn: 6,
            lsns: vec![6, 8],
            epoch: 3,
        };
        let seed = recovery_book(&[6, 8], &BTreeSet::new(), Some(barrier), &[(6, d)]).unwrap();
        let book = Book::from_file(BookFile::decode(seed.as_slice()).unwrap()).unwrap();
        assert_eq!(
            routes_of(book.configs.values()),
            [("GET".into(), "/rooms".into())]
        );
    }

    #[tokio::test]
    async fn a_recovered_group_never_replays_source_voters_on_a_fresh_learner() {
        let env = Env::real(tokio::runtime::Handle::current());
        let one = tempfile::tempdir().unwrap();
        let two = tempfile::tempdir().unwrap();
        let tick = Duration::from_millis(20);
        let mut cfg = member_config(8, one.path(), 2, tick, None);
        cfg.recovered_through = Some(3);
        write_states(&env, one.path(), &[8], 2).await;
        let (mut replica, _) = kronik_log::Replica::open(&env, (cfg.shard)(0).log)
            .await
            .unwrap();
        let Record::Deployment(d) = deployment("room", &[("GET", "/rooms")]) else {
            unreachable!()
        };
        for record in [
            Record::Deployment(d.clone()),
            Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Member(member(17, false))),
            }),
            Record::ClusterConfig(pb::ClusterConfig {
                voters: vec![17],
                learners: vec![],
            }),
        ] {
            replica.append_record(&record).await.unwrap();
        }
        drop(replica);
        let positions = [3, 1];
        let pinned = BTreeSet::from([ActorRef::new("room", "lobby").unwrap()]);
        let barrier = pb::ClusterBarrier {
            source_lsn: 1,
            lsns: vec![1, 1],
            epoch: 1,
        };
        let seed = recovery_book(&positions, &pinned, Some(barrier.clone()), &[(1, d)]).unwrap();
        let install = |dir: &std::path::Path, ids: &[NodeId]| {
            let members = ids.iter().map(|&id| member(id, false)).collect();
            let bytes = recovered_members(&seed, &positions, members).unwrap();
            std::fs::write(dir.join("members"), bytes).unwrap();
        };
        install(one.path(), &[8]);
        let (out, back) = (Link::new(8), Link::new(9));
        let leader = Member::start(&env, cfg, out.clone()).await.unwrap();
        leader.meta().wait_for(|s| s.ready).await;
        assert_eq!(
            leader.add("nine:7480".into(), String::new(), None).await,
            Ok(9)
        );
        let mut cfg = member_config(9, two.path(), 2, tick, None);
        cfg.recovered_through = Some(3);
        install(two.path(), &[8, 9]);
        let learner = Member::start(&env, cfg, back.clone()).await.unwrap();
        back.connect(&leader);
        out.connect(&learner);
        env.timeout(Duration::from_secs(5), async {
            learner
                .meta()
                .wait_for(|s| {
                    s.membership == Membership::voters([8, 9]) && s.commit >= s.membership_index
                })
                .await;
            settled(&leader, one.path()).await;
            settled(&learner, two.path()).await;
        })
        .await
        .unwrap();
        for m in [leader, learner] {
            assert_eq!(m.members().into_keys().collect::<Vec<_>>(), [8, 9]);
            assert_eq!(m.barrier(), Some(barrier.clone()));
            assert_eq!(m.routes(), vec![("GET".into(), "/rooms".into())]);
            assert_eq!(current_book(&m.book).pinned, pinned);
        }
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

    /// #1871: a heartbeat can get through while the learner is fetching
    /// its first deployment. A premature promotion changes the term and
    /// cancels that fetch before it can finish, over and over.
    #[tokio::test]
    async fn a_learner_finishes_a_slow_first_fetch_and_becomes_a_voter() {
        const KIND: &str = "slow-deployment";
        let env = Env::real(tokio::runtime::Handle::current());
        let tick = Duration::from_millis(100);
        let one = tempfile::tempdir().unwrap();
        let two = tempfile::tempdir().unwrap();
        let state = raft::Persistent {
            configs: vec![(0, Membership::voters([1]))],
            ..Default::default()
        };
        wire::save_state(&env, &state_file(one.path(), SHARD_0), &state)
            .await
            .unwrap();
        let (out, back) = (Link::new(1), Link::new(2));
        let cfg = member_config(1, one.path(), 1, tick, None);
        let leader = Member::start(&env, cfg, out.clone()).await.unwrap();
        let group = leader.meta();
        let term = group.wait_for(|s| s.ready).await.term;
        group.propose(deployment(KIND, &[])).await.unwrap();
        assert_eq!(
            leader.add("two:7480".into(), String::new(), None).await,
            Ok(2)
        );
        assert!(group.commit() < 64);

        // A cancelled fetch starts its three election intervals over.
        // Only a completed fetch makes the code available to a retry.
        let fetched = Arc::new(tokio::sync::OnceCell::new());
        let code = fetched.clone();
        let clock = env.clock.clone();
        let fetch: BeforeWrite = Arc::new(move |_, entries| {
            let code = code.clone();
            let clock = clock.clone();
            Box::pin(async move {
                if entries.windows(KIND.len()).any(|w| w == KIND.as_bytes()) {
                    code.get_or_init(|| clock.sleep(tick * 30)).await;
                }
                Ok(())
            })
        });
        let cfg = member_config(2, two.path(), 1, tick, Some(fetch));
        let learner = Member::start(&env, cfg, back.clone()).await.unwrap();
        back.connect(&leader);
        out.connect(&learner);

        let both = Membership::voters([1, 2]);
        let promoted = |s: &GroupStatus| s.membership == both && s.commit >= s.membership_index;
        env.timeout(Duration::from_secs(8), async {
            group.wait_for(promoted).await;
            learner.meta().wait_for(promoted).await;
        })
        .await
        .unwrap_or_else(|_| panic!("learner not promoted: {:?}", group.status()));
        assert!(fetched.initialized());
        assert_eq!(group.status().term, term);
        settled(&leader, one.path()).await;
        settled(&learner, two.path()).await;
    }

    /// #1739: the book can already name the successor when a shard has
    /// not yet added it. The departing voter must still add the learner,
    /// but cannot promote it until it hears from it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_removed_sole_voter_still_adds_a_missing_learner() {
        let dir = tempfile::tempdir().unwrap();
        let book = initial_book(vec![member(1, true), member(2, false)], 1, Vec::new());
        std::fs::write(dir.path().join("members"), book).unwrap();
        let leader = alone(dir.path(), &[1]).await;
        let group = leader.meta();
        let added = leader
            .env
            .timeout(
                Duration::from_secs(5),
                group.wait_for(|s| {
                    s.membership.learners.contains(&2) && s.commit >= s.membership_index
                }),
            )
            .await
            .expect("the departing leader did not add the learner");
        assert_eq!(added.membership.voters, [1].into());
        assert_eq!(added.role, Some(Role::Leader));
        settled(&leader, dir.path()).await;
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
        let join = |address: &str| leader.add(address.to_owned(), String::new(), None);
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
        let refused = follower
            .add("two:7480".to_owned(), String::new(), None)
            .await;
        assert_eq!(
            refused.unwrap_err().to_string(),
            "this member does not lead shard 0"
        );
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
        let closed = gate.lock_owned().await;
        let shards = pb::cluster_meta::Change::Shards(pb::ClusterShards { count: 1 });
        leader.record(shards).await.unwrap();
        stopped.notified().await;
        (leader, closed)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn committed_pins_wait_for_the_book_to_read_every_placement_record() {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        for key in ["b", "a"] {
            let pins = pb::ClusterPinned {
                actors: vec![ActorRef::new("counter", key).unwrap().to_pb()],
            };
            leader
                .record(pb::cluster_meta::Change::Pinned(pins))
                .await
                .unwrap();
        }
        let (pins, ()) = tokio::join!(biased; leader.committed_pins(), async { drop(behind) });
        assert_eq!(pins, ["counter/a", "counter/b"]);
        settled(&leader, dir.path()).await;
    }

    /// #1172: a join chooses its id from a book that has read every member
    /// recorded before it, however far the book's task is behind. A second
    /// join from the same address gets neither a second id nor the first.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_join_waits_for_the_book_to_read_the_joins_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        // A join commits, and the book has not read it.
        let join = || leader.add("two:7480".to_owned(), String::new(), None);
        assert_eq!(join().await, Ok(2));
        assert_eq!(leader.members().len(), 0);
        let (again, ()) = tokio::join!(join(), async { drop(behind) });
        assert_eq!(again, Err(AddError::AddressInUse(2)));
        assert_eq!(leader.members().into_keys().collect::<Vec<_>>(), [2]);
        settled(&leader, dir.path()).await;
    }

    /// #1196: a removal reads the book through what has committed, however
    /// far its task is behind, and a member asked to leave again, as `leave`
    /// asks every second, is recorded removed once, with the first audit.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_asked_to_leave_twice_is_removed_once() {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        let audit = |reason: &str| {
            Some(pb::Audit {
                token_id: "unix:uid=1000".into(),
                reason: reason.into(),
                ..Default::default()
            })
        };
        let joined = leader.add("two:7480".to_owned(), String::new(), audit("join"));
        assert_eq!(joined.await, Ok(2));
        let (removed, ()) = tokio::join!(leader.remove(2, audit("leave")), async { drop(behind) });
        removed.unwrap();
        leader.remove(2, audit("again")).await.unwrap();
        settled(&leader, dir.path()).await;
        let env = Env::real(tokio::runtime::Handle::current());
        let mut records = Vec::new();
        kronik_log::LogReader::new(env, dir.path().join("log"), "main")
            .read(1, u64::MAX, |c| {
                if let Record::ClusterMeta(pb::ClusterMeta {
                    change: Some(pb::cluster_meta::Change::Member(m)),
                }) = &c.record
                {
                    records.push((m.removed, m.audit.clone()));
                }
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            records,
            [(false, audit("join")), (true, audit("leave"))],
            "one record adds the member and one removes it"
        );
    }

    /// #1999: a drain reads the book through what has committed, and it and
    /// its end are recorded once each, however often they are asked for. A
    /// member that left, and one that never was, have none.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drain_and_its_end_are_recorded_once_each() {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        let audit = |reason: &str| pb::Audit {
            token_id: "unix:uid=1000".into(),
            reason: reason.into(),
            ..Default::default()
        };
        let joined = leader.add_labeled(
            "two:7480".to_owned(),
            "two:80".to_owned(),
            [("zone".into(), "west".into())].into(),
            None,
        );
        assert_eq!(joined.await, Ok(2));
        let (done, ()) = tokio::join!(leader.drain(2, true, audit("disk")), async { drop(behind) });
        done.unwrap();
        leader.drain(2, true, audit("again")).await.unwrap();
        leader.drain(2, false, audit("new disk")).await.unwrap();
        leader.drain(2, false, audit("again")).await.unwrap();
        let joined = leader.add("three:7480".to_owned(), String::new(), None);
        assert_eq!(joined.await, Ok(3));
        leader
            .drain(3, false, audit("nothing to end"))
            .await
            .unwrap();
        leader.remove(3, None).await.unwrap();
        for id in [3, 4] {
            let refused = leader.drain(id, true, audit("not a member")).await;
            assert_eq!(refused, Err(format!("member {id} is not in the cluster")));
        }
        let blank = leader.drain(2, true, audit(" ")).await;
        assert!(blank.unwrap_err().contains("needs a reason"));
        settled(&leader, dir.path()).await;
        let env = Env::real(tokio::runtime::Handle::current());
        let mut records = Vec::new();
        kronik_log::LogReader::new(env, dir.path().join("log"), "main")
            .read(1, u64::MAX, |c| {
                if let Record::ClusterMeta(pb::ClusterMeta {
                    change: Some(pb::cluster_meta::Change::Member(m)),
                }) = &c.record
                    && m.node == 2
                {
                    records.push(m.clone());
                }
                Ok(())
            })
            .await
            .unwrap();
        let record = |drained, audit| pb::ClusterMember {
            node: 2,
            address: "two:7480".into(),
            gateway: "two:80".into(),
            labels: [("zone".into(), "west".into())].into(),
            audit,
            drained,
            ..Default::default()
        };
        assert_eq!(
            records,
            [
                record(None, None),
                record(Some(true), Some(audit("disk"))),
                record(Some(false), Some(audit("new disk"))),
            ]
        );
    }

    /// #1559: a join or leave whose audit `kronik cluster` would not have
    /// sent is refused before shard 0 records anything. One with no audit,
    /// from a member of an earlier version, is still recorded.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_membership_audit_the_cli_would_not_send_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let leader = alone(dir.path(), &[1]).await;
        leader.meta().wait_for(|s| s.ready).await;
        let audit = |token_id: &str, reason: &str| {
            Some(pb::Audit {
                token_id: token_id.into(),
                reason: reason.into(),
                wall_time_ms: 1,
            })
        };
        let uid = "unix:uid=1000";
        let bad = [
            audit(uid, ""),
            audit(uid, " \n"),
            audit(uid, &"r".repeat(4097)),
            audit("system", "join"),
            audit("unix:uid=", "join"),
            audit("unix:uid=+1", "join"),
            audit("unix:uid=10 ", "join"),
            audit(&format!("unix:uid={}", "1".repeat(1016)), "join"),
        ];
        let before = leader.status().last;
        for a in &bad {
            let join = leader.add("two:7480".to_owned(), String::new(), a.clone());
            assert!(join.await.is_err(), "a join with {a:?}");
        }
        assert_eq!(leader.status().last, before, "no refused join is recorded");
        assert!(leader.members().is_empty());

        assert_eq!(
            leader.add("two:7480".into(), String::new(), None).await,
            Ok(2)
        );
        let longest = audit(uid, &"r".repeat(4096));
        let joined = leader.add("three:7480".into(), String::new(), longest.clone());
        assert_eq!(joined.await, Ok(3));
        let before = leader.status().last;
        for a in &bad {
            assert!(
                leader.remove(2, a.clone()).await.is_err(),
                "a leave with {a:?}"
            );
        }
        assert_eq!(leader.status().last, before, "no refused leave is recorded");
        leader.remove(2, audit(uid, "leave")).await.unwrap();
        settled(&leader, dir.path()).await;
        let env = Env::real(tokio::runtime::Handle::current());
        let mut records = Vec::new();
        kronik_log::LogReader::new(env, dir.path().join("log"), "main")
            .read(1, u64::MAX, |c| {
                if let Record::ClusterMeta(pb::ClusterMeta {
                    change: Some(pb::cluster_meta::Change::Member(m)),
                }) = &c.record
                {
                    records.push((m.node, m.removed, m.audit.clone()));
                }
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(
            records,
            [
                (2, false, None),
                (3, false, longest),
                (2, true, audit(uid, "leave"))
            ]
        );
    }

    /// The error of `change`, which waits for the book of shard 0's leader
    /// until the leader is one of a later term. The book has member 2.
    async fn in_another_term(change: impl AsyncFnOnce(&Member) -> String) -> String {
        let dir = tempfile::tempdir().unwrap();
        let (leader, behind) = with_its_book_behind(dir.path()).await;
        let joined = leader.add("two:7480".to_owned(), String::new(), None);
        assert_eq!(joined.await, Ok(2));
        let term = leader.status().term;
        let (error, ()) = tokio::join!(change(&leader), async {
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
        assert_eq!(leader.members(), [(2, two())].into());
        settled(&leader, dir.path()).await;
        error
    }

    fn two() -> pb::ClusterMember {
        pb::ClusterMember {
            address: "two:7480".into(),
            ..member(2, false)
        }
    }

    /// #1172: a join that waits for the book into another term of shard 0
    /// chooses no id there: a leader between may have recorded members that
    /// this one has not committed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_join_that_waits_into_another_term_adds_none() {
        let error = in_another_term(async |leader| {
            let join = leader.add("three:7480".to_owned(), String::new(), None);
            join.await.unwrap_err().to_string()
        });
        assert_eq!(error.await, "shard 0's leadership changed");
    }

    /// #1999: nor does a drain write the member back there: a leader
    /// between may have removed it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drain_that_waits_into_another_term_records_nothing() {
        let error = in_another_term(async |leader| {
            let audit = pb::Audit {
                token_id: "unix:uid=0".into(),
                reason: "maintenance".into(),
                ..Default::default()
            };
            leader.drain(2, true, audit).await.unwrap_err()
        });
        assert_eq!(error.await, "shard 0's leadership changed");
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
        let join = leader.add("two:7480".to_owned(), String::new(), None);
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
        let book = [member(1, false), member(2, false), member(3, false)];
        let mut s = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        s.last = 101;
        assert_eq!(preferred_leader(0, &s, &book), None);
        assert_eq!(preferred_leader(1, &s, &book), Some(2));
        assert_eq!(preferred_leader(5, &s, &book), Some(3));
        let s = status(&[1, 2, 3], &[], &[(2, 99), (3, 100)]);
        assert_eq!(preferred_leader(1, &s, &book), None);
    }

    /// #1999: no shard prefers a drained voter. The others share its shards
    /// and keep their own, so a drain moves only the shards it has to.
    #[test]
    fn the_other_voters_share_a_drained_ones_shards() {
        let leaders = |book: &[pb::ClusterMember]| {
            let mut s = status(&[1, 2, 3], &[], &[(1, 100), (2, 100), (3, 100)]);
            s.leader = None;
            [0, 1, 2, 3, 4, 5, 6].map(|shard| preferred_leader(shard, &s, book).unwrap_or(0))
        };
        let all = [member(1, false), member(2, false), member(3, false)];
        assert_eq!(leaders(&all), [0, 2, 3, 1, 2, 3, 1]);
        let without_2 = [member(1, false), drained(2), member(3, false)];
        assert_eq!(leaders(&without_2), [0, 1, 3, 1, 3, 3, 1]);
        let only_1 = [member(1, false), drained(2), drained(3)];
        assert_eq!(leaders(&only_1), [0, 1, 1, 1, 1, 1, 1]);
        assert_eq!(leaders(&[drained(1), drained(2), drained(3)]), [0; 7]);
        let back = pb::ClusterMember {
            drained: Some(false),
            ..member(2, false)
        };
        assert_eq!(
            leaders(&[member(1, false), back, member(3, false)]),
            leaders(&all)
        );
    }

    /// A window's load: each shard's records in it and its leader.
    fn measured(shards: &[(u64, NodeId)]) -> Load {
        let window = VecDeque::from(vec![0; LOAD_WINDOW + 1]);
        let mut load = Load {
            led: true,
            ..Load::default()
        };
        for (records, leader) in shards {
            load.seen.push(window.clone());
            load.shards.push(*records);
            load.leaders.push(Some(*leader));
            *load.members.entry(*leader).or_default() += records;
        }
        load
    }

    /// #2002: a shard's load is what it committed over the window, on the
    /// member that leads it now. A member starts its figures when it first
    /// leads a shard, and relies on them once they cover a window.
    #[test]
    fn a_shards_load_is_what_it_committed_in_the_window() {
        let window = LOAD_WINDOW as u64;
        let mut load = Load::default();
        load.observe(1, [(0, Some(2)), (0, Some(2))].into_iter());
        load.observe(1, [(40, Some(2)), (5000, Some(2))].into_iter());
        assert_eq!(load.members, BTreeMap::from([(2, 5040)]), "catching up");
        assert!(load.cold());
        for upkeep in 0..=window {
            assert!(load.cold(), "after {upkeep} upkeeps");
            let commits = [(40, Some(1)), (5000 + 10 * upkeep, Some(2))];
            load.observe(1, commits.into_iter());
            assert_eq!(load.shards, [0, 10 * upkeep]);
            assert_eq!(load.seconds(), upkeep);
        }
        assert!(!load.cold());
        assert_eq!(load.members, BTreeMap::from([(1, 0), (2, 10 * window)]));
        load.observe(
            1,
            [(40, None), (5000 + 10 * window + 7, Some(1))].into_iter(),
        );
        assert_eq!(
            load.shards,
            [0, 10 * window - 3],
            "the window does not grow"
        );
        assert_eq!(load.members, BTreeMap::from([(1, 10 * window - 3)]));
        load.observe(1, [(0, Some(1)), (0, Some(1))].into_iter());
        assert_eq!(load.shards, [0, 0], "a log that was opened again");
        assert!(!load.cold());
    }

    /// #2002: a shard does not go to its preferred leader when that member
    /// would then carry more than the leader does now. A shard goes when it
    /// is idle, or commits under one record a second.
    #[test]
    fn a_loaded_shard_stays_where_its_preferred_leader_would_carry_more() {
        let slow = LOAD_WINDOW as u64 - 1;
        let load = measured(&[(50, 1), (40, 1), (60, 2), (0, 1), (slow, 1)]);
        assert!(load.keeps(1, 1, 2), "60 + 40 is more than 90");
        assert!(!load.keeps(3, 1, 2), "an idle shard");
        assert!(!load.keeps(4, 1, 2), "under one record a second");
        assert!(!load.keeps(1, 1, 3), "member 3 leads nothing");
        let load = measured(&[(50, 1), (20, 1), (50, 2)]);
        assert!(!load.keeps(1, 1, 2), "50 + 20 is what member 1 has");
        let mut starting = measured(&[(slow, 1), (1, 2)]);
        starting.seen.iter_mut().for_each(|seen| seen.truncate(2));
        assert!(starting.keeps(0, 1, 2), "{slow} records in a second");
    }

    /// #2002: only the most loaded member hands a shard over, to the least
    /// loaded voter that can lead it, and only a move that leaves that
    /// voter clearly below what the member carried. Shard 0 stays.
    #[test]
    fn the_most_loaded_member_hands_a_shard_to_the_least_loaded_voter() {
        let book = [member(1, false), member(2, false), member(3, false)];
        let all = status(&[1, 2, 3], &[], &[(2, 100), (3, 100)]);
        let load = measured(&[(30, 1), (40, 1), (30, 1), (50, 2), (20, 3)]);
        assert_eq!(load.relief(1, 1, &all, &book), Some((3, 60)));
        assert_eq!(load.relief(1, 2, &all, &book), Some((3, 70)));
        assert_eq!(load.relief(1, 0, &all, &book), None, "shard 0");
        assert_eq!(load.relief(2, 3, &all, &book), None, "not the most loaded");
        assert_eq!(load.relief(3, 4, &all, &book), None);

        let behind = status(&[1, 2, 3], &[], &[(2, 100), (3, 99)]);
        assert_eq!(load.relief(1, 1, &behind, &book), Some((2, 90)));
        let no_vote = status(&[1, 2], &[3], &[(2, 100), (3, 100)]);
        assert_eq!(load.relief(1, 1, &no_vote, &book), Some((2, 90)));
        let on_leave = [member(1, false), member(2, false), drained(3)];
        assert_eq!(load.relief(1, 1, &all, &on_leave), Some((2, 90)));
        let leaving = [member(1, false), member(2, false), member(3, true)];
        assert_eq!(load.relief(1, 1, &all, &leaving), Some((2, 90)));
        let alone = status(&[1], &[], &[]);
        assert_eq!(load.relief(1, 1, &alone, &book), None);

        let close = measured(&[(60, 1), (40, 1), (91, 2), (90, 3)]);
        assert_eq!(close.relief(1, 1, &all, &book), None, "within 10 %");
        let coarse = measured(&[(0, 1), (50, 1), (50, 1), (46, 2), (80, 3)]);
        assert_eq!(coarse.relief(1, 1, &all, &book), None, "46 + 50 is over 95");
        let fits = measured(&[(0, 1), (50, 1), (50, 1), (45, 2), (80, 3)]);
        assert_eq!(fits.relief(1, 1, &all, &book), Some((2, 95)));
        let swap = measured(&[(0, 1), (60, 1), (60, 1), (30, 2), (30, 2), (90, 3)]);
        assert_eq!(swap.relief(1, 1, &all, &book), Some((2, 120)), "60 for 30");
        let twice = measured(&[(0, 1), (60, 1), (60, 1), (60, 2), (90, 3)]);
        assert_eq!(twice.relief(1, 1, &all, &book), None, "nothing smaller");
        let near = measured(&[(0, 1), (60, 1), (60, 1), (56, 2), (90, 3)]);
        assert_eq!(near.relief(1, 1, &all, &book), None, "4 of 120 is no gain");
        let pinned = measured(&[(30, 2), (60, 1), (60, 1), (30, 2), (90, 3)]);
        assert_eq!(pinned.relief(1, 1, &all, &book), Some((2, 120)));
        let only_0 = measured(&[(57, 2), (60, 1), (60, 1), (2, 2), (90, 3)]);
        assert_eq!(only_0.relief(1, 1, &all, &book), None, "shard 0 stays");

        let slow = LOAD_WINDOW as u64 - 1;
        let idle = measured(&[(100, 1), (0, 1), (slow, 1), (0, 2)]);
        assert_eq!(idle.relief(1, 1, &all, &book), None);
        assert_eq!(idle.relief(1, 2, &all, &book), None, "under one a second");
        let mut cold = measured(&[(30, 1), (40, 1), (30, 1), (50, 2), (20, 3)]);
        cold.seen
            .iter_mut()
            .for_each(|seen| seen.truncate(LOAD_WINDOW));
        assert_eq!(cold.relief(1, 1, &all, &book), None);
        let never_led = Load {
            led: false,
            ..measured(&[(30, 1), (40, 1), (30, 1), (50, 2), (20, 3)])
        };
        assert_eq!(never_led.relief(1, 1, &all, &book), None);
    }

    /// One upkeep of every member in turn, with the move [`next_move`]
    /// gives it; the moves made. Every member is a voter of every shard and
    /// has every entry.
    fn upkeep(leaders: &mut [NodeId], records: &[u64], book: &[pb::ClusterMember]) -> usize {
        let ids: Vec<NodeId> = book.iter().map(|m| m.node).collect();
        let mut moves = 0;
        for me in &ids {
            let shards: Vec<_> = records
                .iter()
                .copied()
                .zip(leaders.iter().copied())
                .collect();
            let load = measured(&shards);
            let others = ids.iter().filter(|id| *id != me);
            let peers: Vec<_> = others.map(|id| (*id, 100)).collect();
            let mut status = status(&ids, &[], &peers);
            status.leader = Some(*me);
            let led: Vec<_> = (0..leaders.len())
                .filter(|s| leaders[*s] == *me)
                .map(|s| (s as GroupId, status.clone(), None))
                .collect();
            if let Some((s, to, _)) = next_move(*me, &led, book, &load, |_| true) {
                leaders[s as usize] = to;
                moves += 1;
            }
        }
        moves
    }

    /// The members' loads, and how far the least loaded is below the most
    /// loaded one, in percent of the latter.
    fn spread(leaders: &[NodeId], records: &[u64], ids: &[NodeId]) -> (Vec<u64>, u64) {
        let of = |id: &NodeId| {
            let led = leaders
                .iter()
                .zip(records)
                .filter(|(leader, _)| *leader == id);
            led.map(|(_, records)| records).sum::<u64>()
        };
        let loads: Vec<u64> = ids.iter().map(of).collect();
        let (most, least) = (loads.iter().max().unwrap(), loads.iter().min().unwrap());
        let percent = (most - least) * 100 / most.max(&1);
        (loads, percent)
    }

    /// #2002, M17's first criterion: three members lead the shards that
    /// prefer them, with most of the work on the shards of one. A fourth
    /// joins and gets shards without being given any, until the members'
    /// loads are within the brief's 20 %, and then nothing moves. A planned
    /// leave spreads its shards over the three that stay. Once the work
    /// stops, every shard returns to its preferred leader.
    #[test]
    fn a_new_member_gets_shards_until_the_loads_are_within_a_fifth() {
        let records: Vec<u64> = (0..16)
            .map(|s| [120, 900, 150, 200][s % 4] + 7 * s as u64)
            .collect();
        let three = [1, 2, 3].map(|id| member(id, false));
        let mut leaders: Vec<NodeId> = (0..16).map(|s| [1, 2, 3][s % 3]).collect();
        let settle = |leaders: &mut [NodeId], book: &[pb::ClusterMember]| {
            let mut moves = Vec::new();
            while moves.last() != Some(&0) {
                moves.push(upkeep(leaders, &records, book));
                assert!(moves.len() < 60, "the shards keep moving: {moves:?}");
            }
            assert_eq!(upkeep(leaders, &records, book), 0);
            moves.iter().sum::<usize>()
        };
        settle(&mut leaders, &three);
        let (before, _) = spread(&leaders, &records, &[1, 2, 3]);

        let four = [1, 2, 3, 4].map(|id| member(id, false));
        let moved = settle(&mut leaders, &four);
        let (after, percent) = spread(&leaders, &records, &[1, 2, 3, 4]);
        assert!(
            percent <= 20,
            "{before:?} became {after:?}: {percent} % apart"
        );
        assert!(after[3] > 0 && moved <= 16, "{moved} moves to {leaders:?}");
        assert_eq!(leaders[0], 1, "shard 0 moved");

        let on_leave = [
            member(1, false),
            member(2, false),
            drained(3),
            member(4, false),
        ];
        leaders.iter_mut().filter(|l| **l == 3).for_each(|l| *l = 4);
        settle(&mut leaders, &on_leave);
        let (left, percent) = spread(&leaders, &records, &[1, 2, 4]);
        assert!(
            percent <= 20,
            "{after:?} became {left:?}: {percent} % apart"
        );
        assert!(!leaders.contains(&3), "a drained member leads {leaders:?}");

        let idle = vec![0; 16];
        while upkeep(&mut leaders, &idle, &four) > 0 {}
        let preferred: Vec<NodeId> = (0..16).map(|s| [1, 2, 3, 4][s % 4]).collect();
        assert_eq!(leaders[1..], preferred[1..]);
        let (by_count, percent) = spread(&preferred, &records, &[1, 2, 3, 4]);
        assert!(percent > 20, "equal counts were enough: {by_count:?}");
    }

    /// #2002: shards too coarse for one move. Half the shards are busy, one
    /// in two of them twice as much as the others, as
    /// `scripts/cluster-balance.py` has them. After the join one member
    /// leads two of the heavy ones and the least loaded two light ones: no
    /// move of one shard brings them closer, an exchange does. Two equal
    /// shards are not exchanged, however often the members look.
    #[test]
    fn members_exchange_a_heavy_shard_for_a_light_one() {
        let records: Vec<u64> = (0..16).map(|s| [0, 610, 305, 0][s % 4]).collect();
        let three = [1, 2, 3].map(|id| member(id, false));
        let four = [1, 2, 3, 4].map(|id| member(id, false));
        let mut leaders: Vec<NodeId> = (0..16).map(|s| [1, 2, 3][s % 3]).collect();
        for book in [&three[..], &four[..]] {
            let mut moves = Vec::new();
            while moves.last() != Some(&0) {
                moves.push(upkeep(&mut leaders, &records, book));
                assert!(moves.len() < 60, "the shards keep moving: {moves:?}");
            }
            let ids: Vec<NodeId> = book.iter().map(|m| m.node).collect();
            let (loads, percent) = spread(&leaders, &records, &ids);
            assert!(
                percent <= 20,
                "{loads:?} with {leaders:?}: {percent} % apart"
            );
        }

        let mut received: Vec<NodeId> = (0..16).map(|s| [1, 2, 3, 4][s % 4]).collect();
        for (s, leader) in [(1, 1), (6, 1), (10, 1), (5, 3), (9, 4), (14, 4)] {
            received[s] = leader;
        }
        assert_eq!(upkeep(&mut received, &records, &four), 1);
        assert_eq!(
            (received[1], received[6]),
            (1, 2),
            "the heavy shard went back"
        );
        assert_eq!(upkeep(&mut received, &records, &four), 0, "{received:?}");

        let mut one_fits: Vec<NodeId> = (0..16).map(|s| [1, 2, 3][s % 3]).collect();
        for (s, leader) in [(5, 2), (6, 2), (9, 3), (10, 1), (13, 1)] {
            one_fits[s] = leader;
        }
        assert_eq!(upkeep(&mut one_fits, &records, &three), 1);
        assert_eq!(
            (one_fits[1], one_fits[6]),
            (2, 1),
            "an exchange where one move fits"
        );
        assert_eq!(upkeep(&mut one_fits, &records, &three), 0, "{one_fits:?}");

        let two_busy = [0, 600, 0, 0, 598, 0, 0];
        let mut leaders: Vec<NodeId> = vec![1, 2, 3, 1, 2, 3, 1];
        assert_eq!(upkeep(&mut leaders, &two_busy, &three), 1);
        assert_eq!(leaders, [1, 1, 3, 1, 2, 3, 1]);
        for _ in 0..10 {
            assert_eq!(upkeep(&mut leaders, &two_busy, &three), 0, "{leaders:?}");
        }
    }

    /// The shards that each of `members` leads.
    fn shards_led(members: &[Arc<Member>]) -> Vec<Vec<GroupId>> {
        let leads = |m: &Member, s| m.group(s).unwrap().status().leads();
        let led = |m: &Arc<Member>| (0..m.shards()).filter(|s| leads(m, *s)).collect();
        members.iter().map(led).collect()
    }

    /// Waits until `done` holds for the shards that each of `members` leads.
    async fn until_led(
        members: &[Arc<Member>],
        what: &str,
        done: impl Fn(&[Vec<GroupId>]) -> bool,
    ) {
        for _ in 0..1500 {
            if done(&shards_led(members)) {
                return;
            }
            let clock = &members[0].env.clock;
            clock.sleep(Duration::from_millis(20)).await;
        }
        panic!("{what}: {:?}", shards_led(members));
    }

    /// Every shard has a leader, and each of three members leads those above 0
    /// that prefer it.
    fn balanced(shards: GroupId) -> impl Fn(&[Vec<GroupId>]) -> bool {
        move |led| {
            led.iter().flatten().count() == shards as usize
                && (0..3).zip(led).all(|(i, led)| {
                    let own = (1..shards).filter(|s| s % 3 == i);
                    led.iter().copied().filter(|s| *s != SHARD_0).eq(own)
                })
        }
    }

    /// The place of shard 0's leader in `members`, whose ids start at 1.
    fn first(members: &[Arc<Member>]) -> usize {
        members[0].leader().unwrap().node as usize - 1
    }

    fn audit(reason: &str) -> pb::Audit {
        pb::Audit {
            token_id: "unix:uid=0".into(),
            reason: reason.into(),
            wall_time_ms: 1,
        }
    }

    /// #1999: a drained member hands over every shard it leads, shard 0
    /// last, since losing it restarts the member. The voter that is to keep
    /// one of them never hears of it, so another takes that shard. The member
    /// gets none back, also from a leader that has not read the drain. The end
    /// of the drain returns the shards that prefer it, but not shard 0.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drained_member_leads_no_shard_until_its_drain_ends() {
        let dir = tempfile::tempdir().unwrap();
        let (members, links) = three_connected(dir.path(), 7).await;
        until_led(&members, "each leads its shards", balanced(7)).await;
        let gone = first(&members);
        let id = gone as NodeId + 1;
        let shard = shards_led(&members)[gone][1];
        let stay: Vec<NodeId> = (1..=3).filter(|m| *m != id).collect();
        *lock(&links[gone].lost) = Some((shard, stay[shard as usize / 3 % 2]));
        let drained = members[gone].drain(id, true, audit("maintenance"));
        drained.await.unwrap();
        until_led(&members, "the drained member leads nothing", |led| {
            let led = &led[gone];
            assert!(led.is_empty() || led[0] == SHARD_0, "shard 0 left {led:?}");
            led.is_empty()
        })
        .await;
        until_led(&members, "the others share its shards", |led| {
            let mut counts: Vec<usize> = led.iter().map(Vec::len).collect();
            counts.sort_unstable();
            counts == [0, 3, 4]
        })
        .await;
        for member in &members {
            for s in 0..member.shards() {
                member.group(s).unwrap().transfer_leadership(id);
            }
        }
        for _ in 0..125 {
            let led = shards_led(&members);
            assert!(led[gone].is_empty(), "the drained member got {led:?}");
            let clock = &members[0].env.clock;
            clock.sleep(Duration::from_millis(20)).await;
        }

        let second = first(&members);
        assert_ne!(second, gone);
        let ended = members[second].drain(id, false, audit("the maintenance is over"));
        ended.await.unwrap();
        until_led(&members, "the shards that prefer it return", balanced(7)).await;
        assert_eq!(first(&members), second);
        for (id, member) in (1..).zip(&members) {
            settled(member, &dir.path().join(format!("{id}"))).await;
        }
    }

    /// #2003: a member that would refuse a shard's engine declines when its
    /// leader hands it the shard, so the shard does not go back and forth
    /// between that leader and a member that gives it up at once. Once the
    /// member can run it, it takes the shard again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_declines_a_shard_it_would_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let (members, _) = three_connected(dir.path(), 4).await;
        until_led(&members, "each leads its shards", balanced(4)).await;
        let led = shards_led(&members);
        let (from, shard) = (0..3)
            .find_map(|m| led[m].iter().find(|s| **s != SHARD_0).map(|s| (m, *s)))
            .unwrap();
        let to = (from + 1) % 3;
        let id = to as NodeId + 1;
        members[to].decline_transfers(shard, true);
        for _ in 0..50 {
            members[from].group(shard).unwrap().transfer_leadership(id);
            let clock = &members[0].env.clock;
            clock.sleep(Duration::from_millis(20)).await;
            let led = shards_led(&members);
            assert!(!led[to].contains(&shard), "it took shard {shard}: {led:?}");
        }
        members[to].decline_transfers(shard, false);
        until_led(&members, "it takes the shard again", |led| {
            if !led[to].contains(&shard)
                && let Some(leader) = (0..3).find(|m| led[*m].contains(&shard))
            {
                members[leader]
                    .group(shard)
                    .unwrap()
                    .transfer_leadership(id);
            }
            led[to].contains(&shard)
        })
        .await;
    }

    /// #1999: a member leads no shard whose group has stopped, so shard 0
    /// does not wait for one that its member cannot open again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_group_does_not_keep_shard_0_on_a_drained_member() {
        let dir = tempfile::tempdir().unwrap();
        let (members, _) = three_connected(dir.path(), 4).await;
        until_led(&members, "each leads its shards", balanced(4)).await;
        let gone = first(&members);
        let other = members[gone].group(shards_led(&members)[gone][1]).unwrap();
        other.stop();
        let stopped = other.wait_for(|s| s.fatal.is_some()).await;
        assert_eq!(stopped.role, Some(Role::Leader));
        let drained = members[gone].drain(gone as NodeId + 1, true, audit("a new disk"));
        drained.await.unwrap();
        until_led(&members, "shard 0 has moved", |led| led[gone].is_empty()).await;
        for (id, member) in (1..).zip(&members) {
            settled(member, &dir.path().join(format!("{id}"))).await;
        }
    }

    /// #1999: a member that leaves for good asks another voter when one does
    /// not take a shard over. A drained voter takes it when no other can.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_that_leaves_hands_over_to_a_voter_that_can_lead() {
        let dir = tempfile::tempdir().unwrap();
        let (members, links) = three_connected(dir.path(), 4).await;
        until_led(&members, "each leads its shards", balanced(4)).await;
        let gone = first(&members);
        let id = gone as NodeId + 1;
        let others: Vec<NodeId> = (1..=3).filter(|m| *m != id).collect();
        for other in &others {
            let drained = members[gone].drain(*other, true, audit("maintenance"));
            drained.await.unwrap();
        }
        until_led(&members, "nobody else leads", |led| led[gone].len() == 4).await;
        *lock(&links[gone].lost) = Some((1, others[1]));
        members[gone].remove(id, None).await.unwrap();
        until_led(&members, "the others lead", |led| {
            led[gone].is_empty() && led.iter().flatten().count() == 4
        })
        .await;
        for (id, member) in (1..).zip(&members) {
            settled(member, &dir.path().join(format!("{id}"))).await;
        }
    }

    /// #2002: two busy shards with one leader do not stay there: the member
    /// hands one to a voter that leads less, which keeps it although the
    /// shard prefers the first, and nothing moves after that. Once both are
    /// idle the shard returns.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_hands_one_of_two_busy_shards_over_until_they_are_idle() {
        let dir = tempfile::tempdir().unwrap();
        let (members, _) = three_connected(dir.path(), 7).await;
        until_led(&members, "each leads its shards", balanced(7)).await;
        let busy = shards_led(&members)[(first(&members) + 1) % 3].clone();
        assert_eq!(busy.len(), 2, "{busy:?}");
        let (writers, written, env) = (members.clone(), busy.clone(), members[0].env.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let writing = members[0].env.spawn("test-writer", async move {
            while !stopped.load(Ordering::SeqCst) {
                for s in &written {
                    let mut groups = writers.iter().map(|m| m.group(*s).unwrap());
                    if let Some(leader) = groups.find(|g| g.status().leads()) {
                        let record = Record::SnapshotMarker(pb::SnapshotMarker::default());
                        let written = leader.propose(record);
                        let _ = env.timeout(Duration::from_millis(100), written).await;
                    }
                }
                env.clock.sleep(Duration::from_millis(5)).await;
            }
        });
        until_led(&members, "the busy shards have a leader each", |led| {
            let together = |led: &Vec<GroupId>| busy.iter().all(|s| led.contains(s));
            led.iter().flatten().count() == 7 && !led.iter().any(together)
        })
        .await;
        let moved = shards_led(&members);
        for _ in 0..4 * LOAD_WINDOW {
            members[0].env.clock.sleep(Duration::from_secs(1)).await;
            assert_eq!(shards_led(&members), moved, "a shard moved again");
        }
        let exported = kronik_metrics::render();
        let loads: Vec<bool> = (1..=3)
            .map(|id| format!("kronik_cluster_member_load{{member=\"{id}\"}} "))
            .map(|series| exported.split_once(&series).expect("a member's load").1)
            .map(|rest| !rest.starts_with("0\n"))
            .collect();
        let busy_leaders: Vec<bool> = moved
            .iter()
            .map(|led| busy.iter().any(|s| led.contains(s)))
            .collect();
        assert_eq!(loads, busy_leaders, "{exported}");
        stop.store(true, Ordering::SeqCst);
        writing.await.unwrap();
        until_led(&members, "the idle shard returns", balanced(7)).await;
        for (id, member) in (1..).zip(&members) {
            settled(member, &dir.path().join(format!("{id}"))).await;
        }
    }

    #[test]
    fn the_coverage_file_rejects_damage_and_a_token_is_not_part_of_the_book() {
        let bytes = encode_coverage(9);
        assert_eq!(decode_coverage(&bytes).unwrap(), 9);
        let mut flipped = bytes;
        flipped[8] ^= 0xff;
        assert!(decode_coverage(&flipped).unwrap_err().contains("CRC"));
        let mut later = bytes;
        later[4] = 9;
        assert!(decode_coverage(&later).unwrap_err().contains("version"));
        assert!(decode_coverage(&[0u8; 4]).unwrap_err().contains("bytes"));
        let mut foreign = bytes;
        foreign[0] = b'X';
        assert!(decode_coverage(&foreign).unwrap_err().contains("format"));

        let mut book = Book::default();
        let token = Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Tokens(pb::ClusterTokens {
                revision: 3,
            })),
        });
        assert!(!record_writes_book(&token));
        assert!(!book.take(1, &token));
        assert!(book.members.is_empty());
        assert!(book.configs.is_empty());
    }

    fn write_pinned(dir: &std::path::Path, n: usize) {
        std::fs::create_dir_all(dir).unwrap();
        let pinned = (0..n)
            .map(|i| pb::ActorRef {
                kind: "actor".into(),
                key: format!("pinned-{i:08}"),
            })
            .collect();
        std::fs::write(dir.join("members"), initial_book(Vec::new(), 1, pinned)).unwrap();
    }

    async fn covered_of(dir: &std::path::Path) -> Lsn {
        let env = Env::real(tokio::runtime::Handle::current());
        let file = load_book(&env, &dir.join("members")).await.unwrap();
        covered_through(&env, dir, file.applied).await.unwrap()
    }

    /// Ordinary commits move the coverage file, not the book. The bytes
    /// written stay a watermark however many actors are pinned (#1175).
    #[tokio::test(flavor = "multi_thread")]
    async fn ordinary_commits_do_not_rewrite_the_members_book() {
        use std::sync::atomic::AtomicU64;

        use kronik_core::env::test_fs::{FsCall, Then, hooked};

        let dir = tempfile::tempdir().unwrap();
        let pinned = 2_000;
        write_pinned(dir.path(), pinned);
        let book_bytes = std::fs::metadata(dir.path().join("members")).unwrap().len();
        assert!(
            book_bytes > 20_000,
            "the fixture book is {book_bytes} bytes, too small to show a rewrite"
        );

        let content = Arc::new(AtomicU64::new(0));
        let mark = Arc::new(AtomicU64::new(0));
        let mut env = Env::real(tokio::runtime::Handle::current());
        let (content_c, mark_c) = (content.clone(), mark.clone());
        env.fs = hooked(env.fs.clone(), move |call| {
            if let FsCall::WriteAt { path, len, .. } = call {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let counter = match name {
                    "members" | "members.tmp" => Some(&content_c),
                    "members-lsn" | "members-lsn.tmp" => Some(&mark_c),
                    _ => None,
                };
                if let Some(counter) = counter {
                    counter.fetch_add(*len as u64, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Then::Forward
        });
        let leader = alone_on(env.clone(), dir.path(), &[1]).await;
        leader.meta().wait_for(|s| s.ready).await;
        content.store(0, std::sync::atomic::Ordering::Relaxed);
        mark.store(0, std::sync::atomic::Ordering::Relaxed);

        let actor = ActorRef {
            kind: "actor".into(),
            key: "pinned-00000000".into(),
        };
        for _ in 0..4 {
            leader
                .meta()
                .propose(Record::SnapshotMarker(pb::SnapshotMarker::default()))
                .await
                .unwrap();
        }
        let commit = leader.meta().commit();
        let caught = env
            .timeout(Duration::from_secs(5), async {
                loop {
                    // Overlaps the coverage save. These must not wait on it.
                    assert_eq!(leader.shard_of(&actor), SHARD_0);
                    assert_eq!(leader.barrier_epoch(), 0);
                    if covered_of(dir.path()).await >= commit {
                        return;
                    }
                    env.clock.sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
        assert!(caught.is_ok(), "coverage did not catch commit {commit}");
        let written = std::fs::metadata(dir.path().join("members")).unwrap().len();
        let content_bytes = content.load(std::sync::atomic::Ordering::Relaxed);
        let mark_bytes = mark.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(written, book_bytes, "the members file was replaced");
        assert_eq!(
            content_bytes, 0,
            "wrote {content_bytes} bytes of a {book_bytes}-byte book"
        );
        assert!(
            (1..1024u64).contains(&mark_bytes),
            "coverage writes were {mark_bytes} bytes for {pinned} pinned actors"
        );
        let file = load_book(&env, &dir.path().join("members")).await.unwrap();
        assert!(
            file.applied < commit,
            "the book file's LSN moved to {} for ordinary commits",
            file.applied
        );

        let lsn = leader
            .record(pb::cluster_meta::Change::Member(member(4, false)))
            .await
            .unwrap();
        saved_through(dir.path(), lsn).await;
        assert!(content.load(std::sync::atomic::Ordering::Relaxed) > 10_000);
        assert_eq!(leader.members().len(), 1);
    }

    /// The lookup does not take the lock the coverage save waits on (#1175).
    #[tokio::test(flavor = "multi_thread")]
    async fn shard_lookup_does_not_wait_for_the_coverage_save() {
        use kronik_core::env::test_fs::{FsCall, Then, hooked};

        let dir = tempfile::tempdir().unwrap();
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let stopped = Arc::new(tokio::sync::Notify::new());
        let mut env = Env::real(tokio::runtime::Handle::current());
        let (held, at) = (gate.clone(), stopped.clone());
        env.fs = hooked(env.fs.clone(), move |call| match call {
            FsCall::Rename { to, .. } if to.ends_with(COVERAGE_FILE) => {
                at.notify_one();
                let held = held.clone();
                Then::Wait(Box::pin(async move {
                    drop(held.lock().await);
                    Ok(())
                }))
            }
            _ => Then::Forward,
        });
        let closed = gate.lock_owned().await;
        let leader = alone_on(env.clone(), dir.path(), &[1]).await;
        let blocked = env
            .timeout(Duration::from_secs(5), stopped.notified())
            .await;
        assert!(blocked.is_ok(), "the coverage save did not start");
        let leader = Arc::clone(&leader);
        let looked = env
            .timeout(Duration::from_millis(200), {
                let env = env.clone();
                async move {
                    env.blocking("shard-lookup", move || {
                        let actor = ActorRef {
                            kind: "actor".into(),
                            key: "one".into(),
                        };
                        leader.shard_of(&actor);
                        leader.barrier_epoch();
                    })
                    .await
                    .unwrap();
                }
            })
            .await;
        drop(closed);
        assert!(
            looked.is_ok(),
            "shard_of or barrier_epoch waited for the coverage save"
        );
    }

    /// A process that starts again reads a book covering the LSN the
    /// watermark names, including the pinned actors (#1175).
    #[test]
    fn a_restart_reads_a_book_that_covers_the_log_through_its_lsn() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let pinned = 3;
        // The first runtime ends, and its tasks close the log, before the
        // second start opens the same directory.
        let commit = {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                write_pinned(&path, pinned);
                let member = alone(&path, &[1]).await;
                member.meta().wait_for(|s| s.ready).await;
                for _ in 0..4 {
                    member
                        .meta()
                        .propose(Record::SnapshotMarker(pb::SnapshotMarker::default()))
                        .await
                        .unwrap();
                }
                let commit = member.meta().commit();
                let env = Env::real(tokio::runtime::Handle::current());
                let caught = env
                    .timeout(Duration::from_secs(5), async {
                        loop {
                            if covered_of(&path).await >= commit {
                                return;
                            }
                            env.clock.sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await;
                assert!(caught.is_ok(), "coverage did not catch commit {commit}");
                let file = load_book(&env, &path.join("members")).await.unwrap();
                assert_eq!(file.pinned.len(), pinned);
                assert!(
                    file.applied < commit,
                    "book file LSN {} caught the ordinary commits",
                    file.applied
                );
                assert!(covered_of(&path).await >= commit);
                commit
            })
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let member = alone(&path, &[1]).await;
            let file = BookFile::decode(member.book().await.as_slice()).unwrap();
            assert!(
                file.applied >= commit,
                "restart covered {}, commit {commit}",
                file.applied
            );
            assert_eq!(file.pinned.len(), pinned);
            let actor = ActorRef {
                kind: "actor".into(),
                key: "pinned-00000000".into(),
            };
            assert_eq!(member.shard_of(&actor), SHARD_0);
            assert_eq!(member.barrier_epoch(), 0);
            // The log was not trimmed past the book: the markers are still
            // there once the group has opened it.
            let again = member.meta().wait_for(|s| s.commit >= commit).await;
            assert!(again.commit >= commit);
        });
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_damaged_members_lsn_refuses_to_start() {
        let dir = tempfile::tempdir().unwrap();
        write_pinned(dir.path(), 1);
        std::fs::write(dir.path().join(COVERAGE_FILE), [0u8; COVERAGE_LEN]).unwrap();
        let err = open_member(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            &[1],
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(err.contains("STORAGE_CORRUPT"), "{err}");
        assert!(err.contains(COVERAGE_FILE), "{err}");
    }

    /// A members-file save that keeps failing must not let the watermark
    /// move past that change: a restart would then skip it (#1175).
    #[test]
    fn a_failed_members_save_does_not_cover_the_change() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        use kronik_core::env::test_fs::{FsCall, Then, hooked};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let lsn = {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                write_pinned(&path, 1);
                let fail = Arc::new(AtomicBool::new(false));
                let failures = Arc::new(AtomicUsize::new(0));
                let mut env = Env::real(tokio::runtime::Handle::current());
                let (fail_h, failures_h) = (fail.clone(), failures.clone());
                env.fs = hooked(env.fs.clone(), move |call| match call {
                    FsCall::Rename { to, .. }
                        if fail_h.load(Ordering::Acquire) && to.ends_with("members") =>
                    {
                        failures_h.fetch_add(1, Ordering::Release);
                        Then::Fail(std::io::Error::other("members book not written"))
                    }
                    _ => Then::Forward,
                });
                let leader = alone_on(env.clone(), &path, &[1]).await;
                leader.meta().wait_for(|s| s.ready).await;
                fail.store(true, Ordering::Release);
                let lsn = leader
                    .record(pb::cluster_meta::Change::Member(member(4, false)))
                    .await
                    .unwrap();
                let saw = env
                    .timeout(Duration::from_secs(5), async {
                        loop {
                            let covered = covered_of(&path).await;
                            if failures.load(Ordering::Acquire) >= 2 || covered >= lsn {
                                return covered;
                            }
                            env.clock.sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await;
                let covered = saw.expect("the members save was not retried");
                assert!(
                    covered < lsn,
                    "watermark {covered} passed unsaved member record {lsn}"
                );
                let file = load_book(&env, &path.join("members")).await.unwrap();
                assert!(file.members.iter().all(|m| m.node != 4));
                lsn
            })
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let leader = alone(&path, &[1]).await;
            let file = saved_through(&path, lsn).await;
            assert!(
                file.members.iter().any(|m| m.node == 4),
                "restart did not read the member the failed save skipped"
            );
            assert!(leader.members().contains_key(&4));
        });
    }

    /// `shard_of` and `barrier_epoch` return while the book is being copied
    /// and while it is being encoded (#1175).
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn shard_lookup_does_not_wait_while_the_book_is_copied() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let leader = alone(dir.path(), &[1]).await;
        leader.meta().wait_for(|s| s.ready).await;
        settled(&leader, dir.path()).await;

        let phase = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicUsize::new(0));
        let (phase_h, release_h) = (phase.clone(), release.clone());
        leader.set_copy_hook(Arc::new(move || {
            let n = phase_h.fetch_add(1, Ordering::Release) + 1;
            while release_h.load(Ordering::Acquire) < n {
                std::thread::sleep(Duration::from_millis(5));
            }
        }));

        // Unblocks every pause if this test panics while one is held.
        struct Unblock(Arc<AtomicUsize>);
        impl Drop for Unblock {
            fn drop(&mut self) {
                self.0.store(usize::MAX, Ordering::Release);
            }
        }
        let _unblock = Unblock(release.clone());

        let env = Env::real(tokio::runtime::Handle::current());
        let leader_r = Arc::clone(&leader);
        let recorded = env.spawn("record-member", async move {
            leader_r
                .record(pb::cluster_meta::Change::Member(member(4, false)))
                .await
        });

        for step in 1..=2 {
            let entered = env
                .timeout(Duration::from_secs(5), async {
                    loop {
                        if phase.load(Ordering::Acquire) >= step {
                            return;
                        }
                        env.clock.sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
            assert!(entered.is_ok(), "book copy step {step} did not start");
            let looked = env
                .timeout(Duration::from_secs(2), {
                    let env = env.clone();
                    let leader_l = Arc::clone(&leader);
                    async move {
                        env.blocking("shard-lookup", move || {
                            let actor = ActorRef {
                                kind: "actor".into(),
                                key: "one".into(),
                            };
                            leader_l.shard_of(&actor);
                            leader_l.barrier_epoch();
                        })
                        .await
                    }
                })
                .await;
            release.store(step, Ordering::Release);
            assert!(
                looked.is_ok(),
                "shard_of or barrier_epoch waited for book copy step {step}"
            );
        }
        recorded.await.unwrap().unwrap();
        settled(&leader, dir.path()).await;
    }
}
