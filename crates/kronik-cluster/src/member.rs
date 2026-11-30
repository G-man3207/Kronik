//! A member of the cluster (docs/design/m16-cluster.md §4–§6): its groups,
//! their ticks, the members it knows and the membership changes its
//! leadership makes. In this phase a member hosts shard 0 alone, and shard
//! 0's log carries the cluster's own records (ADR 0169).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use kronik_core::env::{Env, OpenMode};
use kronik_core::ids::Lsn;
use kronik_log::LogConfig;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

use crate::group::{BeforeWrite, Group, GroupConfig, GroupStatus, Outbox};
use crate::raft::{self, Envelope, Membership, NodeId, Role};
use crate::wire::{self, GroupId, WireMessage};

/// The shard whose leader runs the node.
pub const SHARD_0: GroupId = 0;

/// How a member reaches the others.
pub trait Network: Send + Sync + 'static {
    fn send(&self, to: NodeId, msg: WireMessage);
    fn set_address(&self, id: NodeId, addr: String);
}

pub struct MemberConfig {
    pub id: NodeId,
    /// `<data>/cluster`.
    pub dir: PathBuf,
    /// Shard 0's log: the node's log.
    pub log: LogConfig,
    /// Entries known to be committed (the node's applied index).
    pub committed: Lsn,
    /// One Raft tick. Elections time out after 10 to 20.
    pub tick: Duration,
    pub before_write: Option<BeforeWrite>,
}

/// The members the cluster's records name.
#[derive(Clone, PartialEq, prost::Message)]
struct BookFile {
    #[prost(uint64, tag = "1")]
    applied: u64,
    #[prost(message, repeated, tag = "2")]
    members: Vec<pb::ClusterMember>,
}

pub struct Member {
    pub id: NodeId,
    pub shard: Group,
    env: Env,
    dir: PathBuf,
    net: Arc<dyn Network>,
    book: Mutex<BTreeMap<NodeId, pb::ClusterMember>>,
    changes: tokio::sync::Mutex<()>,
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

impl Member {
    /// Opens shard 0 and starts the member's tasks.
    pub async fn start(
        env: &Env,
        cfg: MemberConfig,
        net: Arc<dyn Network>,
    ) -> Result<Arc<Member>, String> {
        let book = load_book(env, &cfg.dir.join("members")).await?;
        for m in book
            .members
            .iter()
            .filter(|m| !m.removed && m.node != cfg.id)
        {
            net.set_address(m.node, m.address.clone());
        }
        let mut rc = raft::Config::new(cfg.id, env.clock.wall_ms() ^ cfg.id);
        rc.election_ticks = 10;
        let shard = Group::open(
            env,
            GroupConfig {
                id: SHARD_0,
                log: cfg.log,
                state: cfg.dir.join("shard-0.state"),
                raft: rc,
                committed: cfg.committed,
                deliver_from: Some(book.applied),
                before_write: cfg.before_write,
                cache_bytes: crate::group::CACHE_BYTES,
            },
            Arc::new(NetOutbox(net.clone())),
        )
        .await?;
        let member = Arc::new(Member {
            id: cfg.id,
            shard,
            env: env.clone(),
            dir: cfg.dir,
            net,
            book: Mutex::new(book.members.into_iter().map(|m| (m.node, m)).collect()),
            changes: tokio::sync::Mutex::new(()),
        });
        let ticking = member.shard.clone();
        let clock = env.clock.clone();
        let tick = cfg.tick;
        env.spawn(
            "cluster-tick",
            Box::pin(async move {
                loop {
                    clock.sleep(tick).await;
                    ticking.tick();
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
                Some((SHARD_0, env, entries)) => self.shard.deliver(env, entries),
                Some((group, ..)) => {
                    tracing::debug!(
                        group,
                        from,
                        "a message for a group this member does not host"
                    );
                }
                None => tracing::debug!(from, "an unknown Raft message"),
            }
        }
    }

    pub fn status(&self) -> GroupStatus {
        self.shard.status()
    }

    pub fn members(&self) -> BTreeMap<NodeId, pb::ClusterMember> {
        lock(&self.book).clone()
    }

    /// The member that leads shard 0, if this member knows one.
    pub fn leader(&self) -> Option<pb::ClusterMember> {
        let leader = self.shard.status().leader?;
        lock(&self.book).get(&leader).cloned()
    }

    /// The id a new member gets.
    pub fn next_id(&self) -> NodeId {
        let status = self.shard.status();
        let book = lock(&self.book);
        book.keys()
            .chain(status.membership.members().iter())
            .chain(std::iter::once(&self.id))
            .copied()
            .max()
            .unwrap_or(0)
            + 1
    }

    /// Records `member` and adds it as a learner; the leader promotes it to
    /// a voter once it has caught up. Only on the leader of shard 0.
    pub async fn add(&self, member: pb::ClusterMember) -> Result<(), String> {
        let _one = self.changes.lock().await;
        let node = member.node;
        self.shard
            .propose(Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Member(member)),
            }))
            .await?;
        let mut next = self.shard.status().membership;
        if next.members().contains(&node) {
            return Ok(());
        }
        next.learners.insert(node);
        self.change(next).await
    }

    /// Marks `node` removed; the leader takes it out of the groups.
    pub async fn remove(&self, node: NodeId) -> Result<(), String> {
        let mut member = lock(&self.book)
            .get(&node)
            .cloned()
            .ok_or_else(|| format!("member {node} is unknown"))?;
        member.removed = true;
        let _one = self.changes.lock().await;
        self.shard
            .propose(Record::ClusterMeta(pb::ClusterMeta {
                change: Some(pb::cluster_meta::Change::Member(member)),
            }))
            .await
            .map(|_| ())
    }

    /// A membership change, confirmed once it has committed.
    async fn change(&self, next: Membership) -> Result<(), String> {
        self.shard.change_membership(next.clone()).await?;
        let status = self.shard.status();
        if status.membership != next {
            return Err("another membership change came first".into());
        }
        Ok(())
    }

    /// Applies the committed cluster records to the member book and saves
    /// it with the LSN it covers.
    async fn apply_records(&self) {
        let path = self.dir.join("members");
        let mut saved = self.shard.delivered();
        loop {
            let next = self.shard.next_committed();
            let sleep = self.env.clock.sleep(Duration::from_secs(1));
            let record = tokio::select! {
                biased;
                r = next => Some(r),
                () = sleep => None,
            };
            let mut changed = false;
            if let Some((_, r)) = record {
                changed |= self.apply(r);
            }
            // Everything queued through `delivered` is taken now.
            let delivered = self.shard.delivered();
            while let Some((_, r)) = self.shard.try_committed() {
                changed |= self.apply(r);
            }
            if changed || delivered > saved {
                let file = BookFile {
                    applied: delivered,
                    members: lock(&self.book).values().cloned().collect(),
                };
                match wire::save_file(&self.env, &path, &file.encode_to_vec()).await {
                    Ok(()) => saved = delivered,
                    Err(e) => tracing::warn!(error = %e, "saving the cluster's members"),
                }
            }
        }
    }

    fn apply(&self, record: Record) -> bool {
        let Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(m)),
        }) = record
        else {
            return false;
        };
        if m.node != self.id && !m.removed {
            self.net.set_address(m.node, m.address.clone());
        }
        tracing::info!(member = m.node, address = %m.address, removed = m.removed, "cluster member");
        lock(&self.book).insert(m.node, m);
        true
    }

    /// The leader's upkeep: promote learners that caught up, take removed
    /// members out.
    async fn manage(&self) {
        loop {
            self.env.clock.sleep(Duration::from_secs(1)).await;
            let status = self.shard.status();
            if status.role != Some(Role::Leader) || !status.ready || status.fatal.is_some() {
                continue;
            }
            let removed: Vec<NodeId> = lock(&self.book)
                .values()
                .filter(|m| m.removed)
                .map(|m| m.node)
                .collect();
            let mut next = status.membership.clone();
            if let Some(gone) = removed
                .iter()
                .find(|n| next.members().contains(n) && **n != self.id)
            {
                next.learners.remove(gone);
                next.voters.remove(gone);
            } else if let Some(caught_up) = status.peers.iter().find(|p| {
                status.membership.learners.contains(&p.id)
                    && p.matched + 64 >= status.commit
                    && p.active
            }) {
                next.learners.remove(&caught_up.id);
                next.voters.insert(caught_up.id);
            } else {
                continue;
            }
            let _one = self.changes.lock().await;
            match self.change(next.clone()).await {
                Ok(()) => {
                    tracing::info!(voters = ?next.voters, learners = ?next.learners, "cluster membership")
                }
                Err(e) => tracing::warn!(error = %e, "a membership change failed"),
            }
        }
    }
}

/// A `members` file that names `members` and covers no log yet: a new
/// member's, before it has read the cluster's records.
pub fn initial_book(members: Vec<pb::ClusterMember>) -> Vec<u8> {
    BookFile {
        applied: 0,
        members,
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
