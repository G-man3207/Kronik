//! Committed, dependency-closed replay windows for a multi-shard member (ADR 0217).

mod assets;
mod plan;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::{BoxFuture, Env};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, Lsn, shard_of};
use kronik_log::LogReader;
use kronik_privacy::sealer::Sealer;
use kronik_proto::{Record, log::v1 as pb};
use kronik_store::Store;
use kronik_store::db::MailboxRow;
use serde::{Deserialize, Serialize};

use crate::ProductionIndex;
use crate::privacy::ForkPrivacy;
use crate::proposal::internal;
use crate::replay::{advance, cursor};
use plan::{Plan, Source};

const FILE: &str = "cluster-window.json";
const SCHEMA: u32 = 2;

pub struct Topology {
    pub cluster_id: String,
    pub pinned: BTreeSet<ActorRef>,
    pub history: Duration,
    pub leader: u64,
    pub term: u64,
    pub members: Vec<u64>,
}

pub trait Coordinator: Send + Sync {
    fn topology(&self) -> Result<Topology, ApiError>;
    fn committed(&self, shard: u32) -> Option<Lsn>;
    fn current(&self, leader: u64, term: u64) -> bool;
    fn rpc(&self, member: u64, body: Vec<u8>)
    -> BoxFuture<'_, Result<Vec<u8>, crate::ReplayError>>;
    fn heads(&self) -> BoxFuture<'_, Result<Vec<Lsn>, ApiError>>;
}

/// One member's main histories. `committed` returns the local Raft commit
/// index, not the last appended LSN. A missing group is not an idle group.
pub struct ClusterHistory<'a> {
    pub env: &'a Env,
    pub data: &'a Path,
    pub cluster_id: &'a str,
    pub shards: u32,
    pub pinned: &'a BTreeSet<ActorRef>,
    pub history: Duration,
    pub privacy: &'a ForkPrivacy,
    pub committed: &'a (dyn Fn(u32) -> Option<Lsn> + Sync),
}

/// An upper bound, not a global LSN. A numeric LSN anchors shard 0 only.
#[derive(Clone, Copy)]
pub enum Point {
    Head,
    Time(u64),
    Lsn(Lsn),
}

#[derive(Clone, Copy)]
pub enum Start {
    Window(u64),
    At(Point),
    /// Just before the local copy of this deployment on every shard.
    BeforeDeployment(u64),
}

/// State between turns. Only `pending` should be dispatched; a receiver
/// already committed each `unacknowledged` message still in a sender's outbox.
pub struct Cut {
    pub positions: Vec<Lsn>,
    pub epoch: u64,
    pub shortened: bool,
    pub pending: Vec<(u32, MailboxRow)>,
    pub unacknowledged: Vec<(u32, String)>,
}

#[derive(Debug)]
pub struct RecoveryCut {
    pub positions: Vec<Lsn>,
    pub roots: BTreeSet<String>,
    pub barrier: Option<pb::ClusterBarrier>,
    pub deployments: Vec<(Lsn, pb::Deployment)>,
}

#[derive(Clone, Copy)]
pub(crate) struct Timeout {
    pub from: usize,
    pub caller_lsn: Lsn,
    pub erased: bool,
}

pub(crate) type Timeouts = std::collections::HashMap<(usize, Lsn), Timeout>;

/// Each index covers `(start, end]` on its own shard, in shard number order.
/// Cross-shard arrivals are not replay roots.
pub struct ClusterWindow {
    pub shards: Vec<ProductionIndex>,
    pub start: Cut,
    pub end: Cut,
    pub(crate) pinned: Arc<BTreeSet<ActorRef>>,
    pub(crate) snapshot_timeouts: Timeouts,
    pub(crate) saved: Saved,
    pub(crate) privacy_stamp: blake3::Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Saved {
    schema: u32,
    cluster_id: String,
    pinned_hash: String,
    no_pii: bool,
    start: Boundary,
    end: Boundary,
    history_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Boundary {
    positions: Vec<Lsn>,
    shortened: bool,
}

impl Boundary {
    fn check(&self, shard: usize, store: &Store, epoch: u64) -> Result<(), ApiError> {
        let db = store.db();
        if store.applied.get() != self.positions[shard]
            || db.config_epoch().map_err(internal)? != epoch
            || !db.open_turns().map_err(internal)?.is_empty()
        {
            return Err(unavailable(format!(
                "shard {shard}: inconsistent replay boundary"
            )));
        }
        Ok(())
    }
}

impl Saved {
    pub(crate) fn state_hash(&self, store: &Store) -> Result<String, kronik_store::StoreError> {
        if self.schema == 1 {
            store.state_hash()
        } else {
            store.replay_state_hash()
        }
    }

    pub(crate) fn count(&self) -> u32 {
        self.start.positions.len() as u32
    }

    pub(crate) fn zero(&self) -> (Lsn, Lsn) {
        (self.start.positions[0], self.end.positions[0])
    }

    pub(crate) fn ends(self) -> Vec<Lsn> {
        self.end.positions
    }

    pub(crate) fn coverage(&self, verified: bool) -> crate::diff::ClusterCoverage {
        let windows = self
            .start
            .positions
            .iter()
            .zip(&self.end.positions)
            .enumerate()
            .map(|(i, (&fork_lsn, &to_lsn))| crate::diff::ShardWindow {
                shard: i as u32,
                fork_lsn,
                to_lsn,
                verified_through_lsn: if verified { to_lsn } else { fork_lsn },
            })
            .collect();
        crate::diff::ClusterCoverage {
            start_shortened: self.start.shortened,
            end_shortened: self.end.shortened,
            windows,
        }
    }
}

impl ClusterWindow {
    /// Atomically persist the original verified coordinates, never user data.
    pub fn save(&self, dir: &Path) -> Result<(), ApiError> {
        let bytes = serde_json::to_vec(&self.saved).map_err(internal)?;
        crate::write_atomic(&dir.join(FILE), &bytes).map_err(internal)
    }

    fn check_deployment(&self, epoch: u64) -> Result<(), ApiError> {
        let first = &self.shards[0];
        let before = first.config_records(first.fork_lsn);
        let deployed = deployment(first, epoch)?;
        for kind in deployed {
            if !before.iter().rev().any(|(_, r)| {
                matches!(r, Record::Deployment(d) if d.kinds.iter().any(|k| k.kind == kind.kind))
            }) {
                return Err(invalid(format!(
                    "kind {:?} did not exist before deployment {epoch}",
                    kind.kind
                )));
            }
        }
        for (i, index) in self.shards.iter().enumerate().skip(1) {
            let config = index.config_records(index.fork_lsn);
            let same = before.len() == config.len()
                && before
                    .iter()
                    .zip(&config)
                    .all(|((_, a), (_, b))| match (a, b) {
                        (Record::Deployment(a), Record::Deployment(b)) => {
                            a.epoch == b.epoch && a.kinds == b.kinds
                        }
                        _ => a == b,
                    });
            if !same || deployment(index, epoch)? != deployed {
                return Err(invalid(format!(
                    "shard {i}: inconsistent code or configuration at deployment {epoch}"
                )));
            }
        }
        Ok(())
    }
}

fn deployment(
    index: &ProductionIndex,
    epoch: u64,
) -> Result<&[kronik_proto::log::v1::KindVersion], ApiError> {
    index
        .records
        .iter()
        .rev()
        .find_map(|c| match &c.record {
            Record::Deployment(d) if d.epoch == epoch => Some(d.kinds.as_slice()),
            _ => None,
        })
        .ok_or_else(|| invalid(format!("missing deployment {epoch}")))
}

pub(crate) fn privacy_stamp(privacy: &ForkPrivacy) -> Result<blake3::Hash, ApiError> {
    let mut hash = blake3::Hasher::new();
    if privacy.no_pii
        && let Some(sample) = privacy.sealer.pseudonym("cluster-replay", b"v1")
    {
        hash.update(sample.as_bytes());
    }
    let mut erased = privacy.sealer.observed_erasures().map_err(internal)?;
    erased.sort_unstable_by(|a, b| a.subject.cmp(&b.subject));
    for e in erased {
        hash.update(&(e.subject.len() as u64).to_le_bytes());
        hash.update(e.subject.as_bytes());
        hash.update(&e.last_version.to_le_bytes());
    }
    Ok(hash.finalize())
}

fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, message)
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::BadRequest, message)
}

pub async fn recovery_cut(
    env: &Env,
    data: &Path,
    cluster_id: &str,
    pinned: &BTreeSet<ActorRef>,
    heads: &[Lsn],
    sealer: Arc<Sealer>,
) -> Result<RecoveryCut, ApiError> {
    let history = ClusterHistory {
        env,
        data,
        cluster_id,
        shards: u32::try_from(heads.len()).map_err(internal)?,
        pinned,
        history: Duration::from_millis(u64::MAX),
        privacy: &ForkPrivacy {
            sealer,
            no_pii: false,
        },
        committed: &|shard| heads.get(shard as usize).copied(),
    };
    let plan = Plan::read(&history, Source::Backup).await?;
    let end = plan.end(Point::Head)?;
    let mut epoch = 0;
    let mut lsns = Vec::new();
    let mut deployments = Vec::new();
    let mut roots = BTreeSet::new();
    for (i, &pos) in end.positions.iter().enumerate() {
        if pos < plan.erasure(i) {
            return Err(unavailable(format!(
                "shard {i}: recovery cut at {pos} predates erasure at {}",
                plan.erasure(i)
            )));
        }
        let data = history.data_at(i as u32);
        let index = history.index(&data, i, pos, pos, &plan).await?;
        let store = cursor(&index).map_err(internal)?;
        advance(&store, &index, pos).map_err(internal)?;
        if i == 0 {
            let db = store.db();
            epoch = db.config_epoch().map_err(internal)?;
            deployments = db.deployments().map_err(internal)?;
        }
        end.check(i, &store, epoch)?;
        let db = store.db();
        if epoch > 0 {
            let lsn = db
                .epoch_lsn(epoch)
                .map_err(internal)?
                .filter(|&lsn| (1..=pos).contains(&lsn))
                .ok_or_else(|| {
                    unavailable(format!("shard {i}: missing configuration epoch {epoch}"))
                })?;
            lsns.push(lsn);
        }
        db.collect_pending_roots(&mut roots, |id| !plan.consumed(i, id, &end))
            .map_err(internal)?;
    }
    Ok(RecoveryCut {
        positions: end.positions,
        roots,
        barrier: (epoch > 0).then(|| pb::ClusterBarrier {
            epoch,
            source_lsn: lsns[0],
            lsns,
        }),
        deployments,
    })
}

impl ClusterHistory<'_> {
    fn owner(&self, actor: &ActorRef) -> u32 {
        if self.pinned.contains(actor) {
            0
        } else {
            shard_of(actor, self.shards)
        }
    }

    fn pinned_hash(&self) -> String {
        let mut hash = blake3::Hasher::new();
        for actor in self.pinned {
            hash.update(actor.kind.as_bytes()).update(&[0]);
            hash.update(actor.key.as_bytes()).update(&[0]);
        }
        hash.finalize().to_hex().to_string()
    }

    fn data_at(&self, shard: u32) -> PathBuf {
        if shard == 0 {
            self.data.to_owned()
        } else {
            self.data.join("shards").join(shard.to_string())
        }
    }

    fn reader(&self, data: &Path) -> LogReader {
        LogReader::new(self.env.clone(), data.join("branches/main/log"), "main")
    }

    /// Sample committed heads once, then close both bounds under dependencies.
    pub async fn capture(&self, requested: Start, to: Point) -> Result<ClusterWindow, ApiError> {
        let plan = Plan::read(self, Source::Member).await?;
        let (start, end) = plan.select(requested, to)?;
        let saved = Saved {
            schema: SCHEMA,
            cluster_id: self.cluster_id.into(),
            pinned_hash: self.pinned_hash(),
            no_pii: self.privacy.no_pii,
            start,
            end,
            history_hash: String::new(),
        };
        let window = self.load(saved, &plan).await?;
        if let Start::BeforeDeployment(epoch) = requested {
            window.check_deployment(epoch)?;
        }
        Ok(window)
    }

    /// Rebuild exactly the saved interval, even if all leaders and heads moved.
    pub async fn reopen(&self, dir: &Path) -> Result<ClusterWindow, ApiError> {
        let bytes = std::fs::read(dir.join(FILE)).map_err(internal)?;
        self.reopen_manifest(&bytes).await
    }

    pub(crate) async fn reopen_manifest(&self, bytes: &[u8]) -> Result<ClusterWindow, ApiError> {
        let saved: Saved = serde_json::from_slice(bytes).map_err(invalid_manifest)?;
        self.resume(saved, None).await
    }

    pub(crate) async fn resume(
        &self,
        saved: Saved,
        to: Option<Point>,
    ) -> Result<ClusterWindow, ApiError> {
        if !matches!(saved.schema, 1 | SCHEMA)
            || saved.cluster_id != self.cluster_id
            || saved.no_pii != self.privacy.no_pii
            || saved.pinned_hash != self.pinned_hash()
            || saved.start.positions.len() != self.shards as usize
            || saved.end.positions.len() != self.shards as usize
            || saved.history_hash.is_empty()
        {
            return Err(invalid("incompatible cluster replay window"));
        }
        let plan = Plan::read(self, Source::Member).await?;
        plan.verify(&saved.start, &saved.end)?;
        let window = self.load(saved, &plan).await?;
        let Some(to) = to else { return Ok(window) };
        let end = plan.end(to)?;
        if end == window.saved.end {
            return Ok(window);
        }
        plan.verify(&window.saved.start, &end)?;
        let mut saved = window.saved;
        saved.schema = SCHEMA;
        saved.end = end;
        saved.history_hash.clear();
        self.load(saved, &plan).await
    }

    /// How far the heads are ahead of `saved`'s end, as `Plan::gap` measures it.
    pub(crate) async fn gap(&self, saved: &Saved) -> Result<Option<(u32, u64)>, ApiError> {
        let plan = Plan::read(self, Source::Member).await?;
        plan.verify(&saved.start, &saved.end)?;
        plan.gap(&saved.end)
    }

    async fn index(
        &self,
        data: &Path,
        shard: usize,
        from: Lsn,
        to: Lsn,
        plan: &Plan,
    ) -> Result<ProductionIndex, ApiError> {
        let base = crate::pick_base(data, "main", from, false, plan.rebase(shard))?;
        if base.as_ref().is_some_and(|b| b.lsn < plan.erasure(shard)) {
            return Err(unavailable(format!(
                "shard {shard}: snapshot predates erasure"
            )));
        }
        let mut index = ProductionIndex::load_from(&self.reader(data), base, from, to)
            .await
            .map_err(internal)?;
        if index.first_lsn() - 1 + index.records.len() as u64 != to {
            return Err(unavailable(format!(
                "shard {shard}: log does not reach {to}"
            )));
        }
        index.sealer = self.privacy.sealer.clone();
        Ok(index)
    }

    async fn load(&self, mut saved: Saved, plan: &Plan) -> Result<ClusterWindow, ApiError> {
        let mut hash = blake3::Hasher::new();
        let expected = std::mem::take(&mut saved.history_hash);
        let privacy_stamp = privacy_stamp(self.privacy)?;
        hash.update(&serde_json::to_vec(&saved).map_err(internal)?);
        let mut shards = Vec::with_capacity(self.shards as usize);
        let mut stores = Vec::with_capacity(self.shards as usize);
        for shard in 0..self.shards {
            let i = shard as usize;
            let from = saved.start.positions[i];
            let to = saved.end.positions[i];
            let data = self.data_at(shard);
            let mut index = self.index(&data, i, from, to, plan).await?;
            assets::check(self.env, &data, &mut index, self.privacy).await?;
            let store = cursor(&index).map_err(internal)?;
            advance(&store, &index, from).map_err(internal)?;
            hash.update(saved.state_hash(&store).map_err(internal)?.as_bytes());
            for c in index
                .records
                .iter()
                .skip((from + 1 - index.first_lsn()) as usize)
            {
                hash.update(kronik_sched::upgrade::record_hash(&c.record).as_bytes());
            }
            stores.push(store);
            shards.push(index);
        }
        saved.history_hash = hash.finalize().to_hex().to_string();
        if !expected.is_empty() && saved.history_hash != expected {
            return Err(invalid(
                "cluster replay window belongs to a different history",
            ));
        }
        let start = self.cut(&stores, &saved.start, plan)?;
        for (index, store) in shards.iter_mut().zip(&stores) {
            advance(store, index, index.to_lsn).map_err(internal)?;
            index.reveal(self.privacy);
        }
        let end = self.cut(&stores, &saved.end, plan)?;
        Ok(ClusterWindow {
            snapshot_timeouts: plan.snapshot_timeouts(&shards),
            shards,
            start,
            end,
            pinned: Arc::new(self.pinned.clone()),
            saved,
            privacy_stamp,
        })
    }

    fn cut(&self, stores: &[Arc<Store>], bound: &Boundary, plan: &Plan) -> Result<Cut, ApiError> {
        let mut cut = Cut {
            positions: bound.positions.clone(),
            epoch: stores[0].db().config_epoch().map_err(internal)?,
            shortened: bound.shortened,
            pending: Vec::new(),
            unacknowledged: Vec::new(),
        };
        for (i, store) in stores.iter().enumerate() {
            bound.check(i, store, cut.epoch)?;
            let mailbox = store.db().mailbox().map_err(internal)?;
            for mut row in mailbox {
                if plan.consumed(i, &row.message_id, bound) {
                    cut.unacknowledged.push((i as u32, row.message_id));
                } else {
                    self.privacy.reveal_input(&mut row.input);
                    cut.pending.push((i as u32, row));
                }
            }
        }
        Ok(cut)
    }
}

fn invalid_manifest(error: serde_json::Error) -> ApiError {
    invalid(format!("invalid cluster replay window: {error}"))
}
