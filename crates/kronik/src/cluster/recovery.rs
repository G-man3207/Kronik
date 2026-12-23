use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kronik_cluster::member::{pinned_in, recovered_members, recovery_book};
use kronik_cluster::raft::NodeId;
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, Lsn};
use kronik_fork::cluster::RecoveryCut;
use kronik_privacy::owned_tree::{Dir, Kind};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;
use serde::{Deserialize, Serialize};

use super::{Config, DIR, MemberFile, cluster_dir, create_private_file, shard_data, write_private};

const MARKER: &str = "cluster-recovery.json";
const PENDING: &str = "first-member";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    version: u32,
    cluster_id: String,
    positions: Vec<Lsn>,
    roots: BTreeSet<String>,
    book: String,
    digest: String,
}

pub(crate) fn write_recovery(
    data: &Path,
    cluster_id: &str,
    pinned: &BTreeSet<ActorRef>,
    cut: &RecoveryCut,
) -> anyhow::Result<()> {
    ensure!(
        (2..=4096).contains(&cut.positions.len()),
        "invalid recovery shard count"
    );
    for (s, &through) in cut.positions.iter().enumerate() {
        let data = shard_data(data, s as u32);
        let log = kronik_log::LogConfig::new(data.join("branches/main/log"), "main");
        let starts = kronik_log::segment_starts(&log.dir)?;
        let first = starts.first().copied().context("missing recovered log")?;
        ensure!(
            kronik_log::recovery_next_lsn(&log, &starts)?.checked_sub(1) == Some(through),
            "shard {s}: log does not end at recovered LSN {through}"
        );
        let snapshots = kronik_sched::snapshots::try_list(&data, "main", true)?;
        let latest = snapshots.last().map_or(0, |(_, m)| m.lsn);
        ensure!(
            latest <= through && first.saturating_sub(1) <= latest,
            "shard {s}: retained snapshot does not match the recovered log"
        );
    }
    let book = recovery_book(
        &cut.positions,
        pinned,
        cut.barrier.clone(),
        &cut.deployments,
    )
    .map_err(anyhow::Error::msg)?;
    let mut plan = Plan {
        version: 1,
        cluster_id: cluster_id.into(),
        positions: cut.positions.clone(),
        roots: cut.roots.clone(),
        book: STANDARD.encode(book),
        digest: String::new(),
    };
    plan.digest = plan.inventory(data)?;
    create_private_file(&data.join(MARKER), &serde_json::to_vec(&plan)?)?;
    Ok(())
}

fn hash_tree(hash: &mut blake3::Hasher, dir: &Dir, path: &Path, depth: u8) -> anyhow::Result<()> {
    ensure!(depth < 16, "recovered directory tree too deep");
    let mut entries = dir.entries()?;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (name, kind) in entries {
        let relative = path.join(&name);
        let bytes = relative.as_os_str().as_encoded_bytes();
        if relative == Path::new("keys/master.key")
            || bytes.ends_with(b".db-shm")
            || bytes.ends_with(b".db-wal")
        {
            continue;
        }
        match kind {
            Kind::Dir => hash_tree(hash, &dir.open_dir(&name)?, &relative, depth + 1)?,
            Kind::File => {
                let max = if bytes.ends_with(b".seg") {
                    1 << 32
                } else {
                    u64::MAX
                };
                let mut file = blake3::Hasher::new();
                file.update_reader(dir.open_regular(&name, max)?)?;
                hash.update(&(bytes.len() as u64).to_le_bytes());
                hash.update(bytes);
                hash.update(file.finalize().as_bytes());
            }
            _ => bail!(
                "unexpected file in recovered storage: {}",
                relative.display()
            ),
        }
    }
    Ok(())
}

impl Plan {
    fn inventory(&self, data: &Path) -> anyhow::Result<String> {
        let mut hash = blake3::Hasher::new();
        serde_json::to_writer(
            &mut hash,
            &(
                self.version,
                &self.cluster_id,
                &self.positions,
                &self.roots,
                &self.book,
            ),
        )?;
        let dir = Dir::open(data)?;
        for name in ["branches", "shards", "snapshots", "blobs", "code", "keys"] {
            if dir.entry(name.as_ref())?.is_some() {
                hash_tree(&mut hash, &dir.open_dir(name.as_ref())?, Path::new(name), 0)?;
            }
        }
        Ok(hash.finalize().to_hex().to_string())
    }

    pub(super) fn identity(&self) -> anyhow::Result<String> {
        let mut hash = blake3::Hasher::new();
        serde_json::to_writer(&mut hash, self)?;
        Ok(hash.finalize().to_hex().to_string())
    }

    fn check(&self, shards: u32) -> anyhow::Result<()> {
        ensure!(
            self.version == 1 && (2..=4096).contains(&self.positions.len()),
            "invalid cluster recovery marker"
        );
        ensure!(
            self.positions.len() == shards as usize,
            "cluster {} was restored with {} shards; run cluster init --shards {}",
            self.cluster_id,
            self.positions.len(),
            self.positions.len()
        );
        Ok(())
    }

    pub(super) fn dry_run(
        &self,
        data: &Path,
        [advertise, listen, gateway]: [&str; 3],
        zone: Option<&str>,
    ) -> anyhow::Result<()> {
        let pinned = pinned_in(&STANDARD.decode(&self.book)?)
            .map_err(anyhow::Error::msg)?
            .len();
        println!(
            "Dry run: would initialise a new cluster with {} recovered shards from {} in {}\n\
            fresh member  advertise {advertise}, listen {listen}, gateway {gateway}{}\n\
            actors        {pinned} pinned to shard 0\n\
            files         fresh credentials, membership and one-voter state for each shard\n\
            records       ClusterMember with this reason after shard 0 LSN {}\n\
            Nothing was written.",
            self.positions.len(),
            self.cluster_id,
            data.display(),
            zone.map_or_else(String::new, |z| format!(", zone {z}")),
            self.positions[0]
        );
        Ok(())
    }

    fn write_book(&self, dir: &Path, members: Vec<pb::ClusterMember>) -> anyhow::Result<()> {
        let book = recovered_members(&STANDARD.decode(&self.book)?, &self.positions, members)
            .map_err(anyhow::Error::msg)?;
        write_private(&dir.join("members"), &book)?;
        Ok(())
    }

    pub(super) fn prepare(&self, dir: &Path, first: pb::ClusterMember) -> anyhow::Result<()> {
        write_private(&dir.join(PENDING), &first.encode_to_vec())?;
        self.write_book(dir, vec![first])
    }

    pub(super) async fn finish(&self, config: &Config, node: NodeId) -> anyhow::Result<()> {
        let dir = Dir::open(&cluster_dir(config))?;
        if dir.entry(PENDING.as_ref())?.is_none() {
            return Ok(());
        }
        let first = pb::ClusterMember::decode(&*dir.read_regular(PENDING.as_ref(), 1 << 20)?)?;
        ensure!(
            first.node == node && !first.removed,
            "wrong recovery member"
        );
        kronik_cluster::member::check_audit(
            first.audit.as_ref().context("missing recovery audit")?,
        )
        .map_err(anyhow::Error::msg)?;
        let record = Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(first)),
        });
        let env = Env::real(tokio::runtime::Handle::current());
        let path = config.server.data_dir.join("branches/main/log");
        let mut log = kronik_log::LogConfig::new(path.clone(), "main");
        log.segment_max_bytes = config.log.segment_max_mb * 1024 * 1024;
        log.acknowledged_through = self.positions[0];
        let (mut replica, _) = kronik_log::Replica::open(&env, log).await?;
        let at = self.positions[0] + 1;
        if replica.next_lsn() == at {
            replica.append_record(&record).await?;
        } else {
            ensure!(
                replica.next_lsn() == at + 1
                    && kronik_log::LogReader::new(env, path, "main")
                        .lookup(at)
                        .await?
                        == Some(record),
                "the recovered log changed during cluster init"
            );
        }
        dir.unlink(PENDING.as_ref())?;
        dir.sync()?;
        Ok(())
    }

    pub(super) fn join(
        &self,
        data: &Path,
        shards: u32,
        members: Vec<pb::ClusterMember>,
    ) -> anyhow::Result<()> {
        self.check(shards)?;
        self.write_book(&data.join(DIR), members)?;
        create_private_file(&data.join(MARKER), &serde_json::to_vec(self)?)?;
        Ok(())
    }
}

pub(super) fn require_empty(data: &Path) -> anyhow::Result<()> {
    ensure!(
        !data.join(".cluster-installing").try_exists()?
            && !data.join(MARKER).try_exists()?
            && !data.join("shards").try_exists()?,
        "joining a cluster requires empty storage, not a restored cluster"
    );
    if data.join(DIR).try_exists()? {
        let dir = Dir::open(data)?.open_dir(DIR.as_ref())?;
        ensure!(
            !dir.entries()?.iter().any(|(name, _)| {
                name == PENDING
                    || name == kronik_cluster::member::COVERAGE_FILE
                    || name.as_encoded_bytes().ends_with(b".state")
            }),
            "joining a cluster requires storage without a previous voter's state"
        );
    }
    Ok(())
}

fn read(data: &Path, shards: u32) -> anyhow::Result<Plan> {
    let bytes = Dir::open(data)?.read_regular(MARKER.as_ref(), 1 << 32)?;
    let plan: Plan = serde_json::from_slice(&bytes).context(MARKER)?;
    plan.check(shards)?;
    Ok(plan)
}

pub(super) fn plan(data: &Path, shards: u32) -> anyhow::Result<Option<Plan>> {
    ensure!(
        !data.join(".cluster-installing").try_exists()?,
        "cluster restore has not finished"
    );
    if !data.join(MARKER).try_exists()? {
        ensure!(
            !data.join("shards").try_exists()?,
            "missing cluster recovery marker"
        );
        return Ok(None);
    }
    let plan = read(data, shards)?;
    ensure!(
        !data
            .join(DIR)
            .join(kronik_cluster::member::COVERAGE_FILE)
            .try_exists()?
            && plan.inventory(data)? == plan.digest,
        "recovered storage changed; restore to empty storage before cluster init"
    );
    Ok(Some(plan))
}

pub(super) fn for_member(dir: &Path, file: &MemberFile) -> anyhow::Result<Option<Plan>> {
    let Some(identity) = &file.recovery else {
        return Ok(None);
    };
    let plan = read(dir.parent().context("member data directory")?, file.shards)?;
    ensure!(
        &plan.identity()? == identity,
        "cluster recovery metadata changed"
    );
    Ok(Some(plan))
}

pub(super) async fn configure(
    config: &Config,
    file: &MemberFile,
    template: &mut kronik_sched::NodeConfig,
) -> anyhow::Result<Vec<Lsn>> {
    let Some(plan) = for_member(&cluster_dir(config), file)? else {
        ensure!(
            !config.server.data_dir.join(MARKER).try_exists()?,
            "member is missing its recovery identity"
        );
        return Ok(Vec::new());
    };
    plan.finish(config, file.node).await?;
    template.recovery_roots = Arc::new(plan.roots);
    Ok(plan.positions)
}
