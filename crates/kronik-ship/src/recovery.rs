//! The owner phase of an all-shard restore, in a private directory.

use std::fs;
use std::path::Path;

use kronik_core::env::Env;
use kronik_core::ids::Lsn;
use kronik_privacy::key_source::{DataOwnership, lock_data};
use kronik_sched::snapshots;

use super::{RESTORE_MARKER, Remote, RestoreReport, RootPhase, ShipError, cluster, names};

pub struct Stage<'a> {
    pub remote: &'a Remote,
    pub destination: &'a Path,
    pub env: &'a Env,
    pub keys: &'a RootPhase,
}

impl Stage<'_> {
    pub fn master(&self) -> Result<&kronik_privacy::MasterKey, ShipError> {
        self.keys.keystore.as_ref().map(|k| &k.master).map_err(|_| {
            ShipError::Restore(
                "the cluster requires its encrypted keystore backup and independent master key"
                    .into(),
            )
        })
    }

    pub async fn restore_shard(
        &self,
        data: &Path,
        head: &cluster::Coverage,
        limit: Lsn,
    ) -> Result<RestoreReport, ShipError> {
        let remote = cluster::shard_remote(self.remote, head.shard, head.term);
        let wrapped = match &self.keys.wrapped {
            Some((target, bytes)) if head.shard == 0 => {
                let rel = target.strip_prefix(self.destination).map_err(|_| {
                    ShipError::Restore(
                        "the master key envelope must be in the data directory".into(),
                    )
                })?;
                Some((data.join(rel), bytes.clone()))
            }
            _ => None,
        };
        let phase = RootPhase {
            master: Some(Ok(self.master()?.clone())),
            wrapped,
            keystore: self.keys.keystore.clone(),
            mode: super::KeystoreMode::Require,
            check_stores_first: true,
            allow_missing_blobs: false,
            snapshot_limit: limit,
            shard_head: Some(head.shipped_lsn),
        };
        fs::create_dir_all(data)?;
        let lock = lock_data(data)?;
        let report = super::restore_as_owner(
            &remote,
            data,
            "main",
            limit < head.shipped_lsn,
            self.env,
            phase,
            &lock,
        )
        .await?;
        if report.log_last_lsn != head.shipped_lsn {
            return Err(ShipError::LogShort(format!(
                "shard {} published through {}, but its log ends at {}; check the backup again",
                head.shard, head.shipped_lsn, report.log_last_lsn
            )));
        }
        if report.log_first_lsn > 1 && limit == head.shipped_lsn {
            let (_, dirs) = remote.list("main/snapshots").await?;
            let mut candidates: Vec<_> = dirs
                .iter()
                .filter_map(|d| names::snapshot_lsn(d))
                .filter(|&lsn| lsn >= report.log_first_lsn - 1 && lsn < report.snapshot_lsn)
                .collect();
            candidates.sort_unstable();
            for lsn in candidates {
                if let Some((base, manifest)) =
                    super::snapshot_manifest(&remote, "main", lsn).await?
                {
                    let dir = snapshots::snapshots_dir(data, "main").join(format!("{lsn:020}"));
                    if !dir.try_exists()? {
                        super::download_snapshot(&remote, &dir, &base, &manifest).await?;
                    }
                    break;
                }
            }
        }
        Ok(report)
    }

    pub async fn finish_shard(
        &self,
        root: &Path,
        data: &Path,
        head: &cluster::Coverage,
        report: &RestoreReport,
        cut: Lsn,
    ) -> Result<(), ShipError> {
        let branch = data.join("branches/main");
        if cut < report.snapshot_lsn {
            if report.log_first_lsn == 1 && !data.join("keys/secrets.db").try_exists()? {
                snapshots::discard_state(data, "main").map_err(ShipError::Restore)?;
                fs::remove_dir_all(snapshots::snapshots_dir(data, "main"))?;
            } else {
                self.restore_shard(data, head, cut).await?;
            }
        }
        if cut < head.shipped_lsn {
            let cfg = kronik_log::LogConfig::new(branch.join("log"), "main");
            let (mut log, _) = kronik_log::Replica::open(self.env, cfg)
                .await
                .map_err(|e| ShipError::Damaged(e.to_string()))?;
            log.truncate(cut + 1)
                .await
                .map_err(|e| ShipError::Damaged(e.to_string()))?;
        }
        let marker = branch.join(RESTORE_MARKER);
        if head.shard == 0 {
            fs::write(marker, serde_json::json!({"through_lsn": cut}).to_string())?;
        } else {
            fs::remove_file(marker)?;
            fs::remove_dir_all(data.join("keys"))?;
            let code = data.join("code");
            for entry in fs::read_dir(&code)? {
                let entry = entry?;
                fs::rename(entry.path(), root.join("code").join(entry.file_name()))?;
            }
            fs::remove_dir(code)?;
        }
        Ok(())
    }
}

pub fn publish(stage: &Path, data: &Path, lock: &DataOwnership) -> Result<(), ShipError> {
    super::directory_identity(data, lock)?;
    for path in kronik_store::snapshot::sync_order(stage)? {
        super::sync_path(&path)?;
    }
    let installing = data.join(".cluster-installing");
    fs::File::create_new(&installing)?.sync_all()?;
    super::sync_path(data)?;
    for entry in fs::read_dir(stage)? {
        let entry = entry?;
        let target = data.join(entry.file_name());
        if entry.file_name() == "keys" && target.try_exists()? {
            for key in fs::read_dir(entry.path())? {
                let key = key?;
                fs::rename(key.path(), target.join(key.file_name()))?;
            }
            super::sync_path(&target)?;
        } else {
            fs::rename(entry.path(), target)?;
        }
    }
    super::sync_path(data)?;
    fs::remove_file(installing)?;
    super::sync_path(data)?;
    Ok(())
}
