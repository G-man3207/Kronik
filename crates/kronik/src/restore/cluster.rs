use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::ActorRef;
use kronik_privacy::key_source::{DataOwnership, lock_data};
use kronik_ship::cluster::Inventory;
use kronik_ship::recovery::{Stage, publish};
use kronik_ship::{KeystoreMode, Remote, RootPhase, ShipError};
use schemars::JsonSchema;
use serde::Serialize;

use super::{Job, ship_error};
use crate::cluster::{shard_data, write_recovery};

#[derive(Debug, Serialize, JsonSchema)]
pub(super) struct ClusterRestore {
    version: u32,
    cluster_id: String,
    shards: Vec<ShardRestore>,
    uncertain_roots: usize,
}

#[derive(Debug, Serialize, JsonSchema)]
struct ShardRestore {
    shard: u32,
    shipped_lsn: u64,
    age_ms: u64,
    restored_lsn: u64,
    trimmed: u64,
}

impl ClusterRestore {
    pub(super) fn render(&self, dry_run: bool) -> String {
        let action = if dry_run {
            "Dry run: verified"
        } else {
            "Restored"
        };
        let mut out = format!("{action} cluster {}\n", self.cluster_id);
        for s in &self.shards {
            let _ = writeln!(
                out,
                "Shard {}: shipped LSN {} ({} ms ago), recovery LSN {}, trimmed {}",
                s.shard, s.shipped_lsn, s.age_ms, s.restored_lsn, s.trimmed
            );
        }
        let _ = writeln!(
            out,
            "Uncertain roots: {}. Reconcile unknown effects with their targets before retrying.",
            self.uncertain_roots
        );
        if !dry_run {
            let _ = writeln!(
                out,
                "Fence every old member. Use a new backup prefix and run `kronik cluster init --shards {} --advertise HOST:PORT --reason 'recover cluster'` on this directory before serving.",
                self.shards.len()
            );
        }
        out
    }
}

pub(super) fn incomplete() -> ApiError {
    ApiError::new(
        ErrorCode::BadRequest,
        "incomplete cluster backup: the cluster manifest is missing",
    )
}

fn io(e: std::io::Error) -> ApiError {
    ship_error(ShipError::Io(e))
}

fn check_empty(data: &Path) -> Result<(), ApiError> {
    let not_empty = || {
        ApiError::new(
            ErrorCode::BadRequest,
            "cluster recovery requires an empty destination; only keys/master.key may already be present",
        )
    };
    for entry in fs::read_dir(data).map_err(io)? {
        let entry = entry.map_err(io)?;
        if entry.file_name() != "keys" || !entry.file_type().map_err(io)?.is_dir() {
            return Err(not_empty());
        }
        for key in fs::read_dir(entry.path()).map_err(io)? {
            let key = key.map_err(io)?;
            if key.file_name() != "master.key" || !key.file_type().map_err(io)?.is_file() {
                return Err(not_empty());
            }
        }
    }
    Ok(())
}

pub(super) async fn restore(
    job: &Job<'_>,
    remote: &Remote,
    env: &Env,
    keys: &RootPhase,
    set: Inventory,
    ownership: Option<&DataOwnership>,
    dry_run: bool,
) -> Result<ClusterRestore, ApiError> {
    if job.branch != "main"
        || job.force
        || job.mode != KeystoreMode::Require
        || job.allow_missing_blobs
    {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "restore the cluster's main branch into empty storage without --force, --without-keystore or --allow-missing-*",
        ));
    }
    if !set.complete() {
        let mut message = String::from("incomplete cluster backup");
        for s in &set.shards {
            let _ = write!(
                message,
                "; shard {}: LSN {}, age {} ms, {}",
                s.shard,
                s.shipped_lsn,
                s.age_ms,
                s.error.as_deref().unwrap_or("present")
            );
        }
        return Err(ApiError::new(ErrorCode::BadRequest, message));
    }
    let manifest = set.manifest;
    let mut pinned = BTreeSet::new();
    for name in &manifest.pinned {
        let actor = ActorRef::parse(name).map_err(|e| {
            ApiError::new(
                ErrorCode::StorageCorrupt,
                format!("invalid pinned actor: {e}"),
            )
        })?;
        if !pinned.insert(actor) {
            return Err(ApiError::new(
                ErrorCode::StorageCorrupt,
                "duplicate actor in cluster placement",
            ));
        }
    }
    let stage = Stage {
        remote,
        destination: job.data,
        env,
        keys,
    };
    let master = stage.master().map_err(ship_error)?;
    let acquired;
    let lock = if dry_run {
        None
    } else if let Some(lock) = ownership {
        Some(lock)
    } else {
        fs::create_dir_all(job.data).map_err(io)?;
        acquired = lock_data(job.data).map_err(|e| e.api_error())?;
        Some(&acquired)
    };
    if let Some(lock) = lock {
        kronik_ship::directory_identity(job.data, lock).map_err(ship_error)?;
    }
    if job.data.try_exists().map_err(io)? {
        check_empty(job.data)?;
    }
    let temp = if dry_run {
        tempfile::tempdir()
    } else {
        tempfile::tempdir_in(job.data)
    }
    .map_err(io)?;
    let root = temp.path();
    let mut reports = Vec::with_capacity(set.shards.len());
    let mut heads = Vec::with_capacity(set.shards.len());
    for head in &set.shards {
        let data = shard_data(root, head.shard);
        let report = stage.restore_shard(&data, head, head.shipped_lsn).await.map_err(|e| {
            let mut error = ship_error(e);
            error.message = format!("shard {}: {}", head.shard, error.message);
            error.with_hint("Repair the cluster backup and verify it again with --dry-run. No shard was installed.")
        })?;
        reports.push(report);
        heads.push(head.shipped_lsn);
    }
    let sealer = kronik_sched::offline_sealer_with(root, master)
        .map_err(|e| e.api_error())?
        .ok_or_else(|| ApiError::new(ErrorCode::KeystoreIncomplete, "no cluster keystore"))?;
    let cut = kronik_fork::cluster::recovery_cut(
        env,
        root,
        &manifest.cluster_id,
        &pinned,
        &heads,
        sealer,
    )
    .await?;
    let mut shards = Vec::with_capacity(heads.len());
    for ((head, report), &lsn) in set.shards.iter().zip(&reports).zip(&cut.positions) {
        stage
            .finish_shard(root, &shard_data(root, head.shard), head, report, lsn)
            .await
            .map_err(ship_error)?;
        shards.push(ShardRestore {
            shard: head.shard,
            shipped_lsn: head.shipped_lsn,
            age_ms: head.age_ms,
            restored_lsn: lsn,
            trimmed: head.shipped_lsn - lsn,
        });
    }
    write_recovery(root, &manifest.cluster_id, &pinned, &cut)
        .map_err(|e| ApiError::new(ErrorCode::StorageCorrupt, e.to_string()))?;
    if let Some(lock) = lock {
        publish(root, job.data, lock).map_err(|e| {
            ApiError::new(ErrorCode::BadRequest, format!("cluster installation: {e}"))
                .with_hint("Do not start this directory. Restore again into empty storage.")
        })?;
    }
    Ok(ClusterRestore {
        version: manifest.version,
        cluster_id: manifest.cluster_id,
        shards,
        uncertain_roots: cut.roots.len(),
    })
}
