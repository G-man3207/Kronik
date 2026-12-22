//! `kronik upgrade check` (docs/design/m6-storage.md §7): an identity
//! replay of the last window of main with this binary's engine, against a
//! data directory a running daemon may still be writing (read-only: the log
//! through what is on disk, snapshots, components).

use std::collections::{BTreeMap, btree_map::Entry};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::error::ErrorCode;
use kronik_core::ids::{CodeHash, Lsn};
use kronik_log::{LogError, LogReader};
use kronik_proto::log::v1::OutcomeKind;
use kronik_runtime::{CodeStore, ENGINE_VERSION, PoolSize, build_engine};
use kronik_sched::upgrade::{REPORT_SCHEMA, UpgradeReport};

use crate::diff::{Diff, DiffOptions, Mode};
use crate::index::ShardView;
use crate::{
    BaseError, ProductionIndex, ReplayError, ReplaySetup, config_at, fork_kinds, pick_base,
};

/// Fuel is not compared across engines (a new Wasmtime may count
/// differently); a finite stand-in for "no threshold" keeps the diff's JSON
/// valid.
const NO_FUEL_THRESHOLD: f64 = 1e12;

/// A finished check.
pub struct Checked {
    pub report: UpgradeReport,
    pub diff: Diff,
    pub diff_bytes: Vec<u8>,
}

/// Why a check has no verdict. The CLI chooses the error code from the
/// variant, never from the text.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The data directory's main has no log to replay.
    #[error("{} holds no log", .0.display())]
    NoLog(PathBuf),
    #[error(transparent)]
    Log(#[from] LogError),
    #[error(transparent)]
    Base(#[from] BaseError),
    #[error(transparent)]
    Replay(#[from] ReplayError),
    /// The engine, the code store or the blob store failed.
    #[error("{0}")]
    Other(String),
}

impl CheckError {
    /// Whether the data directory's log or state is damaged
    /// (`STORAGE_CORRUPT`).
    pub fn is_corrupt(&self) -> bool {
        use kronik_store::StoreError;
        matches!(
            self,
            CheckError::Log(LogError::Corrupt(_))
                | CheckError::Base(BaseError::Store(StoreError::Corrupt(_)))
                | CheckError::Replay(ReplayError::Store(StoreError::Corrupt(_)))
        )
    }
}

/// The newest LSN on disk, and the hash of its record, which binds the
/// report to this log (`kronik_sched::upgrade::record_hash`): the records of
/// the last segment.
async fn head(reader: &LogReader, log_dir: &Path) -> Result<(Lsn, String), LogError> {
    let starts = kronik_log::segment_starts(log_dir)?;
    let Some(&last) = starts.last() else {
        return Ok((0, String::new()));
    };
    let mut head = (last - 1, String::new());
    let newest = |c: kronik_log::Committed| (c.lsn, kronik_sched::upgrade::record_hash(&c.record));
    reader
        .read(last, Lsn::MAX, |c| {
            head = newest(c);
            Ok(())
        })
        .await?;
    if head.1.is_empty() && head.0 > 0 {
        let at = head.0;
        reader
            .read(at, at, |c| {
                head = newest(c);
                Ok(())
            })
            .await?;
    }
    Ok(head)
}

/// One shard of a cluster of several, for [`check_shard`].
pub struct Shard<'a> {
    pub view: ShardView,
    /// The member's code store, which its shards share ([`member_code`]):
    /// a shard's data directory holds its log, its snapshots and its blobs
    /// (docs/design/m16-cluster.md §8).
    pub code: &'a CodeStore,
}

/// The code store of a member's data directory with this binary's engine,
/// for the checks of its shards: each component is compiled once for all
/// of them.
pub fn member_code(member: &Path, workers: usize) -> Result<CodeStore, CheckError> {
    code_store(member, pool(workers))
}

fn code_store(data: &Path, pool: PoolSize) -> Result<CodeStore, CheckError> {
    let other = |e: kronik_runtime::CodeError| CheckError::Other(e.to_string());
    let engine = build_engine(pool).map_err(other)?;
    CodeStore::new(engine, Some(data.join("code"))).map_err(other)
}

/// Replays `(fork point, head]` of `data`'s main, where the fork point is
/// `window` of logical time before the newest root input (or the oldest
/// point retention keeps), in both modes with the same code. `sealer` opens
/// the window, as the daemon's does (`kronik_sched::offline_sealer_with`).
pub async fn check(
    env: &Env,
    data: &Path,
    window: Duration,
    workers: usize,
    sealer: Option<Arc<kronik_privacy::sealer::Sealer>>,
) -> Result<Checked, CheckError> {
    check_with_pool(env, data, window, workers, sealer, pool(workers)).await
}

/// [`check`] of one shard of a cluster of several, whose data directory is
/// `data` (ADR 0203). The replay is the shard's own log's: an input that
/// arrived from another shard starts from its recording, as a root input
/// does and counted with them; a call to another shard's actor gets its
/// recorded result; and nothing is delivered to another shard, whose own
/// check replays it. Continuous mode only: the isolated one pairs turns by
/// their root input's tree, and a tree that leaves the shard and comes back
/// is not one tree here.
pub async fn check_shard(
    env: &Env,
    data: &Path,
    shard: Shard<'_>,
    window: Duration,
    workers: usize,
    sealer: Option<Arc<kronik_privacy::sealer::Sealer>>,
) -> Result<Checked, CheckError> {
    run_check(
        env,
        data,
        Some(shard),
        window,
        workers,
        sealer,
        pool(workers),
    )
    .await
}

fn pool(workers: usize) -> PoolSize {
    // Room for each worker's turn and the callees of its calls, which a
    // replay runs inside the worker. A pool of one instance per worker
    // failed the first replayed call, as a divergence.
    PoolSize::instances(kronik_sched::pool::replay_instances(
        workers,
        kronik_sched::pool::available_cpus(),
    ))
}

/// [`check`] on an instance pool of `pool`. A turn that finds the pool full
/// stops the check as one that could not run, with
/// [`ReplayError::Unavailable`], never as a divergence. Tests use it to make
/// the pool too small.
#[doc(hidden)]
pub async fn check_with_pool(
    env: &Env,
    data: &Path,
    window: Duration,
    workers: usize,
    sealer: Option<Arc<kronik_privacy::sealer::Sealer>>,
    pool: PoolSize,
) -> Result<Checked, CheckError> {
    run_check(env, data, None, window, workers, sealer, pool).await
}

async fn run_check(
    env: &Env,
    data: &Path,
    shard: Option<Shard<'_>>,
    window: Duration,
    workers: usize,
    sealer: Option<Arc<kronik_privacy::sealer::Sealer>>,
    pool: PoolSize,
) -> Result<Checked, CheckError> {
    let branch = "main";
    let log_dir = data.join("branches").join(branch).join("log");
    let reader = LogReader::new(env.clone(), log_dir.clone(), branch);
    let (head, head_hash) = head(&reader, &log_dir).await?;
    if head == 0 {
        return Err(CheckError::NoLog(data.to_path_buf()));
    }
    let own;
    let code = match &shard {
        Some(shard) => shard.code,
        None => {
            own = code_store(data, pool)?;
            &own
        }
    };
    let view = shard.map(|s| s.view);
    // The fork point from segment marks and a short tail read. Offline: the
    // daemon may still be writing, so the segments table can lag the log
    // tail, which the search still reads.
    let rebase = kronik_sched::snapshots::last_rebase_at(data, branch).map_err(BaseError::from)?;
    let oldest = pick_base(data, branch, head, true, rebase)?;
    let floor = oldest.as_ref().map_or(0, |b| b.lsn);
    let state_db = data.join("branches").join(branch).join("state.db");
    let segments = crate::window::read_segments(&state_db).unwrap_or_default();
    let window_ms = u64::try_from(window.as_millis()).unwrap_or(u64::MAX);
    let found = crate::window::discover_shard_window(
        &reader,
        &segments,
        head,
        window_ms,
        floor,
        view.as_ref(),
    )
    .await?;
    let fork_lsn = found.fork_lsn(head);
    let from_engine = found.engine.unwrap_or_else(|| ENGINE_VERSION.to_owned());
    let base = pick_base(data, branch, fork_lsn, false, rebase)?;
    let shard_id = view.as_ref().map_or(0, |v| v.shard);
    let mode = if view.is_some() {
        Mode::Continuous
    } else {
        Mode::Both
    };
    let mut index = ProductionIndex::load_shard(&reader, base, fork_lsn, head, view).await?;
    index.close_calls();
    let head_hash = if index.to_lsn == head {
        head_hash
    } else {
        let last = index.records.last().ok_or_else(|| {
            LogError::Corrupt("missing record at the end of the replay window".into())
        })?;
        kronik_sched::upgrade::record_hash(&last.record)
    };
    let head = index.to_lsn;
    let privacy = sealer.map(|sealer| crate::privacy::ForkPrivacy {
        sealer,
        no_pii: false,
    });
    if let Some(p) = &privacy {
        index.reveal(p);
    }
    let index = Arc::new(index);
    let other = |e: kronik_runtime::CodeError| CheckError::Other(e.to_string());
    let fc = fork_kinds(
        &index,
        fork_lsn,
        |h| code.get(h).map_err(|e| e.to_string()),
        &[],
    )?;
    let config = config_at(&index, fork_lsn);
    let mut setup = ReplaySetup::recorded(
        format!("upgrade-{ENGINE_VERSION}"),
        index.clone(),
        fc.kinds,
        config,
        None,
    );
    let mut config_history = kronik_effects::ConfigHistory::default();
    let mut versions = BTreeMap::new();
    for (_, record) in index.config_records(head) {
        if let kronik_proto::Record::Deployment(deployment) = &record {
            for kind in &deployment.kinds {
                let hash = CodeHash::from_slice(&kind.code_hash)
                    .ok_or_else(|| LogError::Corrupt("corrupt deployment code hash".into()))?;
                versions.insert(hash, kind.schema_version);
            }
        }
        config_history.push(record);
    }
    for committed in index.records.iter().filter(|c| c.lsn > fork_lsn) {
        if let kronik_proto::Record::TurnRecord(turn) = &committed.record {
            if turn.code_hash.is_empty()
                && turn.random_seed.is_empty()
                && turn.outcome.as_ref().is_some_and(|o| {
                    o.kind == OutcomeKind::Failed as i32
                        && o.error_code == ErrorCode::ActorNotFound.as_str()
                })
            {
                continue;
            }
            let hash = CodeHash::from_slice(&turn.code_hash)
                .ok_or_else(|| LogError::Corrupt("corrupt recorded turn code hash".into()))?;
            if let Entry::Vacant(entry) = setup.upgrade_code.entry(hash) {
                let schema_version = *versions.get(&hash).ok_or_else(|| {
                    CheckError::Other("recorded code has no deployment metadata".into())
                })?;
                entry.insert(crate::ForkKind {
                    hash,
                    program: code.get(&hash).map_err(other)?,
                    schema_version,
                });
            }
        }
    }
    setup.upgrade_config = Some(std::sync::Mutex::new(config_history));
    if let Some(p) = privacy {
        setup.privacy = p;
    }
    // Blobs (M25, M26): the replayed turns read production's blobs, and
    // those they write go to a space of the check's own, removed after it.
    // Its name (`upgrade-` and the engine version, with `.` and `+`) is never
    // a fork's (`[a-z][a-z0-9-]*`).
    setup.blobs = open_blobs(env, data).await?;
    let blob_space = data.join("branches").join(&setup.fork);
    let setup = Arc::new(setup);
    let options = DiffOptions {
        mode,
        fuel_threshold: NO_FUEL_THRESHOLD,
        ..DiffOptions::default()
    };
    let blobs = setup.blobs.is_some();
    let out = crate::run(
        env,
        setup,
        &options,
        workers.max(1),
        None,
        fc.before,
        fc.after,
        &[],
    )
    .await;
    // The check leaves the data directory as it found it.
    if blobs {
        match std::fs::remove_dir_all(&blob_space) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CheckError::Other(format!(
                    "removing the upgrade check's blobs {}: {e}",
                    blob_space.display()
                )));
            }
        }
    }
    let out = out?;
    let report = UpgradeReport {
        schema: REPORT_SCHEMA.into(),
        from_engine,
        to_engine: ENGINE_VERSION.into(),
        window_ms,
        fork_lsn,
        checked_through_lsn: head,
        shard: shard_id,
        checked_through_hash: head_hash,
        root_inputs: out.diff.summary.root_inputs,
        turns: out.diff.summary.turns_prod,
        diff_hash: out.hash.clone(),
        unverifiable: out.diff.summary.unverifiable,
        passed: !out.diff.summary.changed,
        checked_wall_ms: env.clock.wall_ms(),
    };
    Ok(Checked {
        report,
        diff: out.diff,
        diff_bytes: out.bytes,
    })
}

/// The data directory's blob store, when it has one (M25 on): read-mostly,
/// as a fork uses main's.
async fn open_blobs(
    env: &Env,
    data: &Path,
) -> Result<Option<Arc<kronik_blob::BlobStore>>, CheckError> {
    if !data.join("blobs").is_dir() {
        return Ok(None);
    }
    kronik_blob::BlobStore::open(env.clone(), data, kronik_blob::StoreConfig::default())
        .await
        .map(Some)
        .map_err(|e| CheckError::Other(format!("opening the blob store: {e}")))
}

#[cfg(test)]
mod tests {
    use super::{BaseError, CheckError, LogError, ReplayError};
    use kronik_store::StoreError;

    /// Damage is told by the variant, wherever the replay met it; a word in a
    /// message is not damage (#1178).
    #[test]
    fn damage_is_the_variants_not_the_texts() {
        let corrupt = || StoreError::Corrupt("x".into());
        for damaged in [
            CheckError::Log(LogError::Corrupt("x".into())),
            CheckError::Base(BaseError::Store(corrupt())),
            CheckError::Replay(ReplayError::Store(corrupt())),
        ] {
            assert!(damaged.is_corrupt(), "{damaged:?}");
        }
        for sound in [
            CheckError::Other("STORAGE_CORRUPT: corrupt".into()),
            CheckError::Replay(ReplayError::Host("STORAGE_CORRUPT: corrupt".into())),
            CheckError::Base(BaseError::Store(StoreError::Constraint("corrupt".into()))),
            CheckError::Base(BaseError::OutsideRetention {
                log_first: 9,
                at_most: 3,
            }),
        ] {
            assert!(!sound.is_corrupt(), "{sound:?}");
        }
    }
}
