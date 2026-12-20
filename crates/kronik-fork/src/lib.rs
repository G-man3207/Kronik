//! Branches, isolated and continuous replay, the diff engine with causal
//! grouping, catch-up, and rendering of behavior diffs to JSON and Markdown
//! (docs/design/m3-fork.md).

pub mod cluster;
pub mod diff;
pub mod index;
pub mod markdown;
pub mod privacy;
pub mod proposal;
pub mod replay;
pub mod sample;
pub mod simulators;
pub mod stubs;
pub mod taint;
pub mod upgrade;
pub mod watch;
pub mod window;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{CodeHash, Lsn};
use kronik_effects::Config;
use kronik_proto::Record;
use kronik_runtime::Program;
use kronik_sched::Node;

pub use diff::{CodeEntry, Diff, DiffOptions, Mode};
pub use index::{ProductionIndex, RootInput};
pub use replay::{
    Continuous, ForkKind, ForkTurn, LiveAccess, ReplayError, ReplaySetup, TreeResult,
};

/// Why [`pick_base`] has no snapshot to give.
#[derive(Debug, thiserror::Error)]
pub enum BaseError {
    /// The branch's log directory could not be listed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The branch's `state.db`, which has the erasure floor, or the chosen
    /// snapshot's could not be read.
    #[error("{0}")]
    Store(#[from] kronik_store::StoreError),
    #[error(
        "outside retention: the log starts at lsn {log_first} and no snapshot at or before lsn \
         {at_most} continues it"
    )]
    OutsideRetention { log_first: Lsn, at_most: Lsn },
}

/// Only a fork point outside retention is the request's fault: a read error
/// must not make a proposal stale.
impl From<BaseError> for ApiError {
    fn from(e: BaseError) -> ApiError {
        let code = match &e {
            BaseError::OutsideRetention { .. } => ErrorCode::BadRequest,
            BaseError::Store(kronik_store::StoreError::Corrupt(_)) => ErrorCode::StorageCorrupt,
            _ => ErrorCode::Internal,
        };
        ApiError::new(code, e.to_string())
    }
}

/// The snapshot a replay of a branch reads from (m6-storage §3): the
/// newest (or, with `oldest`, the oldest) snapshot at or below `at_most`
/// that the log continues. `None` when the log still starts at LSN 1 and
/// no snapshot qualifies, or for `oldest` whenever the log starts at LSN 1
/// (it reaches further back than any snapshot); an error when the log was
/// compacted past everything usable ("outside retention") or when the
/// branch's or the snapshot's `state.db` cannot be read. `rebase`: the
/// branch's newest StateRebase switch (its LSN, its base LSN), from the node
/// (`Node::last_rebase`) or, offline, `snapshots::last_rebase_at`.
pub fn pick_base(
    data: &std::path::Path,
    branch: &str,
    at_most: Lsn,
    oldest: bool,
    rebase: Option<(Lsn, Lsn)>,
) -> Result<Option<index::Base>, BaseError> {
    let log_dir = data.join("branches").join(branch).join("log");
    let log_first = kronik_log::segment_starts(&log_dir)?
        .first()
        .copied()
        .unwrap_or(1);
    // Snapshots older than an erasure are deleted (§6.6). A fork that the
    // log itself still holds does not need one of those snapshots, so it
    // is not outside retention. A fork the log no longer reaches must not
    // use a snapshot from before the erasure: that copy still has the
    // subject's rows.
    let floor = kronik_sched::snapshots::erasure_floor(data, branch)?;
    // A replay through a rebase switch at R rebuilds the state at its base
    // (ADR 0017): a snapshot between the base and R cannot start it
    // (review M13-2); the one at or before the base, which retention keeps
    // until a snapshot after R exists, can.
    let rebase = rebase.filter(|(r, _)| at_most >= *r);
    let snaps = kronik_sched::snapshots::list(data, branch);
    let mut usable = snaps.iter().filter(|(_, m)| {
        m.lsn <= at_most
            && m.lsn + 1 >= log_first
            && floor.is_none_or(|f| m.lsn >= f)
            && rebase.is_none_or(|(r, base)| m.lsn <= base || m.lsn >= r)
    });
    let pick = if oldest {
        // A log that still starts at LSN 1 reaches further back than any
        // snapshot, erasure or not.
        if log_first <= 1 {
            return Ok(None);
        }
        usable.next()
    } else {
        usable.next_back()
    };
    match pick {
        Some((dir, m)) => Ok(Some(index::Base::open(m.lsn, dir.clone())?)),
        None if log_first <= 1 => Ok(None),
        None => Err(BaseError::OutsideRetention { log_first, at_most }),
    }
}

const RETENTION_HINT: &str =
    "Pick a later fork point, or lengthen [retention] history, then run: kronik integrity";

pub(crate) fn history_text(history: Duration) -> String {
    let ms = history.as_millis();
    for (unit, factor) in [
        ("d", 86_400_000),
        ("h", 3_600_000),
        ("m", 60_000),
        ("s", 1_000),
    ] {
        if ms >= factor && ms.is_multiple_of(factor) {
            return format!("{}{unit}", ms / factor);
        }
    }
    format!("{ms}ms")
}

fn outside(message: String) -> ApiError {
    ApiError::new(ErrorCode::BadRequest, message).with_hint(RETENTION_HINT)
}

/// Refuses a fork point outside `retention.history`, or past what the log
/// and snapshots still hold. No-op when the node has no storage config
/// (DST, and `Node::start` with `storage: None`): neither the time window
/// nor `pick_base` is required then.
pub async fn ensure_fork_retained(node: &Node, data: &Path, fork_lsn: Lsn) -> Result<(), ApiError> {
    let Some(storage) = node.storage_config() else {
        return Ok(());
    };
    let hwm = node
        .store()
        .db()
        .time_hwm()
        .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    let cutoff = kronik_sched::snapshots::history_cutoff(hwm, storage.history);
    let history = history_text(storage.history);
    // A point with no turn at or before it is the usual fork point (the
    // LSN before the first input). Do not treat that missing time as 0:
    // logical time is unix milliseconds, and `0 < cutoff` would refuse a
    // young propose. Use the earliest later turn instead. No later turn,
    // or a later turn still inside the window, is allowed.
    let at = match node.logical_time_at(fork_lsn).await? {
        Some(t) => Some(t),
        None => node.logical_time_after(fork_lsn).await?,
    };
    if let Some(at) = at
        && at < cutoff
    {
        return Err(outside(format!(
            "fork point {fork_lsn} is outside retention: logical time {at} is before \
             cutoff {cutoff} (history {history})"
        )));
    }
    let rebase = node.last_rebase()?;
    match pick_base(data, node.branch(), fork_lsn, false, rebase) {
        Err(m @ BaseError::OutsideRetention { .. }) => Err(outside(format!(
            "{m} (fork point {fork_lsn}, cutoff logical time {cutoff}, history {history})"
        ))),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(()),
    }
}

/// Writes `bytes` to `path` through a synced temporary file and a rename,
/// then syncs the directory so the rename survives a crash.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    write_atomic_with(path, |file| file.write_all(bytes))
}

/// Streams a container through the same durable replacement protocol.
/// A failed producer never replaces the existing file.
pub(crate) fn write_atomic_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&tmp)?;
    write(&mut file)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The configuration (grants, limits) after main's records up to `lsn`.
/// Kinds with no `sql_bytes_per_actor` in a `Limits` record use 1 GiB.
pub fn config_at(index: &ProductionIndex, lsn: Lsn) -> Config {
    config_at_with(index, lsn, 0)
}

/// Like [`config_at`], with `sql_default` as the installation SQL cap.
/// `0` keeps [`kronik_effects::KindLimits::default`] (1 GiB).
pub fn config_at_with(index: &ProductionIndex, lsn: Lsn, sql_default: u64) -> Config {
    let mut c = if sql_default == 0 {
        Config::default()
    } else {
        Config::default().with_sql_default(sql_default)
    };
    for (_, r) in index.config_records(lsn) {
        c.apply(&r);
    }
    c
}

/// A fork's code: its kinds and the diff's `code.before` / `code.after`.
pub struct ForkCode {
    pub kinds: BTreeMap<String, ForkKind>,
    pub before: Vec<CodeEntry>,
    pub after: Vec<CodeEntry>,
}

/// Each kind's code at `lsn`, loaded with `load`, then replaced or extended
/// by `new`.
pub fn fork_kinds(
    index: &ProductionIndex,
    lsn: Lsn,
    load: impl Fn(&CodeHash) -> Result<Arc<Program>, String>,
    new: &[(String, ForkKind)],
) -> Result<ForkCode, ReplayError> {
    let mut kinds = BTreeMap::new();
    let mut before = Vec::new();
    for (name, v) in index.kinds_at(lsn) {
        let hash = CodeHash::from_slice(&v.code_hash)
            .ok_or_else(|| ReplayError::Host(format!("kind {name:?} has a malformed code hash")))?;
        let program = load(&hash).map_err(ReplayError::Host)?;
        before.push(CodeEntry::new(&name, &hash, v.schema_version));
        kinds.insert(
            name,
            ForkKind {
                hash,
                program,
                schema_version: v.schema_version,
            },
        );
    }
    for (name, k) in new {
        kinds.insert(name.clone(), k.clone());
    }
    let after = kinds
        .iter()
        .map(|(n, k)| CodeEntry::new(n, &k.hash, k.schema_version))
        .collect();
    Ok(ForkCode {
        kinds,
        before,
        after,
    })
}

/// A finished replay.
pub struct ReplayOutput {
    pub diff: Diff,
    /// The canonical diff bytes and their hash.
    pub bytes: Vec<u8>,
    pub hash: String,
    /// The continuous fork (catch-up continues it), when it ran.
    pub continuous: Option<Continuous>,
}

/// Runs isolated replay (sampled, on `workers` workers) and/or continuous
/// replay as `options.mode` says, and builds the diff. `head` are the fork's
/// own leading records for continuous replay.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    env: &Env,
    setup: Arc<ReplaySetup>,
    options: &DiffOptions,
    workers: usize,
    proposal_id: Option<&str>,
    before: Vec<CodeEntry>,
    after: Vec<CodeEntry>,
    head: &[Record],
) -> Result<ReplayOutput, ReplayError> {
    diff::check_options(options).map_err(ReplayError::Host)?;
    let index = setup.index.clone();
    let rebuild = replay::production_store_meanwhile(env, &index, options.mode);
    let (trees, continuous) =
        replay::both(env, setup.clone(), options, workers, proposal_id, head).await?;
    let production = match rebuild {
        Some(r) => Some(r.await.ok_or_else(|| {
            ReplayError::Host("the rebuild of production's store was dropped".into())
        })??),
        None => continuous
            .as_ref()
            .map(|_| replay::production_store(&index))
            .transpose()?,
    };
    let turns = continuous
        .as_ref()
        .map(Continuous::turns)
        .unwrap_or_default();
    let skipped = continuous
        .as_ref()
        .map(Continuous::skipped)
        .unwrap_or_default();
    let view = match (&continuous, &production) {
        (Some(c), Some(p)) => Some(diff::ContinuousView {
            turns: &turns,
            fork: &c.store,
            prod: p,
            skipped: &skipped,
        }),
        _ => None,
    };
    let d = diff::build(diff::DiffInput {
        fork: &setup.fork,
        proposal_id,
        index: &index,
        before,
        after,
        options,
        isolated: trees.as_deref(),
        continuous: view,
        rebase: false,
    })?;
    let bytes = d.to_bytes();
    let hash = diff::diff_hash(&bytes);
    Ok(ReplayOutput {
        diff: d,
        bytes,
        hash,
        continuous,
    })
}

#[cfg(test)]
mod atomic_write_tests {
    use super::{write_atomic, write_atomic_with};
    use std::io::{Error, ErrorKind, Write as _};

    #[test]
    fn streamed_replacement_preserves_previous_file_on_producer_failure() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("answers.json");
        write_atomic(&path, b"previous answers").unwrap();

        let error = write_atomic_with(&path, |file| {
            file.write_all(b"incomplete replacement")?;
            Err(Error::new(
                ErrorKind::InvalidData,
                "producer rejected the container",
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).unwrap(), b"previous answers");

        write_atomic_with(&path, |file| {
            file.write_all(b"new ")?;
            file.write_all(b"answers")
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new answers");
    }
}

#[cfg(test)]
mod history_text_tests {
    use super::history_text;
    use std::time::Duration;

    #[test]
    fn picks_the_largest_unit_that_divides_the_history() {
        for (ms, text) in [
            (0, "0ms"),
            (1_500, "1500ms"),
            (90_000, "90s"),
            (120_000, "2m"),
            (10_800_000, "3h"),
            (604_800_000, "7d"),
        ] {
            assert_eq!(history_text(Duration::from_millis(ms)), text, "{ms}ms");
        }
    }
}
