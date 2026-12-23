//! Snapshots of a node's state (docs/design/m6-storage.md §2-§3): taking
//! them (on a schedule, at shutdown, on demand), listing and pruning them,
//! and choosing state at startup when `state.db` is missing or behind the
//! log.

use kronik_core::authority::AuthLease;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::Lsn;
use kronik_core::sync::lock;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use crate::node::Node;

/// Where and how often a node keeps snapshots (`[retention]`).
#[derive(Debug, Clone)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    /// `retention.snapshot_interval` (default 60 min).
    pub snapshot_interval: Duration,
    /// `retention.snapshots_kept` (default 48).
    pub snapshots_kept: usize,
    /// `retention.history` (default 7 d).
    pub history: Duration,
    /// A snapshot after each `kronik secret set`: on when the node ships
    /// (`[ship] enabled`), because a built-in secret's value reaches the
    /// bucket only inside a snapshot (#979).
    pub snapshot_secret_changes: bool,
}

impl StorageConfig {
    pub fn new(data_dir: PathBuf) -> StorageConfig {
        StorageConfig {
            data_dir,
            snapshot_interval: Duration::from_secs(3600),
            snapshots_kept: 48,
            history: Duration::from_secs(7 * 86_400),
            snapshot_secret_changes: false,
        }
    }
}

/// A floor under retention: the audit export's (ADR 0084, review H2) or the
/// shipper's (#1118). While set, [`Node::compact`] keeps every segment that
/// holds a record past the floor, unless free disk is below `release_below`
/// (before the disk reserve refuses work: the node never waits on a sink or
/// a bucket) or the floor has not been refreshed for `max_hold`. Then
/// retention deletes as before, and the exporter records the gap.
#[derive(Debug)]
pub struct RetentionHold {
    /// Records after this LSN are held; `u64::MAX`: no hold.
    floor: AtomicU64,
    /// Wall time of the last [`RetentionHold::set`].
    set_ms: AtomicU64,
    /// The latest pending generation and earliest requested cut. The lock
    /// orders rewind requests against durable completion and floor updates.
    rewind: std::sync::Mutex<Option<([u8; 16], Lsn)>>,
    release_below: AtomicU64,
    /// 0: no time cap.
    max_hold_ms: AtomicU64,
}

impl Default for RetentionHold {
    fn default() -> Self {
        RetentionHold {
            floor: AtomicU64::new(u64::MAX),
            set_ms: AtomicU64::new(0),
            rewind: std::sync::Mutex::new(None),
            release_below: AtomicU64::new(0),
            max_hold_ms: AtomicU64::new(0),
        }
    }
}

impl RetentionHold {
    /// `hold_release` (free bytes) of `[audit]` or `[ship]`, and `[audit]
    /// max_hold` (zero: none).
    pub fn configure(&self, release_below: u64, max_hold: Duration) {
        self.release_below.store(release_below, Ordering::Relaxed);
        self.max_hold_ms
            .store(max_hold.as_millis() as u64, Ordering::Relaxed);
    }

    /// Refreshes the durable floor without completing any pending rewind.
    pub fn set(&self, floor: Lsn, now_ms: u64) {
        let rewind = lock(&self.rewind);
        let floor = rewind.map_or(floor, |(_, to)| floor.min(to));
        self.floor.store(floor, Ordering::Relaxed);
        self.set_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Holds the earliest cut until the latest generation durably completes.
    pub fn rewind(&self, generation: [u8; 16], to: Lsn, now_ms: u64) {
        let mut rewind = lock(&self.rewind);
        let to = rewind.map_or(to, |(_, cut)| cut.min(to));
        *rewind = Some((generation, to));
        self.floor.fetch_min(to, Ordering::Relaxed);
        self.set_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Only a durable completion of the current generation releases its cut.
    pub fn complete_rewind(&self, generation: [u8; 16], floor: Lsn, now_ms: u64) {
        let mut rewind = lock(&self.rewind);
        if rewind.is_some_and(|(pending, _)| pending == generation) {
            *rewind = None;
        }
        let floor = rewind.map_or(floor, |(_, to)| floor.min(to));
        self.floor.store(floor, Ordering::Relaxed);
        self.set_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Rolls back only the failed request, using the current durable control.
    pub fn restore_control(
        &self,
        failed_generation: [u8; 16],
        pending: Option<([u8; 16], Lsn)>,
        durable_floor: Lsn,
        now_ms: u64,
    ) {
        let mut rewind = lock(&self.rewind);
        if !rewind.is_some_and(|(generation, _)| generation == failed_generation) {
            return;
        }
        *rewind = pending;
        self.floor.store(
            pending.map_or(durable_floor, |(_, to)| durable_floor.min(to)),
            Ordering::Relaxed,
        );
        self.set_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Moves the floor and leaves the hold's age: some of what is held is
    /// safe now, its holder has not caught up.
    pub fn advance(&self, floor: Lsn) {
        let rewind = lock(&self.rewind);
        let floor = rewind.map_or(floor, |(_, to)| floor.min(to));
        self.floor.store(floor, Ordering::Relaxed);
    }

    /// The floor, when held.
    pub fn floor(&self) -> Option<Lsn> {
        let f = self.floor.load(Ordering::Relaxed);
        (f != u64::MAX).then_some(f)
    }

    /// How long the floor has not been refreshed, when held.
    pub fn age_ms(&self, now_ms: u64) -> Option<u64> {
        self.floor()
            .map(|_| now_ms.saturating_sub(self.set_ms.load(Ordering::Relaxed)))
    }

    /// Whether retention ignores the hold: free disk (when measured) is
    /// below `release_below`, or the hold is older than `max_hold`.
    fn released(&self, disk_free: Option<u64>, now_ms: u64) -> bool {
        let max = self.max_hold_ms.load(Ordering::Relaxed);
        disk_free.is_some_and(|free| free < self.release_below.load(Ordering::Relaxed))
            || (max > 0 && self.age_ms(now_ms).is_some_and(|age| age > max))
    }
}

/// Logical-time cutoff: `history` back from the newest record's logical time
/// (m6-storage §5). A fork point is outside the window when its turn's
/// logical time is strictly less than this.
pub fn history_cutoff(time_hwm: u64, history: Duration) -> u64 {
    time_hwm.saturating_sub(history.as_millis() as u64)
}

/// One snapshot as retention sees it: its LSN and the logical-time
/// high-water mark of the state it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotPoint {
    pub lsn: Lsn,
    pub logical_time_ms: u64,
}

/// Which snapshots retention keeps, and the one the history window starts
/// from (docs/design/m6-storage.md §2, §5).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RetentionPlan {
    /// The window's base: the newest snapshot whose state is older than the
    /// window's start, so every fork point in the window can start from it.
    /// A fork point is outside the window only when its logical time is
    /// strictly before the cutoff ([`history_cutoff`]), so a snapshot whose
    /// newest turn has the cutoff's own time may already hold an in-window
    /// fork point (turns may share a millisecond) and is not the base. Compaction deletes only segments it covers. `None` while no
    /// snapshot is that old (a young node, or the first days after an
    /// upgrade): then nothing is deleted.
    pub base: Option<Lsn>,
    /// The LSNs of the snapshots to keep.
    pub keep: std::collections::BTreeSet<Lsn>,
}

/// A turn that keeps log segments from retention (#35): a start runs it
/// again from its `TurnBegin`, which the first of them holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenTurnPin {
    /// The first LSN of the segment that holds the `TurnBegin`: retention
    /// keeps it and every later segment.
    pub segment: Lsn,
    /// The turn's execution id.
    pub execution_id: String,
    /// For a turn open in the running state: its actor and the LSN of its
    /// `TurnBegin`.
    pub actor: Option<String>,
    pub lsn: Option<Lsn>,
    /// For a turn that a kept snapshot holds open (it may have ended since):
    /// that snapshot's id. Retention keeps the segments until it is deleted.
    pub snapshot: Option<String>,
}

/// What the last retention pass kept for an open turn: the closed segments
/// that it would have deleted otherwise (older than the history window,
/// covered by the window's base, no other hold).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPin {
    pub pin: OpenTurnPin,
    pub held_segments: u64,
    pub held_bytes: u64,
    /// Wall time (ms) of the first pass that kept segments for this turn.
    pub since_ms: u64,
}

/// [`Node::retention_pin`], and when it was last logged.
#[derive(Debug, Default)]
pub(crate) struct PinState {
    current: Option<RetentionPin>,
    logged_ms: u64,
}

/// A pin that keeps holding is logged again after this long.
const PIN_LOG_EVERY_MS: u64 = 3_600_000;

/// How far apart the snapshots between the base and the newest
/// `snapshots_kept` are kept: a seventh of `history` (a day with the default
/// 7 days), and at least `snapshot_interval`. The base moves in steps of at
/// most this much, so the log reaches back at most this much (and an
/// interval) further than `history`.
pub fn thinning_step(storage: &StorageConfig) -> u64 {
    let step = storage.history.as_millis() as u64 / 7;
    step.max(storage.snapshot_interval.as_millis() as u64)
}

/// The retention plan for `snapshots` (oldest first) of a log that starts
/// at `log_first`, a window that starts at logical time `cutoff`, keeping
/// the newest `kept` usable snapshots and one per `step_ms` between them
/// and the base. A usable snapshot is one the log continues and not one
/// from before an erasure (#1941): a snapshot the log no longer continues
/// is never kept.
///
/// After an erasure the snapshots before it are deleted (m8-privacy §6.6)
/// once one after it exists. Until then the newest `kept` that the log
/// continues stay, as the erasure's own job keeps them: a start can still
/// install one and replay the erasure. A fork point before the erasure
/// that the log alone cannot reach is outside retention anyway. When that
/// left no snapshot older than the window, the oldest snapshot after the
/// erasure is the base, so retention does not stop for as long as erasures
/// keep coming.
pub fn retention_plan(
    snapshots: &[SnapshotPoint],
    log_first: Lsn,
    cutoff: u64,
    kept: usize,
    step_ms: u64,
    erasure_floor: Option<Lsn>,
) -> RetentionPlan {
    let continued: Vec<SnapshotPoint> = snapshots
        .iter()
        .copied()
        .filter(|s| log_first <= 1 || s.lsn + 1 >= log_first)
        .collect();
    let usable: Vec<SnapshotPoint> = continued
        .iter()
        .copied()
        .filter(|s| erasure_floor.is_none_or(|f| s.lsn >= f))
        .collect();
    let mut base = usable
        .iter()
        .rev()
        .find(|s| s.logical_time_ms < cutoff)
        .map(|s| s.lsn);
    if base.is_none() && erasure_floor.is_some() {
        base = usable.first().map(|s| s.lsn);
    }
    let newest = if usable.is_empty() {
        &continued
    } else {
        &usable
    };
    let newest_from = newest.len().saturating_sub(kept.max(1));
    let mut keep: std::collections::BTreeSet<Lsn> =
        newest[newest_from..].iter().map(|s| s.lsn).collect();
    // The chain from the base (or, before there is one, from the oldest
    // usable snapshot, the base to be) to the newest kept: one per step.
    let anchor = base.or_else(|| usable.first().map(|s| s.lsn));
    if let Some(anchor) = anchor {
        keep.insert(anchor);
        let newest_kept = newest.get(newest_from).map(|s| s.lsn);
        let mut last = usable
            .iter()
            .find(|s| s.lsn == anchor)
            .map_or(0, |s| s.logical_time_ms);
        for s in usable
            .iter()
            .filter(|s| s.lsn > anchor && newest_kept.is_none_or(|n| s.lsn < n))
        {
            if s.logical_time_ms.saturating_sub(last) >= step_ms {
                keep.insert(s.lsn);
                last = s.logical_time_ms;
            }
        }
    }
    RetentionPlan { base, keep }
}

/// The snapshots that a shard's leader keeps ([`retention_plan`]) for a
/// start in its window: the base, or the base to be, and those after it.
fn window_snapshots(
    snapshots: &[SnapshotPoint],
    plan: &RetentionPlan,
    log_first: Lsn,
    erasure_floor: Option<Lsn>,
) -> Vec<SnapshotPoint> {
    let from = plan.base.max(erasure_floor).unwrap_or(0);
    snapshots
        .iter()
        .copied()
        .filter(|s| plan.keep.contains(&s.lsn) && s.lsn >= from)
        .filter(|s| log_first <= 1 || s.lsn + 1 >= log_first)
        .collect()
}

/// Which of the snapshots `kept` in its leader's window a cluster's follower
/// that holds `held` keeps copies of (M16): the first, the base, and one per
/// step after it. Those it holds stay as long as they serve, so a base that
/// moves costs one copy.
pub fn copied_snapshots(
    kept: &[SnapshotPoint],
    held: &std::collections::BTreeSet<Lsn>,
    step_ms: u64,
) -> std::collections::BTreeSet<Lsn> {
    let mut out = std::collections::BTreeSet::new();
    let mut next = kept.first();
    while let Some(at) = next {
        out.insert(at.lsn);
        let after = |s: &&SnapshotPoint| s.lsn > at.lsn;
        let since = |s: &SnapshotPoint| s.logical_time_ms.saturating_sub(at.logical_time_ms);
        next = kept
            .iter()
            .filter(after)
            .rfind(|s| since(s) <= step_ms && held.contains(&s.lsn))
            .or_else(|| kept.iter().filter(after).find(|s| since(s) >= step_ms));
    }
    out
}

/// One file of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFile {
    pub path: String,
    pub size: u64,
    pub blake3: String,
}

impl SnapshotFile {
    pub fn matches(&self, hash: &blake3::Hasher) -> bool {
        hash.count() == self.size && hash.finalize().to_hex().as_str() == self.blake3
    }
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub id: String,
    pub branch: String,
    pub lsn: Lsn,
    pub engine_version: String,
    pub created_wall_ms: u64,
    pub logical_time_ms: u64,
    /// The segments a start from this snapshot reads, when it was taken:
    /// those holding LSNs after `lsn`, and from the one holding the
    /// `TurnBegin` of a turn open at `lsn` on.
    pub segments: Vec<String>,
    pub files: Vec<SnapshotFile>,
    pub state_hash: String,
    /// Why it was taken: `interval`, `shutdown`, `manual`.
    pub reason: String,
    /// The blobs its state roots (`blobs.idx`, M26 §7); none in a manifest
    /// from before blobs.
    #[serde(default)]
    pub blobs: BlobTotals,
}

/// How many blobs a snapshot's `blobs.idx` lists, and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobTotals {
    pub count: u64,
    pub bytes: u64,
}

impl Manifest {
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// Actor databases raised under one hold of the apply lock by
/// [`Node::compact`]: turns wait for a batch, never for a whole pass.
const IDLE_RAISE_BATCH: usize = 64;

/// Actor databases that one blocking task of [`Node::checkpoint_idle_sql`]
/// opens and syncs.
const IDLE_CHECKPOINT_BATCH: usize = 64;

// Test hooks for the order of a compaction pass: the pass ends with an error
// as a crash would, after the raise before any delete, or after a delete.
#[cfg(test)]
thread_local! {
    static CRASH_AFTER_RAISE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CRASH_AFTER_DELETE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn snapshots_dir(data: &Path, branch: &str) -> PathBuf {
    data.join("snapshots").join(branch)
}

fn dir_name(lsn: Lsn) -> String {
    format!("{lsn:020}")
}

/// The name prefix of a snapshot that a replacement at its LSN moved out of
/// the snapshot names until the new one is published (#1663).
const REPLACED: &str = ".old-";

fn read_manifest(dir: &Path) -> io::Result<Manifest> {
    let path = dir.join("manifest.json");
    let bytes = std::fs::read(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    serde_json::from_slice(&bytes).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {e}", path.display()),
        )
    })
}

/// The branch's readable snapshots, oldest first. An absent entry here is
/// not evidence that retention removed it. Use [`try_list`] before pruning
/// a backup or collecting the blobs snapshots keep.
pub fn list(data: &Path, branch: &str) -> Vec<(PathBuf, Manifest)> {
    let root = snapshots_dir(data, branch);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out: Vec<_> = entries
        .flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| {
            let dir = e.path();
            let manifest = read_manifest(&dir).ok()?;
            Some((dir, manifest))
        })
        .collect();
    out.sort_by_key(|(_, m)| m.lsn);
    out
}

fn lsn_name(name: &str) -> bool {
    name.len() == 20 && name.bytes().all(|b| b.is_ascii_digit())
}

/// All the branch's snapshots, oldest first, or an error if the listing is
/// incomplete (#1870). Before the first snapshot the branch directory may
/// not exist (`allow_missing`). A missing manifest under an LSN, even during
/// publication, always stops the pass: the next one can try again.
pub fn try_list(
    data: &Path,
    branch: &str,
    allow_missing: bool,
) -> io::Result<Vec<(PathBuf, Manifest)>> {
    let root = snapshots_dir(data, branch);
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", root.display()))),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|n| lsn_name(n)) else {
            continue;
        };
        let dir = entry.path();
        let manifest = read_manifest(&dir)?;
        if name != dir_name(manifest.lsn) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}/manifest.json declares lsn {}",
                    dir.display(),
                    manifest.lsn
                ),
            ));
        }
        out.push((dir, manifest));
    }
    out.sort_by_key(|(_, m)| m.lsn);
    Ok(out)
}

/// Deletes what an interrupted or failed snapshot left in `root`: `.tmp-*`
/// copies, and snapshot directories (`<lsn>`, 20 digits) without their
/// manifest, which `list` never sees. A snapshot that a replacement moved
/// aside ([`REPLACED`]) is deleted once the replacement has its manifest,
/// and takes its name back otherwise (#1663). Called with the snapshot lock
/// held, or before the node runs.
pub fn sweep_partial(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(lsn) = name.strip_prefix(REPLACED).filter(|n| lsn_name(n)) {
            settle_replaced(root, &e.path(), &root.join(lsn));
            continue;
        }
        let partial = name.starts_with(".tmp-")
            || (lsn_name(&name) && !e.path().join("manifest.json").exists());
        if !partial {
            continue;
        }
        let path = e.path();
        let removed = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match removed {
            Ok(()) => tracing::info!(path = %path.display(), "deleted a partial snapshot"),
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "could not delete a partial snapshot")
            }
        }
    }
}

/// The snapshot a replacement moved to `aside`: deleted when the
/// replacement at `dest` has its manifest, and otherwise put back at
/// `dest`, in place of what the replacement left there.
fn settle_replaced(root: &Path, aside: &Path, dest: &Path) {
    if dest.join("manifest.json").exists() {
        match std::fs::remove_dir_all(aside) {
            Ok(()) => tracing::info!(path = %aside.display(), "deleted a replaced snapshot"),
            Err(err) => {
                tracing::warn!(path = %aside.display(), error = %err, "could not delete a replaced snapshot")
            }
        }
        return;
    }
    let restored = (|| {
        if dest.exists() {
            std::fs::remove_dir_all(dest)?;
        }
        crate::durable::rename(aside, dest)?;
        crate::durable::sync(root)
    })();
    match restored {
        Ok(()) => tracing::warn!(
            path = %dest.display(),
            "put back a snapshot whose replacement did not finish"
        ),
        Err(err) => tracing::warn!(
            path = %aside.display(),
            error = %err,
            "could not put back a snapshot whose replacement did not finish"
        ),
    }
}

/// The first LSN `branch`'s log in `data` holds (the first retained record).
pub fn log_first_in(data: &Path, branch: &str) -> Result<Lsn, ApiError> {
    let dir = data.join("branches").join(branch).join("log");
    Ok(kronik_log::segment_starts(&dir)
        .map_err(|e| io_err("log", e))?
        .first()
        .copied()
        .unwrap_or(1))
}

fn io_err(what: &str, e: std::io::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, format!("{what}: {e}"))
}

fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(std::fs::File::open(path)?)?;
    Ok((hasher.count(), hasher.finalize().to_string()))
}

pub use crate::durable::write_synced;

/// fsyncs the files `rel` of the snapshot directory `dir`, and every
/// directory of it that holds one.
fn sync_files<'a>(dir: &Path, rel: impl Iterator<Item = &'a Path>) -> std::io::Result<()> {
    let mut dirs = std::collections::BTreeSet::new();
    for r in rel {
        let path = dir.join(r);
        crate::durable::sync(&path)?;
        let mut above = path.parent();
        while let Some(d) = above.filter(|d| d.starts_with(dir)) {
            dirs.insert(d.to_path_buf());
            above = d.parent();
        }
    }
    dirs.iter().rev().try_for_each(|d| crate::durable::sync(d))
}

/// The segments of a log, whose segments start at `starts`, that a start from
/// `snapshot` at `lsn` reads: the records after it, and the `TurnBegin` of a
/// turn open in it (#35).
fn start_segments(
    snapshot: &Path,
    lsn: Lsn,
    starts: &[Lsn],
) -> Result<Vec<String>, kronik_store::StoreError> {
    let open = kronik_store::snapshot::open_turn_segment(snapshot)?;
    let needed = open.map_or(lsn + 1, |segment| segment.min(lsn + 1));
    let from = starts.iter().rposition(|s| *s <= needed).unwrap_or(0);
    let names = starts.iter().skip(from);
    Ok(names.map(|s| kronik_log::segment_name(*s)).collect())
}

/// What [`prepare_state`] decides, without doing it.
#[derive(Debug)]
pub struct StatePlan {
    /// The snapshot to install, when the branch's databases are behind the
    /// first LSN the log still holds (or there is no `state.db`).
    pub install: Option<(PathBuf, Manifest)>,
    /// `state.db`'s applied LSN and the lowest applied LSN of it and the
    /// actor databases, when there is a `state.db`. The start refuses to
    /// replay from the lowest one when the log no longer reaches it.
    pub state: Option<(Lsn, Lsn)>,
    /// Actor databases a read-only plan could not read. Always 0 on a plan
    /// that is returned: a non-zero count is an error, so the check does not
    /// pass while the start's question is unanswered. Always 0 for the plan
    /// the start makes.
    pub unread: usize,
}

/// Whether the databases of `branch` are behind the log, and the snapshot
/// that repairs it. The start refuses to replay from a point the log no
/// longer holds (`Node::start`, from [`kronik_store::Store::replay_from`]:
/// the lowest applied LSN of `state.db` and of every actor database), so
/// this asks the same question before the store opens. `read_only` is for
/// `kronik upgrade check`, which may run beside a daemon and so must neither
/// wait for the databases it holds nor write them. A held database's applied
/// LSN is read from a private copy. One that still cannot be read makes the
/// question unanswerable: this returns an error rather than a pass.
///
/// An error is a start that cannot succeed, or a check that cannot tell:
/// the log starts after what the databases hold and no snapshot reaches it,
/// or `state.db`'s applied LSN, the active segment or an actor database the
/// check needed could not be read.
pub fn plan_state(data: &Path, branch: &str, read_only: bool) -> Result<StatePlan, String> {
    let branch_dir = data.join("branches").join(branch);
    let mut log = kronik_log::LogConfig::new(branch_dir.join("log"), branch);
    let starts = kronik_log::segment_starts(&log.dir).map_err(|e| e.to_string())?;
    let log_first = starts.first().copied();
    let markers = kronik_store::snapshot::read_markers(&branch_dir, read_only, log_first)
        .map_err(|e| e.to_string())?;
    let behind = match markers {
        Some(m) => log_first.is_some_and(|f| m.lowest + 1 < f),
        // A fresh node (no log either) needs nothing.
        None => log_first.is_some_and(|f| f > 1) || !list(data, branch).is_empty(),
    };
    let state = markers.map(|m| (m.state, m.lowest));
    let unread = markers.map_or(0, |m| m.unread);
    // An unread database is left out of `lowest`. Passing would tell the
    // operator the start can proceed when that database may be the one the
    // start refuses. The same rule applies when a snapshot would repair a
    // gap the check has not actually seen.
    if read_only && unread > 0 {
        return Err(unread_actor_databases(unread));
    }
    if !behind {
        return Ok(StatePlan {
            install: None,
            state,
            unread,
        });
    }
    // Within the log: one past its last record is not this log's history
    // (a later snapshot a forced restore once left beside an older log,
    // #1630), and the start would refuse the state it installs.
    // Measure the end before replacing any database. A failed scan cannot
    // establish that the log reaches even the oldest snapshot (#1760).
    log.acknowledged_through = markers.map_or(0, |m| m.state);
    let next = kronik_log::recovery_next_lsn(&log, &starts)
        .map_err(|e| crate::node::log_err(e).message)?;
    let first = log_first.unwrap_or(log.first_lsn);
    let usable = list(data, branch).into_iter().rev().find(|(_, m)| {
        let past = m.lsn >= next;
        if past {
            tracing::warn!(
                snapshot = m.lsn,
                log_last = next.saturating_sub(1),
                "not installing a snapshot past the log's last record"
            );
        }
        !past && m.lsn + 1 >= first
    });
    let Some(found) = usable else {
        return Err(match state {
            Some((_, lowest)) => format!(
                "state is at lsn {lowest}, but the log starts at {first} (compacted) and no \
                 snapshot reaches it; restore one (kronik restore --from ...)"
            ),
            None => format!(
                "the log starts at LSN {first} and no snapshot reaches it; restore one \
                 (kronik restore --from ...)"
            ),
        });
    };
    Ok(StatePlan {
        install: Some(found),
        state,
        unread,
    })
}

/// Why a read-only plan cannot answer the start's question.
fn unread_actor_databases(unread: usize) -> String {
    let (subject, reaches) = if unread == 1 {
        ("1 actor database".to_owned(), "it")
    } else {
        (format!("{unread} actor databases"), "them")
    };
    format!(
        "{subject} could not be read, so the check cannot tell whether the log reaches {reaches}. \
         If a daemon is running, stop it and run the check again"
    )
}

/// Before the store opens: when `state.db` is missing, or the databases are
/// behind the first LSN the log still holds, install the newest snapshot the
/// log continues (m6-storage §3). "The databases" are `state.db` and every
/// actor database: an actor that has not changed for longer than `history`
/// would otherwise keep the start from the log that retention deleted (the
/// compaction raises their applied LSN before it deletes, but a directory an
/// older binary compacted has them behind). A `state.db` an interrupted bulk
/// replay left counts as missing. Returns the installed snapshot's LSN.
pub fn prepare_state(data: &Path, branch: &str) -> Result<Option<Lsn>, String> {
    prepare_member_state(data, branch, false)
}

/// [`prepare_state`] of a cluster's node (`member`): a state that it builds
/// anew is marked until the log is replayed ([`settle_mark`]).
pub(crate) fn prepare_member_state(
    data: &Path,
    branch: &str,
    member: bool,
) -> Result<Option<Lsn>, String> {
    let branch_dir = data.join("branches").join(branch);
    // Copies a crash left mid-snapshot, and a snapshot whose replacement it
    // interrupted (#1663): before anything reads the list.
    sweep_partial(&snapshots_dir(data, branch));
    if kronik_store::snapshot::discard_interrupted_bulk_replay(&branch_dir)
        .map_err(|e| e.to_string())?
    {
        tracing::warn!(
            "a bulk replay was interrupted; rebuilding state.db from the snapshot and the log"
        );
    }
    // An install that died between renaming `sql/` aside and replacing it
    // is put back first, and a stage a crash left is removed: it holds
    // actor rows, and this start may not install.
    kronik_store::snapshot::recover_interrupted_install(&branch_dir).map_err(|e| e.to_string())?;
    // Copies an interrupted integrity hash left (they hold actors' rows).
    let swept = kronik_store::snapshot::sweep_hash_copies(&branch_dir.join("sql"))
        .map_err(|e| e.to_string())?;
    if swept > 0 {
        tracing::info!(swept, "deleted copies an interrupted state hash left");
    }
    let plan = plan_state(data, branch, false)?;
    if member && (plan.install.is_some() || plan.state.is_none()) {
        kronik_store::snapshot::mark_state(&branch_dir).map_err(|e| e.to_string())?;
    }
    let Some((dir, m)) = plan.install else {
        return Ok(None);
    };
    if let Some((state, lowest)) = plan.state
        && lowest < state
    {
        tracing::warn!(
            state,
            lowest,
            "an actor database is older than the log retention kept: installing the newest \
             snapshot, whose cut is complete for every database"
        );
    }
    // Secrets before the state replace: a failed fsync leaves no
    // `secrets.db`, and the previous state, so the next start retries both.
    install_snapshot_secrets(&dir, data)?;
    kronik_store::snapshot::install(&dir, &branch_dir).map_err(|e| e.to_string())?;
    tracing::warn!(lsn = m.lsn, snapshot = %m.id, "installed a snapshot as the branch's state");
    Ok(Some(m.lsn))
}

/// A shard's replica opens before its node, including on an in-place restart.
/// Protect the local applied prefix without opening any actor databases.
pub fn replica_log(data: &Path) -> kronik_log::LogConfig {
    let mut log = kronik_log::LogConfig::new(data.join("branches/main/log"), "main");
    log.read_applied = Some(|dir| {
        let branch = dir.parent().ok_or("missing branch directory")?;
        let markers =
            kronik_store::snapshot::read_markers(branch, true, None).map_err(|e| e.to_string())?;
        Ok(markers.map_or(0, |m| m.state))
    });
    log
}

/// Deletes the state a node left: the next one starts as for a missing
/// `state.db` ([`prepare_state`]).
pub fn discard_state(data: &Path, branch: &str) -> Result<(), String> {
    kronik_store::snapshot::discard_state(&data.join("branches").join(branch))
        .map_err(|e| e.to_string())
}

/// A follower may have stopped between persisting an erasure and
/// discarding the state its last leadership left. A state already applied
/// through the erasure need not be rebuilt on every restart.
pub fn discard_before_erasure(data: &Path, branch: &str, lsn: Lsn) -> Result<(), String> {
    let markers =
        kronik_store::snapshot::read_markers(&data.join("branches").join(branch), true, None);
    if !matches!(markers, Ok(Some(m)) if m.state >= lsn) {
        discard_state(data, branch)?;
    }
    Ok(())
}

/// [`discard_state`], if the state is marked ([`settle_mark`]): the node may
/// have stopped before it had deleted everything, and as a follower this
/// member writes no erasure that its log has.
pub fn discard_marked_state(data: &Path, branch: &str) -> Result<bool, String> {
    kronik_store::snapshot::discard_marked_state(&data.join("branches").join(branch))
        .map_err(|e| e.to_string())
}

/// Marks the state of a cluster's node, or not: whether it may hold what an
/// erasure in its log deletes, should the node stop now or lose power.
pub(crate) fn settle_mark(
    cfg: &crate::NodeConfig,
    marked: bool,
) -> Result<(), kronik_store::StoreError> {
    let (Some(_), Some(storage)) = (&cfg.cluster, &cfg.storage) else {
        return Ok(());
    };
    let branch_dir = storage.data_dir.join("branches").join(&cfg.branch);
    match marked {
        true => kronik_store::snapshot::mark_state(&branch_dir),
        false => kronik_store::snapshot::unmark_state(&branch_dir),
    }
}

/// The name prefix of a snapshot that a follower fetched from its shard's
/// leader and whose positions are still those of the leader's log.
const INCOMING: &str = ".in-";
const FETCHING: &str = ".tmp-fetch";

/// The LSNs of the snapshots a follower holds: adopted, and fetched.
pub fn held(data: &Path, branch: &str) -> std::collections::BTreeSet<Lsn> {
    let mut out = complete(data, branch);
    out.extend(incoming(data, branch).iter().map(|(lsn, _)| *lsn));
    out
}

/// Adopted and fetched snapshots, including a follower's copies that it
/// cannot adopt until its log catches up. Both root blobs on that member.
pub fn held_dirs(data: &Path, branch: &str) -> Vec<PathBuf> {
    let mut dirs = named(data, branch, "");
    dirs.extend(incoming(data, branch));
    dirs.sort();
    dirs.into_iter().map(|(_, dir)| dir).collect()
}

/// The newest held snapshot covers erasures compacted out of the log.
pub fn held_erasures(
    data: &Path,
    branch: &str,
) -> Result<Vec<(String, u32)>, kronik_store::StoreError> {
    match held_dirs(data, branch).last() {
        Some(dir) => kronik_store::snapshot::erasures(dir),
        None => Ok(Vec::new()),
    }
}

/// The LSNs of the branch's complete snapshots ([`list`] reads their
/// manifests).
pub fn complete(data: &Path, branch: &str) -> std::collections::BTreeSet<Lsn> {
    named(data, branch, "").into_iter().map(|s| s.0).collect()
}

/// The fetched snapshots, oldest first.
fn incoming(data: &Path, branch: &str) -> Vec<(Lsn, PathBuf)> {
    named(data, branch, INCOMING)
}

fn named(data: &Path, branch: &str, prefix: &str) -> Vec<(Lsn, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(snapshots_dir(data, branch)) else {
        return Vec::new();
    };
    let mut out: Vec<(Lsn, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let lsn = name.to_str()?.strip_prefix(prefix)?.parse().ok()?;
            Some((lsn, e.path()))
        })
        .filter(|(_, dir)| dir.join("manifest.json").exists())
        .collect();
    out.sort();
    out
}

/// Deletes the snapshot directory `dir`, under another name: what a crash
/// leaves of it is swept, and never taken for a snapshot. The rename is
/// durable before this returns, so a power loss cannot bring `dir` back.
fn discard(dir: &Path) -> std::io::Result<()> {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let gone = dir.with_file_name(format!(".tmp-gone-{name}"));
    if gone.exists() {
        std::fs::remove_dir_all(&gone)?;
    }
    crate::durable::rename(dir, &gone)?;
    crate::durable::sync(gone.parent().unwrap_or(&gone))?;
    std::fs::remove_dir_all(&gone)
}

/// An empty directory to fetch a snapshot into.
pub fn begin_fetch(data: &Path, branch: &str) -> std::io::Result<PathBuf> {
    let root = snapshots_dir(data, branch);
    crate::durable::create_dir_all(data, &root)?;
    sweep_partial(&root);
    let dir = root.join(FETCHING);
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

/// What a start from a snapshot needs beside it and the log after it.
#[derive(Debug, Default)]
pub struct Needs {
    /// The code hashes of its deployments, in hex.
    pub code: std::collections::BTreeSet<String>,
    /// The blobs its state roots.
    pub blobs: Vec<pb::BlobRef>,
    /// The erasures it knows, through their key versions: no blob of theirs.
    pub erasures: Vec<(String, u32)>,
}

/// The [`Needs`] of the snapshot whose files are in `dir`.
pub fn needs(dir: &Path) -> Result<Needs, kronik_store::StoreError> {
    use kronik_store::snapshot;
    Ok(Needs {
        code: snapshot::deployment_code_hashes(dir)?,
        blobs: snapshot::state_blob_roots(&dir.join("state.db"))?,
        erasures: snapshot::erasures(dir)?,
    })
}

/// Names the snapshot fetched into `dir`, whose files are complete and
/// checked against `manifest`, durably: [`adopt`] takes it from here.
pub fn finish_fetch(
    data: &Path,
    branch: &str,
    dir: &Path,
    manifest: &Manifest,
) -> std::io::Result<()> {
    write_synced(
        &dir.join("manifest.json"),
        &serde_json::to_vec_pretty(manifest)?,
    )?;
    sync_files(dir, manifest.files.iter().map(|f| Path::new(&f.path)))?;
    let root = snapshots_dir(data, branch);
    let dest = root.join(format!("{INCOMING}{}", dir_name(manifest.lsn)));
    if dest.exists() {
        discard(&dest)?;
    }
    crate::durable::rename(dir, &dest)?;
    crate::durable::sync(&root)
}

/// Deletes the snapshots a follower holds that are not in `keep`.
pub fn drop_held(
    data: &Path,
    branch: &str,
    keep: &std::collections::BTreeSet<Lsn>,
) -> std::io::Result<()> {
    let adopted = named(data, branch, "");
    for (lsn, dir) in adopted.into_iter().chain(incoming(data, branch)) {
        if !keep.contains(&lsn) {
            discard(&dir)?;
            tracing::info!(
                lsn,
                "deleted a snapshot that the shard's leader does not keep"
            );
        }
    }
    Ok(())
}

/// Makes the fetched snapshots through `upto`, up to which the log has
/// committed, snapshots of this data directory: their records' positions
/// become those of this log, which no node writes now. One that the log does
/// not reach waits; one from before the log's first record is deleted. One
/// that fails does not keep the others out; the first error is returned.
// ponytail: reads the log from its start for each snapshot (one a thinning
// step); read the segments' footers instead if a profile shows it.
pub async fn adopt(
    env: &kronik_core::env::Env,
    data: &Path,
    branch: &str,
    upto: Lsn,
) -> Result<(), String> {
    let log = data.join("branches").join(branch).join("log");
    let reader = kronik_log::LogReader::new(env.clone(), log.clone(), branch.to_owned());
    let mut result = Ok(());
    for (lsn, dir) in incoming(data, branch) {
        if lsn > upto {
            break;
        }
        let starts = kronik_log::segment_starts(&log).map_err(|e| e.to_string())?;
        let first = starts.first().copied().unwrap_or(1);
        let dest = snapshots_dir(data, branch).join(dir_name(lsn));
        let adopted = if lsn + 1 < first || dest.join("manifest.json").exists() {
            discard(&dir).map_err(|e| e.to_string())
        } else {
            relocate(env, &reader, &dir, lsn, &starts, &dest).await
        };
        if let Err(e) = adopted {
            result = result.and(Err(format!("adopting the snapshot at lsn {lsn}: {e}")));
        }
    }
    result
}

/// Adopts the snapshot fetched into `dir` as `dest`.
async fn relocate(
    env: &kronik_core::env::Env,
    reader: &kronik_log::LogReader,
    dir: &Path,
    lsn: Lsn,
    starts: &[Lsn],
    dest: &Path,
) -> Result<(), String> {
    let first = starts.first().copied().unwrap_or(1);
    let state = dir.join("state.db");
    let failed = |e: &dyn std::fmt::Display| format!("state.db: {e}");
    let mut relocation =
        kronik_store::snapshot::Relocation::begin(&state).map_err(|e| failed(&e))?;
    let mut error = None;
    reader
        .read(first, lsn, |c| {
            if error.is_none() {
                error = relocation.record(c.lsn, c.pos).err();
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("reading the log: {e}"))?;
    if let Some(e) = error {
        return Err(failed(&e));
    }
    relocation.finish(first).map_err(|e| failed(&e))?;
    let path = dir.join("manifest.json");
    let mut manifest: Manifest = std::fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
        .map_err(|e| format!("its manifest: {e}"))?;
    manifest.segments = start_segments(dir, lsn, starts).map_err(|e| failed(&e))?;
    if let Some(file) = manifest.files.iter_mut().find(|f| f.path == "state.db") {
        (file.size, file.blake3) = env
            .blocking("hash-relocated-state", move || hash_file(&state))
            .await
            .ok_or("state.db: hashing stopped")?
            .map_err(|e| failed(&e))?;
    }
    (|| {
        write_synced(&path, &serde_json::to_vec_pretty(&manifest)?)?;
        if dest.exists() {
            discard(dest)?;
        }
        crate::durable::rename(dir, dest)?;
        crate::durable::sync(dest.parent().unwrap_or(dest))
    })()
    .map_err(|e: std::io::Error| format!("naming it: {e}"))?;
    tracing::info!(lsn, "adopted a snapshot of the shard's leader");
    Ok(())
}

/// The `state.db` at `path`, read-only, also while a node writes it. A
/// missing or unreadable file is an error, never an empty state (#2063).
pub(crate) fn read_state(path: &Path) -> Result<kronik_store::StateDb, kronik_store::StoreError> {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    kronik_store::StateDb::read_only(conn)
}

/// The state that `branch`'s floors come from, for the floors that limit
/// which snapshot a fork starts from: its `state.db`, or on a member that
/// has none, the newest snapshot's, with that snapshot's LSN. Only a
/// shard's leader writes `state.db`, and a follower deletes the one its last
/// leadership left at an erasure; a start there installs the newest
/// snapshot and applies the log after it (#2123). `None` when the branch has
/// no snapshot for the floors to limit: a member before its first start has
/// no `state.db` yet. A `state.db` that cannot be read is an error, never
/// "no erasure" or "no rebase" (#2063).
fn branch_state(
    data: &Path,
    branch: &str,
) -> Result<Option<(kronik_store::StateDb, Option<Lsn>)>, kronik_store::StoreError> {
    let Some((dir, newest)) = list(data, branch).pop() else {
        return Ok(None);
    };
    let state = data.join("branches").join(branch).join("state.db");
    if state.exists() {
        return read_state(&state).map(|db| Some((db, None)));
    }
    read_state(&dir.join("state.db")).map(|db| Some((db, Some(newest.lsn))))
}

/// Calls `f` with each record of `branch`'s log after `lsn`, through the
/// last one on disk, also while a node appends to it or creates its next
/// segment: a last segment that holds no more than a prefix of its header
/// holds no record yet.
fn log_after(
    data: &Path,
    branch: &str,
    lsn: Lsn,
    mut f: impl FnMut(kronik_log::Committed),
) -> Result<(), kronik_store::StoreError> {
    let failed = |e: &dyn std::fmt::Display| {
        kronik_store::StoreError::Corrupt(format!("reading the log after lsn {lsn}: {e}"))
    };
    let dir = data.join("branches").join(branch).join("log");
    let starts = kronik_log::segment_starts(&dir).map_err(|e| failed(&e))?;
    let mut next = None;
    for (i, &start) in starts.iter().enumerate() {
        if starts.get(i + 1).is_some_and(|&later| later <= lsn + 1) {
            continue;
        }
        if next.is_some_and(|next| next != start) {
            return Err(failed(&format!(
                "segment {start} does not follow the one before it"
            )));
        }
        let path = dir.join(kronik_log::segment_name(start));
        let image = std::fs::read(path).map_err(|e| failed(&e))?;
        let last = i + 1 == starts.len();
        if last && kronik_log::segment_header(branch, start).starts_with(&image) {
            break;
        }
        let scanned =
            kronik_log::scan_segment_image(&image, branch, start, lsn + 1, Lsn::MAX, last, |c| {
                f(c);
                Ok::<_, kronik_log::LogError>(())
            });
        next = Some(scanned.map_err(|e| failed(&e))?);
    }
    Ok(())
}

/// The newest StateRebase switch of `branch` as its state database has it:
/// (its LSN, its base LSN), or `None` when the branch has no snapshot for
/// it to limit. On a member without `state.db`, the newest snapshot's,
/// unless the log after it holds a newer one. Read-only, also while the node
/// runs.
pub fn last_rebase_at(
    data: &Path,
    branch: &str,
) -> Result<Option<(Lsn, Lsn)>, kronik_store::StoreError> {
    let Some((db, after)) = branch_state(data, branch)? else {
        return Ok(None);
    };
    let mut rebase = db.last_rebase()?;
    if let Some(after) = after {
        log_after(data, branch, after, |c| {
            if let Some((_, switch)) = c.record.rebase_switch() {
                rebase = Some((c.lsn, switch.base_lsn));
            }
        })?;
    }
    Ok(rebase)
}

/// The LSN of `branch`'s earliest applied erasure, as its state database
/// has it ([`kronik_store::StateDb::erasure_floor`]), or `None` when the
/// branch has no snapshot for it to limit. On a member without `state.db`,
/// the first erasure in the log after the newest snapshot, else that
/// snapshot's floor: such an erasure is after every snapshot the member
/// holds. A leader deletes the snapshots before an erasure once it has one
/// after it; a follower keeps them until it has fetched that one (ADR
/// 0203). Read-only, also while the node runs.
pub fn erasure_floor(data: &Path, branch: &str) -> Result<Option<Lsn>, kronik_store::StoreError> {
    let Some((db, after)) = branch_state(data, branch)? else {
        return Ok(None);
    };
    let floor = db.erasure_floor()?;
    let Some(after) = after else {
        return Ok(floor);
    };
    let mut first = None;
    log_after(data, branch, after, |c| {
        if first.is_none() && matches!(c.record, Record::Erasure(_)) {
            first = Some(c.lsn);
        }
    })?;
    Ok(first.or(floor))
}

/// [`Node::window_snapshots`] of a branch whose node does not run: that of
/// a shard's leader whose node waits for the first entry of its term to
/// commit, which can wait for a voter that needs one of these snapshots
/// (#2406). The history ends at the high-water mark of the state that
/// [`erasure_floor`] reads, which can be older than the node's: the window
/// keeps as much as the node's would, or more.
pub fn window_at_rest(
    storage: &StorageConfig,
    branch: &str,
) -> Result<Vec<SnapshotPoint>, ApiError> {
    let data = &storage.data_dir;
    let points: Vec<SnapshotPoint> = list(data, branch)
        .iter()
        .map(|(_, m)| SnapshotPoint {
            lsn: m.lsn,
            logical_time_ms: m.logical_time_ms,
        })
        .collect();
    let first = log_first_in(data, branch)?;
    let store = crate::node::store_err;
    let hwm = match branch_state(data, branch).map_err(store)? {
        Some((db, _)) => db.time_hwm().map_err(store)?,
        None => 0,
    };
    let floor = erasure_floor(data, branch).map_err(store)?;
    let plan = retention_plan(
        &points,
        first,
        history_cutoff(hwm, storage.history),
        storage.snapshots_kept,
        thinning_step(storage),
        floor,
    );
    Ok(window_snapshots(&points, &plan, first, floor))
}

impl Node {
    /// Snapshots and retention, when this node keeps them. `None` in DST
    /// and when `Node::start` was given `storage: None`. `start_local` and
    /// `kronik serve` always install one (default history 7 days).
    pub fn storage_config(&self) -> Option<&StorageConfig> {
        self.cfg.storage.as_ref()
    }

    /// `history` back from `time_hwm`, when this node has a storage config.
    pub fn retention_cutoff(&self) -> Result<Option<u64>, ApiError> {
        let Some(storage) = self.storage_config() else {
            return Ok(None);
        };
        let hwm = self
            .store()
            .db()
            .time_hwm()
            .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(Some(history_cutoff(hwm, storage.history)))
    }

    fn storage(&self) -> Result<&StorageConfig, ApiError> {
        self.storage_config()
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "this node keeps no snapshots"))
    }

    /// The snapshots that a follower of this node's shard chooses from
    /// ([`copied_snapshots`]).
    pub fn window_snapshots(&self) -> Result<Vec<SnapshotPoint>, ApiError> {
        let storage = self.storage()?;
        let all = list(&storage.data_dir, self.branch());
        let first = self.log_first(storage)?;
        let plan = self.retention_plan_now(storage, &all, first)?;
        let (points, _, floor) = self.retention_inputs(storage, &all)?;
        Ok(window_snapshots(&points, &plan, first, floor))
    }

    /// Waits for a snapshot or retention pass that runs: once the node's
    /// tasks are stopped, no pass changes its files after this.
    pub async fn snapshots_idle(&self) {
        drop(self.snapshot_lock.lock().await);
    }

    /// The node's snapshots, oldest first.
    pub fn snapshots(&self) -> Result<Vec<Manifest>, ApiError> {
        let s = self.storage()?;
        Ok(list(&s.data_dir, self.branch())
            .into_iter()
            .map(|(_, m)| m)
            .collect())
    }

    /// Takes a snapshot at the applied LSN unless the newest one is already
    /// there and holds no SQL rows an erasure deletes (then returns it).
    /// `reason`: `interval`, `shutdown`, `manual`.
    /// Refused below `[log] disk_reserve`; retention still runs then (it
    /// only deletes), so the node can climb back above the reserve.
    pub async fn snapshot(&self, reason: &str, authority: AuthLease) -> Result<Manifest, ApiError> {
        authority.check()?;
        let held = tokio::select! {
            biased;
            () = authority.cancelled() => return Err(ApiError::new(ErrorCode::Unauthenticated, "request revoked while waiting for snapshot lock")),
            held = self.snapshot_lock.clone().lock_owned() => held,
        };
        let node = self.arc()?;
        let reason = reason.to_owned();
        self.authorized_effect(authority, move || async move {
            node.snapshot_checked(held, &reason).await
        })
        .await
    }

    pub async fn ensure_shipping_snapshot(&self) -> Result<(), ApiError> {
        let _one = self.shard_snapshot_permit().await;
        let held = self.snapshot_lock.clone().lock_owned().await;
        let (held, empty) = self
            .snapshot_io(held, |node, storage| {
                Ok(list(&storage.data_dir, node.branch()).is_empty())
            })
            .await?;
        if empty {
            self.snapshot_checked(held, "ship").await?;
        }
        Ok(())
    }

    /// Fixed configured interval/shutdown path, never an operator fallback.
    async fn snapshot_configured(&self, reason: &str) -> Result<Manifest, ApiError> {
        let held = self.snapshot_lock.clone().lock_owned().await;
        self.snapshot_checked(held, reason).await
    }

    async fn snapshot_checked(
        &self,
        held: OwnedMutexGuard<()>,
        reason: &str,
    ) -> Result<Manifest, ApiError> {
        if let Err(e) = self.check_running() {
            if self.fatal().is_none() && self.storage_config().is_some() {
                drop(
                    self.snapshot_io(held, |node, storage| {
                        node.retain(storage, None);
                        Ok(())
                    })
                    .await?,
                );
            }
            return Err(e);
        }
        self.take_snapshot_locked(held, reason).await
    }

    /// [`Node::snapshot`] without the disk reserve check: an erasure and a
    /// reseal must complete (their snapshot drops plaintext) on a full disk
    /// too. A copy that fails (no space, I/O) is deleted at once, so a
    /// failed attempt never keeps what little space is left.
    pub(crate) async fn take_snapshot(&self, reason: &str) -> Result<Manifest, ApiError> {
        let held = self.snapshot_lock.clone().lock_owned().await;
        self.take_snapshot_locked(held, reason).await
    }

    /// The worker owns the lock until its last file operation, even if the
    /// task awaiting it is cancelled and the shard changes hands.
    async fn snapshot_io<T: Send + 'static>(
        &self,
        held: OwnedMutexGuard<()>,
        work: impl FnOnce(&Node, &StorageConfig) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<(OwnedMutexGuard<()>, T), ApiError> {
        let node = self.arc()?;
        self.env
            .blocking("snapshot", move || {
                let result = work(&node, node.storage()?)?;
                Ok((held, result))
            })
            .await
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "snapshot worker stopped"))?
    }

    async fn take_snapshot_locked(
        &self,
        held: OwnedMutexGuard<()>,
        reason: &str,
    ) -> Result<Manifest, ApiError> {
        let why = reason.to_owned();
        let (held, (manifest, hash)) = self
            .snapshot_io(held, move |node, storage| {
                node.prepare_snapshot(storage, &why)
            })
            .await?;
        let Some(hash) = hash else {
            return Ok(manifest);
        };
        self.append(Record::SnapshotMarker(pb::SnapshotMarker {
            snapshot_id: manifest.id.clone(),
            lsn: manifest.lsn,
            manifest_hash: hash.as_bytes().to_vec(),
            engine_version: manifest.engine_version.clone(),
        }))
        .await?;
        tracing::info!(
            lsn = manifest.lsn,
            bytes = manifest.bytes(),
            reason,
            "snapshot taken"
        );
        let (lsn, mark) = (manifest.lsn, manifest.logical_time_ms);
        let _held = self
            .snapshot_io(held, move |node, storage| {
                node.discard_erased_snapshots(storage, lsn);
                node.retain(storage, Some(mark));
                Ok(())
            })
            .await?;
        // Foreign actors for forks, in step with snapshots (M14).
        self.checkpoint_foreign().await;
        Ok(manifest)
    }

    /// A reused head needs no new marker.
    fn prepare_snapshot(
        &self,
        storage: &StorageConfig,
        reason: &str,
    ) -> Result<(Manifest, Option<blake3::Hash>), ApiError> {
        self.check_alive()?;
        let branch = self.branch();
        let root = snapshots_dir(&storage.data_dir, branch);
        sweep_partial(&root);
        // Not one that still holds rows an erasure deletes, as v0.6.1 and
        // v0.6.5 took while the delete waited for an open turn: returning it
        // again would keep it forever when nothing more is applied. A new
        // cut replaces it; `snapshot_to` refuses one until the delete has
        // committed (#1457). One that cannot be checked is replaced too.
        let applied = self.store().applied.get();
        if let Some((dir, newest)) = list(&storage.data_dir, branch).pop()
            && newest.lsn == applied
            && self.reuse_clean_head(storage, &dir, newest.lsn)
        {
            return Ok((newest, None));
        }
        let tmp = root.join(format!(
            ".tmp-{}",
            kronik_core::ids::hex(&self.env.random_bytes::<8>()?)
        ));
        match self.write_snapshot(storage, branch, &tmp, reason) {
            Ok((manifest, bytes)) => Ok((manifest, Some(blake3::hash(&bytes)))),
            Err(e) => {
                // Neither the copy nor a directory without its manifest
                // stays; `list` would never see them and nothing else
                // deletes them. A snapshot it was replacing is put back.
                let _ = std::fs::remove_dir_all(&tmp);
                sweep_partial(&root);
                Err(e)
            }
        }
    }

    /// A clean head is already durable, but a stop after its marker or a
    /// failed check or delete may have left an older copy to discard. Retry
    /// under the snapshot lock even if no new cut will follow (#1858).
    fn reuse_clean_head(&self, storage: &StorageConfig, dir: &Path, lsn: Lsn) -> bool {
        if !matches!(kronik_store::snapshot::holds_erased_sql(dir), Ok(false)) {
            return false;
        }
        self.discard_erased_snapshots(storage, lsn);
        true
    }

    /// The copy can finish past the LSN sampled for reuse. Once published,
    /// it replaced only the directory at its own LSN. Check every other
    /// snapshot the shipper can still see, even behind a clean one (#1761).
    fn discard_erased_snapshots(&self, storage: &StorageConfig, published: Lsn) {
        // Checking all the actor files can take time. Keep the deletes
        // under the snapshot lock even if the caller stops waiting.
        for (dir, m) in list(&storage.data_dir, self.branch()) {
            let lsn = m.lsn;
            if lsn == published {
                continue;
            }
            match kronik_store::snapshot::holds_erased_sql(&dir) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(lsn, error = %e, "could not check a snapshot for erased SQL rows");
                    continue;
                }
            }
            match discard(&dir) {
                Ok(()) => tracing::info!(lsn, "deleted a snapshot that held erased SQL rows"),
                Err(e) => {
                    tracing::warn!(lsn, error = %e, "could not delete a snapshot that holds erased SQL rows")
                }
            }
        }
    }

    /// Copies the state into `tmp`, renames it to the snapshot's directory
    /// and writes its manifest last. Returns the manifest and its bytes.
    fn write_snapshot(
        &self,
        storage: &StorageConfig,
        branch: &str,
        tmp: &Path,
        reason: &str,
    ) -> Result<(Manifest, Vec<u8>), ApiError> {
        let root = snapshots_dir(&storage.data_dir, branch);
        crate::durable::create_dir_all(&storage.data_dir, &root)
            .map_err(|e| io_err("snapshot directory", e))?;
        let ttl_ms = self.cfg.ingress_ttl.as_millis() as u64;
        let copy = self
            .store()
            .snapshot_to_with_ingress_ttl(tmp, Some(ttl_ms))
            .map_err(|e| match e {
                // An erasure waits for an open SQL turn, or for the retry of a
                // delete that failed: retry after it (#1459, #1662).
                kronik_store::StoreError::Busy(m) => ApiError::new(ErrorCode::Unavailable, m),
                e => ApiError::new(ErrorCode::Internal, format!("snapshot: {e}")),
            })?;
        let mut rel = copy.files;
        if let Some(s) = &self.secrets {
            let stage = s.stage_encrypted_snapshot(tmp).map_err(|e| {
                ApiError::new(ErrorCode::Internal, format!("snapshot of secrets: {e}"))
            })?;
            std::fs::hard_link(stage.database_path(), tmp.join("secrets.db"))
                .map_err(|e| io_err("snapshot of secrets", e))?;
            rel.push(PathBuf::from("secrets.db"));
        }
        // The blobs the copied state roots (M26 §7), from the copy itself,
        // before the manifest that lists the index.
        let roots = kronik_store::snapshot::state_blob_roots(&tmp.join("state.db"))
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("snapshot: {e}")))?;
        let blobs = BlobTotals {
            count: roots.len() as u64,
            bytes: roots.iter().map(|r| r.size).sum(),
        };
        if !roots.is_empty() {
            let ids: Vec<String> = roots.into_iter().map(|r| r.hash).collect();
            crate::blob_gc::write_roots_file(&tmp.join(crate::blob_gc::SNAPSHOT_INDEX), None, &ids)
                .map_err(|e| io_err("snapshot blob index", e))?;
            rel.push(PathBuf::from(crate::blob_gc::SNAPSHOT_INDEX));
        }
        let mut files = Vec::with_capacity(rel.len());
        for r in &rel {
            let (size, hash) = hash_file(&tmp.join(r)).map_err(|e| io_err("snapshot file", e))?;
            files.push(SnapshotFile {
                path: r.to_string_lossy().replace('\\', "/"),
                size,
                blake3: hash,
            });
        }
        let log_dir = storage.data_dir.join("branches").join(branch).join("log");
        let starts = kronik_log::segment_starts(&log_dir).map_err(|e| io_err("log", e))?;
        let segments = start_segments(tmp, copy.lsn, &starts)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("snapshot: {e}")))?;
        let manifest = Manifest {
            format: 1,
            id: format!("{branch}-{:020}", copy.lsn),
            branch: branch.to_owned(),
            lsn: copy.lsn,
            engine_version: kronik_runtime::ENGINE_VERSION.to_owned(),
            created_wall_ms: self.env.clock.wall_ms(),
            logical_time_ms: copy.logical_time_ms,
            segments,
            files,
            state_hash: copy.state_hash,
            reason: reason.to_owned(),
            blobs,
        };
        // The copy is durable before its name, and its name before its
        // manifest: every file and directory of it is fsynced, then it is
        // renamed into place and the snapshots directory fsynced. The
        // caller appends the snapshot's marker after this returns, and a
        // compaction may then delete the segments the snapshot replaces;
        // a power loss must not keep those deletions and lose the snapshot.
        sync_files(tmp, rel.iter().map(PathBuf::as_path))
            .map_err(|e| io_err("syncing the snapshot", e))?;
        let dest = root.join(dir_name(copy.lsn));
        // A snapshot at this LSN, which this one replaces (#1457), leaves the
        // snapshot names but stays until this one has its manifest: after a
        // failure or a crash before then, [`sweep_partial`] puts it back, so
        // the LSN never loses its last snapshot (#1663).
        let aside = root.join(format!("{REPLACED}{}", dir_name(copy.lsn)));
        let replacing = dest.exists();
        if replacing {
            crate::durable::rename(&dest, &aside).map_err(|e| io_err("old snapshot", e))?;
        }
        crate::durable::rename(tmp, &dest).map_err(|e| io_err("snapshot rename", e))?;
        crate::durable::sync(&root).map_err(|e| io_err("syncing the snapshots", e))?;
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
        write_synced(&dest.join("manifest.json"), &bytes).map_err(|e| io_err("manifest", e))?;
        if replacing && let Err(e) = std::fs::remove_dir_all(&aside) {
            // The next sweep deletes it: this one has its manifest.
            tracing::warn!(lsn = copy.lsn, error = %e, "could not delete the snapshot this one replaced");
        }
        Ok((manifest, bytes))
    }

    /// Retention: deletes segments past `history`, snapshots beyond
    /// `snapshots_kept` and partial snapshots. Called with the snapshot
    /// lock held.
    fn retain(&self, storage: &StorageConfig, snapshot_hwm: Option<u64>) {
        sweep_partial(&snapshots_dir(&storage.data_dir, self.branch()));
        if let Err(e) = self.compact_with(storage, true, snapshot_hwm) {
            tracing::warn!(error = %e.message, "compaction failed");
        }
        self.prune_snapshots(storage);
        self.wake_blob_gc();
    }

    /// Retention between snapshot passes while the audit or the ship hold
    /// has given way (perf review R2): a sink or a bucket down past `history`
    /// would otherwise keep free disk near `hold_release` until the next
    /// pass, and a busy node could drop below the disk reserve in between.
    /// Returns whether it ran. Only segments: the index rows follow when one
    /// was deleted.
    #[doc(hidden)]
    pub async fn retain_if_released(&self, free: u64) -> bool {
        let now = self.env.clock.wall_ms();
        let released =
            |hold: &RetentionHold| hold.floor().is_some() && hold.released(Some(free), now);
        if !(released(self.retention_hold()) || released(self.ship_hold()))
            || self.fatal().is_some()
        {
            return false;
        }
        let Ok(storage) = self.storage() else {
            return false;
        };
        let _one = self.snapshot_lock.lock().await;
        sweep_partial(&snapshots_dir(&storage.data_dir, self.branch()));
        if let Err(e) = self.compact_with(storage, false, None) {
            tracing::warn!(error = %e.message, "compaction failed");
        }
        self.prune_snapshots(storage);
        self.wake_blob_gc();
        true
    }

    /// The snapshot `kronik serve` takes when it stops. None when nothing
    /// but snapshot markers follows the newest snapshot, so an idle restart
    /// writes no copy of the state and appends no marker.
    pub async fn shutdown_snapshot(&self) -> Result<Option<Manifest>, ApiError> {
        self.snapshot_if_changed("shutdown").await
    }

    /// A snapshot for `reason`, or None when nothing but the newest
    /// snapshot's marker follows it. A snapshot appends only its own
    /// marker, so a longer tail holds a change; reading one record keeps
    /// the check cheap on a busy node. A newest snapshot that still holds
    /// rows an erasure deletes, or that cannot be checked, is not "nothing
    /// changed": a new cut replaces it, as in [`Node::take_snapshot`]
    /// (#1661).
    ///
    /// First, whether or not a snapshot follows, the deletes of deferred
    /// erasures that failed when their turn ended run again, off the async
    /// workers. Nothing else retries them on an actor that takes no turn:
    /// the raise before a compaction runs only after a snapshot, and no
    /// snapshot is cut while they are queued (#1662).
    async fn snapshot_if_changed(&self, reason: &str) -> Result<Option<Manifest>, ApiError> {
        self.storage()?;
        let store = self.store().clone();
        let retry = move || store.sql.retry_deferred_erasures();
        let _ = self.env.blocking("retry-deferred-erasures", retry).await;
        let one = self.snapshot_lock.clone().lock_owned().await;
        let (mut one, newest) = self
            .snapshot_io(one, |node, storage| {
                Ok(list(&storage.data_dir, node.branch()).pop())
            })
            .await?;
        if let Some((dir, newest)) = newest {
            let applied = self.store().applied.get();
            // A head past the applied LSN (a forced restore can leave one,
            // #1630) is not checked: a cut would not replace it.
            if newest.lsn > applied {
                return Ok(None);
            }
            let mut idle = applied == newest.lsn;
            if applied == newest.lsn + 1 {
                self.reader()
                    .read(applied, applied, |c| {
                        idle = matches!(c.record, Record::SnapshotMarker(_));
                        Ok(())
                    })
                    .await
                    .map_err(|e| ApiError::new(ErrorCode::Internal, format!("log: {e}")))?;
            }
            if idle {
                let reused;
                (one, reused) = self
                    .snapshot_io(one, move |node, storage| {
                        Ok(node.reuse_clean_head(storage, &dir, newest.lsn))
                    })
                    .await?;
                if reused {
                    return Ok(None);
                }
            }
        }
        drop(one);
        self.snapshot_configured(reason).await.map(Some)
    }

    /// Checkpoints every running `fork_mode = "sandbox"` foreign actor (M14,
    /// ADR 0019), each at its own LSN. Main's turns are drained first, so no
    /// foreign call is in flight and the applied LSN is an exact cut of the
    /// boundary; the host releases the drain as soon as main's calls to the
    /// actor wait in the daemon, so main is held only that long, not for the
    /// copy and the runsc steps. When they do not pause in time, that
    /// actor gets no checkpoint.
    pub async fn checkpoint_foreign(
        &self,
    ) -> Vec<(String, Result<kronik_effects::foreign::Checkpoint, String>)> {
        let Some(host) = self.foreign.clone().filter(|_| self.cfg.shard == 0) else {
            return Vec::new();
        };
        let names: Vec<String> = self
            .config_now()
            .foreign_actors()
            .filter(|f| f.fork_mode == "sandbox")
            .map(|f| f.name.clone())
            .collect();
        let mut out = Vec::with_capacity(names.len());
        // Below `[log] disk_reserve` (erasure and reseal snapshots run
        // there too) no checkpoint is written: skipped with a warning,
        // never failing the snapshot or the erasure.
        if let Err(e) = self.check_running() {
            for name in names {
                tracing::warn!(foreign = %name, error = %e.message, "no foreign checkpoint");
                out.push((name, Err(e.message.clone())));
            }
            return out;
        }
        for name in names {
            // The gate's drain, without the deploy lock (crate::gate).
            let pause = match self.drain(std::time::Duration::from_secs(2)).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(foreign = %name, error = %e.message, "no foreign checkpoint: main's turns did not pause");
                    out.push((name, Err(e.message)));
                    continue;
                }
            };
            let lsn = self.applied_lsn();
            let r = host
                .checkpoint(&name, lsn, Box::new(pause), self.disk_budget())
                .await;
            if let Err(e) = &r {
                tracing::warn!(foreign = %name, lsn, error = %e, "foreign checkpoint failed");
            }
            out.push((name, r));
        }
        out
    }
    /// After an `Erasure` record is applied (docs/design/m8-privacy.md §6.6):
    /// take a snapshot, then delete local snapshots older than the erasure.
    /// The shipper deletes the matching remote snapshots on its next round
    /// (manifest first), because they are no longer local.
    /// The erasure has committed when this runs, so it never fails the
    /// erase: a snapshot that fails is retried, first at once, then every
    /// 30 s in the background until one at or after the erasure exists
    /// (each failure is logged).
    pub(crate) async fn after_erasure(&self, erasure_lsn: Lsn) -> Result<(), ApiError> {
        if self.cfg.storage.is_none() {
            return Ok(());
        }
        for attempt in 0..3u32 {
            match self.erasure_snapshot(erasure_lsn).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    tracing::warn!(lsn = erasure_lsn, attempt, error = %e.message, "the snapshot after an erasure failed");
                    self.env
                        .clock
                        .sleep(Duration::from_millis(200 << attempt))
                        .await;
                }
            }
        }
        if let Some(node) = self.me() {
            self.env.spawn("erasure-snapshot", async move {
                loop {
                    node.env.clock.sleep(Duration::from_secs(30)).await;
                    if node.fatal().is_some() {
                        return;
                    }
                    match node.erasure_snapshot(erasure_lsn).await {
                        Ok(()) => return,
                        Err(e) => tracing::error!(lsn = erasure_lsn, error = %e.message, "the snapshot after an erasure failed again; retrying"),
                    }
                }
            });
        }
        Ok(())
    }

    /// Before an `Erasure` record of a cluster's node, which can lose the
    /// shard before it has applied the record ([`discard_marked_state`], I7).
    pub(crate) fn mark_state(&self) -> Result<(), ApiError> {
        settle_mark(&self.cfg, true).map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))
    }

    /// At start: [`Node::after_erasure`] for an erasure whose older snapshots
    /// are still here, as a stop or a lost leadership left them (I7).
    pub(crate) async fn erasure_snapshot_at_start(&self) -> Result<(), ApiError> {
        let Some(storage) = self.storage_config() else {
            return Ok(());
        };
        let last = self.store().db().last_erasure_lsn();
        let Some(erased) = last.map_err(crate::node::store_err)? else {
            return Ok(());
        };
        let one = self.snapshot_lock.clone().lock_owned().await;
        let all = list(&storage.data_dir, self.branch());
        // Finish a published cut's cleanup before the shipper starts. A
        // mixed snapshot can be at the erasure's LSN, not before it.
        if all.len() > 1
            && let Some((dir, newest)) = all.last()
            && (erased..=self.applied_lsn()).contains(&newest.lsn)
        {
            let (dir, lsn) = (dir.clone(), newest.lsn);
            drop(
                self.snapshot_io(one, move |node, storage| {
                    Ok(node.reuse_clean_head(storage, &dir, lsn))
                })
                .await?,
            );
        }
        if all.iter().any(|(_, m)| m.lsn < erased)
            && let Some(node) = self.me()
        {
            self.env.spawn("erasure-snapshot", async move {
                if let Err(e) = node.after_erasure(erased).await {
                    tracing::warn!(lsn = erased, error = %e.message, "the snapshot after an erasure failed");
                }
            });
        }
        Ok(())
    }

    /// When the node ships, a snapshot in the background after a built-in
    /// secret's new version is committed. The value reaches the bucket only
    /// inside a snapshot, and a node restored from a bucket without it
    /// fails every read that scrubs (#979). A failure is logged; the next
    /// snapshot carries the value then.
    pub(crate) fn after_secret_change(&self) {
        if !self
            .cfg
            .storage
            .as_ref()
            .is_some_and(|storage| storage.snapshot_secret_changes)
        {
            return;
        }
        if let Some(node) = self.me() {
            self.env.spawn("secret-snapshot", async move {
                if let Err(e) = node.snapshot_if_changed("secret").await {
                    tracing::warn!(error = %e.message, "the snapshot after a secret change failed");
                }
            });
        }
    }

    async fn shard_snapshot_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let cluster = self.cfg.cluster.as_ref().filter(|_| self.cfg.shard > 0)?;
        cluster.snapshots.clone().acquire_owned().await.ok()
    }

    async fn erasure_snapshot(&self, erasure_lsn: Lsn) -> Result<(), ApiError> {
        let _one = self.shard_snapshot_permit().await;
        let manifest = self.take_snapshot("erasure").await?;
        if manifest.lsn < erasure_lsn {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "the snapshot after an erasure is older than the erasure",
            ));
        }
        let dir =
            snapshots_dir(&self.storage()?.data_dir, self.branch()).join(dir_name(manifest.lsn));
        if kronik_store::snapshot::holds_erased_sql(&dir)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("snapshot: {e}")))?
        {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "the snapshot after an erasure still holds SQL rows the erasure deletes",
            ));
        }
        self.delete_snapshots_before(erasure_lsn)
    }

    fn delete_snapshots_before(&self, erasure_lsn: Lsn) -> Result<(), ApiError> {
        let storage = self.storage()?;
        let all = list(&storage.data_dir, self.branch());
        if !all.iter().any(|(_, m)| m.lsn >= erasure_lsn) {
            return Ok(());
        }
        for (dir, m) in &all {
            if m.lsn < erasure_lsn {
                discard(dir).map_err(|e| io_err("deleting a snapshot older than an erasure", e))?;
                tracing::info!(lsn = m.lsn, "deleted a snapshot older than an erasure");
            }
        }
        Ok(())
    }

    /// The first LSN the branch's log holds (the first retained record).
    pub fn log_first(&self, storage: &StorageConfig) -> Result<Lsn, ApiError> {
        log_first_in(&storage.data_dir, self.branch())
    }

    /// The retention plan for `all` (this branch's snapshots, oldest first)
    /// with the log starting at `log_first` ([`retention_plan`]).
    fn retention_plan_now(
        &self,
        storage: &StorageConfig,
        all: &[(PathBuf, Manifest)],
        log_first: Lsn,
    ) -> Result<RetentionPlan, ApiError> {
        let (points, cutoff, floor) = self.retention_inputs(storage, all)?;
        Ok(retention_plan(
            &points,
            log_first,
            cutoff,
            storage.snapshots_kept,
            thinning_step(storage),
            floor,
        ))
    }

    /// `all` as retention sees it, where the window starts, and the erasure
    /// floor.
    fn retention_inputs(
        &self,
        storage: &StorageConfig,
        all: &[(PathBuf, Manifest)],
    ) -> Result<(Vec<SnapshotPoint>, u64, Option<Lsn>), ApiError> {
        let db = self.store().db();
        let hwm = db.time_hwm().map_err(crate::node::store_err)?;
        let floor = db.erasure_floor().map_err(crate::node::store_err)?;
        let points = all.iter().map(|(_, m)| SnapshotPoint {
            lsn: m.lsn,
            logical_time_ms: m.logical_time_ms,
        });
        let cutoff = history_cutoff(hwm, storage.history);
        Ok((points.collect(), cutoff, floor))
    }

    /// The first segment a start may still need for a turn that is open in
    /// the live state or in a snapshot: the one holding its `TurnBegin`,
    /// which the re-run reads from the log (#35), and the turn. A snapshot
    /// does not cover a segment it still needs, so retention keeps it and
    /// every later one. Of a turn open both live and in a snapshot, the live
    /// one is named.
    fn open_turn_pin(&self, all: &[(PathBuf, Manifest)]) -> Result<Option<OpenTurnPin>, ApiError> {
        let mut pin = self
            .store()
            .db()
            .open_turns()
            .map_err(crate::node::store_err)?
            .into_iter()
            .min_by_key(|t| (t.pos.segment, t.lsn))
            .map(|t| OpenTurnPin {
                segment: t.pos.segment,
                execution_id: t.execution_id,
                actor: Some(t.actor.to_string()),
                lsn: Some(t.lsn),
                snapshot: None,
            });
        for (dir, m) in all {
            let first = kronik_store::snapshot::oldest_open_turn(dir).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("reading the open turns of snapshot {}: {e}", m.id),
                )
            })?;
            if let Some((segment, execution_id)) = first
                && pin.as_ref().is_none_or(|p| segment < p.segment)
            {
                pin = Some(OpenTurnPin {
                    segment,
                    execution_id,
                    actor: None,
                    lsn: None,
                    snapshot: Some(m.id.clone()),
                });
            }
        }
        Ok(pin)
    }

    /// What the last retention pass kept for an open turn, when it kept a
    /// segment that it would have deleted otherwise (`GET /v1/health`,
    /// `kronik doctor`).
    pub fn retention_pin(&self) -> Option<RetentionPin> {
        lock(&self.retention_pin).current.clone()
    }

    /// Records what the open-turn pin kept in a pass (`held`: the first LSNs
    /// of the segments only it kept, in `dir`): the gauge
    /// `kronik_retention_open_turn_segments`, the status
    /// [`Node::retention_pin`] reports, and a log line naming the turn when
    /// it starts to hold and every hour while it does. A turn open in the
    /// running state that keeps a segment has been open for longer than
    /// `history`: a warning. A turn a kept snapshot holds open keeps it until
    /// the snapshot goes, which is within a thinning step of it leaving the
    /// base: an info line, and a warning once it has held longer than that.
    fn note_retention_pin(
        &self,
        storage: &StorageConfig,
        dir: &Path,
        pin: Option<OpenTurnPin>,
        held: &[Lsn],
    ) {
        const METRIC: &str = "kronik_retention_open_turn_segments";
        let pin = pin.filter(|_| !held.is_empty());
        let live = pin.as_ref().is_some_and(|p| p.snapshot.is_none());
        let count = held.len() as f64;
        kronik_metrics::set(
            METRIC,
            &[("source", "live")],
            if live { count } else { 0.0 },
        );
        kronik_metrics::set(
            METRIC,
            &[("source", "snapshot")],
            if pin.is_some() && !live { count } else { 0.0 },
        );
        let mut state = lock(&self.retention_pin);
        let Some(pin) = pin else {
            state.current = None;
            return;
        };
        let now = self.env.clock.wall_ms();
        let same = state
            .current
            .as_ref()
            .filter(|c| c.pin.execution_id == pin.execution_id && c.pin.snapshot == pin.snapshot);
        let since_ms = same.map_or(now, |c| c.since_ms);
        let due = same.is_none() || now.saturating_sub(state.logged_ms) >= PIN_LOG_EVERY_MS;
        let held_bytes = held
            .iter()
            .map(|start| {
                std::fs::metadata(dir.join(kronik_log::segment_name(*start))).map_or(0, |m| m.len())
            })
            .sum();
        let status = RetentionPin {
            pin,
            held_segments: held.len() as u64,
            held_bytes,
            since_ms,
        };
        if due {
            state.logged_ms = now;
            let p = &status.pin;
            match &p.snapshot {
                None => tracing::warn!(
                    execution_id = %p.execution_id,
                    actor = p.actor.as_deref().unwrap_or_default(),
                    begin_lsn = p.lsn.unwrap_or_default(),
                    segment = p.segment,
                    segments = status.held_segments,
                    bytes = status.held_bytes,
                    "an open turn keeps log segments past [retention] history: a start runs it \
                     again from its TurnBegin; see the operations guide, An open turn that keeps \
                     the log"
                ),
                Some(snapshot) => {
                    let bound =
                        thinning_step(storage) + storage.snapshot_interval.as_millis() as u64;
                    if now.saturating_sub(since_ms) > bound {
                        tracing::warn!(
                            execution_id = %p.execution_id,
                            snapshot = %snapshot,
                            segment = p.segment,
                            segments = status.held_segments,
                            bytes = status.held_bytes,
                            "a kept snapshot holds an open turn and keeps log segments past \
                             [retention] history, for longer than a snapshot stays the window's \
                             base: check that snapshots are taken and deleted"
                        );
                    } else {
                        tracing::info!(
                            execution_id = %p.execution_id,
                            snapshot = %snapshot,
                            segment = p.segment,
                            segments = status.held_segments,
                            bytes = status.held_bytes,
                            "a kept snapshot holds an open turn and keeps log segments past \
                             [retention] history until the snapshot is deleted"
                        );
                    }
                }
            }
        }
        state.current = Some(status);
    }

    /// Keeps the newest `snapshots_kept`, the window's base and one
    /// snapshot per [`thinning_step`] between them ([`retention_plan`]), and
    /// the snapshot a rebase switch still needs.
    fn prune_snapshots(&self, storage: &StorageConfig) {
        if self.rebase_blocked() {
            return;
        }
        let all = list(&storage.data_dir, self.branch());
        let log_first = self.log_first(storage).unwrap_or(1);
        let plan = match self.retention_plan_now(storage, &all, log_first) {
            Ok(plan) => plan,
            Err(e) => {
                tracing::warn!(error = %e.message, "snapshot pruning skipped");
                return;
            }
        };
        // Until a snapshot at or after the newest rebase switch exists, a
        // rebuild crosses it from a snapshot at or before its base (ADR 0017).
        let newest = all.last().map(|(_, m)| m.lsn);
        let rebase_base = self
            .last_rebase()
            .ok()
            .flatten()
            .filter(|(r, _)| newest.is_none_or(|n| n < *r))
            .and_then(|(_, b)| {
                all.iter()
                    .rev()
                    .find(|(_, m)| m.lsn <= b)
                    .map(|(_, m)| m.lsn)
            });
        for (dir, m) in &all {
            if plan.keep.contains(&m.lsn) || Some(m.lsn) == rebase_base {
                continue;
            }
            if let Err(e) = discard(dir) {
                tracing::warn!(lsn = m.lsn, error = %e, "could not delete an old snapshot");
            }
        }
    }

    /// Before retention deletes the log up to `horizon`: every actor
    /// database that has not changed since before it learns that it is
    /// complete through what is applied now, durably. An actor database's
    /// applied LSN says where its last change was, and the start replays
    /// from the lowest one, so an actor idle for longer than `history` would
    /// refuse every start after this pass. Stops the pass, with a
    /// warning from [`Node::retain`], when a database cannot be raised.
    fn raise_idle_markers(&self, horizon: Lsn) -> Result<(), ApiError> {
        let started = self.env.clock.monotonic();
        let raised = self
            .store()
            .raise_idle_sql(horizon, IDLE_RAISE_BATCH)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("raising the idle actor databases before compaction: {e}"),
                )
            })?;
        if !raised.blocked.is_empty() {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!(
                    "compaction waits: {} actor database(s) could not be raised or made \
                     durable (a turn is open on them, the file is missing, or an erasure's \
                     deferred delete failed), first {}",
                    raised.blocked.len(),
                    raised.blocked[0]
                ),
            ));
        }
        if raised.raised > 0 {
            tracing::info!(
                horizon,
                checked = raised.checked,
                raised = raised.raised,
                elapsed_ms = self
                    .env
                    .clock
                    .monotonic()
                    .saturating_sub(started)
                    .as_millis() as u64,
                "raised the applied LSN of idle actor databases before compaction"
            );
        }
        Ok(())
    }

    /// Empties the WAL of every actor database that has not changed since
    /// `floor` (ADR 0005 §7), off the async workers. A database whose
    /// checkpoint fails stays as it was: the WAL is part of it.
    async fn checkpoint_idle_sql(&self, floor: Lsn) {
        let started = self.env.clock.monotonic();
        let names = match self.store().db().sql_actors() {
            Ok(names) => names,
            Err(e) => {
                tracing::warn!(error = %e, "the WALs of idle actor databases stay");
                return;
            }
        };
        let (mut databases, mut bytes) = (0u64, 0u64);
        // In batches: a runtime that stops waits for the one that runs.
        for batch in names.chunks(IDLE_CHECKPOINT_BATCH) {
            if self.fatal().is_some() {
                return;
            }
            let (store, batch) = (self.store().clone(), batch.to_vec());
            let emptied = self.env.blocking("checkpoint-idle-sql", move || {
                let mut emptied = Vec::new();
                for name in batch {
                    match store.checkpoint_idle(&name, floor) {
                        Ok(0) => {}
                        Ok(wal) => emptied.push(wal),
                        Err(e) => tracing::warn!(
                            actor = name,
                            error = %e,
                            "the WAL checkpoint of an idle actor database failed"
                        ),
                    }
                }
                emptied
            });
            let Some(emptied) = emptied.await else { return };
            databases += emptied.len() as u64;
            bytes += emptied.iter().sum::<u64>();
        }
        if databases > 0 {
            tracing::info!(
                floor,
                databases,
                bytes,
                elapsed_ms = self
                    .env
                    .clock
                    .monotonic()
                    .saturating_sub(started)
                    .as_millis() as u64,
                "emptied the WAL of idle actor databases"
            );
        }
    }

    /// Retention (m6-storage §5): deletes closed segments older than
    /// `history` whose records the window's base covers (the newest snapshot
    /// no newer than the window's start, [`retention_plan`]), and none from
    /// the segment holding the `TurnBegin` of a turn open in the live state
    /// or in a snapshot on, then the index rows of what they held, unless no
    /// segment was deleted, no ingress key is past TTL, and no saved call
    /// outcome is below the floor (those deletes take the store lock, #162, #196).
    /// Returns the log's first LSN afterwards.
    ///
    /// A segment's own time (the turn-time high-water mark at its last
    /// record) says nothing about records after its last turn: a
    /// configuration record, such as the first `Deployment` of a young
    /// node, has no logical time, and the mark it gets is that of an older
    /// turn, or 0. Such a record is at most as old as the next turn after
    /// it. So a segment is past retention only when a later segment holds a
    /// turn newer than everything in it and that later segment, too, is
    /// entirely older than the cutoff; without a later turn it is kept.
    pub fn compact(&self, storage: &StorageConfig) -> Result<Lsn, ApiError> {
        self.compact_with(storage, true, None)
    }

    /// [`Node::compact`]; with `always_index` false the index rows are
    /// compacted only when a segment was deleted. Those deletes take the
    /// store lock; the disk loop must not take it every minute while a
    /// released hold has nothing left to delete (perf review R2-cost). The
    /// hourly pass skips them too unless an ingress key is past TTL or a
    /// local receipt or saved call outcome is below the floor. Those probes
    /// use indexes, not a scan of `trees` (#162, #196).
    fn compact_with(
        &self,
        storage: &StorageConfig,
        always_index: bool,
        snapshot_hwm: Option<u64>,
    ) -> Result<Lsn, ApiError> {
        let dir = storage
            .data_dir
            .join("branches")
            .join(self.branch())
            .join("log");
        let starts = kronik_log::segment_starts(&dir).map_err(|e| io_err("log", e))?;
        let store_err =
            |e: kronik_store::StoreError| ApiError::new(ErrorCode::Internal, e.to_string());
        let hwm = self.store().db().time_hwm().map_err(store_err)?;
        let cutoff = history_cutoff(hwm, storage.history);
        let ranges = self.store().db().segments().map_err(store_err)?;
        let all = list(&storage.data_dir, self.branch());
        let newest_snapshot = all.last().map(|(_, m)| m.lsn);
        let mut first = starts.first().copied().unwrap_or(1);
        let was_first = first;
        // A segment goes only when the window's base covers it: every fork
        // point in the window keeps a snapshot at or before it (#66).
        let base = self.retention_plan_now(storage, &all, first)?.base;
        // Nor while a turn open in the live state or in a snapshot began in
        // it: its re-run reads that TurnBegin from the log (#35).
        let pin = self.open_turn_pin(&all)?;
        // A rebuild may still have to cross the newest rebase switch from
        // before its base (ADR 0017): keep everything until a snapshot at or
        // after the switch exists.
        let rebase_hold = self.rebase_blocked()
            || self
                .last_rebase()?
                .is_some_and(|(r, _)| newest_snapshot.is_none_or(|n| n < r));
        let (free, now) = (self.measured_disk_free(), self.env.clock.wall_ms());
        let holds = [self.retention_hold(), &**self.ship_hold()]
            .map(|hold| (hold, hold.released(free, now)));
        // Closed segments only: never the newest (active) one, oldest first.
        // First decide which go, then make the databases not need them, then
        // delete (m6-storage §5): a crash anywhere in between leaves the log
        // whole or a prefix shorter, and every database ahead of it.
        let mut doomed: Vec<(Lsn, Lsn, [Option<Lsn>; 2])> = Vec::new();
        // The segments only the open-turn pin keeps: every other rule would
        // delete them. They are counted, not deleted.
        let mut held: Vec<Lsn> = Vec::new();
        for w in starts.windows(2).take_while(|_| !rebase_hold) {
            let (start, next) = (w[0], w[1]);
            let pinned = pin.as_ref().is_some_and(|p| start >= p.segment);
            let last_lsn = next - 1;
            let Some(&(_, _, last_time)) = ranges.iter().find(|(s, _, _)| *s == start) else {
                break;
            };
            // An upper bound for the time of every record in this segment:
            // the time mark of the first later segment whose mark is
            // higher, which holds the first turn after this segment.
            let bound = ranges
                .iter()
                .filter(|(s, _, _)| *s > start)
                .map(|&(_, _, t)| t)
                .find(|t| *t > last_time);
            let covered = base.is_some_and(|l| l >= last_lsn);
            if bound.is_none_or(|b| b >= cutoff) || !covered {
                break;
            }
            let floors = holds.map(|(hold, _)| hold.floor().filter(|f| last_lsn > *f));
            if std::iter::zip(holds, floors).any(|((_, gave_way), f)| f.is_some() && !gave_way) {
                break;
            }
            if pinned {
                held.push(start);
                continue;
            }
            doomed.push((start, next, floors));
        }
        self.note_retention_pin(storage, &dir, pin, &held);
        if let Some(&(_, next, _)) = doomed.last() {
            self.raise_idle_markers(next - 1)?;
            #[cfg(test)]
            if CRASH_AFTER_RAISE.with(std::cell::Cell::get) {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "test crash after the raise",
                ));
            }
        }
        for (start, next, [audit_floor, ship_floor]) in doomed {
            let last_lsn = next - 1;
            if let Some(floor) = audit_floor {
                tracing::warn!(
                    floor,
                    start,
                    last_lsn,
                    "retention released the audit hold: free disk is below [audit] hold_release \
                     or the hold is older than max_hold; the export records the gap"
                );
            }
            if let Some(floor) = ship_floor {
                tracing::warn!(
                    floor,
                    start,
                    last_lsn,
                    "retention released the ship hold: free disk is below [ship] hold_release; \
                     the bucket does not have this segment"
                );
            }
            match kronik_log::delete_segment(&dir, start) {
                // Deleted by a pass under the snapshot lock while this one
                // (a test's direct call) ran without it.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                r => r.map_err(|e| io_err("segment", e))?,
            }
            tracing::info!(start, last_lsn, "deleted a segment past retention");
            first = next;
            #[cfg(test)]
            if CRASH_AFTER_DELETE.with(std::cell::Cell::get) {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "test crash after a delete",
                ));
            }
        }
        // Disk loop: index rows follow only when a segment was deleted (R2).
        if first == was_first && !always_index {
            return Ok(first);
        }
        // A turn may have advanced the live mark while the snapshot was
        // hashed and published. Its retention pass must keep every response
        // still inside the TTL in the copy (#1762).
        let ingress_before = snapshot_hwm
            .unwrap_or(hwm)
            .saturating_sub(self.cfg.ingress_ttl.as_millis() as u64);
        // No segment went, no ingress key is past TTL, and no delivery is
        // below the floor: do not hold the store lock for the deletes
        // (#162, #196). A crash after the segment delete and before this
        // leaves those rows until the next segment deletion, an expired
        // ingress key, or a delivery still below the floor.
        let deliveries_before = self
            .store()
            .db()
            .has_deliveries_before(first)
            .map_err(store_err)?;
        if first != was_first
            || self
                .store()
                .db()
                .has_ingress_before(ingress_before)
                .map_err(store_err)?
            || deliveries_before
        {
            // A segment the index has and the listing lacks went in an
            // earlier pass, whose directory fsync may have failed after the
            // unlink: its rows go only once the delete is durable (#1558).
            if ranges
                .first()
                .is_some_and(|&(start, _, _)| start < was_first)
            {
                crate::durable::sync(&dir).map_err(|e| io_err("log", e))?;
            }
            self.db_compactions
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.store()
                .db()
                .compact(first, ingress_before)
                .map_err(store_err)?;
        }
        // The pins of the saved responses compaction deleted (M26 §5.4).
        // ... and of saved call outcomes below the blob floor.
        let floor = if self.blobs.is_some() {
            self.blob_floor()?
        } else {
            first
        };
        self.store()
            .db()
            .prune_blob_pins(floor)
            .map_err(store_err)?;
        Ok(first)
    }
}

/// Takes a snapshot every `snapshot_interval` when something was applied
/// since the last one (its own marker does not count), after running again
/// the failed deletes of deferred erasures (#1662), then empties the WAL of
/// the actor databases that did not change in that interval.
pub(crate) async fn snapshot_loop(node: std::sync::Weak<Node>, interval: Duration) {
    // What was applied an interval ago, and the pass that covered it already:
    // an idle node does not open its databases again.
    let Some(mut idle_since) = node.upgrade().map(|n| n.store().applied.get()) else {
        return;
    };
    let mut checkpointed = None;
    loop {
        let Some(n) = node.upgrade() else { return };
        let sleep = n.env.clock.sleep(interval);
        drop(n);
        sleep.await;
        let Some(n) = node.upgrade() else { return };
        if n.fatal().is_some() {
            return;
        }
        if let Err(e) = n.snapshot_if_changed("interval").await {
            tracing::warn!(error = %e.message, "scheduled snapshot failed");
        }
        if checkpointed != Some(idle_since) {
            n.checkpoint_idle_sql(idle_since).await;
            checkpointed = Some(idle_since);
        }
        idle_since = n.store().applied.get();
    }
}

#[cfg(test)]
mod follower_tests;

#[cfg(test)]
mod retention_tests;

#[cfg(test)]
mod plan_tests;

#[cfg(test)]
mod install_tests;

/// `keys/secrets.db` from a snapshot, when that file is missing. The bytes
/// are fsynced and the directory entry is fsynced before this returns; a
/// failure leaves no file a later start would skip.
fn install_snapshot_secrets(snapshot: &Path, data: &Path) -> Result<(), String> {
    let src = snapshot.join("secrets.db");
    let keys = data.join("keys");
    let dest = keys.join("secrets.db");
    if !src.exists() || dest.exists() {
        return Ok(());
    }
    crate::durable::create_dir_all(data, &keys).map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&src).map_err(|e| e.to_string())?;
    write_synced(&dest, &bytes).map_err(|e| e.to_string())
}
