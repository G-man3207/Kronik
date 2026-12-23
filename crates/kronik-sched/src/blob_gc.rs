//! The blob collector (M25 slice B11; M26 §6, ADR 0120): which blob files
//! of main's store something keeps, and a pass that deletes the others.
//!
//! The roots of a pass ([`NodeRoots`]):
//!
//! - the index (`state.db`): blobs the state keeps (pins; M26 adds holds),
//!   and blobs a record at or after the *floor* references;
//! - every kept snapshot's `blobs.idx` (the blobs its state roots);
//! - every fork's `blobs.roots` (the blobs its base state roots);
//! - the store's leases and claims ([`kronik_blob::BlobStore::sweep`]).
//!
//! `floor = min(first LSN of main's log, fork_lsn + 1 of every fork, the
//! floor of every floor lease)` (M26 §6.2).
//!
//! A pass runs after every retention pass, every `[blobs] gc_interval`, and
//! on `kronik blobs gc`; never during startup recovery (the loop starts with
//! the node). After the sweep it deletes the index rows that no root keeps
//! and whose file is gone (M26 §5.4 step 3, done here so that the dry run
//! can still say why a file without roots has none).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_blob::{BlobError, BlobId, Roots, Space, SweepReport};
/// The store's options and reader, for the API.
pub use kronik_blob::{BlobReader, SweepOptions};
use kronik_core::authority::{AuthLease, Authority};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::Lsn;
use kronik_core::sync::lock;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;

use crate::Node;
use crate::node::internal;
use crate::snapshots::{BlobTotals, Manifest};

/// The file a snapshot carries its blob roots in (M26 §7).
pub const SNAPSHOT_INDEX: &str = "blobs.idx";
/// The file a fork carries its base state's blob roots in (ADR 0120 §4).
pub const FORK_ROOTS: &str = "blobs.roots";

/// What a pass found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcOutcome {
    pub report: SweepReport,
    /// The floor of the pass: records at or after it are roots.
    pub floor: Lsn,
    /// Index rows the pass deleted (their files were gone).
    pub forgotten: u64,
    /// A dry run's files without a root, each with why (ADR 0120 §6).
    pub unrooted: Vec<Unrooted>,
}

/// Why a blob file has no root (ADR 0120 §6, M26 §6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnrootedReason {
    /// No committed record ever referenced it: a turn that failed or never
    /// returned or kept what it wrote, a crash before the commit.
    Loose,
    /// Its last holder released it, no record referenced it after that, and
    /// that record is below the floor now (M26).
    Released,
    /// Its last reference is below the floor, and nothing in the state
    /// keeps it.
    OutOfRetention,
    /// Its subject was erased through its key version.
    Erased,
}

impl UnrootedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            UnrootedReason::Loose => "loose",
            UnrootedReason::Released => "released",
            UnrootedReason::OutOfRetention => "out-of-retention",
            UnrootedReason::Erased => "erased",
        }
    }
}

/// A file a dry run found without a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unrooted {
    pub hash: String,
    /// The file's bytes on disk.
    pub bytes: u64,
    pub reason: UnrootedReason,
    /// The previous pass found it without a root too: the next pass deletes
    /// it.
    pub candidate: bool,
    /// From the index, when a record referenced it.
    pub size: Option<u64>,
    pub subject: Option<String>,
    pub last_ref_lsn: Option<Lsn>,
    /// The actor (`kind/key`) that released it last, and that record's LSN.
    pub released_by: Option<(String, Lsn)>,
}

/// The collector's state on the node.
#[derive(Default)]
pub(crate) struct GcState {
    /// Wakes the loop: a retention pass finished.
    pub(crate) wake: Arc<tokio::sync::Notify>,
    /// The last pass that deleted (not a dry run).
    pub(crate) last: Mutex<Option<GcOutcome>>,
    /// The erasures the collector is done with, through this LSN
    /// (`blob_erasure`); `None` until read from the data directory.
    pub(crate) erasures_swept: Mutex<Option<Lsn>>,
    /// A later pass is asked for already (`blob_erasure`).
    pub(crate) retry: std::sync::atomic::AtomicBool,
    /// Held by an erasure from before its record until its own deletion of
    /// its blobs' files is done; a pass reads what it is for under it, so it
    /// never deletes, uncounted, a file the erasure is about to count.
    pub(crate) erasing: tokio::sync::Mutex<()>,
}

/// A blob store error as the API reports it: `STORAGE_CORRUPT` for a file
/// that fails a check, `BLOB_STORE_FULL` for a full store. A refused
/// deletion keeps the original authority error.
pub fn blob_error(e: BlobError) -> ApiError {
    match e {
        BlobError::Authority(error) => error,
        BlobError::Corrupt { .. } => ApiError::new(ErrorCode::StorageCorrupt, e.to_string()),
        e if e.is_store_full() => ApiError::new(ErrorCode::BlobStoreFull, e.to_string()),
        _ => ApiError::new(ErrorCode::Internal, e.to_string()),
    }
}

/// Writes `ids` (hash text, sorted) as a roots file: `header` first, then
/// one identity per line, durably ([`crate::durable::write_synced`]).
pub(crate) fn write_roots_file(
    path: &Path,
    header: Option<&str>,
    ids: &[String],
) -> std::io::Result<()> {
    let mut text = String::new();
    if let Some(header) = header {
        text.push_str(header);
        text.push('\n');
    }
    for id in ids {
        text.push_str(id);
        text.push('\n');
    }
    crate::durable::write_synced(path, text.as_bytes())
}

fn read_roots_file(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

fn invalid_roots(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {why}", path.display()),
    )
}

fn roots_error(e: io::Error) -> ApiError {
    if e.kind() == io::ErrorKind::InvalidData {
        ApiError::new(ErrorCode::StorageCorrupt, e.to_string())
    } else {
        internal(e)
    }
}

fn parse_roots(path: &Path, lines: std::str::Lines<'_>) -> io::Result<Vec<BlobId>> {
    let mut ids = Vec::new();
    for line in lines {
        let id = BlobId::parse(line).map_err(|_| invalid_roots(path, "invalid blob ID"))?;
        if ids.last().is_some_and(|last| *last >= id) {
            return Err(invalid_roots(path, "blob IDs are not strictly increasing"));
        }
        ids.push(id);
    }
    Ok(ids)
}

/// The snapshot's blob roots, checked against the manifest before use.
pub fn snapshot_roots(dir: &Path, manifest: &Manifest) -> io::Result<Vec<BlobId>> {
    let path = dir.join(SNAPSHOT_INDEX);
    let mut entries = manifest.files.iter().filter(|f| f.path == SNAPSHOT_INDEX);
    let Some(text) = read_roots_file(&path)? else {
        if entries.next().is_none() && manifest.blobs == BlobTotals::default() {
            return Ok(Vec::new());
        }
        return Err(invalid_roots(&path, "missing snapshot blob index"));
    };
    let mut hash = blake3::Hasher::new();
    hash.update(text.as_bytes());
    if !entries.next().is_some_and(|file| file.matches(&hash)) || entries.next().is_some() {
        return Err(invalid_roots(&path, "index does not match the manifest"));
    }
    let ids = parse_roots(&path, text.lines())?;
    if ids.len() as u64 != manifest.blobs.count {
        return Err(invalid_roots(
            &path,
            "blob count does not match the manifest",
        ));
    }
    Ok(ids)
}

/// A fork of `<data>/branches`: its fork LSN and the blobs its base state
/// roots.
struct ForkRoots {
    name: OsString,
    fork_lsn: Option<Lsn>,
    ids: Vec<BlobId>,
}

/// The fork LSN of a fork directory: the header of its `blobs.roots`, or
/// the `fork_lsn` of its `proposal.json` (a fork from before blobs).
fn fork_of(dir: &Path, name: OsString) -> io::Result<Option<ForkRoots>> {
    let roots = dir.join(FORK_ROOTS);
    if let Some(text) = read_roots_file(&roots)? {
        let (header, ids) = text
            .split_once('\n')
            .ok_or_else(|| invalid_roots(&roots, "missing fork_lsn header"))?;
        let fork_lsn = header
            .strip_prefix("fork_lsn ")
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<Lsn>().ok())
            .filter(|&lsn| lsn < Lsn::MAX)
            .ok_or_else(|| invalid_roots(&roots, "invalid fork_lsn header"))?;
        return Ok(Some(ForkRoots {
            name,
            fork_lsn: Some(fork_lsn),
            ids: parse_roots(&roots, ids.lines())?,
        }));
    }
    #[derive(serde::Deserialize)]
    struct Proposal {
        fork_lsn: Lsn,
    }
    let proposal = dir.join("proposal.json");
    let bytes = match std::fs::read(&proposal) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("{}: {e}", proposal.display()),
            ));
        }
    };
    Ok(Some(ForkRoots {
        name,
        fork_lsn: serde_json::from_slice::<Proposal>(&bytes)
            .ok()
            .map(|p| p.fork_lsn),
        ids: Vec::new(),
    }))
}

/// The forks of `<data>/branches` (every branch but `branch`). A directory
/// with neither `blobs.roots` nor `proposal.json` is no fork: a creation
/// that stopped before its first record, with no state to keep. It is
/// skipped with a warning, rather than keeping every record the log holds
/// for as long as it lies there.
fn forks(data: &Path, branch: &str) -> Result<Vec<ForkRoots>, ApiError> {
    let branches = data.join("branches");
    let listing = |e| internal(format!("listing {}: {e}", branches.display()));
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&branches).map_err(listing)? {
        let entry = entry.map_err(listing)?;
        let name = entry.file_name();
        if name == branch {
            continue;
        }
        let dir = entry.path();
        let metadata = dir
            .metadata()
            .map_err(|e| internal(format!("{}: {e}", dir.display())))?;
        if !metadata.is_dir() {
            continue;
        }
        if let Some(fork) = fork_of(&dir, name).map_err(roots_error)? {
            out.push(fork);
        } else {
            tracing::warn!(
                dir = %dir.display(),
                "a branch directory without blobs.roots or proposal.json is not a fork; its blobs are not kept"
            );
        }
    }
    Ok(out)
}

/// The roots of one pass over main's store.
struct NodeRoots {
    node: Arc<Node>,
    floor: Lsn,
    /// A pin source left out of the roots: only the simulator's mutation
    /// "a sweep that ignores timers" sets it.
    ignored: Option<i64>,
    /// Snapshots' and forks' roots, read when the pass began.
    other: BTreeSet<BlobId>,
    /// Every erased subject and the last key version erased, when the pass
    /// began (`SweepOptions::erased_now`).
    erased: std::collections::HashMap<String, u32>,
}

/// Whether `erased` (subject → the last key version erased) covers a blob
/// of `subject` with `version`.
fn erased_through(
    erased: &std::collections::HashMap<String, u32>,
    subject: &str,
    version: u32,
) -> bool {
    erased.get(subject).is_some_and(|last| version <= *last)
}

impl Roots for NodeRoots {
    fn shard(&mut self, shard: u8) -> Result<BTreeSet<BlobId>, BlobError> {
        let hex = format!("{shard:02x}");
        let rooted = self
            .node
            .store()
            .db()
            .rooted_blobs_in_shard(&hex, self.floor, self.ignored)
            .map_err(|e| BlobError::io("reading blob roots", std::io::Error::other(e)))?;
        let mut out: BTreeSet<BlobId> = rooted
            .iter()
            .map(|hash| BlobId::parse(hash))
            .collect::<Result<_, _>>()?;
        out.extend(
            self.other
                .iter()
                .filter(|id| id.digest()[0] == shard)
                .copied(),
        );
        Ok(out)
    }

    fn erased(&self, subject: &str, key_version: u32) -> bool {
        erased_through(&self.erased, subject, key_version)
    }
}

impl Node {
    /// The data directory: the storage config's, or the blob store's on a
    /// node that keeps no snapshots (a cluster's shard above 0, M16).
    fn blob_data_dir(&self) -> Result<PathBuf, ApiError> {
        self.storage_config()
            .map(|s| s.data_dir.clone())
            .or_else(|| self.blobs.as_ref().map(|b| b.data_dir().to_path_buf()))
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "the node has no data directory"))
    }

    /// The floor of a pass now (M26 §6.2).
    pub fn blob_floor(&self) -> Result<Lsn, ApiError> {
        self.blob_floor_and_forks().map(|(floor, _)| floor)
    }

    fn blob_floor_and_forks(&self) -> Result<(Lsn, Vec<ForkRoots>), ApiError> {
        let data = self.blob_data_dir()?;
        let mut floor = crate::snapshots::log_first_in(&data, self.branch())?;
        // Tests and the simulator only: retention as if compaction had kept
        // the last `lag` records (a lag over the log changes nothing).
        if let Some(lag) = self.cfg.blobs.as_ref().and_then(|b| b.gc_floor_lag) {
            floor = floor.max(self.applied_lsn().saturating_add(1).saturating_sub(lag));
        }
        let forks = forks(&data, self.branch())?;
        for fork in &forks {
            // A fork whose point cannot be read keeps every record the log
            // holds: the floor goes to the start.
            floor = floor.min(
                fork.fork_lsn
                    .and_then(|lsn| lsn.checked_add(1))
                    .unwrap_or(1),
            );
        }
        if let Some(store) = &self.blobs
            && let Some(lease) = store.leases().lowest_floor()
        {
            floor = floor.min(lease);
        }
        Ok((floor.max(1), forks))
    }

    /// Every kept snapshot's and every fork's blob roots.
    fn other_blob_roots(&self, forks: Vec<ForkRoots>) -> Result<BTreeSet<BlobId>, ApiError> {
        let data = self.blob_data_dir()?;
        let mut out = BTreeSet::new();
        for (dir, manifest) in
            crate::snapshots::try_list(&data, self.branch(), true).map_err(internal)?
        {
            out.extend(snapshot_roots(&dir, &manifest).map_err(roots_error)?);
        }
        for fork in forks {
            out.extend(fork.ids);
        }
        Ok(out)
    }

    /// An operator's pass: commit the intent before admitting any deletion.
    pub async fn blob_gc_authorized(
        &self,
        immediate: bool,
        audit: pb::Audit,
        authority: AuthLease,
    ) -> Result<Option<GcOutcome>, ApiError> {
        let node = self.arc()?;
        self.authorized_effect(authority.clone(), move || async move {
            let intent = node
                .audit_event_record_waiting(
                    "blobs.gc",
                    "main",
                    [("immediate".into(), immediate.to_string())].into(),
                    audit,
                )
                .await?;
            let Record::AuditEvent(mut failed) = intent.clone() else {
                return Err(internal("Invalid blob GC intent"));
            };
            node.commit_authorized(intent, authority.clone()).await?;
            let options = SweepOptions {
                immediate,
                ..SweepOptions::default()
            };
            let result = node.blob_gc_pass(options, Some(authority.as_ref())).await;
            if let Err(error) = &result {
                failed.action = "blobs.gc.failed".into();
                failed
                    .details
                    .insert("code".into(), error.code.as_str().into());
                node.commit(Record::AuditEvent(failed)).await?;
            }
            result
        })
        .await
    }

    /// An automatic collector pass or a dry run. `None` when blobs are off.
    pub async fn blob_gc(&self, options: SweepOptions) -> Result<Option<GcOutcome>, ApiError> {
        self.blob_gc_pass(options, None).await
    }

    async fn blob_gc_pass(
        &self,
        options: SweepOptions,
        authority: Option<&dyn Authority>,
    ) -> Result<Option<GcOutcome>, ApiError> {
        let Some(store) = self.blobs.clone() else {
            return Ok(None);
        };
        // After a fatal error a record may be appended and not applied, its
        // blobs' leases gone: the index would not root them.
        if let Some(fatal) = self.fatal() {
            return Err(ApiError::new(ErrorCode::Unavailable, fatal));
        }
        let node = self.arc()?;
        let started = self.env.clock.monotonic();
        let (floor, forks) = self.blob_floor_and_forks()?;
        let other = self.other_blob_roots(forks)?;
        // A writer whose part file could not be deleted is live until it is
        // (#1637): the delete is tried again before the writers are read.
        if !options.dry_run {
            store
                .retry_part_deletes(authority)
                .await
                .map_err(blob_error)?;
        }
        // The erasures this pass is for (M26 §9.3): it deletes their
        // subjects' files without a root at once, and every such file of a
        // fork space. The writers at the start may still name more.
        let (loose, writing, erased) = {
            let _quiet = self.blob_gc.erasing.lock().await;
            let loose = if options.dry_run {
                Vec::new()
            } else {
                self.loose_erasures().await?
            };
            let erased: std::collections::HashMap<String, u32> = self
                .store()
                .db()
                .erasures()
                .map_err(internal)?
                .into_iter()
                .collect();
            (loose, store.live_writers(), erased)
        };
        let options = SweepOptions {
            erased_now: options.erased_now || !loose.is_empty(),
            ..options
        };
        let ignored = self
            .cfg
            .blobs
            .as_ref()
            .is_some_and(|b| b.mutation_sweep_ignores_timers)
            .then_some(kronik_store::db::blob_source::TIMER);
        let mut roots = NodeRoots {
            node,
            floor,
            ignored,
            other,
            erased: erased.clone(),
        };
        let report = store
            .sweep(&Space::Main, &mut roots, options, authority)
            .await
            .map_err(blob_error)?;
        if options.erased_now
            && !options.dry_run
            && let Some(storage) = self.storage_config()
        {
            let is_erased =
                move |subject: &str, version: u32| erased_through(&erased, subject, version);
            for space in
                crate::blob_erasure::fork_spaces(&*self.env.fs, &storage.data_dir, self.branch())
                    .await?
            {
                let (files, bytes) = store
                    .delete_erased_subjects(&space, &is_erased, authority)
                    .await
                    .map_err(blob_error)?;
                if files > 0 {
                    tracing::info!(?space, files, bytes, "deleted the files of erased subjects");
                }
            }
        }
        let mut forgotten = 0;
        let mut unrooted = Vec::with_capacity(report.unrooted.len());
        for file in &report.unrooted {
            let hash = file.id.to_string();
            let row = self.store().db().blob(&hash).map_err(internal)?;
            let released = self.store().db().released_by(&hash).map_err(internal)?;
            let reason = match &row {
                None => UnrootedReason::Loose,
                Some(row) if row.erased => UnrootedReason::Erased,
                // The release was its last reference (a RELEASE is one).
                Some(row)
                    if released
                        .as_ref()
                        .is_some_and(|(_, _, lsn)| *lsn >= row.last_ref_lsn) =>
                {
                    UnrootedReason::Released
                }
                Some(_) => UnrootedReason::OutOfRetention,
            };
            unrooted.push(Unrooted {
                hash,
                bytes: file.bytes,
                reason,
                candidate: file.candidate,
                size: row.as_ref().map(|r| r.size),
                subject: row.as_ref().and_then(|r| r.subject.clone()),
                last_ref_lsn: row.as_ref().map(|r| r.last_ref_lsn),
                released_by: released.map(|(kind, key, lsn)| (format!("{kind}/{key}"), lsn)),
            });
        }
        kronik_metrics::set(
            "kronik_blob_leases",
            &[],
            store.leases().holders().len() as f64,
        );
        if !options.dry_run {
            let unrooted = self.store().db().unrooted_blobs(floor).map_err(internal)?;
            // An erased blob's row stays while the bucket still has its
            // object: privacy status ties the object to its subject through
            // it until the shipper has deleted it (ADR 0122 §4).
            let shipped = kronik_store::ship_blobs::shipped_names(&self.blob_data_dir()?)
                .map_err(internal)?;
            let mut gone = Vec::new();
            for hash in unrooted {
                let Ok(id) = BlobId::parse(&hash) else {
                    continue;
                };
                if shipped.contains(&id.file_name())
                    && self
                        .store()
                        .db()
                        .blob(&hash)
                        .map_err(internal)?
                        .is_some_and(|row| row.erased)
                {
                    continue;
                }
                if !store
                    .contains(&Space::Main, &id)
                    .await
                    .map_err(blob_error)?
                {
                    gone.push(hash);
                }
            }
            if let Some(authority) = authority {
                authority.check()?;
            }
            forgotten = self
                .store()
                .db()
                .forget_blobs(&gone, floor)
                .map_err(internal)?;
            kronik_metrics::set("kronik_blob_objects", &[], report.objects as f64);
            kronik_metrics::set("kronik_blob_bytes", &[], report.bytes as f64);
            kronik_metrics::set("kronik_blob_gc_candidates", &[], report.candidates as f64);
            kronik_metrics::inc("kronik_blob_gc_runs_total", &[]);
            kronik_metrics::add("kronik_blob_gc_deleted_total", &[], report.deleted);
            kronik_metrics::add(
                "kronik_blob_gc_freed_bytes_total",
                &[],
                report.deleted_bytes,
            );
            kronik_metrics::observe(
                "kronik_blob_gc_duration_seconds",
                &[],
                self.env.clock.monotonic().saturating_sub(started),
            );
        }
        let outcome = GcOutcome {
            report,
            floor,
            forgotten,
            unrooted,
        };
        if !options.dry_run {
            *lock(&self.blob_gc.last) = Some(outcome.clone());
            self.loose_swept(&loose, &writing).await?;
        }
        Ok(Some(outcome))
    }

    /// Writes `branches/<fork>/blobs.roots` for a fork created at
    /// `fork_lsn` (ADR 0120 §4): a `fork_lsn <n>` header, then the blobs
    /// its base state roots. For a fork of the applied state that is the
    /// state's roots now; for an earlier point, which this node does not
    /// keep a state of, every blob of the index first referenced at or
    /// before it, a superset. Main's collector keeps them, and the records
    /// after the fork point, while the fork exists. Nothing when blobs are
    /// off.
    pub fn write_fork_roots(&self, fork_dir: &Path, fork_lsn: Lsn) -> Result<(), ApiError> {
        if self.blobs.is_none() {
            return Ok(());
        }
        let at_head = fork_lsn >= self.applied_lsn();
        let ids = {
            let db = self.store().db();
            if at_head {
                db.state_blob_roots()
            } else {
                db.blobs_referenced_through(fork_lsn)
            }
        }
        .map_err(internal)?;
        write_roots_file(
            &fork_dir.join(FORK_ROOTS),
            Some(&format!("fork_lsn {fork_lsn}")),
            &ids,
        )
        .map_err(internal)
    }

    /// `kronik blobs gc --dry-run --verify` (M26 §6.6): the differences
    /// between the index's pins and the rows they mirror, which should
    /// always be empty. An open turn's references come from its
    /// `TurnBegin`, read from the log. Empty when blobs are off.
    pub async fn blob_pin_drift(&self) -> Result<Vec<kronik_store::db::PinDrift>, ApiError> {
        if self.blobs.is_none() {
            return Ok(Vec::new());
        }
        let floor = self.blob_floor()?;
        let open = self.store().db().open_turns().map_err(internal)?;
        let mut refs = std::collections::BTreeMap::new();
        for turn in open {
            let c =
                self.reader().read_at(turn.pos).await.map_err(|e| {
                    internal(format!("reading the open turn at lsn {}: {e}", turn.lsn))
                })?;
            let hashes: Vec<String> = kronik_proto::blobs::refs(&c.record)
                .into_iter()
                .map(|r| r.hash.clone())
                .collect();
            refs.insert(turn.execution_id, hashes);
        }
        self.store()
            .db()
            .blob_pin_drift(floor, &refs)
            .map_err(internal)
    }

    /// The last pass that deleted, for `kronik blobs status`.
    pub fn blob_gc_last(&self) -> Option<GcOutcome> {
        lock(&self.blob_gc.last).clone()
    }

    /// Wakes the collector after a retention pass.
    pub(crate) fn wake_blob_gc(&self) {
        self.blob_gc.wake.notify_one();
    }
}

/// What `kronik blobs status` shows (M25 §15).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobStatus {
    /// `[blobs]` is on.
    pub enabled: bool,
    /// Blobs of the index (every blob a record within retention or the
    /// state references, not erased) and their bytes.
    pub indexed: u64,
    pub indexed_bytes: u64,
    /// The floor now: records at or after it keep their blobs.
    pub floor: Option<Lsn>,
    /// Live leases.
    pub leases: u64,
    /// Free bytes of the data directory's file system, `[blobs]
    /// disk_reserve`, and whether new blobs are refused.
    pub free_bytes: Option<u64>,
    pub reserve_bytes: u64,
    pub below_reserve: bool,
    /// The collector's last pass that deleted (not a dry run).
    pub last_gc: Option<GcOutcome>,
}

/// What keeps a blob, for `kronik blobs inspect` (M26 §6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobRoot {
    /// A record at or after the floor references it.
    Log { last_ref_lsn: Lsn, floor: Lsn },
    /// An actor (`kind/key`) holds it, since the record at `lsn` (M26).
    Held { actor: String, lsn: Lsn },
    /// A row of the state pins it.
    Pin {
        source: &'static str,
        owner: String,
        lsn: Lsn,
    },
    /// A kept snapshot's `blobs.idx` lists it.
    Snapshot { lsn: Lsn },
    /// A fork's `blobs.roots` lists it.
    Fork { name: String },
    /// A lease of this daemon holds it (a turn, an upload, a stream).
    Lease,
}

/// The state of a blob for `kronik blobs inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobState {
    /// In the index and in the store.
    Live,
    /// Its subject was erased through its key version.
    Erased,
    /// In the index, not in the store (`BLOB_MISSING`).
    Missing,
    /// In the store, not in the index: no record ever referenced it.
    Loose,
}

impl BlobState {
    pub fn as_str(self) -> &'static str {
        match self {
            BlobState::Live => "live",
            BlobState::Erased => "erased",
            BlobState::Missing => "missing",
            BlobState::Loose => "loose",
        }
    }
}

/// One blob, for `kronik blobs inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobInspection {
    pub hash: String,
    pub state: BlobState,
    /// The index's row, when a record referenced it.
    pub row: Option<kronik_store::db::BlobRow>,
    /// The file's bytes on disk, when it is in the store.
    pub file_bytes: Option<u64>,
    /// Whether its frames are sealed, when the file could be opened.
    pub sealed: Option<bool>,
    pub roots: Vec<BlobRoot>,
    /// With `verify`: whether the whole file checked out, and why not.
    pub verified: Option<Result<(), String>>,
}

impl Node {
    /// `kronik blobs status`.
    pub fn blob_status(&self) -> Result<BlobStatus, ApiError> {
        let Some(store) = &self.blobs else {
            return Ok(BlobStatus::default());
        };
        let (indexed, indexed_bytes) = self.store().db().blob_totals().map_err(internal)?;
        let below = store.below_reserve();
        Ok(BlobStatus {
            enabled: true,
            indexed,
            indexed_bytes,
            floor: self.blob_floor().ok(),
            leases: store.leases().holders().len() as u64,
            free_bytes: below.or_else(|| self.disk_free()),
            reserve_bytes: self.cfg.blobs.as_ref().map_or(0, |b| b.disk_reserve),
            below_reserve: below.is_some(),
            last_gc: self.blob_gc_last(),
        })
    }

    fn blob_id(hash: &str) -> Result<BlobId, ApiError> {
        BlobId::parse(hash).map_err(|_| {
            ApiError::new(
                ErrorCode::BadRequest,
                format!("{hash:?} is not a blob hash (b3:<64 hex> or b3s:<64 hex>)"),
            )
        })
    }

    fn blob_not_found(hash: &str) -> ApiError {
        ApiError::new(
            ErrorCode::BlobNotFound,
            format!("this node knows no blob {hash}"),
        )
    }

    /// `kronik blobs inspect`: what the index and the store know of `hash`,
    /// what keeps it, and with `verify` whether its whole file checks out.
    /// `BLOB_NOT_FOUND` when neither knows it (or blobs are off).
    pub async fn blob_inspect(&self, hash: &str, verify: bool) -> Result<BlobInspection, ApiError> {
        let id = Self::blob_id(hash)?;
        let hash = id.to_string();
        let Some(store) = self.blobs.clone() else {
            return Err(Self::blob_not_found(&hash));
        };
        let row = self.store().db().blob(&hash).map_err(internal)?;
        let present = store
            .contains(&Space::Main, &id)
            .await
            .map_err(blob_error)?;
        let state = match (&row, present) {
            (None, false) => return Err(Self::blob_not_found(&hash)),
            (None, true) => BlobState::Loose,
            (Some(r), _) if r.erased => BlobState::Erased,
            (Some(_), false) => BlobState::Missing,
            (Some(_), true) => BlobState::Live,
        };
        let mut file_bytes = None;
        let mut sealed = None;
        let mut verified = None;
        if present {
            let file = self
                .env
                .fs
                .open(
                    store.object_path(&Space::Main, &id),
                    kronik_core::env::OpenMode::Read,
                )
                .await
                .map_err(|e| internal(format!("opening the blob: {e}")))?;
            file_bytes = Some(
                file.len()
                    .await
                    .map_err(|e| internal(format!("reading the blob's length: {e}")))?,
            );
            if let Some(r) = row.as_ref().filter(|r| !r.erased) {
                let meta = kronik_blob::BlobMeta::from_pb(&kronik_proto::log::v1::BlobRef {
                    hash: r.hash.clone(),
                    size: r.size,
                    subject: r.subject.clone(),
                    key_version: r.key_version,
                })
                .map_err(blob_error)?;
                let access = self.sealer().blob_key_access();
                match store.reader(&Space::Main, &meta, &access).await {
                    Ok(reader) => {
                        sealed = Some(reader.is_sealed());
                        if verify {
                            verified =
                                Some(reader.verify(&access).await.map_err(|e| e.to_string()));
                        }
                    }
                    Err(e) if verify => verified = Some(Err(e.to_string())),
                    Err(_) => {}
                }
            }
        }
        let mut roots = Vec::new();
        let (floor, forks) = self.blob_floor_and_forks()?;
        if let Some(r) = &row
            && !r.erased
        {
            if r.last_ref_lsn >= floor {
                roots.push(BlobRoot::Log {
                    last_ref_lsn: r.last_ref_lsn,
                    floor,
                });
            }
            for (kind, key, lsn) in self.store().db().holders(&hash).map_err(internal)? {
                roots.push(BlobRoot::Held {
                    actor: format!("{kind}/{key}"),
                    lsn,
                });
            }
            for pin in self.store().db().blob_pins(&hash).map_err(internal)? {
                roots.push(BlobRoot::Pin {
                    source: kronik_store::db::blob_source::name(pin.source),
                    owner: pin.owner,
                    lsn: pin.lsn,
                });
            }
        }
        let data = self.blob_data_dir()?;
        for (dir, manifest) in
            crate::snapshots::try_list(&data, self.branch(), true).map_err(internal)?
        {
            if snapshot_roots(&dir, &manifest)
                .map_err(roots_error)?
                .binary_search(&id)
                .is_ok()
            {
                roots.push(BlobRoot::Snapshot { lsn: manifest.lsn });
            }
        }
        let mut names: Vec<_> = forks
            .into_iter()
            .filter(|fork| fork.ids.binary_search(&id).is_ok())
            .map(|fork| fork.name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        roots.extend(names.into_iter().map(|name| BlobRoot::Fork { name }));
        if store.leases().is_leased(&id) {
            roots.push(BlobRoot::Lease);
        }
        Ok(BlobInspection {
            hash,
            state,
            row,
            file_bytes,
            sealed,
            roots,
            verified,
        })
    }

    /// A reader of `hash`'s bytes for `kronik blobs get`, with its index
    /// row (its subject decides who may read it). The reader holds a lease
    /// on the blob, renewed until it is dropped (ADR 0120 §4).
    /// `BLOB_NOT_FOUND` for a blob the index does not know (or with blobs
    /// off), `SUBJECT_ERASED`, `BLOB_MISSING`.
    pub async fn blob_content(
        &self,
        hash: &str,
    ) -> Result<(kronik_store::db::BlobRow, BlobReader), ApiError> {
        let id = Self::blob_id(hash)?;
        let hash = id.to_string();
        let Some(store) = self.blobs.clone() else {
            return Err(Self::blob_not_found(&hash));
        };
        let row = self
            .store()
            .db()
            .blob(&hash)
            .map_err(internal)?
            .ok_or_else(|| Self::blob_not_found(&hash))?;
        let meta = Self::blob_meta(&row)?;
        // Before the file is opened: from here on no pass deletes it.
        let lease = store.leases().take("download");
        lease.add(id);
        lease.keep_alive(&self.env);
        let access = self.sealer().blob_key_access();
        let reader = store
            .reader(&Space::Main, &meta, &access)
            .await
            .map_err(|e| Self::read_error(&hash, e))?;
        Ok((row, reader.under(lease)))
    }

    /// Opens a whole copy of `meta` fetched from another shard's store
    /// with this node's keys (the member's keystore). `None` when that
    /// store has no file. Errors as for [`Node::blob_content`].
    pub async fn blob_copy(
        &self,
        meta: &kronik_blob::BlobMeta,
        file: Option<Arc<dyn kronik_core::env::File>>,
    ) -> Result<BlobReader, ApiError> {
        let opened = match file {
            Some(file) => {
                let access = self.sealer().blob_key_access();
                BlobReader::open(file, meta, &access).await
            }
            None => Err(BlobError::NotFound(meta.id)),
        };
        opened.map_err(|e| Self::read_error(&meta.id.to_string(), e))
    }

    /// The blob an index row names, to read it: `SUBJECT_ERASED` once its
    /// subject was erased.
    pub fn blob_meta(row: &kronik_store::db::BlobRow) -> Result<kronik_blob::BlobMeta, ApiError> {
        if row.erased {
            return Err(ApiError::new(
                ErrorCode::SubjectErased,
                format!("blob {} belonged to a subject that was erased", row.hash),
            ));
        }
        kronik_blob::BlobMeta::from_pb(&kronik_proto::log::v1::BlobRef {
            hash: row.hash.clone(),
            size: row.size,
            subject: row.subject.clone(),
            key_version: row.key_version,
        })
        .map_err(blob_error)
    }

    /// What a failure to open indexed blob `hash` for reading is.
    fn read_error(hash: &str, e: BlobError) -> ApiError {
        match e {
            BlobError::NotFound(_) => {
                kronik_metrics::inc("kronik_blob_missing_total", &[]);
                ApiError::new(
                    ErrorCode::BlobMissing,
                    format!("blob {hash} is in the index but not in the blob store"),
                )
            }
            BlobError::Erased => ApiError::new(
                ErrorCode::SubjectErased,
                format!("blob {hash} belonged to a subject that was erased"),
            ),
            BlobError::KeyMissing(_) => ApiError::new(ErrorCode::KeystoreIncomplete, e.to_string()),
            other => blob_error(other),
        }
    }
}

/// The collector's loop: a pass after every retention pass and every
/// `interval` (never when `interval` is zero: then only on demand).
pub(crate) async fn blob_gc_loop(node: std::sync::Weak<Node>, interval: Duration) {
    loop {
        // Wait without keeping the node alive.
        let (wake, env) = match node.upgrade() {
            Some(strong) => (strong.blob_gc.wake.clone(), strong.env.clone()),
            None => return,
        };
        if interval.is_zero() {
            wake.notified().await;
        } else {
            tokio::select! {
                biased;
                () = wake.notified() => {}
                () = env.clock.sleep(interval) => {}
            }
        }
        let Some(strong) = node.upgrade() else {
            return;
        };
        if strong.fatal().is_some() {
            return;
        }
        if let Err(e) = strong.blob_gc(SweepOptions::default()).await {
            tracing::warn!(error = %e.message, "the blob collector's pass failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest from before blobs (the v0.4.1 compatibility data) reads
    /// as a snapshot whose state roots no blob, and one with blobs keeps
    /// them through a round trip.
    #[test]
    fn a_manifest_from_before_blobs_reads_as_none() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../tests/compatibility/v0.4.1/data/snapshots/main/00000000000000000020/manifest.json",
        );
        let old: crate::snapshots::Manifest =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(
            snapshot_roots(path.parent().unwrap(), &old)
                .unwrap()
                .is_empty()
        );
        assert_eq!(old.blobs, crate::snapshots::BlobTotals::default());
        let new = crate::snapshots::Manifest {
            blobs: crate::snapshots::BlobTotals {
                count: 2,
                bytes: 300,
            },
            ..old
        };
        let text = serde_json::to_string(&new).unwrap();
        assert!(
            text.contains(r#""blobs":{"count":2,"bytes":300}"#),
            "{text}"
        );
        let back: crate::snapshots::Manifest = serde_json::from_str(&text).unwrap();
        assert_eq!(back, new);
    }

    /// A roots file lists identities one per line after an optional header;
    /// a fork without one has its point from `proposal.json`.
    #[test]
    fn roots_files_and_fork_points() {
        let dir = tempfile::tempdir().unwrap();
        let a = format!("b3:{}", "0a".repeat(32));
        let b = format!("b3s:{}", "ff".repeat(32));
        let fork = dir.path().join("branches/f1");
        std::fs::create_dir_all(&fork).unwrap();
        write_roots_file(
            &fork.join(FORK_ROOTS),
            Some("fork_lsn 41"),
            &[a.clone(), b.clone()],
        )
        .unwrap();
        let roots = fork_of(&fork, "f1".into()).unwrap().unwrap();
        assert_eq!(roots.fork_lsn, Some(41));
        let ids: Vec<String> = roots.ids.iter().map(|id| id.to_string()).collect();
        assert_eq!(ids, [a, b]);
        let proposal = dir.path().join("branches/p-1");
        std::fs::create_dir_all(&proposal).unwrap();
        std::fs::write(
            proposal.join("proposal.json"),
            br#"{"id": "p-1", "fork_lsn": 17, "status": "ready"}"#,
        )
        .unwrap();
        let from_proposal = fork_of(&proposal, "p-1".into()).unwrap().unwrap();
        assert_eq!(from_proposal.fork_lsn, Some(17));
        assert!(from_proposal.ids.is_empty());
        // Main is no fork; an unreadable fork point keeps everything.
        std::fs::create_dir_all(dir.path().join("branches/main")).unwrap();
        std::fs::create_dir_all(dir.path().join("branches/broken")).unwrap();
        let mut points: Vec<Option<Lsn>> = forks(dir.path(), "main")
            .unwrap()
            .into_iter()
            .map(|f| f.fork_lsn)
            .collect();
        points.sort();
        // `broken`, with neither file, is no fork (review L-4).
        assert_eq!(points, [Some(17), Some(41)]);
    }

    #[test]
    fn a_released_snapshot_needs_every_root_its_manifest_declares() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/compatibility/v0.5.0/data/snapshots/main/00000000000000000059");
        let mut manifest: Manifest =
            serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(snapshot_roots(&dir, &manifest).unwrap().len(), 3);
        manifest.blobs.count += 1;
        assert_eq!(
            snapshot_roots(&dir, &manifest).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
