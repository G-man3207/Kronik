//! Reseal via compaction (docs/design/m8-privacy.md §8): rewrite closed
//! segments so tagged plain values are sealed and erased subjects become
//! tombstones, then fix offsets and the state.db rows those records still
//! own (`kv`, queued timer and message bodies, saved responses, dead
//! letters).

use kronik_core::authority::AuthLease;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::Lsn;
use kronik_privacy::sealer::{Fill, ResealOp, Sealer};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::Node;
use crate::node::{OperationOrigin, store_err};

/// What `kronik privacy reseal` did, and a shard's part of it between the
/// members of a cluster.
#[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
pub struct ResealDone {
    /// False for a dry run, and when nothing needed rewriting.
    #[prost(bool, tag = "1")]
    pub started: bool,
    /// Closed segments rewritten, or that a dry run would rewrite.
    #[prost(uint64, tag = "2")]
    pub segments: u64,
    #[prost(uint64, tag = "3")]
    pub values_sealed: u64,
    #[prost(uint64, tag = "4")]
    pub tombstones: u64,
    /// Subjects' blob files sealed in place (M26 §9.4), or that a dry run
    /// would seal.
    #[prost(uint64, tag = "5")]
    pub blobs_sealed: u64,
}

impl ResealDone {
    pub(crate) fn add(&mut self, other: ResealDone) {
        self.started |= other.started;
        self.segments += other.segments;
        self.values_sealed += other.values_sealed;
        self.tombstones += other.tombstones;
        self.blobs_sealed += other.blobs_sealed;
    }
}

/// Last reseal's progress, plus segments whose shipped copy is still the
/// pre-reseal bytes (docs/design/m8-privacy.md §8).
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, prost::Message)]
pub struct ResealProgress {
    #[prost(uint64, tag = "1")]
    pub segments_done: u64,
    #[prost(uint64, tag = "2")]
    pub segments_total: u64,
    #[prost(uint64, tag = "3")]
    pub values_sealed: u64,
    #[prost(uint64, tag = "4")]
    pub tombstones: u64,
    /// Rewritten segments whose reseal is not finished: not yet replaced in
    /// object storage, or their rows in state.db not fixed yet.
    #[prost(uint64, tag = "5")]
    pub pending_segments: u64,
    /// Subjects' blob files the last reseal sealed (M26 §9.4).
    #[prost(uint64, tag = "6")]
    pub blobs_sealed: u64,
    /// Sealed blobs whose shipped object is still the plain file.
    #[prost(uint64, tag = "7")]
    pub pending_blobs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ProgressFile {
    segments_done: u64,
    segments_total: u64,
    values_sealed: u64,
    tombstones: u64,
    #[serde(default)]
    blobs_sealed: u64,
}

fn privacy_dir(data: &Path) -> PathBuf {
    data.join("privacy")
}

fn progress_path(data: &Path) -> PathBuf {
    privacy_dir(data).join("reseal.json")
}

fn reupload_dir(data: &Path) -> PathBuf {
    privacy_dir(data).join("reupload")
}

fn reupload_path(data: &Path, start: Lsn) -> PathBuf {
    reupload_dir(data).join(format!("{start:020}"))
}

/// Segments whose resealed image is renamed, or about to be renamed, into
/// place before `state.db` is fixed for it ([`journal_fix`]).
fn fix_dir(data: &Path) -> PathBuf {
    privacy_dir(data).join("reseal-fix")
}

fn fix_path(data: &Path, start: Lsn) -> PathBuf {
    fix_dir(data).join(format!("{start:020}"))
}

/// Journals the fix of `state.db` that a segment's resealed `image` needs
/// ([`StateDb::fix_reseal`](kronik_store::db::StateDb::fix_reseal)),
/// durably, before the image replaces the segment. Once the segment is
/// resealed no reseal finds it again, so a crash or an error between the
/// rename and the fix would leave the rows its turns own (state values,
/// queued bodies, saved responses, dead letters) plain, and the offsets of
/// its turns those of the old image, for good. The entry holds the image's
/// BLAKE3; the next start or reseal pass fixes the rows from the segment's
/// records when the segment is that image ([`Node::finish_reseal_fixes`]).
fn journal_fix(data: &Path, start: Lsn, image: &[u8]) -> std::io::Result<()> {
    crate::durable::create_dir_all(data, &fix_dir(data))?;
    let hash = blake3::hash(image).to_hex().to_string();
    crate::durable::write_synced(&fix_path(data, start), hash.as_bytes())
}

/// Drops the journal entry of `start`, durably: its fix is done.
fn clear_fix(data: &Path, start: Lsn) -> std::io::Result<()> {
    match crate::durable::remove_file(&fix_path(data, start)) {
        Ok(()) => crate::durable::sync(&fix_dir(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn retention_path(data: &Path) -> PathBuf {
    privacy_dir(data).join("keystore_retention_ms")
}

/// Writes the retention the shipper uses for keystore backups
/// ([`keystore_retention_ms`]), through the node's file system, so that a
/// simulated node writes it on its simulated disk, never on the host's. The
/// file is replaced whole (a synced temporary file, renamed): a crash in the
/// middle never leaves a shorter number, which the shipper would read as a
/// shorter retention. Best effort: a failure is a warning, and a missing
/// file means the default (30 days).
pub(crate) async fn publish_keystore_retention(env: &Env, data: &Path, retention_ms: u64) {
    let path = retention_path(data);
    let write = async {
        env.fs.create_dir_all(privacy_dir(data)).await?;
        let temp = path.with_extension("tmp");
        crate::durable::replace(&*env.fs, temp, path, retention_ms.to_string().into_bytes()).await
    };
    if let Err(e) = write.await {
        tracing::warn!(error = %e, "could not record keystore backup retention");
    }
}

/// `privacy.keystore_backup_retention` as published by the node, or 30 days.
pub fn keystore_retention_ms(data: &Path) -> u64 {
    std::fs::read_to_string(retention_path(data))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(30 * 86_400 * 1000)
}

/// Marks a rewritten segment so the shipper uploads it again. The file
/// holds the BLAKE3 of the bytes that must be shipped; a shipper that sees
/// a different file leaves the mark (the rename has not happened yet).
///
/// Durably, before the rewritten image replaces the segment
/// ([`kronik_log::prepare_segment_rewrite`]): once the segment is resealed
/// no reseal finds it again, so a mark lost to a crash or a power loss
/// after the rename would leave the shipped plain copy in the bucket.
pub fn mark_reupload(data: &Path, start: Lsn, bytes: &[u8]) -> std::io::Result<()> {
    crate::durable::create_dir_all(data, &reupload_dir(data))?;
    let hash = blake3::hash(bytes).to_hex().to_string();
    crate::durable::write_synced(&reupload_path(data, start), hash.as_bytes())
}

/// Whether `bytes` are the rewritten segment the mark is waiting to ship.
pub fn reupload_ready(data: &Path, start: Lsn, bytes: &[u8]) -> bool {
    let Ok(want) = std::fs::read_to_string(reupload_path(data, start)) else {
        return false;
    };
    blake3::hash(bytes).to_hex().to_string() == want.trim()
}

/// Whether a reseal mark exists for `start`. The shipper uses this to decide
/// whether it has to open the segment: [`reupload_ready`] compares the mark
/// with the bytes, so a missing mark means the segment is not waiting.
pub fn reupload_marked(data: &Path, start: Lsn) -> bool {
    reupload_path(data, start).is_file()
}

/// Drops the mark after a successful re-upload.
pub fn clear_reupload(data: &Path, start: Lsn) -> std::io::Result<()> {
    match std::fs::remove_file(reupload_path(data, start)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Rewritten segments whose shipped copy has not been replaced.
fn reupload_segments(data: &Path) -> BTreeSet<Lsn> {
    let Ok(entries) = std::fs::read_dir(reupload_dir(data)) else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .filter(|n| n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.parse::<Lsn>().ok())
        })
        .collect()
}

fn load_progress(data: &Path) -> ProgressFile {
    std::fs::read(progress_path(data))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_progress(data: &Path, p: &ProgressFile) -> Result<(), ApiError> {
    let dir = privacy_dir(data);
    std::fs::create_dir_all(&dir)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("privacy directory: {e}")))?;
    let bytes = serde_json::to_vec_pretty(p)
        .map_err(|e| ApiError::new(ErrorCode::Internal, e.to_string()))?;
    crate::durable::write_synced(&progress_path(data), &bytes)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("reseal progress: {e}")))
}

/// Progress for `GET /v1/privacy`. `data` is the node's data directory,
/// `fixes` the journal's entries ([`Node::journaled_fixes`]).
pub fn reseal_progress(data: &Path, fixes: &[(Lsn, String)]) -> ResealProgress {
    let p = load_progress(data);
    let mut pending = reupload_segments(data);
    pending.extend(fixes.iter().map(|(start, _)| *start));
    ResealProgress {
        segments_done: p.segments_done,
        segments_total: p.segments_total,
        values_sealed: p.values_sealed,
        tombstones: p.tombstones,
        pending_segments: pending.len() as u64,
        blobs_sealed: p.blobs_sealed,
        // The node counts them through its file system
        // ([`Node::reseal_progress`]).
        pending_blobs: 0,
    }
}

fn needs_reseal(record: &Record, erased: &HashMap<String, u32>) -> bool {
    if record.plain_ingress_subject().is_some() {
        return true;
    }
    let mut need = false;
    let mut copy = record.clone();
    kronik_proto::sealables::record_mut(&mut copy, &mut |s| {
        let Some(subject) = s.subject.as_deref() else {
            return;
        };
        if let Some(&ver) = erased.get(subject) {
            if !kronik_privacy::sealer::is_tombstone(s, ver) {
                need = true;
            }
        } else if matches!(s.value, Some(pb::sealable::Value::Plain(_))) {
            need = true;
        }
    });
    need
}

fn reseal_record(
    sealer: &Sealer,
    record: &mut Record,
    erased: &HashMap<String, u32>,
    fill: Fill<'_>,
    wall_ms: u64,
) -> Result<(u64, u64), String> {
    // Do this even if all the Sealables are already sealed or tombstones.
    if let Some(h) = record.http_input_mut() {
        if h.subject().is_some_and(|s| erased.contains_key(s)) {
            h.idempotency_key.zeroize();
        } else {
            sealer.migrate_ingress_key(h).map_err(|e| e.to_string())?;
        }
    }
    kronik_store::sql::repair_legacy_subjects(record);
    let mut sealed = 0u64;
    let mut tombs = 0u64;
    let mut err = None;
    kronik_proto::sealables::record_mut(record, &mut |s| {
        if err.is_some() {
            return;
        }
        let ver = s.subject.as_ref().and_then(|sub| erased.get(sub).copied());
        match sealer.reseal_value(s, ver, fill, wall_ms) {
            Ok(ResealOp::Sealed) => sealed += 1,
            Ok(ResealOp::Tombstone) => tombs += 1,
            Ok(ResealOp::Unchanged) => {}
            Err(e) => err = Some(e.to_string()),
        }
    });
    match err {
        Some(e) => Err(e),
        None => Ok((sealed, tombs)),
    }
}

impl Node {
    fn erasure_versions(&self) -> Result<HashMap<String, u32>, ApiError> {
        // A shard above 0 has what it has copied (ADR 0181): the keystore's
        // newer erasures leave no key to seal with.
        if self.cfg.shard > 0 {
            let erased = self.store().db().erasures().map_err(store_err)?;
            return Ok(erased.into_iter().collect());
        }
        self.sealer
            .erasures()
            .map(|rows| {
                rows.into_iter()
                    .map(|e| (e.subject, e.last_version))
                    .collect()
            })
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("keystore: {e}")))
    }

    pub(crate) fn data_dir(&self) -> Option<&Path> {
        self.cfg.storage.as_ref().map(|s| s.data_dir.as_path())
    }

    /// The error of a segment's rewrite. When the segment was renamed into
    /// place but the fsync of the log directory failed, which image a power
    /// loss leaves is unknown and an fsync is never retried: the node
    /// stops, as after a failed log fsync, and the next start syncs the log
    /// directory and fixes state.db from the journal ([`journal_fix`]).
    pub(crate) fn reseal_rewrite_error(&self, start: Lsn, e: kronik_log::LogError) -> ApiError {
        if matches!(e, kronik_log::LogError::RenameNotDurable(_)) {
            self.stop(format!("reseal of segment {start}: {e}"));
        }
        ApiError::new(ErrorCode::Internal, format!("reseal: {e}"))
    }

    /// The journal's entries ([`journal_fix`]), read through the node's file
    /// system: a simulated node never reads the host's. The start's fix and
    /// privacy status both read the journal here.
    pub(crate) async fn journaled_fixes(&self, data: &Path) -> std::io::Result<Vec<(Lsn, String)>> {
        let dir = fix_dir(data);
        let names = match self.env.fs.read_dir(dir.clone()).await {
            Ok(names) => names,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut fixes = Vec::new();
        for name in names {
            let Some(start) = Some(name.as_str())
                .filter(|n| n.len() == 20)
                .and_then(|n| n.parse::<Lsn>().ok())
            else {
                continue;
            };
            let file = self
                .env
                .fs
                .open(dir.join(&name), kronik_core::env::OpenMode::Read)
                .await?;
            let len = file.len().await?;
            let bytes = file.read_at(0, len as usize).await?;
            fixes.push((start, String::from_utf8_lossy(&bytes).trim().to_owned()));
        }
        fixes.sort();
        Ok(fixes)
    }

    /// Whether a resealed segment's fix of state.db is still journaled.
    pub(crate) async fn reseal_fix_pending(&self) -> bool {
        match self.data_dir() {
            Some(data) => self
                .journaled_fixes(data)
                .await
                .map_or(true, |fixes| !fixes.is_empty()),
            None => false,
        }
    }

    /// Fixes `state.db` for every segment a reseal renamed into place but
    /// did not fix it for (a stop or an error in between, [`journal_fix`]),
    /// from the segment's records as they are, then clears the entry
    /// durably. Idempotent. Runs at start and before each reseal pass; an
    /// entry whose segment is not the image it names (the rename did not
    /// happen, or compaction deleted the segment) needs no fix. Returns the
    /// segments it fixed.
    pub(crate) async fn finish_reseal_fixes(&self) -> Result<u64, ApiError> {
        let internal = |what: &str, e: String| {
            ApiError::new(ErrorCode::Internal, format!("reseal fix: {what}: {e}"))
        };
        let Some(data) = self.data_dir().map(Path::to_path_buf) else {
            return Ok(0);
        };
        let pending = self
            .journaled_fixes(&data)
            .await
            .map_err(|e| internal("journal", e.to_string()))?;
        if pending.is_empty() {
            return Ok(0);
        }
        // The fix must not race the applier on the segment's records; an
        // applier that stopped never gets there.
        tokio::select! {
            biased;
            closed = self.wait_closed_applied() => {
                closed?;
            }
            message = self.wait_fatal() => {
                return Err(ApiError::new(ErrorCode::Unavailable, message));
            }
        }
        let erased = self.erasure_versions()?;
        let log_dir = self.reader().dir().to_path_buf();
        let mut fixed = 0;
        for (start, want) in pending {
            let path = log_dir.join(kronik_log::segment_name(start));
            let image = match std::fs::read(&path) {
                Ok(image) => Some(image),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(internal("reading the segment", e.to_string())),
            };
            if let Some(image) = image
                && blake3::hash(&image).to_hex().as_str() == want
            {
                let segment = kronik_log::decode_segment_image(
                    &image,
                    self.branch(),
                    start,
                    start,
                    Lsn::MAX,
                    false,
                )
                .map_err(|e| internal("decoding the segment", e.to_string()))?;
                let mut offsets = Vec::with_capacity(segment.records.len());
                let mut turns = Vec::new();
                let mut effects = Vec::new();
                for c in segment.records {
                    offsets.push((c.lsn, c.pos.offset));
                    let mut record = c.record;
                    // A value of a subject erased since the reseal is a
                    // tombstone, as its erasure left the rows.
                    let mut plain = false;
                    kronik_proto::sealables::record_mut(&mut record, &mut |s| {
                        let Some(subject) = s.subject.as_ref() else {
                            return;
                        };
                        match erased.get(subject).copied() {
                            Some(version) => {
                                let _ = self.sealer().reseal_value(
                                    s,
                                    Some(version),
                                    &|b| self.env.entropy.fill(b),
                                    0,
                                );
                            }
                            None => plain |= matches!(s.value, Some(pb::sealable::Value::Plain(_))),
                        }
                    });
                    if plain {
                        return Err(internal(
                            "the segment",
                            format!(
                                "segment {start} is the resealed image its journal names, but \
                                 the record at lsn {} holds a plain value",
                                c.lsn
                            ),
                        ));
                    }
                    if let Some(turn) = record.turn() {
                        turns.push((c.lsn, turn.clone()));
                    }
                    if let Record::EffectResult(r) = &record
                        && let Some(effect) = &r.effect
                    {
                        effects.push((r.execution_id.clone(), effect.clone()));
                    }
                }
                self.store()
                    .db()
                    .fix_reseal(start, &offsets, &turns, &effects)
                    .map_err(|e| internal("state.db", e.to_string()))?;
                fixed += 1;
                tracing::info!(start, "fixed the state of a resealed segment");
            }
            clear_fix(&data, start).map_err(|e| internal("journal", e.to_string()))?;
        }
        Ok(fixed)
    }

    /// Closed segments that still hold a tagged plain value, or a value of
    /// an erased subject that is not yet a tombstone. The active segment is
    /// never included.
    pub(crate) async fn segments_to_reseal(&self) -> Result<Vec<Lsn>, ApiError> {
        let log_dir = self.reader().dir();
        let starts = kronik_log::segment_starts(log_dir)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("log: {e}")))?;
        let Some(&active) = starts.last() else {
            return Ok(Vec::new());
        };
        let erased = self.erasure_versions()?;
        let mut need = BTreeSet::new();
        let upto = self.applied_lsn();
        if upto >= 1 {
            self.reader()
                .read(1, upto, |c| {
                    if c.pos.segment != active && needs_reseal(&c.record, &erased) {
                        need.insert(c.pos.segment);
                    }
                    Ok(())
                })
                .await
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("reading the log: {e}")))?;
        }
        Ok(need.into_iter().collect())
    }

    /// Waits until every closed segment's records are applied, so the offset
    /// fix cannot race the applier. Turns may still append to the active
    /// segment; a roll during the wait is waited out.
    pub(crate) async fn wait_closed_applied(&self) -> Result<Lsn, ApiError> {
        let log_dir = self.reader().dir();
        loop {
            let starts = kronik_log::segment_starts(log_dir)
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("log: {e}")))?;
            let Some(&active) = starts.last() else {
                return Ok(1);
            };
            let covered = active.saturating_sub(1);
            if covered > 0 {
                self.store().applied.wait(covered).await;
            }
            let again = kronik_log::segment_starts(log_dir)
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("log: {e}")))?;
            if again.last() == Some(&active) {
                return Ok(active);
            }
        }
    }

    /// `kronik privacy reseal` (docs/design/m8-privacy.md §8). Requires the
    /// mode to be `on`. Rewrites closed segments only; the active segment
    /// waits for the next roll. A dry run writes nothing.
    pub async fn reseal(
        &self,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<ResealDone, ApiError> {
        authority.check()?;
        self.check_running()?;
        if self.privacy_mode().0 != pb::PrivacyState::On {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "privacy mode is off, so reseal cannot seal history",
            )
            .with_hint("kronik privacy mode on --reason '...'"));
        }
        if !self.sealer.has_keystore() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "this node has no keystore, so reseal cannot seal history",
            ));
        }
        if dry_run {
            let mut done = self.reseal_dry_run().await?;
            done.add(self.reseal_shards(self.epoch(), true).await?);
            return Ok(done);
        }
        let held = self.lock_deploy_authorized(&authority).await?;
        if self.privacy_mode().0 != pb::PrivacyState::On {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "privacy mode changed to off while waiting to reseal",
            )
            .with_hint("kronik privacy mode on --reason '...'"));
        }
        let active = self.wait_closed_applied().await?;
        let todo = self.segments_to_reseal().await?;
        let todo: Vec<Lsn> = todo.into_iter().filter(|s| *s != active).collect();
        let epoch = self.epoch().checked_add(1).ok_or_else(|| {
            ApiError::new(ErrorCode::Unavailable, "configuration epoch exhausted")
        })?;
        let request = Record::PrivacyMode(pb::PrivacyMode {
            epoch,
            mode: pb::PrivacyState::On as i32,
            audit: Some(audit),
            reseal_requested: true,
        });
        let node = self.arc()?;
        self.authorized_effect(authority, move || async move {
            // The exact request and segment set were admitted together.
            node.commit_config_locked(&held, epoch, request, OperationOrigin::Internal, None)
                .await?;
            let mut done = node.reseal_now(todo).await?;
            node.settle_epoch().await;
            done.add(node.reseal_shards(epoch, false).await?);
            Ok(done)
        })
        .await
    }

    /// The subjects whose plain values a reseal of these records seals.
    async fn plain_subjects(
        &self,
        from: Lsn,
        upto: Lsn,
        erased: &HashMap<String, u32>,
    ) -> Result<BTreeSet<String>, ApiError> {
        let mut out = BTreeSet::new();
        let read = self.reader().read(from, upto, |mut c| {
            kronik_store::sql::repair_legacy_subjects(&mut c.record);
            kronik_proto::sealables::record_mut(&mut c.record, &mut |s| {
                if let (Some(subject), Some(pb::sealable::Value::Plain(_))) = (&s.subject, &s.value)
                    && !erased.contains_key(subject)
                {
                    out.insert(subject.clone());
                }
            });
            Ok(())
        });
        read.await
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("reading the log: {e}")))?;
        Ok(out)
    }

    /// What a reseal of this node would rewrite.
    pub(crate) async fn reseal_dry_run(&self) -> Result<ResealDone, ApiError> {
        Ok(ResealDone {
            segments: self.segments_to_reseal().await?.len() as u64,
            blobs_sealed: self.plain_subject_blobs().await?,
            ..ResealDone::default()
        })
    }

    /// Reseals the closed segments `todo` and this node's blobs; the caller
    /// holds the deploy lock.
    pub(crate) async fn reseal_now(&self, todo: Vec<Lsn>) -> Result<ResealDone, ApiError> {
        // What an earlier pass renamed into place without fixing
        // state.db for it (it stopped, or failed, in between).
        self.finish_reseal_fixes().await?;
        let mut done = if todo.is_empty() {
            ResealDone::default()
        } else {
            self.reseal_closed(todo).await?
        };
        done.blobs_sealed = self.reseal_blobs().await?;
        if done.blobs_sealed > 0 {
            done.started = true;
            if let Some(data) = self.data_dir() {
                let mut p = load_progress(data);
                p.blobs_sealed = done.blobs_sealed;
                save_progress(data, &p)?;
            }
        }
        Ok(done)
    }

    async fn reseal_closed(&self, todo: Vec<Lsn>) -> Result<ResealDone, ApiError> {
        let data = self.data_dir().map(Path::to_path_buf);
        let total = todo.len() as u64;
        if let Some(data) = &data {
            save_progress(
                data,
                &ProgressFile {
                    segments_done: 0,
                    segments_total: total,
                    values_sealed: 0,
                    tombstones: 0,
                    blobs_sealed: 0,
                },
            )?;
        }
        let erased = self.erasure_versions()?;
        let wall = self.env.clock.wall_ms();
        let entropy = self.env.entropy.clone();
        let fill = |b: &mut [u8]| entropy.fill(b);
        let mut done = 0u64;
        let mut values_sealed = 0u64;
        let mut tombstones = 0u64;
        let log_dir = self.reader().dir();
        for start in todo {
            let starts = kronik_log::segment_starts(log_dir)
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("log: {e}")))?;
            if starts.last() == Some(&start) {
                continue;
            }
            if let Some(next) = starts.iter().copied().find(|s| *s > start) {
                self.store().applied.wait(next - 1).await;
            }
            let path = log_dir.join(kronik_log::segment_name(start));
            let granted = match (self.cfg.shard, starts.iter().find(|s| **s > start)) {
                (1.., Some(next)) => {
                    let subjects = self.plain_subjects(start, next - 1, &erased).await?;
                    Some(self.granted_sealer(subjects).await?)
                }
                _ => None,
            };
            let mut counts = (0u64, 0u64);
            // The changed turns: fix_reseal rewrites the state.db rows
            // they still own (kv, queued timer and message bodies, saved
            // responses, dead letters), so nothing a turn left queued
            // reaches a guest plain after its subject's erasure (#31).
            let mut turns: Vec<(Lsn, pb::TurnRecord)> = Vec::new();
            // The changed effect results: an open turn's copies of them in
            // open_effects are what its re-run hands to the guest.
            let mut effects: Vec<(String, pb::EffectRecord)> = Vec::new();
            // The fix of state.db and the shipper's mark are journaled
            // durably before the segment changes.
            let mark = |image: &[u8]| match &data {
                Some(data) => {
                    journal_fix(data, start, image)?;
                    mark_reupload(data, start, image)
                }
                None => Ok(()),
            };
            let prepared = kronik_log::prepare_segment_rewrite(
                &path,
                |lsn, record| {
                    let sealer = granted.as_ref().unwrap_or(self.sealer());
                    let had_plain_key = record.plain_ingress_subject().is_some();
                    reseal_record(sealer, record, &erased, &fill, wall).map(|(s, t)| {
                        counts.0 += s;
                        counts.1 += t;
                        // A rebased turn owns the state rows it wrote, as a turn
                        // record does (M13).
                        if s + t > 0
                            && let Some(turn) = record.turn()
                        {
                            turns.push((lsn, turn.clone()));
                        }
                        if s + t > 0
                            && let Record::EffectResult(r) = &*record
                            && let Some(effect) = &r.effect
                        {
                            effects.push((r.execution_id.clone(), effect.clone()));
                        }
                        had_plain_key || s + t > 0
                    })
                },
                mark,
            )
            .map_err(|e| self.reseal_rewrite_error(start, e))?;
            if !prepared.rewrite.changed {
                continue;
            }
            let through = prepared
                .rewrite
                .offsets
                .last()
                .map(|(lsn, _)| *lsn)
                .unwrap_or(start);
            // A follower stores the envelopes it is sent: the group that
            // sends this log puts the new image in place once none of the
            // old one is on its way, and sends the new one after (#1414).
            let rewritten = self
                .replace_segment(start, through, prepared)
                .await
                .map_err(|e| self.reseal_rewrite_error(start, e))?;
            #[cfg(test)]
            crate::durable::test_ops::point(&path, "resealed")
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("reseal: {e}")))?;
            if let Some((head, _)) = self.applied_cut.frame(Lsn::MAX)
                && let Some(&(_, offset)) = rewritten.offsets.iter().find(|(lsn, _)| *lsn == head)
            {
                self.applied_cut.moved(
                    head,
                    kronik_log::Position {
                        segment: start,
                        offset,
                    },
                );
            }
            self.store()
                .db()
                .fix_reseal(start, &rewritten.offsets, &turns, &effects)
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("reseal: {e}")))?;
            if let Some(data) = &data {
                clear_fix(data, start).map_err(|e| {
                    ApiError::new(ErrorCode::Internal, format!("reseal journal: {e}"))
                })?;
            }
            values_sealed += counts.0;
            tombstones += counts.1;
            done += 1;
            if let Some(data) = &data {
                save_progress(
                    data,
                    &ProgressFile {
                        segments_done: done,
                        segments_total: total,
                        values_sealed,
                        tombstones,
                        blobs_sealed: 0,
                    },
                )?;
            }
            tracing::info!(
                start,
                values_sealed = counts.0,
                tombstones = counts.1,
                "resealed a closed segment"
            );
        }
        if done > 0 && self.cfg.storage.is_some() {
            // The segments are rewritten already: the snapshot that drops
            // the plaintext copies must not wait for disk space.
            self.take_snapshot("reseal").await?;
        }
        Ok(ResealDone {
            started: done > 0,
            segments: done,
            values_sealed,
            tombstones,
            blobs_sealed: 0,
        })
    }
}
