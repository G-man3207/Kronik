//! Shipping and restoring blobs (ADR 0122, M26 §8).
//!
//! ```text
//! <prefix>/blobs/<2 hex>/<name>    one object per blob: the local file's bytes
//! ```
//!
//! Main's store only; objects are the files as stored, not compressed.
//! `<data>/ship-blobs.db` records what was uploaded (node-local, like
//! `ship.json`; never shipped or restored). A round uploads the blobs that
//! the segments and snapshots it uploads reference before them, and deletes
//! the remote objects of blobs gone locally only after the remote snapshots
//! and segments gone locally are deleted (ADR 0122 §3). A referenced blob
//! whose file the node has lost ships as a reference only, and is recorded
//! (ADR 0122, amended 2026-11-14). A restore downloads
//! the snapshot's `blobs.idx` and every blob the staged segments reference,
//! and checks each before anything moves into place (ADR 0122 §5).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use kronik_blob::format::{self, FrameKey, HEADER_LEN, Header};
use kronik_blob::{BlobId, BlobMeta, KeyAccess, KeyAnswer};
use kronik_core::sync::lock;
use kronik_proto::log::v1 as pb;
use object_store::{ObjectStoreExt as _, PutPayload};
use rusqlite::{OptionalExtension, params};

use crate::{Remote, ShipError};

/// Uploads larger than this are multipart uploads of parts this large, read
/// from the local file (ADR 0122 §1): the shipper's memory stays bounded.
pub(crate) const PART_BYTES: u64 = 8 << 20;
const RESTORE_BLOBS: usize = 4;
const RANGES_PER_BLOB: usize = 2;

/// The object of a blob, below the remote's prefix.
pub(crate) fn remote_name(id: &BlobId) -> String {
    format!("blobs/{}/{}", id.shard(), id.file_name())
}

/// Main's local file of a blob.
pub(crate) fn local_path(data: &Path, id: &BlobId) -> PathBuf {
    data.join("blobs/objects")
        .join(id.shard())
        .join(id.file_name())
}

/// `<data>/ship-blobs.db`: `shipped (name, body_digest)`.
pub(crate) struct Shipped {
    // A mutex makes the handle `Sync`, so that a round's future, which
    // holds it across uploads, is `Send`; no lock is held across an await.
    conn: std::sync::Mutex<rusqlite::Connection>,
}

impl Shipped {
    pub(crate) fn path(data: &Path) -> PathBuf {
        kronik_store::ship_blobs::path(data)
    }

    pub(crate) fn open(data: &Path) -> Result<Shipped, ShipError> {
        let conn = rusqlite::Connection::open(Self::path(data)).map_err(sqlite)?;
        // `missing`: referenced blobs whose file this node no longer has; their
        // references shipped without them (ADR 0122, amended 2026-11-14).
        // `FULL`: a WAL commit under `NORMAL` is not synced, and a round acts
        // on each one at once (a remote delete after `mark_deleting`, a skipped
        // upload after `put`). Unlike `state.db`, nothing rebuilds this
        // database after a power loss (#1632).
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS shipped (
               name TEXT PRIMARY KEY, body_digest BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS missing (name TEXT PRIMARY KEY) WITHOUT ROWID;",
        )
        .map_err(sqlite)?;
        Ok(Shipped {
            conn: std::sync::Mutex::new(conn),
        })
    }

    pub(super) fn reset(data: &Path) -> Result<(), ShipError> {
        if Self::path(data).try_exists()? {
            let shipped = Self::open(data)?;
            lock(&shipped.conn)
                .execute_batch("BEGIN IMMEDIATE; DELETE FROM shipped; DELETE FROM missing; COMMIT;")
                .map_err(sqlite)?;
        }
        Ok(())
    }

    fn digest(&self, name: &str) -> Result<Option<Vec<u8>>, ShipError> {
        lock(&self.conn)
            .query_row(
                "SELECT body_digest FROM shipped WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite)
    }

    fn put(&self, name: &str, digest: &[u8]) -> Result<(), ShipError> {
        lock(&self.conn)
            .execute(
                "INSERT OR REPLACE INTO shipped (name, body_digest) VALUES (?1, ?2)",
                params![name, digest],
            )
            .map_err(sqlite)?;
        Ok(())
    }

    /// Marks a row whose object is being deleted: an empty digest matches
    /// no file, so a blob referenced again before the deletion's end is
    /// uploaded again, and the row stays until the object is gone.
    fn mark_deleting(&self, name: &str) -> Result<(), ShipError> {
        lock(&self.conn)
            .execute(
                "UPDATE shipped SET body_digest = x'' WHERE name = ?1",
                [name],
            )
            .map_err(sqlite)?;
        Ok(())
    }

    /// Records a referenced blob whose file is missing; `true` the first
    /// time.
    fn note_missing(&self, name: &str) -> Result<bool, ShipError> {
        Ok(lock(&self.conn)
            .execute("INSERT OR IGNORE INTO missing (name) VALUES (?1)", [name])
            .map_err(sqlite)?
            > 0)
    }

    fn found(&self, name: &str) -> Result<(), ShipError> {
        lock(&self.conn)
            .execute("DELETE FROM missing WHERE name = ?1", [name])
            .map_err(sqlite)?;
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<(), ShipError> {
        lock(&self.conn)
            .execute("DELETE FROM shipped WHERE name = ?1", [name])
            .map_err(sqlite)?;
        Ok(())
    }

    fn names(&self) -> Result<Vec<String>, ShipError> {
        let conn = lock(&self.conn);
        let mut st = conn
            .prepare("SELECT name FROM shipped ORDER BY name")
            .map_err(sqlite)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(sqlite)?;
        rows.collect::<Result<_, _>>().map_err(sqlite)
    }
}

/// The file names (`b3-<hex>`, `b3s-<hex>`) of the blobs whose objects the
/// shipper has uploaded and not yet deleted from the bucket; none when it
/// never shipped a blob. For `privacy status`: an erased subject's blob is
/// gone remotely once its name has left this set (ADR 0122 §4).
pub fn shipped_blob_names(data: &Path) -> Result<BTreeSet<String>, ShipError> {
    kronik_store::ship_blobs::shipped_names(data)
        .map_err(|e| ShipError::Io(std::io::Error::other(format!("ship-blobs.db: {e}"))))
}

fn sqlite(e: rusqlite::Error) -> ShipError {
    ShipError::Io(std::io::Error::other(format!("ship-blobs.db: {e}")))
}

/// What the local index says about a blob, read from `state.db` without
/// changing it. A state without the blob tables knows no blob.
pub(crate) struct Index {
    conn: Option<std::sync::Mutex<rusqlite::Connection>>,
}

/// One blob of the local index.
pub(crate) enum Indexed {
    Absent,
    Erased,
    Live,
}

impl Index {
    pub(crate) fn open(state_db: &Path) -> Result<Index, ShipError> {
        if !state_db.exists() {
            return Ok(Index { conn: None });
        }
        let conn = rusqlite::Connection::open_with_flags(
            state_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite)?;
        let has: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'blobs')",
                [],
                |r| r.get(0),
            )
            .map_err(sqlite)?;
        Ok(Index {
            conn: has.then(|| std::sync::Mutex::new(conn)),
        })
    }

    pub(crate) fn get(&self, hash: &str) -> Result<Indexed, ShipError> {
        let Some(conn) = &self.conn else {
            return Ok(Indexed::Absent);
        };
        let erased: Option<bool> = lock(conn)
            .query_row("SELECT erased FROM blobs WHERE hash = ?1", [hash], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sqlite)?;
        Ok(match erased {
            None => Indexed::Absent,
            Some(true) => Indexed::Erased,
            Some(false) => Indexed::Live,
        })
    }

    /// Live blobs the index knows that were not uploaded
    /// (`kronik_blob_ship_pending`).
    pub(crate) fn pending(&self, shipped: &Shipped) -> Result<u64, ShipError> {
        let Some(conn) = &self.conn else {
            return Ok(0);
        };
        let done: BTreeSet<String> = shipped.names()?.into_iter().collect();
        let conn = lock(conn);
        let mut st = conn
            .prepare("SELECT hash FROM blobs WHERE erased = 0")
            .map_err(sqlite)?;
        let rows = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(sqlite)?;
        let mut pending = 0;
        for hash in rows {
            let hash = hash.map_err(sqlite)?;
            if let Ok(id) = BlobId::parse(&hash)
                && !done.contains(&id.file_name())
            {
                pending += 1;
            }
        }
        Ok(pending)
    }
}

/// The header of a stored blob file.
fn read_header(file: &std::fs::File) -> Result<Header, String> {
    let mut bytes = vec![0u8; HEADER_LEN];
    file.read_exact_at(&mut bytes, 0)
        .map_err(|e| format!("reading its header: {e}"))?;
    Header::decode(&bytes)
}

/// What [`ship_blob`] did with one blob.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BlobShipped {
    /// Uploaded, this many bytes.
    Uploaded(u64),
    /// In the bucket already, or of an erased subject: nothing to do.
    Nothing,
    /// The node has no file for it: its reference ships without it.
    /// `first` the first time a round finds it so.
    Missing { first: bool },
}

/// Uploads one blob that a segment or snapshot of this round references,
/// unless it was uploaded with the same body digest. An erased subject's
/// blob is never uploaded. A blob whose file is gone is one the node itself
/// reads as missing (BLOB_MISSING): the reference ships without it and the
/// blob is recorded in `missing` (ADR 0122, amended 2026-11-14), so that one
/// lost file does not stop every later segment and snapshot. A blob whose
/// file exists is never referenced in the bucket before it is there.
pub(crate) async fn ship_blob(
    remote: &Remote,
    data: &Path,
    shipped: &Shipped,
    index: &Index,
    id: &BlobId,
) -> Result<BlobShipped, ShipError> {
    if matches!(index.get(&id.to_string())?, Indexed::Erased) {
        return Ok(BlobShipped::Nothing);
    }
    let path = local_path(data, id);
    let name = id.file_name();
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BlobShipped::Missing {
                first: shipped.note_missing(&name)?,
            });
        }
        Err(e) => return Err(e.into()),
    };
    shipped.found(&name)?;
    let header =
        read_header(&file).map_err(|why| ShipError::Restore(format!("blob {id}: {why}")))?;
    let digest = header.body_digest;
    if shipped.digest(&name)?.as_deref() == Some(digest.as_slice()) {
        return Ok(BlobShipped::Nothing);
    }
    let rel = remote_name(id);
    // Without a record (a lost ship-blobs.db, a restored node) the bucket may
    // hold it already: taken as it is only when its header has this file's
    // body digest. A plain object of a file resealed since is replaced.
    if shipped.digest(&name)?.is_none()
        && remote
            .header(&rel)
            .await?
            .is_some_and(|remote| remote.body_digest == digest)
    {
        shipped.put(&name, &digest)?;
        return Ok(BlobShipped::Nothing);
    }
    let len = file.metadata()?.len();
    remote.put_file(&rel, &file, len).await?;
    shipped.put(&name, &digest)?;
    Ok(BlobShipped::Uploaded(len))
}

/// The blobs whose references shipped without them: their files were
/// missing (ADR 0122, amended 2026-11-14). File names; none without a
/// ship-blobs.db.
pub fn missing_blob_names(data: &Path) -> Result<BTreeSet<String>, ShipError> {
    if !Shipped::path(data).exists() {
        return Ok(BTreeSet::new());
    }
    let shipped = Shipped::open(data)?;
    let conn = lock(&shipped.conn);
    let mut st = conn
        .prepare("SELECT name FROM missing ORDER BY name")
        .map_err(sqlite)?;
    let rows = st
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(sqlite)?;
    rows.collect::<Result<_, _>>().map_err(sqlite)
}

/// The first step of a round: blobs that `privacy reseal` sealed in place
/// (M26 §9.4) replace the plain objects the bucket holds. For each mark in
/// `<data>/blobs/reupload`: a sealed file whose object was shipped is
/// uploaded over it and recorded with its new body digest; a file still
/// plain keeps its mark for a later round (the reseal has not renamed it in
/// yet); a file that is gone, or one never shipped, needs nothing. The mark
/// goes once nothing is left to do. Returns the objects and bytes uploaded.
pub(crate) async fn reupload_marked(
    remote: &Remote,
    data: &Path,
    shipped: &Shipped,
    fault: &(dyn Fn(&str) -> std::io::Result<()> + Sync),
) -> Result<(u64, u64), ShipError> {
    let dir = kronik_store::ship_blobs::reupload_dir(data);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(e) => return Err(e.into()),
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let (mut objects, mut bytes) = (0, 0);
    let mut removed = false;
    for name in names {
        let mark = dir.join(&name);
        let done = match BlobId::from_file_name(&name) {
            None => true,
            Some(id) => match std::fs::File::open(local_path(data, &id)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => return Err(e.into()),
                Ok(file) => {
                    let header = read_header(&file)
                        .map_err(|why| ShipError::Restore(format!("blob {id}: {why}")))?;
                    if !header.sealed {
                        false
                    } else if shipped.digest(&name)?.is_none()
                        && !remote.exists(&remote_name(&id)).await?
                    {
                        // Not in the bucket: step 1 uploads the sealed file
                        // when what references it ships. (Without a record
                        // the bucket is asked: a restored node starts with
                        // none, and its bucket holds the plain object.)
                        true
                    } else {
                        let len = file.metadata()?.len();
                        remote.put_file(&remote_name(&id), &file, len).await?;
                        shipped.put(&name, &header.body_digest)?;
                        objects += 1;
                        bytes += len;
                        fault("reupload")?;
                        true
                    }
                }
            },
        };
        if done {
            match std::fs::remove_file(&mark) {
                Ok(()) => removed = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    if removed {
        std::fs::File::open(&dir)?.sync_all()?;
    }
    Ok((objects, bytes))
}

/// Step 6 of a round (ADR 0122 §3): deletes the remote objects of blobs
/// whose local file is gone, that have no live index row, and that no local
/// snapshot's `blobs.idx` lists. A shipped blob whose file is gone while its
/// row is live was not collected: its object stays, and it is logged and
/// counted. Returns how many objects it deleted.
pub(crate) async fn delete_gone(
    remote: &Remote,
    data: &Path,
    shipped: &Shipped,
    index: &Index,
    snapshot_roots: &BTreeSet<BlobId>,
    fault: &(dyn Fn(&str) -> std::io::Result<()> + Sync),
) -> Result<u64, ShipError> {
    let mut deleted = 0;
    for name in shipped.names()? {
        let Some(id) = BlobId::from_file_name(&name) else {
            continue;
        };
        if local_path(data, &id).exists() || snapshot_roots.contains(&id) {
            continue;
        }
        match index.get(&id.to_string())? {
            Indexed::Live => {
                tracing::error!(
                    blob = %id,
                    "a shipped blob's file is gone while its index row is live; its object stays"
                );
                kronik_metrics::inc("kronik_blob_missing_total", &[]);
            }
            Indexed::Absent | Indexed::Erased => {
                // Marked first: a crash after the deletion leaves a row
                // that matches no file, so the blob is uploaded again if a
                // record references it before the next round's step 6.
                shipped.mark_deleting(&name)?;
                remote.delete_object(&remote_name(&id)).await?;
                fault("blob-deleted")?;
                shipped.remove(&name)?;
                deleted += 1;
            }
        }
    }
    Ok(deleted)
}

/// What a restore did with blobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct BlobRestore {
    /// Blobs downloaded and checked, and their bytes.
    pub restored: u64,
    pub bytes: u64,
    /// Blobs of erased subjects: not downloaded.
    pub erased: u64,
    /// With `--allow-missing-blobs`: the blobs the bucket lacked or that
    /// failed their check; the node reads them as `BLOB_MISSING`.
    pub missing: Vec<String>,
}

/// The blobs a restore staged, before the keystore step and the decision
/// on what failed.
#[derive(Debug, Default)]
pub(crate) struct StagedBlobs {
    pub(crate) restored: u64,
    pub(crate) bytes: u64,
    pub(crate) erased: u64,
    /// Missing from the bucket, or failing their check: (hash, why).
    pub(crate) failed: Vec<(String, String)>,
}

/// The `(subject, key version)` erasures of the snapshot's state.
fn snapshot_erasures(conn: &rusqlite::Connection) -> Result<Vec<(String, u32)>, ShipError> {
    let has: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'erasures')",
            [],
            |r| r.get(0),
        )
        .map_err(sqlite)?;
    if !has {
        return Ok(Vec::new());
    }
    let mut st = conn
        .prepare("SELECT subject, key_version FROM erasures")
        .map_err(sqlite)?;
    let rows = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)))
        .map_err(sqlite)?;
    rows.collect::<Result<_, _>>().map_err(sqlite)
}

/// Downloads into `stage/blobs` the blobs the restored state and log
/// reference (ADR 0122 §5): the snapshot's `blobs.idx` and `refs`, the
/// staged segments' references. A blob of a subject erased through its key
/// version (by the log's `erasures` or in the snapshot's state) is counted,
/// not downloaded. Each blob is checked without keys; a subject's blob is
/// returned to be checked with its keys in the keystore step.
pub(crate) async fn stage(
    remote: &Remote,
    stage: &Path,
    snap: &Path,
    listed: Vec<BlobId>,
    refs: &BTreeMap<String, pb::BlobRef>,
    erasures: &[(String, u32, u64)],
) -> Result<(StagedBlobs, Vec<(BlobMeta, PathBuf)>), ShipError> {
    let mut staged = StagedBlobs::default();
    let mut wanted = refs.clone();
    let mut erased_through: BTreeMap<String, u32> = BTreeMap::new();
    for (subject, version, _) in erasures {
        let v = erased_through.entry(subject.clone()).or_default();
        *v = (*v).max(*version);
    }
    let state = snap.join("state.db");
    if state.exists() {
        let conn = rusqlite::Connection::open_with_flags(
            &state,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite)?;
        for (subject, version) in snapshot_erasures(&conn)? {
            let v = erased_through.entry(subject).or_default();
            *v = (*v).max(version);
        }
        if !listed.is_empty() {
            let mut st = conn
                .prepare("SELECT size, subject, key_version FROM blobs WHERE hash = ?1")
                .map_err(sqlite)?;
            for id in listed {
                let hash = id.to_string();
                if wanted.contains_key(&hash) {
                    continue;
                }
                let row: Option<(i64, Option<String>, u32)> = st
                    .query_row([&hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .optional()
                    .map_err(sqlite)?;
                match row {
                    Some((size, subject, key_version)) => {
                        wanted.insert(
                            hash.clone(),
                            pb::BlobRef {
                                hash,
                                size: size as u64,
                                subject,
                                key_version,
                            },
                        );
                    }
                    None => staged.failed.push((
                        hash,
                        "the snapshot's blobs.idx lists it and its state does not".into(),
                    )),
                }
            }
        }
    }
    let mut keyed = Vec::new();
    let mut downloads = stream::iter(wanted.into_values())
        .map(|r| stage_blob(remote, stage, &erased_through, r))
        .buffered(RESTORE_BLOBS);
    while let Some(blob) = downloads.try_next().await? {
        match blob {
            StagedBlob::Restored(meta, path) => {
                staged.restored += 1;
                staged.bytes += meta.size;
                if meta.subject.is_some() {
                    keyed.push((meta, path));
                }
            }
            StagedBlob::Erased => staged.erased += 1,
            StagedBlob::Failed(hash, why) => staged.failed.push((hash, why)),
        }
    }
    Ok((staged, keyed))
}

enum StagedBlob {
    Restored(BlobMeta, PathBuf),
    Erased,
    Failed(String, String),
}

async fn stage_blob(
    remote: &Remote,
    stage: &Path,
    erased_through: &BTreeMap<String, u32>,
    r: pb::BlobRef,
) -> Result<StagedBlob, ShipError> {
    let meta = match BlobMeta::from_pb(&r) {
        Ok(meta) => meta,
        Err(e) => return Ok(StagedBlob::Failed(r.hash, e.to_string())),
    };
    if let Some(subject) = &meta.subject
        && erased_through
            .get(subject)
            .is_some_and(|v| *v >= meta.key_version)
    {
        return Ok(StagedBlob::Erased);
    }
    // A reseal can change the stored length without changing the
    // reference. The sealed file is the larger of the two (#1730).
    let Some(max) = format::checked_file_len(meta.size, true) else {
        return Ok(StagedBlob::Failed(
            r.hash,
            "its stored length overflows".into(),
        ));
    };
    let key = remote.key(&remote_name(&meta.id));
    let Some(len) = remote.object_size(&key).await? else {
        return Ok(StagedBlob::Failed(r.hash, "it is not in the bucket".into()));
    };
    if len > max {
        return Ok(StagedBlob::Failed(
            r.hash,
            format!("its {len}-byte object is larger than the {max} bytes its reference allows"),
        ));
    }
    let path = local_path(stage, &meta.id);
    remote.get_to_file(&key, &path, len).await?;
    if let Err(reason) = check_file(&path, &meta, &kronik_blob::NoKeys) {
        std::fs::remove_file(&path)?;
        return Ok(match reason {
            Some(why) => StagedBlob::Failed(r.hash, why),
            None => StagedBlob::Erased,
        });
    }
    Ok(StagedBlob::Restored(meta, path))
}

/// What a restore reports about blobs; without `allow_missing`, a blob that
/// is missing or failed its check fails the restore before anything moves
/// into place.
pub(crate) fn finish(staged: StagedBlobs, allow_missing: bool) -> Result<BlobRestore, ShipError> {
    if !staged.failed.is_empty() && !allow_missing {
        let shown: Vec<String> = staged
            .failed
            .iter()
            .take(5)
            .map(|(hash, why)| format!("{hash} ({why})"))
            .collect();
        let more = staged.failed.len().saturating_sub(shown.len());
        return Err(ShipError::BlobMissing(format!(
            "{} blob(s) that the restored data references are missing from the bucket or fail \
             their check: {}{}; nothing was installed. Restore the bucket's blobs, or run again \
             with --allow-missing-blobs to install anyway (the node then reads them as \
             BLOB_MISSING)",
            staged.failed.len(),
            shown.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        )));
    }
    if !staged.failed.is_empty() {
        tracing::warn!(
            blobs = staged.failed.len(),
            "restore: --allow-missing-blobs: these blobs are missing and read as BLOB_MISSING"
        );
    }
    Ok(BlobRestore {
        restored: staged.restored,
        bytes: staged.bytes,
        erased: staged.erased,
        missing: staged.failed.into_iter().map(|(hash, _)| hash).collect(),
    })
}

/// Checks a stored blob file against the reference that names it (ADR 0122
/// §5): its header, size, length and body digest; each frame (a plain
/// frame's CRC, a sealed one's authentication with the subject's key); and
/// its identity: BLAKE3 of the content for `b3:`, and BLAKE3 keyed with the
/// subject's `K_id` for `b3s:` when `keys` has it. `Err(None)` for a blob
/// of an erased subject. A cluster member checks the copies it fetches
/// from another with it (M16).
pub fn check_file(
    path: &Path,
    meta: &BlobMeta,
    keys: &dyn KeyAccess,
) -> Result<(), Option<String>> {
    let file = std::fs::File::open(path).map_err(|e| Some(format!("opening it: {e}")))?;
    let header = read_header(&file).map_err(Some)?;
    if header.size != meta.size
        || header.subject != meta.subject
        || header.key_version != meta.key_version
    {
        return Err(Some(
            "its header names another size, subject or key version than its reference".into(),
        ));
    }
    let len = file.metadata().map_err(|e| Some(e.to_string()))?.len();
    if len != header.file_len() {
        return Err(Some(format!(
            "it is {len} bytes, not the {} its header gives",
            header.file_len()
        )));
    }
    let answer = |a: KeyAnswer| match a {
        KeyAnswer::Found(k) => Ok(Some(k)),
        KeyAnswer::Missing => Ok(None),
        KeyAnswer::Erased => Err(None),
        KeyAnswer::Unavailable(why) => Err(Some(format!("its key: {why}"))),
    };
    let (seal, mut identity) = match &meta.subject {
        Some(subject) => {
            let seal = if header.sealed {
                answer(keys.seal_key(subject, meta.key_version))?
            } else {
                None
            };
            let id_key = answer(keys.identity_key(subject, meta.key_version))?;
            (seal, id_key.map(|k| blake3::Hasher::new_keyed(&k)))
        }
        None if header.sealed => {
            return Err(Some("a sealed file for a blob without a subject".into()));
        }
        None => (None, Some(blake3::Hasher::new())),
    };
    if let Some(key) = &seal {
        header
            .verify(key)
            .map_err(|why| Some(format!("its header: {why}")))?;
    }
    let mut body = blake3::Hasher::new();
    let overhead = header.overhead();
    for index in 0..header.frames() {
        let stored_len = header.frame_plain_len(index) + overhead;
        let mut raw = vec![0u8; stored_len];
        file.read_exact_at(&mut raw, header.frame_offset(index))
            .map_err(|e| Some(format!("reading frame {index}: {e}")))?;
        body.update(&raw);
        let plain = if header.sealed {
            match (&seal, &meta.subject) {
                (Some(key), Some(subject)) => format::open_sealed_frame(
                    &FrameKey {
                        key,
                        nonce_prefix: &header.nonce_prefix,
                        subject,
                        key_version: meta.key_version,
                    },
                    index,
                    index + 1 == header.frames(),
                    &raw,
                )
                .ok_or_else(|| Some(format!("frame {index} fails its authentication")))?,
                // Without the key a sealed frame cannot be opened; the body
                // digest still covers it.
                _ => continue,
            }
        } else {
            format::open_plain_frame(&raw)
                .ok_or_else(|| Some(format!("frame {index} fails its CRC")))?
                .to_vec()
        };
        if let Some(h) = identity.as_mut() {
            h.update(&plain);
        }
    }
    if *body.finalize().as_bytes() != header.body_digest {
        return Err(Some("its body digest does not match".into()));
    }
    if header.sealed && seal.is_none() {
        identity = None;
    }
    if let Some(h) = identity
        && h.finalize().as_bytes() != meta.id.digest()
    {
        return Err(Some("its content does not match its identity".into()));
    }
    Ok(())
}

impl Remote {
    /// Deletes the object under `rel`; one that is gone already is fine. A
    /// `file://` delete returns once its directory is synced, as an S3
    /// delete has completed when it returns: the caller then forgets the
    /// name, and a power loss must not bring the object back (#1633).
    /// `object_store` syncs no standalone delete, even `with_fsync`. One gone
    /// already syncs too, which forces out an earlier unsynced unlink.
    pub async fn delete_object(&self, rel: &str) -> Result<(), ShipError> {
        self.delete_key(self.key(rel)).await
    }

    pub(super) async fn delete_key(&self, key: crate::Key) -> Result<(), ShipError> {
        match self.store.delete(&key).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(self.store_error(e)),
        }
        if let Some(root) = &self.local {
            let path = root.join(key.as_ref());
            match crate::sync_path(path.parent().unwrap_or(root)) {
                Ok(()) => {}
                // No directory, no entry to sync.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Uploads `len` bytes of `file` under `rel`: one put up to
    /// [`PART_BYTES`], a multipart upload of such parts above.
    pub(crate) async fn put_file(
        &self,
        rel: &str,
        file: &std::fs::File,
        len: u64,
    ) -> Result<(), ShipError> {
        let part = |offset: u64| -> Result<PutPayload, ShipError> {
            let n = usize::try_from(PART_BYTES.min(len - offset))
                .map_err(|_| ShipError::Config("a blob part does not fit in memory".into()))?;
            let mut bytes = vec![0u8; n];
            file.read_exact_at(&mut bytes, offset)?;
            Ok(PutPayload::from(bytes))
        };
        let key = self.key(rel);
        if len <= PART_BYTES {
            self.store
                .put(&key, part(0)?)
                .await
                .map_err(|e| self.store_error(e))?;
            return Ok(());
        }
        let mut upload = self
            .store
            .put_multipart(&key)
            .await
            .map_err(|e| self.store_error(e))?;
        let mut offset = 0;
        while offset < len {
            let payload = match part(offset) {
                Ok(p) => p,
                Err(e) => {
                    let _ = upload.abort().await;
                    return Err(e);
                }
            };
            if let Err(e) = upload.put_part(payload).await {
                let _ = upload.abort().await;
                return Err(self.store_error(e));
            }
            offset += PART_BYTES;
        }
        upload.complete().await.map_err(|e| self.store_error(e))?;
        Ok(())
    }

    /// Whether an object exists under `rel`.
    pub(crate) async fn exists(&self, rel: &str) -> Result<bool, ShipError> {
        Ok(self.object_size(&self.key(rel)).await?.is_some())
    }

    async fn object_size(&self, key: &crate::Key) -> Result<Option<u64>, ShipError> {
        match self.store.head(key).await {
            Ok(meta) => Ok(Some(meta.size)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(self.store_error(e)),
        }
    }

    /// The header of the blob object under `rel`; `None` when there is no
    /// such object, or none that starts with a blob header.
    pub(crate) async fn header(&self, rel: &str) -> Result<Option<Header>, ShipError> {
        let key = self.key(rel);
        match self.store.get_range(&key, 0..HEADER_LEN as u64).await {
            Ok(bytes) => Ok(Header::decode(&bytes).ok()),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(self.store_error(e)),
        }
    }

    /// Downloads the checked length of the object into a new file at
    /// `path`, in ranges of [`PART_BYTES`].
    async fn get_to_file(&self, key: &crate::Key, path: &Path, len: u64) -> Result<(), ShipError> {
        use std::io::Write as _;

        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = std::fs::File::create_new(path)?;
        let mut ranges = stream::iter((0..len).step_by(PART_BYTES as usize))
            .map(|offset| {
                let end = len.min(offset.saturating_add(PART_BYTES));
                self.store.get_range(key, offset..end)
            })
            .buffered(RANGES_PER_BLOB);
        while let Some(bytes) = ranges.try_next().await.map_err(|e| self.store_error(e))? {
            file.write_all(&bytes)?;
        }
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn delayed_remote() -> Remote {
        use object_store::memory::InMemory;
        use object_store::throttle::{ThrottleConfig, ThrottledStore};
        use std::time::Duration;

        Remote {
            store: std::sync::Arc::new(ThrottledStore::new(
                InMemory::new(),
                ThrottleConfig {
                    wait_get_per_call: Duration::from_secs(1),
                    ..Default::default()
                },
            )),
            prefix: String::new(),
            local: None,
            credentials: None,
            stale_hint: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restore_overlaps_a_bounded_number_of_blobs_and_ranges() {
        use kronik_blob::{BlobStore, Space};
        use tokio::time::Instant;

        let remote = delayed_remote();
        let source = tempfile::tempdir().unwrap();
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let store = BlobStore::open(env, source.path(), Default::default())
            .await
            .unwrap();
        for (count, size, round_trips) in [
            (1, 1, 2),
            (4, 1, 2),
            (9, 1, 6),
            (1, 2 * PART_BYTES as usize + 1, 3),
        ] {
            let mut refs = BTreeMap::new();
            for byte in 0..count {
                let mut writer = store
                    .writer(Space::Main, None, u64::MAX, store.leases().take("restore"))
                    .await
                    .unwrap();
                writer.write(&vec![byte; size]).await.unwrap();
                let meta = writer.finish().await.unwrap();
                let bytes = std::fs::read(local_path(source.path(), &meta.id)).unwrap();
                remote.put(&remote_name(&meta.id), bytes).await.unwrap();
                refs.insert(meta.id.to_string(), meta.to_pb());
            }
            let dir = tempfile::tempdir().unwrap();
            let start = Instant::now();
            let (staged, _) = stage(&remote, dir.path(), dir.path(), vec![], &refs, &[])
                .await
                .unwrap();
            let report = finish(staged, false).unwrap();
            assert_eq!(report.restored, u64::from(count));
            assert_eq!(report.bytes, u64::from(count) * size as u64);
            assert_eq!(
                start.elapsed().as_secs(),
                round_trips,
                "{count} blobs of {size} bytes"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restore_removes_bad_downloads_and_reports_failures_in_reference_order() {
        let remote = delayed_remote();
        let dir = tempfile::tempdir().unwrap();
        let bytes = include_bytes!("../../kronik-blob/tests/fixtures/plain-v1.blob");
        let header = Header::decode(&bytes[..HEADER_LEN]).unwrap();
        let ids = [BlobId::plain(header.identity), BlobId::plain([0xff; 32])];
        let mut refs = BTreeMap::new();
        for id in ids {
            let r = pb::BlobRef {
                hash: id.to_string(),
                size: header.size,
                ..Default::default()
            };
            refs.insert(r.hash.clone(), r);
        }
        let mut corrupt = bytes.to_vec();
        corrupt[HEADER_LEN] ^= 1;
        for bad in [corrupt, bytes[..bytes.len() - 1].to_vec()] {
            remote.put(&remote_name(&ids[0]), bad).await.unwrap();
            let (staged, _) = stage(&remote, dir.path(), dir.path(), vec![], &refs, &[])
                .await
                .unwrap();
            let report = finish(staged, true).unwrap();
            assert_eq!(report.missing, ids.map(|id| id.to_string()));
            assert_eq!(report.restored, 0);
            assert!(!local_path(dir.path(), &ids[0]).try_exists().unwrap());
        }
    }

    #[tokio::test]
    async fn restore_refuses_an_oversized_blob_before_creating_its_file() {
        let bucket = tempfile::tempdir().unwrap();
        let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let id = BlobId::plain(*blake3::hash(b"abc").as_bytes());
        let path = local_path(dir.path(), &id);
        let max = format::file_len(3, true);
        remote
            .put(&remote_name(&id), vec![0; max as usize + 1])
            .await
            .unwrap();

        for (size, why) in [(3, "larger than"), (u64::MAX, "overflows")] {
            let r = pb::BlobRef {
                hash: id.to_string(),
                size,
                ..Default::default()
            };
            let refs = BTreeMap::from([(r.hash.clone(), r)]);
            let (staged, _) = stage(
                &remote,
                dir.path(),
                &dir.path().join("snap"),
                vec![],
                &refs,
                &[],
            )
            .await
            .unwrap();
            let err = finish(staged, false).unwrap_err();
            assert!(matches!(err, ShipError::BlobMissing(_)), "{err}");
            assert!(!path.try_exists().unwrap());
            // A download followed by a failed check would remove the file
            // but leave its shard directory behind.
            assert!(!path.parent().unwrap().try_exists().unwrap());
            assert!(err.to_string().contains(why), "{err}");
        }
    }

    #[tokio::test]
    async fn restore_accepts_a_sealed_blob_at_the_size_limit() {
        let bytes = include_bytes!("../../kronik-blob/tests/fixtures/sealed-v1.blob");
        let header = Header::decode(&bytes[..HEADER_LEN]).unwrap();
        let meta = BlobMeta {
            id: BlobId::keyed(header.identity),
            size: header.size,
            subject: header.subject,
            key_version: header.key_version,
        };
        let bucket = tempfile::tempdir().unwrap();
        let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
        remote
            .put(&remote_name(&meta.id), bytes.to_vec())
            .await
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = local_path(dir.path(), &meta.id);
        let refs = BTreeMap::from([(meta.id.to_string(), meta.to_pb())]);
        let (staged, keyed) = stage(
            &remote,
            dir.path(),
            &dir.path().join("snap"),
            vec![],
            &refs,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(finish(staged, false).unwrap().restored, 1);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(keyed, [(meta, path)]);
    }

    /// A WAL commit under `synchronous = NORMAL` is not synced, so a power
    /// loss after `mark_deleting` returned could bring the previous digest
    /// back once the remote object is gone (#1632). `FULL` syncs each commit.
    #[test]
    fn ship_blobs_db_syncs_each_commit() {
        let dir = tempfile::tempdir().unwrap();
        let shipped = Shipped::open(dir.path()).unwrap();
        let conn = lock(&shipped.conn);
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        assert_eq!(synchronous, 2, "synchronous = FULL");
    }

    /// `object_store`'s local delete does not sync the directory, so a power
    /// loss after the round forgot the name in `ship.json` could bring the
    /// object back for good (#1633). A `file://` delete returns once the
    /// directory is synced, also when the object was gone already.
    #[tokio::test]
    async fn a_file_remote_syncs_the_directory_of_each_delete_before_it_returns() {
        let bucket = tempfile::tempdir().unwrap();
        let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
        let rel = "main/segments/00000000000000000001.seg.zst";
        let dir = bucket.path().join("main/segments");
        remote.put(rel, b"segment".to_vec()).await.unwrap();
        // Present, then gone already.
        for _ in 0..2 {
            let before = crate::install_syncs().len();
            remote.delete_object(rel).await.unwrap();
            assert!(!bucket.path().join(rel).exists());
            assert_eq!(crate::install_syncs()[before..], [dir.as_path()]);
        }
        // A directory that is gone has no entry to sync.
        remote
            .delete_object("main/snapshots/00000000000000000001/manifest.json")
            .await
            .unwrap();
        // A failed sync fails the delete: the caller keeps the name.
        let _fail = crate::FailInstallSync::arm();
        assert!(remote.delete_object(rel).await.is_err());
    }
}
