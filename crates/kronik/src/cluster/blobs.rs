//! Blobs between the members of a cluster (M16, #1073, ADR 0175).
//!
//! A blob file is copied as it is stored, plain or sealed, as the shipper
//! uploads it (ADR 0122 §1), and checked on arrival as `kronik restore`
//! checks a downloaded one ([`kronik_ship::check_file`]). Two paths need one:
//!
//! - a follower, before it writes a leader's entries, fetches every blob
//!   they reference that its copy of the shard's store lacks, so that a
//!   committed reference has its bytes on a majority; and deletes its copies
//!   of a subject's blobs when it writes the subject's erasure (I7);
//! - a shard's node that takes an input or a call's answer from another
//!   shard brings the blobs it references into its own store first, from
//!   this member's other stores or from the member that sent it.

use std::future::Future;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use kronik_blob::format::{HEADER_LEN, Header, file_len};
use kronik_blob::{BlobId, BlobMeta, BlobStore, Lease, NoKeys, Space};

mod follower;
pub(super) use follower::Follower;

/// The most bytes of a blob file one `/blob/<name>` call answers.
pub(super) const CHUNK: u64 = 4 << 20;

fn object(root: &Path, id: &BlobId) -> PathBuf {
    root.join("objects").join(id.shard()).join(id.file_name())
}

/// Whether the store at `root` has `id`'s file.
pub(super) fn has(root: &Path, id: &BlobId) -> bool {
    object(root, id).is_file()
}

/// This member's blob stores: shard 0's, then those of the shards above it.
fn roots(data: &Path) -> Vec<PathBuf> {
    let mut out = vec![data.join("blobs")];
    if let Ok(dirs) = std::fs::read_dir(data.join("shards")) {
        let mut shards: Vec<PathBuf> = dirs
            .filter_map(Result::ok)
            .map(|d| d.path().join("blobs"))
            .collect();
        shards.sort();
        out.extend(shards);
    }
    out
}

/// `id`'s file in any of this member's stores.
fn find(data: &Path, id: &BlobId) -> Option<PathBuf> {
    roots(data)
        .into_iter()
        .map(|r| object(&r, id))
        .find(|p| p.is_file())
}

/// `/blob/<name>`: up to [`CHUNK`] bytes of the blob's file from the offset
/// the body gives (8 bytes, little endian), from any of this member's
/// stores; 404 when none has it. Fewer than [`CHUNK`] bytes end the file.
pub(super) fn serve(data: &Path, name: &str, body: &[u8]) -> anyhow::Result<(u16, Bytes)> {
    let (Some(id), Ok(offset)) = (
        BlobId::from_file_name(name),
        <[u8; 8]>::try_from(body).map(u64::from_le_bytes),
    ) else {
        return Ok((400, Bytes::new()));
    };
    let Some(path) = find(data, &id) else {
        return Ok((404, Bytes::new()));
    };
    chunk_of(&path, offset)
}

/// Up to [`CHUNK`] bytes of the file at `path` from `offset` on; 404 when it
/// is gone.
pub(super) fn chunk_of(path: &Path, offset: u64) -> anyhow::Result<(u16, Bytes)> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        // Deleted since its name was given.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((404, Bytes::new())),
        Err(e) => return Err(e.into()),
    };
    let len = file.metadata()?.len();
    let mut chunk = vec![0; len.saturating_sub(offset).min(CHUNK) as usize];
    file.read_exact_at(&mut chunk, offset)?;
    Ok((200, Bytes::from(chunk)))
}

/// A part file that is deleted unless it was named.
struct Part(Option<PathBuf>);

impl Part {
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }

    /// The file is named, or gone: nothing to delete.
    fn done(mut self) {
        self.0 = None;
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub(super) fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Checks `part` as `kronik restore` checks a downloaded blob: header,
/// length, every frame and the body digest, and a plain blob's identity.
/// Without keys: a sealed frame is checked through the body digest.
fn check(part: &Path, meta: &BlobMeta) -> Result<(), String> {
    kronik_ship::check_file(part, meta, &NoKeys).map_err(|why| {
        format!(
            "blob {}: {}",
            meta.id,
            why.as_deref().unwrap_or("its subject is erased")
        )
    })
}

/// Writes blob `meta`'s file at `part` from the chunks `get` answers for
/// each offset (`/blob/<name>`), syncs and checks it. `Ok(false)` when the
/// member has no such blob.
pub(super) async fn download<G, F>(get: G, meta: &BlobMeta, part: &Path) -> Result<bool, String>
where
    G: Fn(u64) -> F,
    F: Future<Output = Result<(u16, Bytes), String>>,
{
    // A sealed file of this size is the longest this reference can name.
    let most = file_len(meta.size, true).max(file_len(meta.size, false));
    let file = private_file(part).map_err(|e| format!("blob {}: {e}", meta.id))?;
    let mut at = 0u64;
    loop {
        let (status, chunk) = get(at).await?;
        match status {
            200 => {}
            404 => return Ok(false),
            s => return Err(format!("blob {}: the member answered {s}", meta.id)),
        }
        file.write_all_at(&chunk, at)
            .map_err(|e| format!("blob {}: {e}", meta.id))?;
        at += chunk.len() as u64;
        if at > most {
            return Err(format!(
                "blob {}: the file is longer than its reference allows",
                meta.id
            ));
        }
        if (chunk.len() as u64) < CHUNK {
            break;
        }
    }
    file.sync_all()
        .map_err(|e| format!("blob {}: {e}", meta.id))?;
    check(part, meta)?;
    Ok(true)
}

/// A copy of blob `meta`'s file, fetched with `get(offset)` (`/blob/<name>`)
/// to `part` and checked as [`download`] does, open for reading: its name
/// is gone before this returns, so the copy lasts while it is read and
/// leaves nothing behind (`kronik blobs get` of another shard's blob,
/// #1622). `None` when the member has no such blob.
pub(super) async fn fetch_open<G, F>(
    fs: &dyn kronik_core::env::Fs,
    get: G,
    meta: &BlobMeta,
    part: PathBuf,
) -> Result<Option<Arc<dyn kronik_core::env::File>>, String>
where
    G: Fn(u64) -> F,
    F: Future<Output = Result<(u16, Bytes), String>>,
{
    let part = Part(Some(part));
    if !download(get, meta, part.path()).await? {
        return Ok(None);
    }
    let file = fs
        .open(part.path().to_path_buf(), kronik_core::env::OpenMode::Read)
        .await
        .map_err(|e| format!("blob {}: {e}", meta.id))?;
    Ok(Some(file))
}

/// Names a checked part file as its blob's object in the store at `root`,
/// durably: a follower's copy, on a store no node runs on.
fn install(root: &Path, part: &Path, id: &BlobId) -> std::io::Result<()> {
    let objects = root.join("objects");
    let dir = objects.join(id.shard());
    std::fs::create_dir_all(&dir)?;
    std::fs::rename(part, dir.join(id.file_name()))?;
    std::fs::File::open(&dir)?.sync_all()?;
    // The shard directory's own name, when it was made just now.
    std::fs::File::open(&objects)?.sync_all()
}

/// Remove interrupted follower downloads, not parts belonging to writers.
fn sweep_parts(root: &Path) -> std::io::Result<()> {
    let tmp = root.join("tmp");
    let entries = match std::fs::read_dir(&tmp) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .ends_with(".cluster.part")
        {
            std::fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        std::fs::File::open(tmp)?.sync_all()?;
    }
    Ok(())
}

/// A checked file with no object name yet. The fetch of a replacement
/// suffix can be abandoned, in which case `Part` removes the file.
async fn stage<G, F>(root: &Path, meta: &BlobMeta, get: G) -> Result<Option<Part>, String>
where
    G: Fn(u64) -> F,
    F: Future<Output = Result<(u16, Bytes), String>>,
{
    let tmp = root.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let part = Part(Some(tmp.join(format!(
        "{}.cluster.part",
        kronik_core::ids::hex(&super::random32().map_err(|e| e.to_string())?[..8])
    ))));
    Ok(download(get, meta, part.path()).await?.then_some(part))
}

/// Brings the blobs `metas` into the store at `root` of a shard this member
/// follows. A blob the leader does not have either (collected or erased
/// since, or lost) is left out, as the leader would read it: `BLOB_MISSING`.
async fn follow<G, F>(
    root: &Path,
    erased: &std::sync::Mutex<follower::Erased>,
    metas: Vec<BlobMeta>,
    get: G,
) -> Result<(), String>
where
    G: Fn(&BlobMeta, u64) -> F,
    F: Future<Output = Result<(u16, Bytes), String>>,
{
    for meta in metas {
        if super::locked(erased).covers(&meta) || has(root, &meta.id) {
            continue;
        }
        let Some(part) = stage(root, &meta, |at| get(&meta, at)).await? else {
            tracing::warn!(blob = %meta.id, "the leader has no copy of a blob its entries reference; it reads as BLOB_MISSING");
            continue;
        };
        // Snapshot fetches and appends can overlap. Do not put back a
        // blob erased while its download was in flight.
        let known = super::locked(erased);
        if !known.covers(&meta) {
            install(root, part.path(), &meta.id)
                .map_err(|e| format!("installing blob {}: {e}", meta.id))?;
            part.done();
            tracing::debug!(blob = %meta.id, bytes = meta.size, "fetched a blob from the leader");
        }
    }
    Ok(())
}

/// Deletes the files of the blobs of `erased` subjects, through their key
/// versions, from the store at `root`, which no node runs on: a follower's
/// copies, when it writes the subjects' erasures or takes a snapshot that
/// knows them (I7). The number of files deleted.
pub(super) fn erase(root: &Path, erased: &[(String, u32)]) -> std::io::Result<u64> {
    let mut deleted = 0;
    if erased.is_empty() {
        return Ok(0);
    }
    let mut through: std::collections::HashMap<&str, u32> = Default::default();
    for (subject, version) in erased {
        let v = through.entry(subject).or_default();
        *v = (*v).max(*version);
    }
    let shards = match std::fs::read_dir(root.join("objects")) {
        Ok(dirs) => dirs,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    for shard in shards {
        let dir = shard?.path();
        let mut here = 0;
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            // Only a subject's blob (`b3s-`) names a subject.
            if !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("b3s-"))
            {
                continue;
            }
            let mut head = vec![0; HEADER_LEN];
            let read = std::fs::File::open(&path).and_then(|f| f.read_exact_at(&mut head, 0));
            let gone = match read {
                Ok(()) => Header::decode(&head).is_ok_and(|h| {
                    let through = h.subject.as_deref().and_then(|s| through.get(s));
                    through.is_some_and(|through| h.key_version <= *through)
                }),
                // Too short for a header: never a blob the leader wrote.
                Err(_) => false,
            };
            if gone {
                std::fs::remove_file(&path)?;
                here += 1;
            }
        }
        if here > 0 {
            std::fs::File::open(&dir)?.sync_all()?;
            deleted += here;
        }
    }
    Ok(deleted)
}

/// Makes `metas` present in `store`, a running node's, and holds them with
/// the returned lease until the records that reference them commit: each
/// from the store if it has it, else copied from another store of this
/// member, else (or when that copy fails its check) fetched with
/// `get(meta, offset)` from the member that sent the input or answer. A
/// blob none of them has is left out: the turn reads it as `BLOB_MISSING`,
/// as it would on the sender.
pub(super) async fn bring<G, F>(
    store: &Arc<BlobStore>,
    data: &Path,
    metas: Vec<BlobMeta>,
    get: Option<G>,
) -> Result<Lease, String>
where
    G: Fn(&BlobMeta, u64) -> F,
    F: Future<Output = Result<(u16, Bytes), String>>,
{
    let lease = store.leases().take("cluster");
    let failed = |meta: &BlobMeta, e: kronik_blob::BlobError| format!("blob {}: {e}", meta.id);
    let mut ids = Vec::with_capacity(metas.len());
    for meta in metas {
        if store
            .adopt(None, &meta, &lease)
            .await
            .map_err(|e| failed(&meta, e))?
        {
            continue;
        }
        let part = Part(Some(store.part_path()));
        let own = store.root(&Space::Main);
        let local = roots(data)
            .into_iter()
            .filter(|r| *r != own)
            .map(|r| object(&r, &meta.id))
            .find(|p| p.is_file());
        let mut found = false;
        if let Some(local) = local {
            std::fs::copy(&local, part.path())
                .and_then(|_| std::fs::File::open(part.path())?.sync_all())
                .map_err(|e| format!("copying blob {}: {e}", meta.id))?;
            match check(part.path(), &meta) {
                Ok(()) => found = true,
                // A damaged copy here: the sender's is the blob.
                Err(why) => {
                    tracing::warn!(error = %why, "a blob's copy in another store of this member fails its check");
                    std::fs::remove_file(part.path())
                        .map_err(|e| format!("blob {}: {e}", meta.id))?;
                }
            }
        }
        if let (false, Some(get)) = (found, &get) {
            found = download(|at| get(&meta, at), &meta, part.path()).await?;
        }
        if !found {
            tracing::warn!(blob = %meta.id, "no member has a blob that an input from another shard references; it reads as BLOB_MISSING");
            continue;
        }
        store
            .adopt(Some(part.path()), &meta, &lease)
            .await
            .map_err(|e| failed(&meta, e))?;
        part.done();
        ids.push(meta.id);
    }
    store
        .ensure_durable(&Space::Main, &ids)
        .await
        .map_err(|e| format!("naming blobs durably: {e}"))?;
    lease.keep_alive(store.env());
    Ok(lease)
}

/// The complete references of `refs`, without repeats; a malformed one is
/// skipped (the record's own validation refused it already).
pub(super) fn metas<'a>(
    refs: impl IntoIterator<Item = &'a kronik_proto::log::v1::BlobRef>,
) -> Vec<BlobMeta> {
    let mut seen = std::collections::BTreeSet::new();
    refs.into_iter()
        .filter_map(|r| BlobMeta::from_pb(r).ok())
        .filter(|m| seen.insert(m.id))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use kronik_core::env::Env;

    async fn store(dir: &Path) -> Arc<BlobStore> {
        BlobStore::open(
            Env::real(tokio::runtime::Handle::current()),
            dir,
            kronik_blob::StoreConfig::default(),
        )
        .await
        .unwrap()
    }

    async fn put(store: &Arc<BlobStore>, data: &[u8]) -> BlobMeta {
        let mut w = store
            .writer(Space::Main, None, u64::MAX, store.leases().take("test"))
            .await
            .unwrap();
        w.write(data).await.unwrap();
        let meta = w.finish().await.unwrap();
        store
            .ensure_durable(&Space::Main, &[meta.id])
            .await
            .unwrap();
        meta
    }

    fn served(data: &Path, meta: &BlobMeta, at: u64) -> Result<(u16, Bytes), String> {
        serve(data, &meta.id.file_name(), &at.to_le_bytes()).map_err(|e| e.to_string())
    }

    /// A follower fetches what its stores lack in chunks, checks it and
    /// names it; a blob the leader lacks is left out; damaged bytes are
    /// refused and leave nothing behind.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_follower_fetches_checks_and_names_a_leaders_blob() {
        let leader = tempfile::tempdir().unwrap();
        let follower = tempfile::tempdir().unwrap();
        let s = store(leader.path()).await;
        // Over two chunks, in a shard store as well as shard 0's.
        let big: Vec<u8> = (0..CHUNK as usize * 2 + 77)
            .map(|i| (i * 7) as u8)
            .collect();
        let meta = put(&s, &big).await;
        let shard = store(&super::super::shard_dir(leader.path(), 3)).await;
        let small = put(&shard, b"from shard three").await;
        let root = follower.path().join("blobs");
        let gone = BlobMeta {
            id: BlobId::parse(&format!("b3:{}", "11".repeat(32))).unwrap(),
            size: 4,
            subject: None,
            key_version: 0,
        };
        let calls = std::sync::atomic::AtomicU64::new(0);
        let erased = std::sync::Mutex::default();
        follow(
            &root,
            &erased,
            vec![meta.clone(), small.clone(), gone.clone()],
            |m, at| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                std::future::ready(served(leader.path(), m, at))
            },
        )
        .await
        .unwrap();
        assert!(has(&root, &meta.id) && has(&root, &small.id) && !has(&root, &gone.id));
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 3 + 1 + 1);
        let copy = std::fs::read(object(&root, &meta.id)).unwrap();
        assert!(copy == std::fs::read(object(&s.root(&Space::Main), &meta.id)).unwrap());
        // Present now: not fetched again.
        follow(&root, &erased, vec![meta.clone()], |_, _| async {
            Err::<(u16, Bytes), _>("not asked".to_owned())
        })
        .await
        .unwrap();
        // The follower's store is a store: it reads there.
        let mine = store(follower.path()).await;
        let r = mine.reader(&Space::Main, &meta, &NoKeys).await.unwrap();
        assert_eq!(r.read_at(0, big.len()).await.unwrap(), big[..]);
        // A flipped byte fails the check; nothing is left in tmp.
        let other = put(&s, b"another blob, damaged on the way").await;
        let e = follow(&root, &erased, vec![other.clone()], |m, at| {
            let mut answer = served(leader.path(), m, at);
            if let Ok((_, b)) = &mut answer {
                let mut v = b.to_vec();
                let last = v.len() - 1;
                v[last] ^= 1;
                *b = Bytes::from(v);
            }
            std::future::ready(answer)
        })
        .await
        .unwrap_err();
        assert!(e.contains(&other.id.to_string()), "{e}");
        assert!(!has(&root, &other.id));
        assert_eq!(std::fs::read_dir(root.join("tmp")).unwrap().count(), 0);
    }

    /// A shard's node brings an input's blobs into its store: from another
    /// store of the member, or from the sender; leased, and named once.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_brings_blobs_from_the_member_or_the_sender() {
        let member = tempfile::tempdir().unwrap();
        let sender = tempfile::tempdir().unwrap();
        let zero = store(member.path()).await;
        let two = store(&super::super::shard_dir(member.path(), 2)).await;
        let local = put(&zero, b"held by shard 0 of this member").await;
        let elsewhere = put(&store(sender.path()).await, b"held by the sender").await;
        let lease = bring(
            &two,
            member.path(),
            vec![local.clone(), elsewhere.clone()],
            Some(|m: &BlobMeta, at| std::future::ready(served(sender.path(), m, at))),
        )
        .await
        .unwrap();
        for m in [&local, &elsewhere] {
            assert!(two.contains(&Space::Main, &m.id).await.unwrap());
            assert!(two.leases().is_leased(&m.id));
        }
        drop(lease);
        // Present: claimed, not copied again.
        let again = bring(
            &two,
            member.path(),
            vec![elsewhere.clone()],
            None::<fn(&BlobMeta, u64) -> std::future::Ready<Result<(u16, Bytes), String>>>,
        )
        .await
        .unwrap();
        assert!(two.leases().is_leased(&elsewhere.id));
        drop(again);
    }

    /// A copy fetched to be read (#1622) is checked, reads as the blob, and
    /// leaves no file behind; a blob the member lacks is `None`, and a
    /// damaged copy fails and leaves nothing either.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fetched_copy_is_read_and_leaves_no_file() {
        let leader = tempfile::tempdir().unwrap();
        let here = tempfile::tempdir().unwrap();
        let s = store(leader.path()).await;
        let big: Vec<u8> = (0..CHUNK as usize + 5).map(|i| (i * 3) as u8).collect();
        let meta = put(&s, &big).await;
        let env = Env::real(tokio::runtime::Handle::current());
        let tmp = here.path().join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let get = |at| std::future::ready(served(leader.path(), &meta, at));
        let file = fetch_open(&*env.fs, get, &meta, tmp.join("a.part"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
        let reader = kronik_blob::BlobReader::open(file, &meta, &NoKeys)
            .await
            .unwrap();
        assert_eq!(reader.read_at(0, big.len()).await.unwrap(), big[..]);

        let gone = BlobMeta {
            id: BlobId::parse(&format!("b3:{}", "11".repeat(32))).unwrap(),
            size: 4,
            subject: None,
            key_version: 0,
        };
        let get = |at| std::future::ready(served(leader.path(), &gone, at));
        let none = fetch_open(&*env.fs, get, &gone, tmp.join("b.part"));
        assert!(none.await.unwrap().is_none());
        let damaged = |at| {
            let mut answer = served(leader.path(), &meta, at);
            if let Ok((_, b)) = &mut answer {
                let mut v = b.to_vec();
                v[HEADER_LEN] ^= 1;
                *b = Bytes::from(v);
            }
            std::future::ready(answer)
        };
        let e = fetch_open(&*env.fs, damaged, &meta, tmp.join("c.part"));
        assert!(e.await.is_err());
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
    }

    /// A follower's erasure deletes its copies of the subject's blobs
    /// through the key version, and nothing else.
    #[test]
    fn erase_deletes_a_subjects_copies_through_its_key_version() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("blobs");
        let write = |name: &str, subject: Option<&str>, version: u32| {
            let header = Header {
                sealed: false,
                size: 0,
                key_version: version,
                identity: [1; 32],
                body_digest: [0; 32],
                nonce_prefix: [0; 16],
                subject: subject.map(str::to_owned),
                tag: [0; 16],
            };
            let path = root.join("objects/ab").join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, header.encode()).unwrap();
            path
        };
        let hex = |b: u8| format!("{b:02x}").repeat(32);
        let old = write(&format!("b3s-{}", hex(1)), Some("user:1"), 1);
        let current = write(&format!("b3s-{}", hex(2)), Some("user:1"), 2);
        let later = write(&format!("b3s-{}", hex(3)), Some("user:1"), 3);
        let other = write(&format!("b3s-{}", hex(4)), Some("user:2"), 1);
        let plain = write(&format!("b3-{}", hex(5)), None, 0);
        assert_eq!(
            erase(&root, &[("user:1".into(), 1), ("user:1".into(), 2)]).unwrap(),
            2
        );
        assert!(!old.exists() && !current.exists());
        assert!(later.exists() && other.exists() && plain.exists());
        assert_eq!(
            erase(&dir.path().join("none"), &[("user:1".into(), 9)]).unwrap(),
            0
        );
    }
}
