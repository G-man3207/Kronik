//! The blob store's part of privacy (M26 §9.3, §9.4): sealing a subject's
//! plain file in place for a reseal, deleting the files of erased blobs, and
//! a read of an erased subject's deleted blob answering `Erased`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{TestKeys, content, object, open, put, put_in};
use kronik_blob::format::{FRAME_SIZE, HEADER_LEN, Header};
use kronik_blob::{BlobError, BlobMeta, BlobStore, Resealed, Space, StoreConfig};
use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};

fn header(path: &Path) -> Header {
    let bytes = std::fs::read(path).unwrap();
    Header::decode(&bytes[..HEADER_LEN]).unwrap()
}

async fn read_all(store: &BlobStore, meta: &BlobMeta, keys: &TestKeys) -> Vec<u8> {
    let reader = store.reader(&Space::Main, meta, keys).await.unwrap();
    reader.verify(keys).await.unwrap();
    reader
        .read_at(0, usize::try_from(meta.size).unwrap())
        .await
        .unwrap()
        .to_vec()
}

/// The error of opening a reader of `meta`, if any.
async fn read_error(store: &BlobStore, meta: &BlobMeta, keys: &TestKeys) -> Option<BlobError> {
    store.reader(&Space::Main, meta, keys).await.err()
}

fn tmp_files(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("blobs/tmp")).map_or(0, |d| d.count())
}

/// §9.4: a subject's plain file is sealed in place at every frame border:
/// the same name and identity, a sealed header, the same content through a
/// reader with the subject's keys, and the mark hook called once before the
/// rename. Sealing again changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_subject_file_is_sealed_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    for (i, size) in [
        0,
        1,
        FRAME_SIZE - 1,
        FRAME_SIZE,
        FRAME_SIZE + 1,
        3 * FRAME_SIZE + 5,
    ]
    .into_iter()
    .enumerate()
    {
        let data = content(i as u64, size);
        let meta = put(&store, Some(keys.plain("user:1")), &data, usize::MAX).await;
        let path = object(dir.path(), &meta);
        assert!(!header(&path).sealed);
        assert_eq!(
            store
                .is_plain_subject_file(&Space::Main, &meta.id)
                .await
                .unwrap(),
            Some(true)
        );
        let marks = Arc::new(AtomicUsize::new(0));
        let counted = marks.clone();
        let mark = move || -> kronik_core::env::BoxFuture<'static, Result<(), BlobError>> {
            counted.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        };
        let r = store
            .seal_in_place(&Space::Main, &meta.id, &keys, &mark)
            .await
            .unwrap();
        assert_eq!(r, Resealed::Sealed, "size {size}");
        assert_eq!(marks.load(Ordering::Relaxed), 1);
        let h = header(&path);
        assert!(h.sealed, "size {size}");
        assert_eq!(h.size, size as u64);
        assert_eq!(read_all(&store, &meta, &keys).await, data, "size {size}");
        assert_eq!(
            store
                .is_plain_subject_file(&Space::Main, &meta.id)
                .await
                .unwrap(),
            Some(false)
        );
        let again = store
            .seal_in_place(&Space::Main, &meta.id, &keys, &mark)
            .await
            .unwrap();
        assert_eq!(again, Resealed::Unchanged);
        assert_eq!(marks.load(Ordering::Relaxed), 1, "no second mark");
    }
    assert_eq!(tmp_files(dir.path()), 0, "no part file is left");
}

/// A damaged plain file is not sealed: the error is `Corrupt`, the file stays
/// as it was, no mark is made and no part file is left. A subject erased
/// meanwhile leaves its file to the erasure's deletion.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_or_erased_file_is_not_sealed() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    let meta = put(
        &store,
        Some(keys.plain("user:1")),
        &content(7, 3 * FRAME_SIZE),
        usize::MAX,
    )
    .await;
    let path = object(dir.path(), &meta);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[HEADER_LEN + FRAME_SIZE + 10] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let mark = || -> kronik_core::env::BoxFuture<'static, Result<(), BlobError>> {
        panic!("a damaged file is never marked")
    };
    let err = store
        .seal_in_place(&Space::Main, &meta.id, &keys, &mark)
        .await
        .unwrap_err();
    assert!(matches!(err, BlobError::Corrupt { .. }), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(tmp_files(dir.path()), 0);

    let other = put(&store, Some(keys.plain("user:2")), b"two", usize::MAX).await;
    keys.erase("user:2");
    let r = store
        .seal_in_place(&Space::Main, &other.id, &keys, &mark)
        .await
        .unwrap();
    assert_eq!(r, Resealed::Erased);
    assert!(!header(&object(dir.path(), &other)).sealed);
}

/// §9.3: the files of erased blobs go from a space, counted once; a read of a
/// subject's blob whose file is gone answers `Erased` once its subject is
/// erased, and `NotFound` otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn erased_blobs_files_go_and_a_read_says_erased() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    let one = put(
        &store,
        Some(keys.plain("user:1")),
        &content(1, 1000),
        usize::MAX,
    )
    .await;
    let two = put(
        &store,
        Some(keys.plain("user:2")),
        &content(2, 1000),
        usize::MAX,
    )
    .await;
    let (files, bytes) = store.delete_erased(&Space::Main, &[one.id]).await.unwrap();
    assert_eq!(files, 1);
    assert!(bytes > 1000);
    assert!(!object(dir.path(), &one).exists());
    assert!(object(dir.path(), &two).exists());
    assert_eq!(
        store.delete_erased(&Space::Main, &[one.id]).await.unwrap(),
        (0, 0),
        "idempotent"
    );
    let err = read_error(&store, &one, &keys).await;
    assert!(matches!(err, Some(BlobError::NotFound(_))), "{err:?}");
    keys.erase("user:1");
    assert!(matches!(
        read_error(&store, &one, &keys).await,
        Some(BlobError::Erased)
    ));
}

/// §9.3, #2406: writers of a subject that began before its erasure and
/// finish after it name no file and claim none. One finishes over the
/// erased blob's file before the erasure's deletion, the other after it
/// under the same name: both answer `Erased`, the file stays deleted and
/// neither leaves a part file. A newer key version of the subject and
/// another subject are written as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_writer_finishing_after_its_subjects_erasure_names_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    let erased = Arc::new(AtomicBool::new(false));
    let flag = erased.clone();
    store.guard_erasures(Arc::new(move |subject, version| {
        subject == "user:1" && version <= 1 && flag.load(Ordering::Relaxed)
    }));
    let data = content(5, FRAME_SIZE + 10);
    let stored = put(&store, Some(keys.plain("user:1")), &data, usize::MAX).await;
    let mut writers = Vec::new();
    for _ in 0..2 {
        let mut w = store
            .writer(
                Space::Main,
                Some(keys.plain("user:1")),
                u64::MAX,
                store.leases().take("test"),
            )
            .await
            .unwrap();
        w.write(&data).await.unwrap();
        writers.push(w);
    }
    let (naming, claiming) = (writers.pop().unwrap(), writers.pop().unwrap());
    erased.store(true, Ordering::Relaxed);
    assert!(matches!(claiming.finish().await, Err(BlobError::Erased)));
    assert_eq!(
        store
            .delete_erased(&Space::Main, &[stored.id])
            .await
            .unwrap()
            .0,
        1
    );
    assert!(matches!(naming.finish().await, Err(BlobError::Erased)));
    assert!(!object(dir.path(), &stored).exists());
    for _ in 0..200 {
        if store.live_writers().is_empty() {
            break;
        }
        store
            .env()
            .clock
            .sleep(std::time::Duration::from_millis(10))
            .await;
    }
    assert!(store.live_writers().is_empty());
    assert_eq!(tmp_files(dir.path()), 0);

    let newer = put(
        &store,
        Some(keys.keys("user:1", 2, false)),
        &data,
        usize::MAX,
    )
    .await;
    let other = put(&store, Some(keys.plain("user:2")), &data, usize::MAX).await;
    assert!(object(dir.path(), &newer).exists());
    assert!(object(dir.path(), &other).exists());
}

/// What a pass over main's space keeps: nothing but `kept`; `erased` names
/// the erased subjects.
struct TestRoots {
    kept: std::collections::BTreeSet<kronik_blob::BlobId>,
    erased: Vec<String>,
}

impl kronik_blob::Roots for TestRoots {
    fn shard(
        &mut self,
        shard: u8,
    ) -> Result<std::collections::BTreeSet<kronik_blob::BlobId>, BlobError> {
        Ok(self
            .kept
            .iter()
            .filter(|id| id.digest()[0] == shard)
            .copied()
            .collect())
    }

    fn erased(&self, subject: &str, key_version: u32) -> bool {
        key_version <= 1 && self.erased.iter().any(|s| s == subject)
    }
}

/// M26 §9.3, loose files (review of log-integrity's blob DST): a pass with
/// `erased_now` deletes at once every file without a root whose header
/// names an erased subject, even one a lease holds, and leaves the other
/// files to the usual two passes; a file of the subject that a root keeps
/// is the erasure's own deletion's, not the pass's. Without `erased_now`
/// the erased subject's loose file is only a candidate.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_for_an_erasure_deletes_the_subjects_loose_files_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    let leased = store.leases().take("upload");
    let mut w = store
        .writer(
            Space::Main,
            Some(keys.plain("user:1")),
            u64::MAX,
            leased.clone(),
        )
        .await
        .unwrap();
    w.write(&content(1, 70_000)).await.unwrap();
    let held = w.finish().await.unwrap();
    let loose = put(
        &store,
        Some(keys.plain("user:1")),
        &content(2, 1000),
        usize::MAX,
    )
    .await;
    let rooted = put(
        &store,
        Some(keys.plain("user:1")),
        &content(3, 1000),
        usize::MAX,
    )
    .await;
    let other = put(
        &store,
        Some(keys.plain("user:2")),
        &content(4, 1000),
        usize::MAX,
    )
    .await;
    let mut roots = TestRoots {
        kept: [rooted.id].into(),
        erased: vec!["user:1".into()],
    };
    let report = store
        .sweep(
            &Space::Main,
            &mut roots,
            kronik_blob::SweepOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        (report.deleted, report.erased_deleted),
        (0, 0),
        "{report:?}"
    );
    assert!(object(dir.path(), &loose).exists());
    let report = store
        .sweep(
            &Space::Main,
            &mut roots,
            kronik_blob::SweepOptions {
                erased_now: true,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(report.erased_deleted, 2, "{report:?}");
    assert!(!object(dir.path(), &held).exists(), "the leased loose file");
    assert!(!object(dir.path(), &loose).exists(), "the loose file");
    assert!(object(dir.path(), &rooted).exists(), "a root keeps it");
    assert!(!object(dir.path(), &other).exists());
    assert_eq!(report.deleted, 3, "{report:?}");
    drop(leased);
}

/// A fork's space has no collector, and a blob a fork wrote has no row of
/// main's index: an erasure deletes every file of the subject there by its
/// header, whatever references it.
#[tokio::test(flavor = "multi_thread")]
async fn a_forks_files_of_an_erased_subject_go_by_their_header() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    let fork = Space::Fork("p-1".into());
    let mut metas = Vec::new();
    for (subject, seed) in [("user:1", 1), ("user:1", 2), ("user:2", 3)] {
        let mut w = store
            .writer(
                fork.clone(),
                Some(keys.plain(subject)),
                u64::MAX,
                store.leases().take("test"),
            )
            .await
            .unwrap();
        w.write(&content(seed, 5000)).await.unwrap();
        metas.push(w.finish().await.unwrap());
    }
    let path = |meta: &BlobMeta| store.object_path(&fork, &meta.id);
    let (files, bytes) = store
        .delete_erased_subjects(
            &fork,
            &|subject: &str, version: u32| subject == "user:1" && version <= 1,
            None,
        )
        .await
        .unwrap();
    assert_eq!(files, 2);
    assert!(bytes > 10_000);
    assert!(!path(&metas[0]).exists() && !path(&metas[1]).exists());
    assert!(path(&metas[2]).exists(), "another subject's file stays");
}

/// #1530: a header that could not be read fails an erasure's pass, in
/// main's sweep and in a fork space, instead of passing the file over as one
/// without a subject: the file stays, and the next pass deletes it. A header
/// that does not decode still names no subject.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_header_read_fails_an_erasures_pass() {
    let dir = tempfile::tempdir().unwrap();
    let real = Env::real(tokio::runtime::Handle::current());
    let fail = Arc::new(Mutex::new(None::<PathBuf>));
    let fs = hooked(real.fs.clone(), {
        let fail = fail.clone();
        move |call| match call {
            FsCall::ReadAt {
                path, offset: 0, ..
            } if fail.lock().unwrap().as_ref() == Some(path) => {
                Then::Fail(std::io::Error::other("injected"))
            }
            _ => Then::Forward,
        }
    });
    let store = BlobStore::open(Env { fs, ..real }, dir.path(), StoreConfig::default())
        .await
        .unwrap();
    let keys = TestKeys::default();
    let fork = Space::Fork("p-1".into());
    let forked = put_in(
        &store,
        &fork,
        Some(keys.plain("user:1")),
        &content(1, 5000),
        usize::MAX,
    )
    .await;
    let undecodable = put_in(&store, &fork, None, &content(2, 5000), usize::MAX).await;
    std::fs::write(store.object_path(&fork, &undecodable.id), b"not a header").unwrap();
    let erased = |subject: &str, version: u32| subject == "user:1" && version <= 1;
    *fail.lock().unwrap() = Some(store.object_path(&fork, &forked.id));
    assert!(matches!(
        store.delete_erased_subjects(&fork, &erased, None).await,
        Err(BlobError::Io { .. })
    ));
    assert!(store.object_path(&fork, &forked.id).exists());
    *fail.lock().unwrap() = None;
    let (files, _) = store
        .delete_erased_subjects(&fork, &erased, None)
        .await
        .unwrap();
    assert_eq!(files, 1);
    assert!(!store.object_path(&fork, &forked.id).exists());
    assert!(store.object_path(&fork, &undecodable.id).exists());

    let loose = put(
        &store,
        Some(keys.plain("user:1")),
        &content(3, 5000),
        usize::MAX,
    )
    .await;
    let mut roots = TestRoots {
        kept: std::collections::BTreeSet::new(),
        erased: vec!["user:1".into()],
    };
    let options = kronik_blob::SweepOptions {
        erased_now: true,
        ..Default::default()
    };
    *fail.lock().unwrap() = Some(object(dir.path(), &loose));
    assert!(matches!(
        store.sweep(&Space::Main, &mut roots, options, None).await,
        Err(BlobError::Io { .. })
    ));
    assert!(object(dir.path(), &loose).exists());
    *fail.lock().unwrap() = None;
    let report = store
        .sweep(&Space::Main, &mut roots, options, None)
        .await
        .unwrap();
    assert_eq!(report.erased_deleted, 1, "{report:?}");
    assert!(!object(dir.path(), &loose).exists());
}

/// The store knows its writers until they are done with their files: one
/// that finished, one aborted and one dropped (after its part file is
/// deleted) are gone; one still writing is listed with its subject.
#[tokio::test(flavor = "multi_thread")]
async fn the_store_lists_the_writers_that_have_not_ended() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path()).await;
    let keys = TestKeys::default();
    let writer = |subject: &'static str| {
        let store = store.clone();
        let keys = keys.plain(subject);
        async move {
            store
                .writer(
                    Space::Main,
                    Some(keys),
                    u64::MAX,
                    store.leases().take("test"),
                )
                .await
                .unwrap()
        }
    };
    let mut open_one = writer("user:1").await;
    open_one.write(&content(1, FRAME_SIZE + 10)).await.unwrap();
    let mut finished = writer("user:2").await;
    finished.write(&content(2, 10)).await.unwrap();
    let mut aborted = writer("user:3").await;
    aborted.write(&content(3, FRAME_SIZE + 10)).await.unwrap();
    let mut dropped = writer("user:4").await;
    dropped.write(&content(4, FRAME_SIZE + 10)).await.unwrap();
    assert_eq!(store.live_writers().len(), 4);
    finished.finish().await.unwrap();
    aborted.abort().await;
    drop(dropped);
    for _ in 0..200 {
        if store.live_writers().len() == 1 {
            break;
        }
        store
            .env()
            .clock
            .sleep(std::time::Duration::from_millis(10))
            .await;
    }
    let live = store.live_writers();
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(live[0].subject.as_deref(), Some("user:1"));
    assert_eq!(live[0].key_version, 1);
    assert_eq!(tmp_files(dir.path()), 1, "the open writer's part file only");
    drop(open_one);
}

/// #1637: a writer ends with its part file. One whose part file cannot be
/// deleted (a finish that claims an existing object, an abort, a drop)
/// stays live with its subject, and a retry that fails again changes
/// nothing. The retry that deletes the file ends the writer, as does one
/// that finds the file gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_writer_whose_part_file_cannot_be_deleted_stays_live() {
    let dir = tempfile::tempdir().unwrap();
    let real = Env::real(tokio::runtime::Handle::current());
    let tmp = dir.path().join("blobs/tmp");
    let fail = Arc::new(AtomicBool::new(true));
    let failed = Arc::new(AtomicUsize::new(0));
    let fs = hooked(real.fs.clone(), {
        let (fail, failed, tmp) = (fail.clone(), failed.clone(), tmp.clone());
        move |call| match call {
            FsCall::RemoveFile(path)
                if path.parent() == Some(tmp.as_path()) && fail.load(Ordering::SeqCst) =>
            {
                failed.fetch_add(1, Ordering::SeqCst);
                Then::Fail(std::io::Error::other("injected"))
            }
            _ => Then::Forward,
        }
    });
    let store = BlobStore::open(Env { fs, ..real }, dir.path(), StoreConfig::default())
        .await
        .unwrap();
    let keys = TestKeys::default();
    let writer = |subject: &'static str| {
        let store = store.clone();
        let keys = keys.plain(subject);
        async move {
            store
                .writer(
                    Space::Main,
                    Some(keys),
                    u64::MAX,
                    store.leases().take("test"),
                )
                .await
                .unwrap()
        }
    };
    let data = content(1, FRAME_SIZE + 10);
    let existing = put(&store, Some(keys.plain("user:1")), &data, usize::MAX).await;
    let mut claims = writer("user:1").await;
    claims.write(&data).await.unwrap();
    assert_eq!(claims.finish().await.unwrap(), existing);
    let mut aborted = writer("user:2").await;
    aborted.write(&content(2, FRAME_SIZE + 10)).await.unwrap();
    aborted.abort().await;
    let mut dropped = writer("user:3").await;
    dropped.write(&content(3, FRAME_SIZE + 10)).await.unwrap();
    drop(dropped);
    for _ in 0..200 {
        if failed.load(Ordering::SeqCst) == 3 {
            break;
        }
        store
            .env()
            .clock
            .sleep(std::time::Duration::from_millis(10))
            .await;
    }
    let subjects = || {
        let mut subjects: Vec<String> = store
            .live_writers()
            .into_iter()
            .filter_map(|w| w.subject)
            .collect();
        subjects.sort();
        subjects
    };
    assert_eq!(failed.load(Ordering::SeqCst), 3);
    assert_eq!(subjects(), ["user:1", "user:2", "user:3"]);
    assert_eq!(tmp_files(dir.path()), 3);
    store.retry_part_deletes(None).await.unwrap();
    assert_eq!(failed.load(Ordering::SeqCst), 6);
    assert_eq!(subjects(), ["user:1", "user:2", "user:3"]);
    let gone = std::fs::read_dir(&tmp).unwrap().next().unwrap().unwrap();
    std::fs::remove_file(gone.path()).unwrap();
    fail.store(false, Ordering::SeqCst);
    store.retry_part_deletes(None).await.unwrap();
    assert_eq!(subjects(), Vec::<String>::new());
    assert_eq!(tmp_files(dir.path()), 0);
}
