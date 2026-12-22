//! The order of a compaction pass: raise the idle actor databases,
//! make the raise durable, then delete. The pass ends with an error where a
//! crash would, through the hooks of [`super`].

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::sync::Arc;

use super::*;
use crate::test_support::{COUNTER, audit, env, run};
use kronik_core::ids::ActorRef;

const NOTES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/notes.wasm");

fn message(name: &str, text: &str) -> pb::Message {
    pb::Message {
        name: name.into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(None, text.as_bytes().to_vec())),
        blobs: Vec::new(),
        retained_compensation_source: None,
    }
}

/// A node that compacts as soon as it can: no history, small segments.
async fn start(dir: &Path) -> Arc<Node> {
    let mut storage = StorageConfig::new(dir.to_path_buf());
    storage.history = Duration::ZERO;
    storage.snapshot_interval = Duration::from_secs(3600);
    crate::start_local(
        env(),
        dir,
        crate::NodeConfig {
            concurrency: 8,
            storage: Some(storage),
            segment_max_bytes: Some(4096),
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

async fn send(node: &Node, actor: &str, name: &str, text: &str) -> crate::TurnResult {
    let r = node
        .send(
            ActorRef::parse(actor).unwrap(),
            message(name, text),
            audit(),
            false,
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap()
        .expect("a turn");
    assert!(r.committed(), "{r:?}");
    r
}

fn reply(r: &crate::TurnResult) -> String {
    match &r.outcome.output {
        Some(pb::outcome::Output::Reply(m)) => match m.body.as_ref().and_then(|b| b.value.as_ref())
        {
            Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// `notes/n` gets its only SQL change; other actors then keep the log
/// rolling and time moving. Returns the LSN of the note.
async fn history(node: &Node) -> Lsn {
    let owner = || node.local_operator_authority().unwrap();
    node.deploy(&std::fs::read(COUNTER).unwrap(), audit(), false, owner())
        .await
        .unwrap();
    node.deploy(&std::fs::read(NOTES).unwrap(), audit(), false, owner())
        .await
        .unwrap();
    send(node, "notes/n", "add", "hello").await;
    for i in 0..80 {
        send(node, &format!("counter/k{}", i % 5), "increment", "").await;
        if i % 20 == 19 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    node.store()
        .db()
        .actor("notes", "n")
        .unwrap()
        .unwrap()
        .last_lsn
}

/// One turn of `counter/tick` in a later millisecond than every turn so far.
/// With `history` 0 the window holds the fork points of the newest
/// millisecond, so a snapshot becomes the window's base only once it is
/// older than that: a fork point of its own millisecond may lie before it.
async fn age(node: &Node) {
    let before = node.store().db().time_hwm().unwrap();
    loop {
        tokio::time::sleep(Duration::from_millis(2)).await;
        send(node, "counter/tick", "increment", "").await;
        if node.store().db().time_hwm().unwrap() > before {
            return;
        }
    }
}

/// A turn can advance the mark after the old, separate expiry step and
/// another one while the copy is being published (#1762).
#[test]
fn ingress_expiry_uses_the_copied_mark_through_retention() {
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let storage = node.storage_config().unwrap();
        node.deploy(
            &std::fs::read(COUNTER).unwrap(),
            audit(),
            false,
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
        let store = node.store();
        let ttl = node.cfg.ingress_ttl.as_millis() as u64;
        let at_boundary = |key: &str| {
            let db = store.db();
            let mark = db.time_hwm().unwrap();
            db.conn()
                .execute(
                    "INSERT INTO ingress_keys
                       (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome)
                     VALUES ('counter', 'a', ?1, x'', 1, ?2, x'')",
                    rusqlite::params![key, (mark - ttl) as i64],
                )
                .unwrap();
            mark
        };
        let has = |s: &kronik_store::Store, key: &str| {
            s.db().ingress("counter", "a", key).unwrap().is_some()
        };
        age(&node).await;
        at_boundary("old");
        store.db().expire_ingress(ttl).unwrap();
        assert!(has(store, "old"));
        age(&node).await;
        let mark = at_boundary("edge");
        let tmp = snapshots_dir(dir.path(), "main").join(".tmp-test");
        let (m, _) = node
            .write_snapshot(storage, "main", &tmp, "manual")
            .unwrap();
        let copy = kronik_store::Store::open_snapshot_in_memory(
            &snapshots_dir(dir.path(), "main").join(dir_name(m.lsn)),
        )
        .unwrap();
        assert_eq!(m.logical_time_ms, mark);
        assert_eq!(copy.db().time_hwm().unwrap(), mark);
        assert!(!has(&copy, "old"));
        assert!(has(&copy, "edge"));
        assert_eq!(copy.state_hash().unwrap(), m.state_hash);
        let compactions = node.db_compactions();
        node.compact(storage).unwrap();
        assert_eq!(node.db_compactions(), compactions);
        assert_eq!(m.state_hash, store.state_hash().unwrap());

        // The pass that publishes the snapshot must not expire a second
        // batch at a newer mark. An independent pass uses the live mark.
        age(&node).await;
        node.retain(storage, Some(m.logical_time_ms));
        assert!(has(store, "edge"));
        node.compact(storage).unwrap();
        assert!(!has(store, "edge"));
    });
}

/// Nothing to repair, and the data is there.
fn assert_hello_survives(dir: &Path) {
    assert_eq!(prepare_state(dir, "main").unwrap(), None);
    // The hooks are thread-local: the test thread polls everything the hooks reach.
    run(async {
        let node = start(dir).await;
        let list = reply(&send(&node, "notes/n", "list", "").await);
        assert_eq!(list.matches("hello").count(), 1, "{list}");
    });
}

#[test]
fn a_crash_after_the_raise_deletes_nothing_and_the_next_pass_finishes() {
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let note = history(&node).await;
        let storage = node.storage_config().unwrap().clone();
        assert_eq!(node.log_first(&storage).unwrap(), 1);

        // A snapshot covers the traffic, and a later turn makes it the
        // window's base. A retention pass raises the databases, then
        // "crashes". (The hooks are thread-local, so the pass is driven from
        // this thread.)
        node.snapshot_configured("manual").await.unwrap();
        age(&node).await;
        CRASH_AFTER_RAISE.with(|c| c.set(true));
        let crashed = node.compact(&storage);
        CRASH_AFTER_RAISE.with(|c| c.set(false));
        assert!(crashed.is_err());
        assert_eq!(node.log_first(&storage).unwrap(), 1);
        assert!(
            node.store().replay_from().unwrap() > note,
            "the idle database must be raised before the first delete"
        );

        let first = node.compact(&storage).unwrap();
        assert!(first > note + 1, "first {first}, note {note}");
    });
    assert_hello_survives(dir.path());
}

#[test]
fn a_crash_after_a_delete_leaves_a_log_every_database_reaches() {
    let dir = tempfile::tempdir().unwrap();
    let (note, first) = run(async {
        let node = start(dir.path()).await;
        let note = history(&node).await;
        let storage = node.storage_config().unwrap().clone();
        let log = dir.path().join("branches/main/log");
        let before = kronik_log::segment_starts(&log).unwrap();
        assert!(before.len() > 3, "{before:?}");

        // A snapshot covers the traffic, and a later turn makes it the
        // window's base. The pass deletes one segment and "crashes". (The
        // hooks are thread-local, so the pass is driven from this thread.)
        node.snapshot_configured("manual").await.unwrap();
        age(&node).await;
        CRASH_AFTER_DELETE.with(|c| c.set(true));
        let crashed = node.compact(&storage);
        CRASH_AFTER_DELETE.with(|c| c.set(false));
        assert!(crashed.is_err());
        let first = node.log_first(&storage).unwrap();
        assert_eq!(first, before[1], "exactly the first segment is gone");
        assert!(
            node.store().replay_from().unwrap() + 1 >= first,
            "replay would start at {} but the log starts at {first}",
            node.store().replay_from().unwrap()
        );
        (note, first)
    });
    assert_hello_survives(dir.path());

    run(async {
        let node = start(dir.path()).await;
        let storage = node.storage_config().unwrap().clone();
        let later = node.compact(&storage).unwrap();
        assert!(later >= first && later > note + 1, "{later} {first} {note}");
    });
    assert_hello_survives(dir.path());
}

/// A pass after a delete whose directory fsync failed (#1558) lists the log
/// without that segment, and an expired ingress key still makes it compact
/// the index. It fsyncs the log directory before the segment's index rows
/// go: a power loss could otherwise bring the segment back without them.
#[test]
fn a_pass_after_an_unsynced_delete_syncs_the_log_before_the_index_follows() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let storage = node.storage_config().unwrap().clone();
        let log = dir.path().join("branches/main/log");
        let starts = kronik_log::segment_starts(&log).unwrap();
        // What such a delete leaves: the name gone, not durably, and the
        // segment's index rows still there.
        std::fs::remove_file(log.join(kronik_log::segment_name(starts[0]))).unwrap();
        // A thousand days past the default 24h TTL: the key is expired, and
        // no segment goes without a snapshot.
        const HWM: i64 = 1_000 * 24 * 3600 * 1000;
        {
            let db = node.store().db();
            db.conn()
                .execute("UPDATE meta SET v = ?1 WHERE k = 'time_hwm'", [HWM])
                .unwrap();
            db.conn()
                .execute(
                    "INSERT INTO ingress_keys
                       (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome)
                     VALUES ('counter', 'a', 'old', x'', 1, 1, x'')",
                    [],
                )
                .unwrap();
        }
        let indexed = |node: &Node| {
            let segments = node.store().db().segments().unwrap();
            segments.iter().any(|&(start, _, _)| start == starts[0])
        };
        assert!(indexed(&node));

        let failing = watch(&log, {
            let log = log.clone();
            move |op| *op == Op::Sync(log.clone())
        });
        let compactions = node.db_compactions();
        let refused = node.compact(&storage);
        drop(failing);
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(node.db_compactions(), compactions);
        assert!(
            indexed(&node),
            "the index dropped a segment that may come back"
        );

        let watching = watch(&log, |_| false);
        assert_eq!(node.compact(&storage).unwrap(), starts[1]);
        assert_eq!(watching.ops(), [Op::Sync(log.clone())]);
        drop(watching);
        assert_eq!(node.db_compactions(), compactions + 1);
        assert!(!indexed(&node));
    });
}

/// The snapshot markers among the records after `after`.
async fn markers_after(node: &Node, after: Lsn) -> usize {
    let mut markers = 0;
    let upto = node.applied_lsn();
    if upto > after {
        node.reader()
            .read(after + 1, upto, |c| {
                markers += usize::from(matches!(c.record, Record::SnapshotMarker(_)));
                Ok(())
            })
            .await
            .unwrap();
    }
    markers
}

#[test]
fn cancelling_a_snapshot_waiter_does_not_release_the_workers_lock() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let root = snapshots_dir(dir.path(), node.branch());
        let (started, copying) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let started = std::cell::Cell::new(Some(started));
        let _watch = watch(&root, move |op| {
            if matches!(op, Op::Sync(path) if path.ends_with("state.db"))
                && let Some(started) = started.take()
            {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            false
        });
        tokio::select! {
            biased;
            result = node.take_snapshot("manual") => panic!("snapshot did not pause: {result:?}"),
            result = copying => result.unwrap(),
        }
        assert!(node.snapshot_lock.try_lock().is_err());
        release.send(()).unwrap();
        node.snapshots_idle().await;
        let (path, published) = list(dir.path(), node.branch()).pop().unwrap();
        for file in published.files {
            let bytes = std::fs::read(path.join(file.path)).unwrap();
            assert_eq!(file.size, bytes.len() as u64);
            assert_eq!(file.blake3, blake3::hash(&bytes).to_string());
        }
    });
}

/// A snapshot is durable before its marker, and so before a compaction may
/// delete what it replaces: every file and directory of the copy is fsynced
/// before the copy is renamed into place, the snapshots directory after the
/// rename, and only then is the manifest written. When that last fsync
/// fails, the snapshot fails: no marker, nothing listed. (v0.4.1 never
/// fsynced the snapshots directory, nor the copy's directories.)
#[test]
fn a_snapshot_is_durable_before_its_marker() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);

        let applied = node.applied_lsn();
        let listed = list(dir.path(), &branch).len();
        let failing = watch(&root, {
            let root = root.clone();
            move |op| *op == Op::Sync(root.clone())
        });
        let refused = node.snapshot_configured("manual").await;
        drop(failing);
        assert!(refused.is_err(), "{refused:?}");
        assert_eq!(list(dir.path(), &branch).len(), listed);
        assert_eq!(markers_after(&node, applied).await, 0);

        let watching = watch(&root, |_| false);
        let manifest = node.snapshot_configured("manual").await.unwrap();
        let ops = watching.ops();
        drop(watching);
        let at = |want: &dyn Fn(&Op) -> bool| ops.iter().position(want);
        let dest = root.join(dir_name(manifest.lsn));
        let renamed = at(&|op| matches!(op, Op::Rename(_, to) if *to == dest))
            .unwrap_or_else(|| panic!("no rename into {}: {ops:#?}", dest.display()));
        let Op::Rename(tmp, _) = ops[renamed].clone() else {
            unreachable!()
        };
        for file in &manifest.files {
            let synced = at(&|op| *op == Op::Sync(tmp.join(&file.path)));
            assert!(
                synced.is_some_and(|s| s < renamed),
                "{} is not synced before the rename: {ops:#?}",
                file.path
            );
        }
        let tmp_synced = at(&|op| *op == Op::Sync(tmp.clone()));
        assert!(tmp_synced.is_some_and(|s| s < renamed), "{ops:#?}");
        let root_synced = ops[renamed..]
            .iter()
            .position(|op| *op == Op::Sync(root.clone()))
            .map(|p| p + renamed);
        let manifest_renamed =
            at(&|op| matches!(op, Op::Rename(_, to) if *to == dest.join("manifest.json")));
        assert!(
            root_synced.is_some() && manifest_renamed.is_some() && root_synced < manifest_renamed,
            "{ops:#?}"
        );
        assert_eq!(ops.last(), Some(&Op::Sync(dest.clone())), "{ops:#?}");
    });
}

/// One deletion of the snapshot `dir` in `ops`, as durable as a creation
/// (#1458): renamed to a `.tmp-` name, which `list` skips and
/// [`sweep_partial`] removes, then the snapshots directory `root` synced.
fn assert_discarded(ops: &[crate::durable::test_ops::Op], root: &Path, dir: &Path) {
    use crate::durable::test_ops::Op;
    let renamed = ops.iter().position(|op| {
        matches!(op, Op::Rename(from, to) if from == dir
            && to.parent() == Some(root)
            && to.file_name().is_some_and(|n| n.to_string_lossy().starts_with(".tmp-")))
    });
    let renamed = renamed
        .unwrap_or_else(|| panic!("{} is not renamed out of the list: {ops:#?}", dir.display()));
    assert!(
        ops[renamed..].contains(&Op::Sync(root.to_path_buf())),
        "the snapshots directory is not synced after {} is renamed: {ops:#?}",
        dir.display()
    );
    assert!(!dir.exists(), "{}", dir.display());
}

/// A snapshot older than an erasure is gone durably before the erasure's
/// snapshot job returns (#1458). A crash after its rename and before the
/// sync leaves a name that `list` never returns.
#[test]
fn a_snapshot_older_than_an_erasure_is_deleted_durably() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let listed = || -> Vec<Lsn> {
            list(dir.path(), &branch)
                .into_iter()
                .map(|(_, m)| m.lsn)
                .collect()
        };
        let first = node.snapshot_configured("manual").await.unwrap();
        send(&node, "counter/k0", "increment", "").await;
        let second = node.snapshot_configured("manual").await.unwrap();
        send(&node, "counter/k0", "increment", "").await;
        assert_eq!(listed(), vec![first.lsn, second.lsn]);

        let failing = watch(&root, {
            let root = root.clone();
            move |op| *op == Op::Sync(root.clone())
        });
        let crashed = node.delete_snapshots_before(second.lsn);
        drop(failing);
        assert!(crashed.is_err(), "returned before the sync: {crashed:?}");
        assert_eq!(listed(), vec![second.lsn]);
        sweep_partial(&root);
        let leftovers: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        let watching = watch(&root, |_| false);
        let owner = node.local_operator_authority().unwrap();
        let erased = node
            .erase_subject("user:1", audit(), false, owner)
            .await
            .unwrap();
        let ops = watching.ops();
        drop(watching);
        assert_discarded(&ops, &root, &root.join(dir_name(second.lsn)));
        let erasure = erased.lsn.unwrap();
        assert!(
            !listed().is_empty() && listed().iter().all(|lsn| *lsn >= erasure),
            "{:?}",
            listed()
        );
    });
}

/// Retention deletes a snapshot it no longer keeps the same way (#1458).
#[test]
fn retention_deletes_a_snapshot_durably() {
    use crate::durable::test_ops::watch;
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        for _ in 0..3 {
            node.snapshot_configured("manual").await.unwrap();
            send(&node, "counter/k0", "increment", "").await;
        }
        let before = list(dir.path(), &branch);
        assert_eq!(before.len(), 3);
        let mut storage = node.storage_config().unwrap().clone();
        storage.snapshots_kept = 1;

        let watching = watch(&root, |_| false);
        node.prune_snapshots(&storage);
        let ops = watching.ops();
        drop(watching);
        let after: Vec<Lsn> = list(dir.path(), &branch)
            .into_iter()
            .map(|(_, m)| m.lsn)
            .collect();
        let pruned: Vec<&PathBuf> = before
            .iter()
            .filter(|(_, m)| !after.contains(&m.lsn))
            .map(|(dir, _)| dir)
            .collect();
        assert!(!pruned.is_empty(), "nothing pruned: {after:?}");
        for dir in pruned {
            assert_discarded(&ops, &root, dir);
        }
    });
}

/// Retention deletes a snapshot the log no longer continues, though fewer
/// than `snapshots_kept` are left (#1941): nothing can start from it.
#[test]
fn retention_deletes_a_snapshot_the_log_no_longer_continues() {
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let storage = node.storage_config().unwrap().clone();
        let mut taken = Vec::new();
        for _ in 0..3 {
            for i in 0..40 {
                send(&node, &format!("counter/k{}", i % 5), "increment", "").await;
            }
            age(&node).await;
            taken.push(node.snapshot_configured("manual").await.unwrap().lsn);
        }
        let first = node.log_first(&storage).unwrap();
        assert!(first > taken[0] + 1, "log first {first}, taken {taken:?}");
        let listed: Vec<Lsn> = list(dir.path(), node.branch())
            .into_iter()
            .map(|(_, m)| m.lsn)
            .collect();
        assert_eq!(listed, taken[1..]);
    });
}

/// Retention deletes a snapshot from before an erasure once one after it
/// exists, though fewer than `snapshots_kept` are left (#1941). This one
/// was out of the erasure's reach while its job ran, as a failed delete or
/// a stop leaves one.
#[test]
fn retention_deletes_a_snapshot_older_than_an_erasure() {
    use crate::durable::test_ops::watch;
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let storage = node.storage_config().unwrap().clone();
        let older = node.snapshot_configured("manual").await.unwrap().lsn;
        let older_dir = root.join(dir_name(older));
        let aside = dir.path().join("aside");
        std::fs::rename(&older_dir, &aside).unwrap();
        let owner = node.local_operator_authority().unwrap();
        let erased = node
            .erase_subject("user:1", audit(), false, owner)
            .await
            .unwrap();
        let erasure = erased.lsn.unwrap();
        std::fs::rename(&aside, &older_dir).unwrap();
        let first = node.log_first(&storage).unwrap();
        assert!(first <= older + 1, "log first {first}, snapshot {older}");

        let watching = watch(&root, |_| false);
        node.prune_snapshots(&storage);
        let ops = watching.ops();
        drop(watching);
        assert_discarded(&ops, &root, &older_dir);
        let listed: Vec<Lsn> = list(dir.path(), &branch)
            .into_iter()
            .map(|(_, m)| m.lsn)
            .collect();
        assert!(
            !listed.is_empty() && listed.iter().all(|lsn| *lsn >= erasure),
            "{listed:?}"
        );
    });
}

/// `user:1`'s rows in a notes database.
fn user_rows(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT count(*) FROM notes WHERE _subject = 'user:1'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn user_rows_at(path: &Path) -> i64 {
    user_rows(&rusqlite::Connection::open(path).unwrap())
}

/// Labels the snapshot in `dir` as taken at `lsn`, with its files as they are.
fn relabel(dir: &Path, lsn: Lsn) {
    let path = dir.join("manifest.json");
    let mut m: Manifest = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    m.lsn = lsn;
    m.id = format!("{}-{lsn:020}", m.branch);
    for f in &mut m.files {
        (f.size, f.blake3) = hash_file(&dir.join(&f.path)).unwrap();
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
}

/// A snapshot at the applied LSN whose actor file still holds rows an
/// erasure deletes, as v0.6.1 and v0.6.5 could leave one (#1277), is not
/// returned again (#1457): the erasure's job replaces it with a cut of the
/// live databases and only then deletes the snapshots from before the
/// erasure. A clean snapshot at the applied LSN is reused, not copied.
#[test]
fn a_head_snapshot_that_holds_erased_sql_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        history(&node).await;
        let owner = || node.local_operator_authority().unwrap();
        let mut note = message("add", "");
        note.body = Some(pb::Sealable::new_plain(
            Some("user:1".into()),
            b"of user:1".to_vec(),
        ));
        let to = ActorRef::parse("notes/n").unwrap();
        let r = node.send(to, note, audit(), false, owner()).await.unwrap();
        assert!(r.expect("a turn").committed());
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
        let before = node.snapshot_configured("manual").await.unwrap();
        let older = dir.path().join("older");
        std::fs::create_dir_all(&older).unwrap();
        kronik_store::snapshot::copy_tree(&root.join(dir_name(before.lsn)), &older).unwrap();
        assert_eq!(user_rows_at(&older.join(&notes)), 1);

        let erasure = node
            .erase_subject("user:1", audit(), false, owner())
            .await
            .unwrap()
            .lsn
            .unwrap();
        node.wait_applied_or_fatal(node.committed_head())
            .await
            .unwrap();
        let applied = node.applied_lsn();
        let (clean, m) = list(dir.path(), &branch).pop().unwrap();
        assert!(m.lsn >= erasure && m.lsn < applied, "{} {applied}", m.lsn);

        let head = root.join(dir_name(applied));
        std::fs::rename(&clean, &head).unwrap();
        relabel(&head, applied);
        let reused = node.take_snapshot("manual").await.unwrap();
        assert_eq!(
            (reused.lsn, reused.created_wall_ms),
            (applied, m.created_wall_ms)
        );
        assert_eq!(node.committed_head(), applied, "a marker was appended");

        // What an older release left: the snapshot from before the erasure,
        // and a head at the applied LSN whose state.db has the erasure while
        // its actor file still has user:1's note.
        let restored = root.join(dir_name(before.lsn));
        std::fs::create_dir_all(&restored).unwrap();
        kronik_store::snapshot::copy_tree(&older, &restored).unwrap();
        std::fs::copy(older.join(&notes), head.join(&notes)).unwrap();
        relabel(&head, applied);
        assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());

        node.erasure_snapshot(erasure).await.unwrap();
        let listed: Vec<Lsn> = list(dir.path(), &branch)
            .into_iter()
            .map(|(_, m)| m.lsn)
            .collect();
        assert_eq!(listed, vec![applied]);
        assert!(!kronik_store::snapshot::holds_erased_sql(&head).unwrap());
        assert_eq!(user_rows_at(&head.join(&notes)), 0);
        let live = node.store().sql.get("notes/n").unwrap();
        assert_eq!(user_rows(&live.lock().unwrap().conn), 0);
    });
}

/// `user:1`'s note in `notes/n`, then `user:1`'s erasure, whose job leaves
/// one clean snapshot with only its marker after it. Returns that
/// snapshot's directory and manifest, and a copy of the notes database from
/// before the erasure, which still has the note: what v0.6.1 and v0.6.5
/// could leave in the erasure's snapshot while the delete waited for an
/// open turn (#1277).
async fn erased_note(node: &Node, data: &Path) -> (PathBuf, Manifest, PathBuf) {
    history(node).await;
    let owner = || node.local_operator_authority().unwrap();
    let mut note = message("add", "");
    note.body = Some(pb::Sealable::new_plain(
        Some("user:1".into()),
        b"of user:1".to_vec(),
    ));
    let to = ActorRef::parse("notes/n").unwrap();
    let r = node.send(to, note, audit(), false, owner()).await.unwrap();
    assert!(r.expect("a turn").committed());
    let branch = node.branch().to_owned();
    let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
    let before = node.snapshot_configured("manual").await.unwrap();
    let older = data.join("older.db");
    let at = snapshots_dir(data, &branch).join(dir_name(before.lsn));
    std::fs::copy(at.join(&notes), &older).unwrap();
    assert_eq!(user_rows_at(&older), 1);

    let erasure = node
        .erase_subject("user:1", audit(), false, owner())
        .await
        .unwrap()
        .lsn
        .unwrap();
    node.wait_applied_or_fatal(node.committed_head())
        .await
        .unwrap();
    let mut all = list(data, &branch);
    assert_eq!(all.len(), 1, "{all:?}");
    let (clean, m) = all.pop().unwrap();
    assert!(m.lsn >= erasure, "{} {erasure}", m.lsn);
    assert_eq!(m.lsn + 1, node.applied_lsn(), "only its marker follows it");
    (clean, m, older)
}

/// [`erased_note`]'s snapshot moved to the applied LSN, with the notes
/// database from before the erasure: a head that a snapshot replaces at its
/// own LSN (#1457). Returns its directory and that LSN.
async fn erased_head(node: &Node, data: &Path) -> (PathBuf, Lsn) {
    let (clean, _, older) = erased_note(node, data).await;
    let applied = node.applied_lsn();
    let head = snapshots_dir(data, node.branch()).join(dir_name(applied));
    std::fs::rename(&clean, &head).unwrap();
    let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
    std::fs::copy(&older, head.join(&notes)).unwrap();
    relabel(&head, applied);
    assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());
    (head, applied)
}

/// The interval does not take a head at the applied LSN that still holds
/// rows an erasure deletes for "nothing changed" (#1661): it replaces it
/// with a cut of the live databases, as `take_snapshot_locked` does
/// (#1457). A clean head stays, with no copy and no marker, and so does one
/// past the applied LSN.
#[test]
fn the_interval_replaces_a_head_that_holds_erased_sql() {
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let (clean, _, older) = erased_note(&node, dir.path()).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
        let listed = || -> Vec<Lsn> {
            list(dir.path(), &branch)
                .into_iter()
                .map(|(_, m)| m.lsn)
                .collect()
        };

        let applied = node.applied_lsn();
        let head = root.join(dir_name(applied));
        std::fs::rename(&clean, &head).unwrap();
        relabel(&head, applied);
        assert!(
            node.snapshot_if_changed("interval")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(node.committed_head(), applied, "a marker was appended");

        // The same head as an older release left it.
        std::fs::copy(&older, head.join(&notes)).unwrap();
        relabel(&head, applied);
        assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());

        // Past the applied LSN, as a forced restore can leave one (#1630),
        // it is still left alone: a cut would not replace it.
        let ahead = root.join(dir_name(applied + 5));
        std::fs::rename(&head, &ahead).unwrap();
        relabel(&ahead, applied + 5);
        assert!(
            node.snapshot_if_changed("interval")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(node.committed_head(), applied, "a marker was appended");
        std::fs::rename(&ahead, &head).unwrap();
        relabel(&head, applied);

        let taken = node.snapshot_if_changed("interval").await.unwrap();
        assert_eq!(taken.map(|m| m.lsn), Some(applied));
        assert_eq!(listed(), vec![applied]);
        assert!(!kronik_store::snapshot::holds_erased_sql(&head).unwrap());
        assert_eq!(user_rows_at(&head.join(&notes)), 0);

        assert!(
            node.snapshot_if_changed("interval")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(node.committed_head(), applied + 1);
        assert_eq!(listed(), vec![applied]);
    });
}

/// The same at a shutdown, for a head with only its own marker after it, as
/// a snapshot leaves one (#1661). The cut is past that marker, so it does
/// not take the head's name: the head goes, durably, once the cut is
/// published, and `list` does not return it.
#[test]
fn a_shutdown_replaces_a_head_behind_its_marker_that_holds_erased_sql() {
    use crate::durable::test_ops::watch;
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let (head, m, older) = erased_note(&node, dir.path()).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
        let listed = || -> Vec<Lsn> {
            list(dir.path(), &branch)
                .into_iter()
                .map(|(_, m)| m.lsn)
                .collect()
        };

        let applied = node.applied_lsn();
        assert!(node.shutdown_snapshot().await.unwrap().is_none());
        assert_eq!(node.committed_head(), applied, "a marker was appended");

        // The same head as an older release left it.
        std::fs::copy(&older, head.join(&notes)).unwrap();
        relabel(&head, m.lsn);
        assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());
        let watching = watch(&root, |_| false);
        let taken = node.shutdown_snapshot().await.unwrap();
        let ops = watching.ops();
        drop(watching);
        assert_eq!(taken.map(|m| m.lsn), Some(applied));
        assert_eq!(listed(), vec![applied]);
        assert_discarded(&ops, &root, &head);
        let cut = root.join(dir_name(applied));
        assert!(!kronik_store::snapshot::holds_erased_sql(&cut).unwrap());
        assert_eq!(user_rows_at(&cut.join(&notes)), 0);

        assert!(node.shutdown_snapshot().await.unwrap().is_none());
        assert_eq!(listed(), vec![applied]);
    });
}

/// A snapshot at the erasure's LSN with the pre-erasure actor file, then
/// a clean one followed only by its marker (#1858).
async fn mixed_then_clean(node: &Node, data: &Path) -> (PathBuf, Manifest) {
    let (mixed, first, older) = erased_note(node, data).await;
    assert_eq!(
        node.store().db().last_erasure_lsn().unwrap(),
        Some(first.lsn)
    );
    let clean = node.take_snapshot("manual").await.unwrap();
    node.wait_applied_or_fatal(clean.lsn + 1).await.unwrap();
    let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
    std::fs::copy(older, mixed.join(notes)).unwrap();
    relabel(&mixed, first.lsn);
    assert!(kronik_store::snapshot::holds_erased_sql(&mixed).unwrap());
    (mixed, clean)
}

/// Reusing a clean head at the applied LSN leaves every clean snapshot
/// alone, but not the mixed one. No new cut or marker is needed (#1858).
#[test]
fn reusing_a_clean_head_discards_older_snapshots_holding_erased_sql() {
    use crate::durable::test_ops::watch;
    for reason in ["manual", "interval", "shutdown"] {
        let dir = tempfile::tempdir().unwrap();
        run(async {
            let node = start(dir.path()).await;
            let (mixed, clean) = mixed_then_clean(&node, dir.path()).await;
            let root = snapshots_dir(dir.path(), node.branch());
            // Publish the manifest, but not its marker.
            let (head, _) = node
                .write_snapshot(
                    node.storage().unwrap(),
                    node.branch(),
                    &root.join(".tmp-cut"),
                    "manual",
                )
                .unwrap();
            assert_eq!(head.lsn, node.applied_lsn());
            let watching = watch(&root, |_| false);
            match reason {
                "manual" => assert_eq!(node.take_snapshot(reason).await.unwrap(), head),
                "interval" => assert!(node.snapshot_if_changed(reason).await.unwrap().is_none()),
                _ => assert!(node.shutdown_snapshot().await.unwrap().is_none()),
            }
            assert_eq!(
                node.committed_head(),
                head.lsn,
                "{reason} appended a marker"
            );
            assert_discarded(&watching.ops(), &root, &mixed);
            assert_eq!(node.snapshots().unwrap(), [clean, head]);
            for (path, _) in list(dir.path(), node.branch()) {
                assert!(!kronik_store::snapshot::holds_erased_sql(&path).unwrap());
            }
        });
    }
}

/// A failed discard behind a clean head and its marker is retried even
/// when the next shutdown has nothing to copy (#1858).
#[test]
fn a_shutdown_retries_a_failed_discard_behind_a_clean_head() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let (mixed, clean) = mixed_then_clean(&node, dir.path()).await;
        let failing = watch(&mixed, |op| matches!(op, Op::Rename(..)));
        assert!(node.shutdown_snapshot().await.unwrap().is_none());
        drop(failing);
        assert!(mixed.exists());
        assert!(node.shutdown_snapshot().await.unwrap().is_none());
        assert!(!mixed.exists());
        assert_eq!(node.committed_head(), clean.lsn + 1);
        assert_eq!(node.snapshots().unwrap(), [clean]);
    });
}

/// Stop with the new marker committed but the mixed directory still in
/// place. The next start must finish the cleanup before shipping (#1858).
#[test]
fn a_start_retries_a_failed_discard_behind_a_clean_head() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    let (mixed, clean, head) = run(async {
        let node = start(dir.path()).await;
        let (mixed, clean) = mixed_then_clean(&node, dir.path()).await;
        let _failing = watch(&mixed, |op| matches!(op, Op::Rename(..)));
        let head = node.take_snapshot("manual").await.unwrap();
        assert_eq!(node.committed_head(), head.lsn + 1);
        assert!(mixed.exists());
        (mixed, clean, head)
    });
    run(async {
        let node = start(dir.path()).await;
        assert!(!mixed.exists());
        assert_eq!(node.committed_head(), head.lsn + 1);
        assert_eq!(node.snapshots().unwrap(), [clean, head]);
    });
}

/// Turns after a mixed snapshot can move the next cut well past its
/// marker. Every such snapshot must leave the list the shipper reads,
/// even one behind a clean snapshot (#1761).
#[test]
fn the_interval_discards_all_snapshots_holding_erased_sql_after_more_turns() {
    use crate::durable::test_ops::watch;
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let (_, first, older) = erased_note(&node, dir.path()).await;
        let root = snapshots_dir(dir.path(), node.branch());
        let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
        let clean = node.take_snapshot("manual").await.unwrap();
        send(&node, "counter/tick", "increment", "").await;
        let last = node.take_snapshot("manual").await.unwrap();

        // Leave the clean snapshot between two with the pre-erasure file.
        let mixed = [first.lsn, last.lsn];
        for lsn in mixed {
            let path = root.join(dir_name(lsn));
            std::fs::copy(&older, path.join(&notes)).unwrap();
            relabel(&path, lsn);
            assert!(kronik_store::snapshot::holds_erased_sql(&path).unwrap());
        }
        send(&node, "counter/tick", "increment", "").await;
        let applied = node.applied_lsn();
        assert!(applied > last.lsn + 1);

        let watching = watch(&root, |_| false);
        let cut = node.snapshot_if_changed("interval").await.unwrap().unwrap();
        let ops = watching.ops();
        drop(watching);
        assert_eq!(cut.lsn, applied);
        let listed = list(dir.path(), node.branch());
        assert_eq!(
            listed.iter().map(|(_, m)| m.lsn).collect::<Vec<_>>(),
            [clean.lsn, cut.lsn]
        );
        for (path, _) in listed {
            assert!(!kronik_store::snapshot::holds_erased_sql(&path).unwrap());
            assert_eq!(user_rows_at(&path.join(&notes)), 0);
        }
        for lsn in mixed {
            assert_discarded(&ops, &root, &root.join(dir_name(lsn)));
        }
    });
}

/// A replacement of the snapshot at its own LSN (#1457) that fails before
/// the new manifest is durable leaves the snapshot it was replacing, listed,
/// and appends no marker (#1663): the LSN never loses its last copy. One
/// that succeeds leaves the new cut alone at that LSN, and a start keeps it.
#[test]
fn a_failed_replacement_keeps_the_snapshot_it_replaces() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    let published = run(async {
        let node = start(dir.path()).await;
        let (head, applied) = erased_head(&node, dir.path()).await;
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let old = list(dir.path(), &branch);
        assert_eq!(old.len(), 1, "{old:?}");

        // Each step once the old snapshot has left its name: the new copy's
        // rename into it, the snapshots directory's fsync, the manifest's
        // rename, and the new directory's fsync, which removes the manifest.
        type Step = Box<dyn Fn(&Op) -> bool + Send>;
        let manifest = head.join("manifest.json");
        let steps: [Step; 4] = [
            Box::new({
                let head = head.clone();
                move |op| matches!(op, Op::Rename(_, to) if *to == head)
            }),
            Box::new({
                let root = root.clone();
                move |op| *op == Op::Sync(root.clone())
            }),
            Box::new(move |op| matches!(op, Op::Rename(_, to) if *to == manifest)),
            Box::new({
                let head = head.clone();
                move |op| *op == Op::Sync(head.clone())
            }),
        ];
        for step in steps {
            // Once: the cleanup after it does not meet the failure again.
            let failed_once = std::sync::atomic::AtomicBool::new(false);
            let failing = watch(&root, move |op| {
                step(op) && !failed_once.swap(true, Ordering::Relaxed)
            });
            let failed = node.take_snapshot("manual").await;
            drop(failing);
            assert!(failed.is_err(), "{failed:?}");
            assert_eq!(list(dir.path(), &branch), old);
            assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());
            assert_eq!(node.committed_head(), applied, "a marker was appended");
        }

        let taken = node.take_snapshot("manual").await.unwrap();
        assert_eq!(taken.lsn, applied);
        assert_eq!(list(dir.path(), &branch), vec![(head.clone(), taken)]);
        assert!(!kronik_store::snapshot::holds_erased_sql(&head).unwrap());
        let names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [dir_name(applied)], "the old snapshot is left");
        list(dir.path(), &branch)
    });
    assert_eq!(prepare_state(dir.path(), "main").unwrap(), None);
    assert_eq!(list(dir.path(), "main"), published);
}

/// A crash in a replacement leaves the next start one of the two snapshots
/// at that LSN (#1663): the old one, which the start's sweep puts back,
/// until the new manifest is durable, and the new one after that, beside
/// which the sweep deletes what is left of the old one.
#[test]
fn a_crash_in_a_replacement_leaves_a_snapshot_the_next_start_finds() {
    use crate::durable::test_ops::{Op, watch};
    let dir = tempfile::tempdir().unwrap();
    let (old, head) = run(async {
        let node = start(dir.path()).await;
        let (head, _) = erased_head(&node, dir.path()).await;
        let storage = node.storage_config().unwrap().clone();
        let branch = node.branch().to_owned();
        let root = snapshots_dir(dir.path(), &branch);
        let old = list(dir.path(), &branch);
        // Stopped where a crash stops it, nothing cleaned up: before the new
        // copy has the name, then once it has it, before its manifest.
        let crash = |at: PathBuf| {
            let failing = watch(
                &root,
                move |op| matches!(op, Op::Rename(_, to) if *to == at),
            );
            let tmp = root.join(".tmp-crashed");
            let crashed = node.write_snapshot(&storage, &branch, &tmp, "manual");
            drop(failing);
            assert!(crashed.is_err(), "{crashed:?}");
        };
        crash(head.clone());
        assert!(list(dir.path(), &branch).is_empty());
        sweep_partial(&root);
        assert_eq!(list(dir.path(), &branch), old);
        crash(head.join("manifest.json"));
        (old, head)
    });
    assert!(list(dir.path(), "main").is_empty());
    assert_eq!(prepare_state(dir.path(), "main").unwrap(), None);
    assert_eq!(list(dir.path(), "main"), old);
    assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());

    // Published, with the old copy's files not yet gone: they go, and the
    // published one stays as it is.
    let root = snapshots_dir(dir.path(), "main");
    let aside = root.join(format!("{REPLACED}{}", dir_name(old[0].1.lsn)));
    std::fs::create_dir_all(&aside).unwrap();
    kronik_store::snapshot::copy_tree(&head, &aside).unwrap();
    std::fs::write(aside.join("old"), b"").unwrap();
    assert_eq!(prepare_state(dir.path(), "main").unwrap(), None);
    assert_eq!(list(dir.path(), "main"), old);
    assert!(!aside.exists() && !head.join("old").exists());
}

/// A deferred erasure whose delete failed when its turn ended runs again on
/// the snapshot interval (#1662), with no new turn, no restart and no
/// snapshot first, and the interval's snapshot follows. While the delete
/// still fails, that snapshot answers that it has not committed, not that a
/// turn holds it.
#[test]
fn the_interval_retries_a_failed_deferred_erasure() {
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start(dir.path()).await;
        let owner = || node.local_operator_authority().unwrap();
        history(&node).await;
        let mut note = message("add", "");
        note.body = Some(pb::Sealable::new_plain(
            Some("user:1".into()),
            b"of user:1".to_vec(),
        ));
        let to = ActorRef::parse("notes/n").unwrap();
        let r = node.send(to, note, audit(), false, owner()).await.unwrap();
        assert!(r.expect("a turn").committed());
        let old = node.snapshot_configured("manual").await.unwrap();
        let older = snapshots_dir(dir.path(), node.branch()).join(dir_name(old.lsn));
        let storage = node.storage_config().unwrap();
        assert_eq!(node.log_first(storage).unwrap(), 1);
        // A turn of `notes/n` has its savepoint open when the erasure is
        // applied, so the delete waits for its end, and fails there.
        let db = node.store().sql.get("notes/n").unwrap();
        let opts = kronik_store::sql::TurnOpts {
            seed: [0; 32],
            time_ms: 0,
            default_subject: None,
            migrate: false,
            sql_budget: 1_000_000,
            max_bytes: 0,
        };
        db.lock().unwrap().begin_turn(&opts).unwrap();
        node.erase_subject("user:1", audit(), false, owner())
            .await
            .unwrap();
        let query_only = |on: bool| {
            let db = db.lock().unwrap();
            db.conn.pragma_update(None, "query_only", on).unwrap();
        };
        query_only(true);
        assert!(db.lock().unwrap().end_turn(false).is_err());
        let rows = || user_rows(&db.lock().unwrap().conn);
        assert_eq!(rows(), 1);

        let err = node.snapshot_if_changed("interval").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable, "{}", err.message);
        assert!(err.message.contains("has not committed"), "{}", err.message);
        assert!(!err.message.contains("open SQL turn"), "{}", err.message);
        assert_eq!(rows(), 1);
        assert!(older.exists());
        assert_eq!(node.log_first(storage).unwrap(), 1);

        query_only(false);
        let applied = node.applied_lsn();
        let taken = node.snapshot_if_changed("interval").await.unwrap();
        assert_eq!(taken.map(|m| m.lsn), Some(applied));
        assert!(!older.exists());
        assert!(node.log_first(storage).unwrap() > 1);
        assert_eq!(rows(), 0);
        let cut = snapshots_dir(dir.path(), node.branch()).join(dir_name(applied));
        assert!(!kronik_store::snapshot::holds_erased_sql(&cut).unwrap());
        let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
        assert_eq!(user_rows_at(&cut.join(&notes)), 0);
        node.store().state_hash().unwrap();
    });
}
