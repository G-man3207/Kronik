//! Startup selects a snapshot the log reaches (#1760) and syncs the
//! replacement, including `secrets.db`, before replacing live state (#218).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::*;
use crate::durable::test_ops::{Op, watch};
use kronik_store::Store;
use kronik_store::sql::{FileOpener, SqlPool};

fn snapshot_at(data: &Path, lsn: Lsn) -> PathBuf {
    let built = data.join("built");
    std::fs::create_dir_all(built.join("sql")).unwrap();
    let store = Store::open(
        rusqlite::Connection::open(built.join("state.db")).unwrap(),
        SqlPool::new(
            Arc::new(FileOpener {
                root: built.join("sql"),
            }),
            4,
        ),
    )
    .unwrap();
    for n in 1..=lsn {
        store
            .apply(&[kronik_log::Committed {
                lsn: n,
                pos: kronik_log::Position {
                    segment: 1,
                    offset: n,
                },
                record: Record::SnapshotMarker(pb::SnapshotMarker::default()),
            }])
            .unwrap();
    }
    let snap = snapshots_dir(data, "main").join(dir_name(lsn));
    store.snapshot_to(&snap).unwrap();
    drop(store);
    std::fs::remove_dir_all(&built).unwrap();
    std::fs::write(snap.join("secrets.db"), b"sealed-secrets").unwrap();
    let manifest = Manifest {
        format: 1,
        id: format!("main-{lsn:020}"),
        branch: "main".into(),
        lsn,
        engine_version: "test".into(),
        created_wall_ms: 0,
        logical_time_ms: 0,
        segments: Vec::new(),
        files: Vec::new(),
        state_hash: String::new(),
        reason: "manual".into(),
        blobs: BlobTotals::default(),
    };
    std::fs::write(
        snap.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    snap
}

/// The live state is at 0. Retention has removed LSN 1, so a start must
/// choose between snapshots 1 and 2 before it opens the segment at 2.
fn behind(data: &Path) -> PathBuf {
    snapshot_at(data, 0);
    assert_eq!(prepare_state(data, "main").unwrap(), Some(0));
    snapshot_at(data, 1);
    snapshot_at(data, 2);
    let log = data.join("branches/main/log");
    std::fs::create_dir_all(&log).unwrap();
    log.join(kronik_log::segment_name(2))
}

#[test]
fn a_torn_active_header_bounds_the_snapshot_at_the_previous_lsn() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let active = behind(data);
    for image in [b"KRNK".as_slice(), b""] {
        std::fs::write(&active, image).unwrap();
        let plan = plan_state(data, "main", true).unwrap();
        assert_eq!(plan.install.unwrap().1.lsn, 1);
        assert_eq!(std::fs::read(&active).unwrap(), image);
    }
    assert_eq!(prepare_state(data, "main").unwrap(), Some(1));
    let plan = plan_state(data, "main", true).unwrap();
    assert_eq!(plan.state, Some((1, 1)));
    assert!(plan.install.is_none());
}

#[test]
fn a_failed_active_scan_leaves_the_databases_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let active = behind(data);
    let state = data.join("branches/main/state.db");
    let before = std::fs::read(&state).unwrap();
    // A known kind and a correct CRC, but an incomplete protobuf.
    let mut image = kronik_log::segment_header("main", 2);
    kronik_log::encode_raw_entry(2, kronik_proto::kind::TURN_RECORD, &[0x80], &mut image);
    std::fs::write(&active, &image).unwrap();
    let check = plan_state(data, "main", true).unwrap_err();
    assert!(check.contains("record at lsn 2"), "{check}");
    assert_eq!(prepare_state(data, "main").unwrap_err(), check);
    assert_eq!(std::fs::read(&active).unwrap(), image);
    assert_eq!(std::fs::read(&state).unwrap(), before);

    // A read error must also leave the live state alone.
    std::fs::remove_file(&active).unwrap();
    std::fs::create_dir(&active).unwrap();
    assert!(prepare_state(data, "main").is_err());
    assert_eq!(std::fs::read(&state).unwrap(), before);
}

#[test]
fn without_segments_only_a_snapshot_at_zero_is_in_range() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    snapshot_at(data, 1);
    let err = prepare_state(data, "main").unwrap_err();
    assert!(err.contains("no snapshot reaches it"), "{err}");
    assert!(!data.join("branches/main/state.db").exists());
    assert!(!data.join("keys/secrets.db").exists());
    snapshot_at(data, 0);
    assert_eq!(prepare_state(data, "main").unwrap(), Some(0));
}

#[test]
fn prepare_state_fsyncs_secrets_db_before_it_returns() {
    let dir = tempfile::tempdir().unwrap();
    let snap = snapshot_at(dir.path(), 0);
    let keys = dir.path().join("keys");
    let dest = keys.join("secrets.db");
    let watching = watch(dir.path(), |_| false);
    assert_eq!(prepare_state(dir.path(), "main").unwrap(), Some(0));
    let ops = watching.ops();
    drop(watching);
    let tmp = dest.with_extension("tmp");
    let synced = ops.iter().position(|op| *op == Op::Sync(tmp.clone()));
    let renamed = ops
        .iter()
        .position(|op| matches!(op, Op::Rename(_, to) if to == &dest));
    let dir_synced = ops.iter().position(|op| *op == Op::Sync(keys.clone()));
    assert!(
        synced.is_some() && renamed.is_some() && dir_synced.is_some(),
        "{ops:?}"
    );
    assert!(synced < renamed && renamed < dir_synced, "{ops:?}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"sealed-secrets");
    assert!(dir.path().join("branches/main/state.db").is_file());
    assert!(snap.join("secrets.db").is_file());
}

#[test]
fn a_secrets_copy_whose_directory_is_not_synced_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    snapshot_at(dir.path(), 0);
    let keys = dir.path().join("keys");
    let dest = keys.join("secrets.db");
    let _failing = watch(dir.path(), {
        let keys = keys.clone();
        move |op| *op == Op::Sync(keys.clone())
    });
    let err = prepare_state(dir.path(), "main").unwrap_err();
    assert!(err.contains("injected failure"), "{err}");
    assert!(
        !dest.exists(),
        "an unsynced secrets.db would be skipped next start"
    );
    assert!(!dest.with_extension("tmp").exists());
    // The state replace has not run, so the next start retries both.
    assert!(!dir.path().join("branches/main/state.db").exists());
}

#[test]
fn prepare_state_restores_an_actor_tree_an_install_left_aside() {
    let dir = tempfile::tempdir().unwrap();
    let branch = dir.path().join("branches/main");
    let sql = branch.join("sql/ab");
    std::fs::create_dir_all(&sql).unwrap();
    std::fs::write(sql.join("actor.db"), b"live-rows").unwrap();
    std::fs::rename(branch.join("sql"), branch.join(".snapshot-install-old")).unwrap();
    assert_eq!(prepare_state(dir.path(), "main").unwrap(), None);
    assert_eq!(
        std::fs::read(branch.join("sql/ab/actor.db")).unwrap(),
        b"live-rows"
    );
    assert!(!branch.join(".snapshot-install-old").exists());
}

/// The state a cluster's node installs can be from before an erasure in the
/// log: a member that stops here, at whatever point, deletes it (I7).
#[test]
fn what_a_clusters_node_installs_is_marked_before() {
    let dir = tempfile::tempdir().unwrap();
    snapshot_at(dir.path(), 0);
    let left = || discard_marked_state(dir.path(), "main").unwrap();
    let state = dir.path().join("branches/main/state.db");
    prepare_state(dir.path(), "main").unwrap();
    assert!(state.exists() && !left(), "a single node");
    std::fs::remove_file(&state).unwrap();

    let keys = dir.path().join("keys");
    std::fs::remove_dir_all(&keys).unwrap();
    let failing = watch(dir.path(), move |op| *op == Op::Sync(keys.clone()));
    prepare_member_state(dir.path(), "main", true).unwrap_err();
    drop(failing);
    assert!(left(), "not marked before the install");
    prepare_member_state(dir.path(), "main", true).unwrap();
    assert!(state.exists() && left() && !state.exists());
    // A state that is there has nothing that an erasure in the log deletes.
    prepare_state(dir.path(), "main").unwrap();
    assert_eq!(
        prepare_member_state(dir.path(), "main", true).unwrap(),
        None
    );
    assert!(state.exists() && !left());
}
