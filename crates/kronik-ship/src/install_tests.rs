//! Restore install (issue #219): staged files are fsynced before they replace
//! live names, and a failure before that fsync leaves the previous `state.db`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use kronik_sched::snapshots::{BlobTotals, Manifest};

use super::{FailInstallSync, Staged, dir_state_at_sync, install_staged, install_syncs};

const SEGMENT_NAME: &str = "00000000000000000001.seg";
const SNAPSHOT_NAME: &str = "00000000000000000001";
const CODE_NAME: &str = "component.wasm";
const GOOD: &[u8] = b"good-state-db-not-short";
const RESTORED: &[u8] = b"short";
const ACTOR: &[u8] = b"actor-rows";
const SEGMENT: &[u8] = b"log-segment";
const CODE: &[u8] = b"component-bytes";

fn manifest() -> Manifest {
    Manifest {
        format: 1,
        id: "main-00000000000000000001".into(),
        branch: "main".into(),
        lsn: 1,
        engine_version: "test".into(),
        created_wall_ms: 0,
        logical_time_ms: 0,
        segments: vec![SEGMENT_NAME.into()],
        files: Vec::new(),
        state_hash: String::new(),
        reason: "manual".into(),
        blobs: BlobTotals::default(),
    }
}

fn staged() -> Staged {
    Staged {
        m: manifest(),
        segments: vec![SEGMENT_NAME.into()],
        components: vec![CODE_NAME.into()],
        keystore: "none_in_bucket",
        without_keystore: false,
        keystore_backup_ms: None,
        keystore_master: None,
        keys_missing: Vec::new(),
        through_lsn: 7,
        snapshots_skipped: Vec::new(),
        wrapped_path: None,
        blobs: super::BlobRestore::default(),
    }
}

/// A live branch with a good `state.db` and its write-ahead log, and a stage
/// whose `state.db` is shorter.
fn layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let branch = data.join("branches/main");
    std::fs::create_dir_all(&branch).unwrap();
    std::fs::write(branch.join("state.db"), GOOD).unwrap();
    std::fs::write(branch.join("state.db-wal"), b"old-wal").unwrap();

    let stage = data.join(".restore");
    let actor = stage.join("branch/sql/ab");
    std::fs::create_dir_all(&actor).unwrap();
    std::fs::write(stage.join("branch/state.db"), RESTORED).unwrap();
    std::fs::write(actor.join("actor.db"), ACTOR).unwrap();
    std::fs::create_dir_all(stage.join("log")).unwrap();
    std::fs::write(stage.join("log").join(SEGMENT_NAME), SEGMENT).unwrap();
    std::fs::create_dir_all(stage.join("code")).unwrap();
    std::fs::write(stage.join("code").join(CODE_NAME), CODE).unwrap();
    let snapshot = stage.join("snapshots").join(SNAPSHOT_NAME);
    std::fs::create_dir_all(&snapshot).unwrap();
    std::fs::write(snapshot.join("state.db"), RESTORED).unwrap();
    (dir, branch, stage)
}

fn install(
    data: &Path,
    stage: &Path,
    branch: &Path,
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<super::RestoreReport, super::ShipError> {
    install_with(data, stage, branch, staged(), fault)
}

fn install_with(
    data: &Path,
    stage: &Path,
    branch: &Path,
    s: Staged,
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<super::RestoreReport, super::ShipError> {
    let ownership = kronik_privacy::key_source::lock_data(data).unwrap();
    let restore = ownership.begin_keystore_restore().unwrap();
    install_staged(
        data,
        stage,
        "main",
        branch,
        s,
        restore,
        &Default::default(),
        fault,
    )
}

fn at(syncs: &[PathBuf], path: &Path) -> usize {
    syncs
        .iter()
        .position(|synced| synced == path)
        .unwrap_or_else(|| panic!("{path:?} was not fsynced in {syncs:?}"))
}

#[test]
fn install_fsyncs_staged_files_before_their_directory_entries() {
    let (dir, branch, stage) = layout();
    install(dir.path(), &stage, &branch, &|_| Ok(())).unwrap();

    assert_eq!(std::fs::read(branch.join("state.db")).unwrap(), RESTORED);
    assert!(!branch.join("state.db-wal").exists());
    assert_eq!(
        std::fs::read(branch.join("sql/ab/actor.db")).unwrap(),
        ACTOR
    );
    assert_eq!(
        std::fs::read(branch.join("log").join(SEGMENT_NAME)).unwrap(),
        SEGMENT
    );
    assert_eq!(
        std::fs::read(dir.path().join("code").join(CODE_NAME)).unwrap(),
        CODE
    );
    let marker: serde_json::Value =
        serde_json::from_slice(&std::fs::read(branch.join(super::RESTORE_MARKER)).unwrap())
            .unwrap();
    assert_eq!(marker["through_lsn"], 7);

    let syncs = install_syncs();
    let state_at = at(&syncs, &stage.join("branch/state.db"));
    let actor_at = at(&syncs, &stage.join("branch/sql/ab/actor.db"));
    let sql_dir = at(&syncs, &branch.join("sql"));
    let segment_at = at(&syncs, &stage.join("log").join(SEGMENT_NAME));
    let log_dir = at(&syncs, &branch.join("log"));
    let code_at = at(&syncs, &stage.join("code").join(CODE_NAME));
    let code_dir = at(&syncs, &dir.path().join("code"));
    let branch_at = syncs
        .iter()
        .rposition(|synced| synced == &branch)
        .expect("branch directory");
    assert!(
        state_at < branch_at && actor_at < sql_dir && segment_at < log_dir && code_at < code_dir,
        "{syncs:?}"
    );
    let live: Vec<Vec<u8>> = dir_state_at_sync()
        .into_iter()
        .filter(|(path, _)| path == &branch)
        .map(|(_, bytes)| bytes)
        .collect();
    // Before the rename the previous file is still the name; after it, the
    // directory fsync is what makes the replacement durable.
    assert_eq!(live, [GOOD.to_vec(), RESTORED.to_vec()]);
}

#[test]
fn a_failed_fsync_leaves_the_previous_state_db() {
    let (dir, branch, stage) = layout();
    let _fail = FailInstallSync::arm();
    let err = install(dir.path(), &stage, &branch, &|_| Ok(())).unwrap_err();
    assert!(
        err.to_string().contains("injected failure before fsync"),
        "{err}"
    );
    assert_eq!(std::fs::read(branch.join("state.db")).unwrap(), GOOD);
    assert_eq!(
        std::fs::read(branch.join("state.db-wal")).unwrap(),
        b"old-wal"
    );
    assert!(!branch.join(super::RESTORE_MARKER).exists());
    assert!(!branch.join("log").join(SEGMENT_NAME).exists());
}

#[test]
fn the_restore_marker_is_durable_before_state_db_is_replaced() {
    let (dir, branch, stage) = layout();
    let err = install(dir.path(), &stage, &branch, &|step| {
        if step == "commit" {
            Err(std::io::Error::other("injected at commit"))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(err.to_string().contains("injected at commit"), "{err}");
    assert_eq!(std::fs::read(branch.join("state.db")).unwrap(), GOOD);
    assert_eq!(
        std::fs::read(branch.join("state.db-wal")).unwrap(),
        b"old-wal"
    );
    let marker: serde_json::Value =
        serde_json::from_slice(&std::fs::read(branch.join(super::RESTORE_MARKER)).unwrap())
            .unwrap();
    assert_eq!(marker["through_lsn"], 7);
}

#[test]
fn repeated_restores_set_forks_aside_privately_without_touching_other_branches() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let branches = data.join("branches");
    let roots = kronik_sched::blob_gc::FORK_ROOTS;
    std::fs::create_dir_all(branches.join("other")).unwrap();
    std::fs::write(branches.join("other/state.db"), GOOD).unwrap();
    std::fs::create_dir(branches.join("main")).unwrap();
    assert_eq!(super::archive_forks(data).unwrap(), None);

    let save = |bytes: &[u8]| {
        std::fs::create_dir(branches.join("review")).unwrap();
        std::fs::write(branches.join("review/proposal.json"), bytes).unwrap();
        std::fs::create_dir(branches.join("unfinished")).unwrap();
        std::fs::write(branches.join("unfinished").join(roots), bytes).unwrap();
        super::archive_forks(data).unwrap().unwrap()
    };
    let first = save(b"first");
    let second = save(b"second");
    for (archive, expected) in [(first, "first"), (second, "second")] {
        let mode = archive.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        for path in [
            archive.join("review/proposal.json"),
            archive.join("unfinished").join(roots),
        ] {
            assert_eq!(std::fs::read_to_string(path).unwrap(), expected);
        }
    }
    assert_eq!(
        std::fs::read(branches.join("other/state.db")).unwrap(),
        GOOD
    );
}

const PREVIOUS_SEGMENT: &[u8] = b"previous-log-segment";
const PREVIOUS_ACTOR: &[u8] = b"previous-actor-rows";

/// Issue #1372: a failure between moving a live tree aside and renaming the
/// staged one into its name, where a kill would stop too, leaves both copies
/// in the stage; `put_back` returns the previous tree, and leaves a replaced
/// one's previous copy to go with the stage.
#[test]
fn a_failure_between_moving_a_live_tree_aside_and_replacing_it_keeps_both() {
    for tree in ["log", "sql"] {
        let (dir, branch, stage) = layout();
        std::fs::create_dir_all(branch.join("log")).unwrap();
        std::fs::write(branch.join("log").join(SEGMENT_NAME), PREVIOUS_SEGMENT).unwrap();
        std::fs::create_dir_all(branch.join("sql/ab")).unwrap();
        std::fs::write(branch.join("sql/ab/actor.db"), PREVIOUS_ACTOR).unwrap();
        let at = format!("{tree}-aside");
        let err = install(dir.path(), &stage, &branch, &|step| {
            if step == at {
                Err(std::io::Error::other("injected between the renames"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("injected"), "{tree}: {err}");
        assert!(!branch.join(tree).exists(), "{tree}");
        let previous = stage.join("previous");
        assert!(previous.join(format!("branches%2Fmain%2F{tree}")).is_dir());
        let staged = match tree {
            "log" => stage.join("log").join(SEGMENT_NAME),
            _ => stage.join("branch/sql/ab/actor.db"),
        };
        assert!(staged.exists(), "{tree}: the staged tree was not kept");

        super::put_back(dir.path(), &stage).unwrap();
        // The log was replaced before `sql-aside`: its previous copy stays
        // aside, and the new log keeps the name.
        let log = std::fs::read(branch.join("log").join(SEGMENT_NAME)).unwrap();
        assert_eq!(
            log,
            if tree == "log" {
                PREVIOUS_SEGMENT
            } else {
                SEGMENT
            }
        );
        assert_eq!(
            previous.join("branches%2Fmain%2Flog").exists(),
            tree == "sql"
        );
        assert_eq!(
            std::fs::read(branch.join("sql/ab/actor.db")).unwrap(),
            PREVIOUS_ACTOR
        );
        assert_eq!(std::fs::read(branch.join("state.db")).unwrap(), GOOD);
    }
}

/// Issue #1630: the branch's snapshots are replaced as a whole. A snapshot
/// the directory held and the restore did not download, newer or older, is
/// gone after the install, and is put back with the rest of the previous set
/// when the install fails between the two renames.
#[test]
fn the_snapshots_are_replaced_as_a_whole_and_put_back_as_a_whole() {
    const PREVIOUS: [&str; 3] = [
        "00000000000000000001",
        "00000000000000000000",
        "00000000000000000900",
    ];
    let plant = |data: &Path| {
        let root = data.join("snapshots/main");
        for name in PREVIOUS {
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("state.db"), name).unwrap();
        }
        root
    };
    let names = |root: &Path| {
        let mut names: Vec<String> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };

    let (dir, branch, stage) = layout();
    let root = plant(dir.path());
    // The older snapshot a later rebase switch needs is staged beside it.
    const OLDER: &str = "00000000000000000000";
    std::fs::create_dir_all(stage.join("snapshots").join(OLDER)).unwrap();
    install(dir.path(), &stage, &branch, &|_| Ok(())).unwrap();
    assert_eq!(names(&root), [OLDER, SNAPSHOT_NAME]);
    assert!(
        !root.join(OLDER).join("state.db").exists(),
        "the previous one"
    );
    assert_eq!(
        std::fs::read(root.join(SNAPSHOT_NAME).join("state.db")).unwrap(),
        RESTORED
    );
    assert!(install_syncs().contains(&dir.path().join("snapshots")));

    let (dir, branch, stage) = layout();
    let root = plant(dir.path());
    let err = install(dir.path(), &stage, &branch, &|step| {
        if step == "snapshot-aside" {
            Err(std::io::Error::other("injected between the renames"))
        } else {
            Ok(())
        }
    })
    .unwrap_err();
    assert!(err.to_string().contains("injected"), "{err}");
    assert!(!root.exists());
    super::put_back(dir.path(), &stage).unwrap();
    let mut previous = PREVIOUS.map(String::from).to_vec();
    previous.sort();
    assert_eq!(names(&root), previous);
    for name in PREVIOUS {
        assert_eq!(
            std::fs::read(root.join(name).join("state.db")).unwrap(),
            name.as_bytes()
        );
    }
}

#[test]
fn put_back_refuses_a_name_outside_the_data_directory() {
    let (dir, _branch, stage) = layout();
    std::fs::create_dir_all(stage.join("previous/..%2Fescaped")).unwrap();
    let err = super::put_back(dir.path(), &stage).unwrap_err();
    assert!(err.to_string().contains("escaped"), "{err}");
    assert!(!dir.path().parent().unwrap().join("escaped").exists());
}

/// A WAL-mode database at `path` that holds `value`, checkpointed and
/// closed, or with `hot` that row only in a `-wal` no checkpoint has moved
/// into the file: what a process killed before it closed leaves.
fn store(path: &Path, value: &str, hot: bool) {
    let src = tempfile::tempdir().unwrap();
    let db = src.path().join("db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t(v TEXT);")
        .unwrap();
    conn.execute("INSERT INTO t VALUES (?1)", [value]).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    if hot {
        std::fs::copy(src.path().join("db-wal"), wal(path)).unwrap();
    } else {
        drop(conn);
    }
    std::fs::copy(&db, path).unwrap();
}

fn wal(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

fn rows(path: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn.prepare("SELECT v FROM t").unwrap();
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Issue #1529: the previous `-wal` of `secrets.db` and `keystore.db` is
/// durably gone before the staged store takes the name, so a stop right
/// after that rename does not replay the previous log into the restored
/// file.
#[test]
fn a_stop_after_a_key_store_takes_its_name_does_not_replay_the_previous_wal() {
    for name in ["secrets.db", "keystore.db"] {
        let (dir, branch, stage) = layout();
        let live = dir.path().join("keys").join(name);
        store(&live, "previous", true);
        store(&stage.join(name), "restored", false);
        let mut s = staged();
        if name == "keystore.db" {
            s.keystore = "installed";
        }
        let err = install_with(dir.path(), &stage, &branch, s, &|step| {
            if step == name {
                Err(std::io::Error::other("injected after the rename"))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert!(err.to_string().contains("injected"), "{name}: {err}");
        assert!(!wal(&live).exists(), "{name}: the previous WAL is left");
        let keys = dir.path().join("keys");
        assert!(install_syncs().contains(&keys), "{name}: keys/ not fsynced");
        assert_eq!(rows(&live), ["restored"], "{name}");
    }
}

/// #1874: stop between each pair of operations, before opening SQLite
/// can checkpoint a mismatched WAL and hide what the install left behind.
#[test]
fn a_key_store_never_takes_its_name_beside_the_previous_wal() {
    for name in ["keystore.db", "secrets.db", "tokens.db"] {
        for (suffix, syncs) in [("-wal", 0), ("-shm", 0), ("-cleared", 1), ("", 1)] {
            let stop = format!("{name}{suffix}");
            let dir = tempfile::tempdir().unwrap();
            let keys = dir.path().join("keys");
            let live = keys.join(name);
            let shm = keys.join(format!("{name}-shm"));
            let staged = dir.path().join(name);
            store(&live, "previous", true);
            std::fs::write(&shm, b"old index").unwrap();
            let previous = std::fs::read(&live).unwrap();
            store(&staged, "new", false);

            let err = super::replace_key_store(&keys, name, Some(&staged), &|step| {
                if step == stop {
                    Err(std::io::Error::other("injected"))
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(err.to_string(), "injected", "{stop}");
            assert!(!wal(&live).exists(), "{stop}");
            assert_eq!(shm.exists(), suffix == "-wal", "{stop}");
            assert_eq!(
                install_syncs().iter().filter(|p| **p == keys).count(),
                syncs,
                "{stop}"
            );
            if suffix.is_empty() {
                assert_eq!(rows(&live), ["new"], "{stop}");
            } else {
                assert_eq!(std::fs::read(&live).unwrap(), previous, "{stop}");
            }
        }
    }
}

/// Even on retry, when neither sidecar is left, the directory sync must
/// succeed before the rename and another must make the new name durable.
#[test]
fn a_failed_key_directory_sync_stops_the_rename_and_can_be_retried() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    let name = "tokens.db";
    let live = keys.join(name);
    let staged = dir.path().join(name);
    store(&live, "previous", true);
    store(&staged, "new", false);
    {
        let _fail = FailInstallSync::arm();
        let err = super::install_key_store(&keys, name, &staged).unwrap_err();
        assert!(err.to_string().contains("injected failure before fsync"));
        assert!(!wal(&live).exists());
        assert!(staged.exists());
    }
    super::install_key_store(&keys, name, &staged).unwrap();
    assert_eq!(install_syncs().iter().filter(|p| **p == keys).count(), 2);
    assert_eq!(rows(&live), ["new"]);
}

/// A finished install leaves no previous WAL beside a restored store, and no
/// previous store the stage does not hold (#1374).
#[test]
fn a_finished_install_leaves_no_previous_key_store_or_wal() {
    let (dir, branch, stage) = layout();
    let keys = dir.path().join("keys");
    store(&keys.join("secrets.db"), "previous", true);
    store(&keys.join("keystore.db"), "previous", true);
    store(&stage.join("secrets.db"), "restored", false);
    let mut s = staged();
    s.without_keystore = true;
    install_with(dir.path(), &stage, &branch, s, &|_| Ok(())).unwrap();
    assert!(!wal(&keys.join("secrets.db")).exists());
    assert_eq!(rows(&keys.join("secrets.db")), ["restored"]);
    for name in ["keystore.db", "keystore.db-wal", "keystore.db-shm"] {
        assert!(!keys.join(name).exists(), "{name}");
    }
}
