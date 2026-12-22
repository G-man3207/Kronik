//! Keystore backup shipping (docs/design/m8-privacy.md §10) against a
//! `file://` remote: a change produces a backup that round-trips, an old
//! backup is deleted, the newest is kept, and restore installs it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{restore_main, restore_two_phases, rt};
use kronik_core::env::Env;
use kronik_privacy::MasterKey;
use kronik_privacy::keystore::{KeyLookup, Keystore, KeystoreRestore};
use kronik_privacy::sealer::{Opened, Sealer};
use kronik_proto::log::v1 as pb;
use kronik_sched::{NodeConfig, start_local};
use kronik_ship::{
    KeystoreMode, Remote, ShipError, ShipState, current_keystore_revision, ship_keystore, ship_once,
};

/// Opens a backup the way `kronik restore` does: under a fresh owned data
/// directory, in the restore phase, never at a live `keys/keystore.db`.
fn staged_backup(
    master: &MasterKey,
    backup: &[u8],
) -> (tempfile::TempDir, KeystoreRestore, Arc<Keystore>) {
    let dir = tempfile::tempdir().unwrap();
    let owner = kronik_privacy::key_source::lock_data(dir.path()).unwrap();
    let restore = owner.begin_keystore_restore().unwrap();
    let keys = Keystore::restore_staged(&restore, Path::new(".restore"), master, backup).unwrap();
    (dir, restore, keys)
}

/// Installs `backup` over `data/keys/keystore.db` the way `kronik restore`
/// does: checkpoint and close the stage, rename the staged files into place,
/// then finish the restore on the installed file.
fn install_backup(
    ownership: &kronik_privacy::key_source::DataOwnership,
    data: &Path,
    master: &MasterKey,
    backup: &[u8],
) -> Arc<Keystore> {
    let restore = ownership.begin_keystore_restore().unwrap();
    let staged = Keystore::restore_staged(&restore, Path::new(".restore"), master, backup).unwrap();
    restore.close_stage(staged).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let from = data.join(format!(".restore/keystore.db{suffix}"));
        let to = data.join(format!("keys/keystore.db{suffix}"));
        if from.exists() {
            std::fs::rename(from, to).unwrap();
        } else if to.exists() {
            std::fs::remove_file(to).unwrap();
        }
    }
    restore.finish(Some(master)).unwrap().unwrap()
}

#[test]
fn a_keystore_change_is_shipped_pruned_and_restored() {
    let src = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let runtime = rt();
    let environment = Env::real(runtime.handle().clone());
    let node = runtime.block_on(async {
        start_local(environment.clone(), src.path(), NodeConfig::default())
            .await
            .unwrap()
    });
    node.sealer()
        .keystore()
        .unwrap()
        .key_for_sealing("user:1", [9; 32], [3; 24], 1)
        .unwrap();

    // Old backups. Retention must delete them and keep the newest.
    let old = bucket.path().join("keystore");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("1000.bin"), b"stale-old").unwrap();
    std::fs::write(old.join("2000.bin"), b"stale-newer").unwrap();

    let wall = 1_700_000_000_000u64;
    let mut state = ShipState::load(src.path()).unwrap();
    let report = runtime
        .block_on(ship_keystore(
            &environment,
            &remote,
            src.path(),
            &mut state,
            wall,
            Duration::from_secs(30 * 86_400),
            [7; 24],
            node.key_source().unwrap(),
            node.sealer().keystore().unwrap(),
        ))
        .unwrap();
    assert_eq!(report.objects, 1, "{report:?}");
    assert!(report.deleted >= 2, "{report:?}");
    let kept = bucket.path().join(format!("keystore/{wall}.bin"));
    let bytes = std::fs::read(&kept).unwrap();
    assert!(
        !bytes.windows(6).any(|w| w == b"user:1"),
        "the shipped backup contains the subject id"
    );
    assert!(!old.join("1000.bin").exists());
    assert!(!old.join("2000.bin").exists());

    let (master, _) = MasterKey::open(
        &src.path().join("keys/master.key"),
        &src.path().join("keys"),
        None,
    )
    .unwrap();
    let (_round, _restore, restored) = staged_backup(&master, &bytes);
    assert!(matches!(
        restored.key("user:1", 1).unwrap(),
        KeyLookup::Found(_)
    ));

    // A change inside the minute is not uploaded again.
    node.sealer()
        .keystore()
        .unwrap()
        .key_for_sealing("user:2", [8; 32], [5; 24], 2)
        .unwrap();
    let again = runtime
        .block_on(ship_keystore(
            &environment,
            &remote,
            src.path(),
            &mut state,
            wall + 1_000,
            Duration::from_secs(30 * 86_400),
            [8; 24],
            node.key_source().unwrap(),
            node.sealer().keystore().unwrap(),
        ))
        .unwrap();
    assert_eq!(again.objects, 0, "debounced: {again:?}");
    assert!(
        !bucket
            .path()
            .join(format!("keystore/{}.bin", wall + 1_000))
            .exists()
    );

    let snap = runtime
        .block_on(node.snapshot("manual", node.local_operator_authority().unwrap()))
        .unwrap();
    assert!(snap.created_wall_ms >= wall);
    let mut ship = ShipState::load(src.path()).unwrap();
    runtime
        .block_on(ship_once(
            &environment,
            &remote,
            src.path(),
            "main",
            &mut ship,
        ))
        .unwrap();
    drop(node);
    drop(runtime);

    let dst = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dst.path().join("keys")).unwrap();
    std::fs::copy(
        src.path().join("keys/master.key"),
        dst.path().join("keys/master.key"),
    )
    .unwrap();
    let report = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(report.keystore_backup_ms, Some(wall));
    let installed_owner = kronik_privacy::key_source::lock_data(dst.path()).unwrap();
    let installed = Keystore::open_owned(&installed_owner, &master).unwrap();
    assert!(matches!(
        installed.key("user:1", 1).unwrap(),
        KeyLookup::Found(_)
    ));
}

/// The names of the bucket's keystore backups (`keystore/<name>.bin`), in
/// order.
fn backup_names(bucket: &Path) -> Vec<u64> {
    let mut names: Vec<u64> = std::fs::read_dir(bucket.join("keystore"))
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".bin")?.parse().ok())
        .collect();
    names.sort_unstable();
    names
}

/// Issue #1638: the clock jumps past the retention window and steps back. A
/// key made after the step is shipped in the next round, not once the clock
/// has passed the jumped time, and under a name larger than the jumped one:
/// restore opens the largest name, and that backup holds the key. Retention
/// keeps the backups that hold the later keysets.
#[test]
fn a_backup_after_the_clock_stepped_back_has_a_larger_name_and_is_restored() {
    let src = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let runtime = rt();
    let environment = Env::real(runtime.handle().clone());
    let node = runtime
        .block_on(start_local(
            environment.clone(),
            src.path(),
            NodeConfig::default(),
        ))
        .unwrap();
    let keystore = node.sealer().keystore().unwrap().clone();
    let (master, _) = MasterKey::open(
        &src.path().join("keys/master.key"),
        &src.path().join("keys"),
        None,
    )
    .unwrap();
    let day = 86_400_000;
    let mut state = ShipState::load(src.path()).unwrap();
    let mut ship = |wall: u64, nonce: u8| {
        runtime
            .block_on(ship_keystore(
                &environment,
                &remote,
                src.path(),
                &mut state,
                wall,
                Duration::from_secs(30 * 86_400),
                [nonce; 24],
                node.key_source().unwrap(),
                &keystore,
            ))
            .unwrap()
    };

    let t = 1_700_000_000_000u64;
    keystore
        .key_for_sealing("user:1", [1; 32], [1; 24], t)
        .unwrap();
    assert_eq!(ship(t, 1).objects, 1);
    // A day's backup under the jumped time; retention, by that clock, deletes
    // the one before it.
    let jumped = t + 31 * day;
    assert_eq!(ship(jumped, 2).objects, 1);
    assert_eq!(backup_names(bucket.path()), [jumped]);

    let back = t + day;
    keystore
        .key_for_sealing("user:2", [2; 32], [2; 24], back)
        .unwrap();
    let report = ship(back, 3);
    assert_eq!(report.objects, 1, "the backup was held back: {report:?}");
    assert_eq!(report.deleted, 0, "{report:?}");
    let names = backup_names(bucket.path());
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(
        names[1] > jumped,
        "a smaller name than the jumped one: {names:?}"
    );

    // From there on, the stepped-back clock debounces again: a change waits
    // out its minute, then ships, under a larger name still.
    keystore
        .key_for_sealing("user:3", [3; 32], [3; 24], back + 1_000)
        .unwrap();
    assert_eq!(ship(back + 1_000, 4).objects, 0, "not debounced");
    assert_eq!(ship(back + 60_000, 5).objects, 1);
    let names = backup_names(bucket.path());
    assert_eq!(names.len(), 3, "{names:?}");
    let newest = names[2];
    assert!(newest > names[1], "{names:?}");
    let bytes = std::fs::read(bucket.path().join(format!("keystore/{newest}.bin"))).unwrap();
    {
        let (_dir, _restore, restored) = staged_backup(&master, &bytes);
        for subject in ["user:1", "user:2", "user:3"] {
            assert!(
                matches!(restored.key(subject, 1).unwrap(), KeyLookup::Found(_)),
                "{subject}"
            );
        }
    }

    runtime
        .block_on(node.snapshot("manual", node.local_operator_authority().unwrap()))
        .unwrap();
    let mut shipped = ShipState::load(src.path()).unwrap();
    runtime
        .block_on(ship_once(
            &environment,
            &remote,
            src.path(),
            "main",
            &mut shipped,
        ))
        .unwrap();
    drop(keystore);
    drop(node);
    drop(runtime);
    let dst = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dst.path().join("keys")).unwrap();
    std::fs::copy(
        src.path().join("keys/master.key"),
        dst.path().join("keys/master.key"),
    )
    .unwrap();
    let report = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(report.keystore_backup_ms, Some(newest));
    let owner = kronik_privacy::key_source::lock_data(dst.path()).unwrap();
    let installed = Keystore::open_owned(&owner, &master).unwrap();
    for subject in ["user:1", "user:2", "user:3"] {
        assert!(
            matches!(installed.key(subject, 1).unwrap(), KeyLookup::Found(_)),
            "{subject}"
        );
    }
}

/// Issue #1638: a node with a new shipping state (a restored one) whose clock
/// is behind the bucket's newest backup ships above that name, so that its
/// backup, not the older one, is what a restore opens.
#[test]
fn a_new_shipping_state_ships_above_a_larger_name_in_the_bucket() {
    let src = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let runtime = rt();
    let environment = Env::real(runtime.handle().clone());
    let node = runtime
        .block_on(start_local(
            environment.clone(),
            src.path(),
            NodeConfig::default(),
        ))
        .unwrap();
    let ahead = 1_800_000_000_000u64;
    std::fs::create_dir_all(bucket.path().join("keystore")).unwrap();
    std::fs::write(
        bucket.path().join(format!("keystore/{ahead}.bin")),
        b"a backup shipped while the clock was ahead",
    )
    .unwrap();
    let mut state = ShipState::load(src.path()).unwrap();
    let report = runtime
        .block_on(ship_keystore(
            &environment,
            &remote,
            src.path(),
            &mut state,
            1_700_000_000_000,
            Duration::from_secs(30 * 86_400),
            [7; 24],
            node.key_source().unwrap(),
            node.sealer().keystore().unwrap(),
        ))
        .unwrap();
    assert_eq!(report.objects, 1, "{report:?}");
    assert_eq!(backup_names(bucket.path()), [ahead, ahead + 1]);
}

/// A settled view of the keystore's semantic content: export it, stage it in
/// a fresh owned directory, close that database's only connection (checkpointing
/// and removing the WAL), then freeze and measure the database and WAL files.
/// This target holds no bare SQLite handle, so this settles the semantics the
/// way shipping does; shipping reads must not change what it observes.
fn settled_keystore_metadata(store: &Keystore, master: &MasterKey) -> [(u64, SystemTime); 2] {
    let backup = store.export_backup([42; 24]).unwrap();
    let (round, _restore, restored) = staged_backup(master, &backup);
    drop(restored);
    fixed_keystore_metadata(&round.path().join(".restore/keystore.db"))
}

fn fixed_keystore_metadata(path: &Path) -> [(u64, SystemTime); 2] {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    // The settled database has no WAL sidecar; measure it as the empty file it
    // would leave behind, so the shape stays comparable to a live database's.
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&wal)
        .unwrap();
    let fixed = UNIX_EPOCH + Duration::from_secs(1_000_000);
    [path.to_owned(), PathBuf::from(wal)].map(|path| {
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.set_times(
            std::fs::FileTimes::new()
                .set_accessed(fixed)
                .set_modified(fixed),
        )
        .unwrap();
        let metadata = file.metadata().unwrap();
        (metadata.len(), metadata.modified().unwrap())
    })
}

fn sealed_newest(sealer: &Sealer, bytes: &[u8], nonce: u8, wall: u64) -> pb::Sealable {
    let mut value = pb::Sealable::new_plain(Some("user:revision".into()), bytes.to_vec());
    let fill = |out: &mut [u8]| {
        out.fill(nonce);
        Ok(())
    };
    sealer.seal_value(&mut value, &fill, wall).unwrap();
    value
}

#[test]
fn semantic_revisions_ship_rotate_erase_and_import_with_identical_file_and_wal_metadata() {
    let source = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let runtime = rt();
    let environment = Env::real(runtime.handle().clone());
    let node = runtime
        .block_on(start_local(
            environment.clone(),
            source.path(),
            NodeConfig::default(),
        ))
        .unwrap();
    let store = node.sealer().keystore().unwrap().clone();
    let path = source.path().join("keys/keystore.db");
    let (master, _) = MasterKey::open(
        &source.path().join("keys/master.key"),
        &source.path().join("keys"),
        None,
    )
    .unwrap();
    let writer = store.reopen_owned().unwrap();
    store
        .key_for_sealing("user:revision", [11; 32], [12; 24], 1)
        .unwrap();
    node.sealer().set_on(true);
    let original = sealed_newest(node.sealer(), b"original-subject-value", 13, 2);
    let metadata = settled_keystore_metadata(&store, &master);
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let wall = 1_700_000_000_000;

    // A legacy weak stamp can equal the semantic counter; it is still unknown.
    let mut legacy: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/ship-state-weak-stamp-v1.json")).unwrap();
    legacy["keystore_stamp"] = store.revision().unwrap().into();
    std::fs::write(
        source.path().join("ship.json"),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    let mut state = ShipState::load(source.path()).unwrap();
    assert!(state.keystore_revision.is_none());
    let key_source = node.key_source().unwrap().clone();
    let source_path = source.path().to_path_buf();
    let ship = |state: &mut ShipState, store: &Arc<Keystore>, wall, nonce| {
        runtime.block_on(ship_keystore(
            &environment,
            &remote,
            &source_path,
            state,
            wall,
            Duration::from_secs(30 * 86_400),
            [nonce; 24],
            &key_source,
            store,
        ))
    };
    assert_eq!(ship(&mut state, &store, wall, 14).unwrap().objects, 1);
    state = ShipState::load(source.path()).unwrap();
    let current = runtime
        .block_on(current_keystore_revision(
            &environment,
            source.path(),
            &store,
        ))
        .unwrap();
    assert_eq!(state.keystore_revision, Some(current));
    assert_eq!(
        ship(&mut state, &store, wall + 60_000, 15).unwrap().objects,
        0
    );

    writer
        .rotate("user:revision", [16; 32], [17; 24], 2)
        .unwrap();
    let current = sealed_newest(node.sealer(), b"current-subject-value", 18, 3);
    assert_eq!(settled_keystore_metadata(&store, &master), metadata);
    assert_eq!(
        ship(&mut state, &store, wall + 60_000, 19).unwrap().objects,
        1
    );
    writer.erase_through("user:revision", 1, 3).unwrap();
    assert_eq!(settled_keystore_metadata(&store, &master), metadata);
    assert_eq!(
        ship(&mut state, &store, wall + 120_000, 20)
            .unwrap()
            .objects,
        1
    );

    let erased_backup = std::fs::read(
        bucket
            .path()
            .join(format!("keystore/{}.bin", wall + 120_000)),
    )
    .unwrap();
    {
        let (_dir, _restore, restored) = staged_backup(&master, &erased_backup);
        let view = Sealer::new(restored);
        assert!(matches!(view.open(&original), Opened::Erased { .. }));
        assert_eq!(
            view.open(&current).bytes(),
            Some(b"current-subject-value".as_slice())
        );
    }

    let incoming_backup = {
        let (_dir, _restore, incoming) = staged_backup(&master, &erased_backup);
        incoming
            .key_for_sealing("user:other", [21; 32], [22; 24], 4)
            .unwrap();
        incoming.export_backup([23; 24]).unwrap()
    };

    // An import is an offline install, not an edit of the live file. Close
    // every handle into the old lineage first, then rename the staged one in.
    let ownership = store.data_ownership().unwrap().clone();
    drop(writer);
    drop(store);
    drop(node);
    let store = install_backup(&ownership, source.path(), &master, &incoming_backup);
    assert!(matches!(
        store.key("user:other", 1).unwrap(),
        KeyLookup::Found(_)
    ));
    assert_eq!(settled_keystore_metadata(&store, &master), metadata);
    assert_eq!(
        ship(&mut state, &store, wall + 180_000, 24)
            .unwrap()
            .objects,
        1
    );
    let bytes = std::fs::read(
        bucket
            .path()
            .join(format!("keystore/{}.bin", wall + 180_000)),
    )
    .unwrap();
    {
        let (_dir, _restore, restored) = staged_backup(&master, &bytes);
        assert!(matches!(
            restored.key("user:other", 1).unwrap(),
            KeyLookup::Found(_)
        ));
        let view = Sealer::new(restored);
        assert!(matches!(view.open(&original), Opened::Erased { .. }));
        assert_eq!(
            view.open(&current).bytes(),
            Some(b"current-subject-value".as_slice())
        );
    }

    let before = state.clone();
    // Break the keystore held by the live path: the revision read must fail
    // as a keystore error, not be mistaken for an unchanged keystore.
    let detached = source.path().join("keys/keystore.db.detached");
    std::fs::rename(&path, &detached).unwrap();
    std::fs::write(&path, b"not the held keystore").unwrap();
    assert!(matches!(
        ship(&mut state, &store, wall + 240_000, 25),
        Err(ShipError::Keystore(_))
    ));
    assert_eq!(state, before);
    assert!(
        !bucket
            .path()
            .join(format!("keystore/{}.bin", wall + 240_000))
            .exists()
    );
}

#[test]
fn shipping_state_format_is_strict_and_failures_are_not_fresh_defaults() {
    let bytes = include_bytes!("fixtures/ship-state-keystore-revision-v1.json");
    let state: ShipState = serde_json::from_slice(bytes).unwrap();
    assert_eq!(
        serde_json::to_value(&state).unwrap(),
        serde_json::from_slice::<serde_json::Value>(bytes).unwrap()
    );
    let data = tempfile::tempdir().unwrap();
    assert_eq!(ShipState::load(data.path()).unwrap(), ShipState::default());
    let mut future: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    future["keystore_revision"]["schema"] = "private-sentinel-unsupported-format".into();
    std::fs::write(
        data.path().join("ship.json"),
        serde_json::to_vec(&future).unwrap(),
    )
    .unwrap();
    let error = ShipState::load(data.path()).unwrap_err();
    assert!(matches!(error, ShipError::Config(_)));
    assert!(!error.to_string().contains("private-sentinel"));
    std::fs::remove_file(data.path().join("ship.json")).unwrap();
    std::fs::create_dir(data.path().join("ship.json")).unwrap();
    assert!(matches!(
        ShipState::load(data.path()),
        Err(ShipError::Io(_))
    ));
}

#[test]
fn a_restore_in_two_phases_never_reloads_the_source_and_keeps_the_directory_lock() {
    let src = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let runtime = rt();
    let env = Env::real(runtime.handle().clone());
    let node = runtime
        .block_on(start_local(env.clone(), src.path(), NodeConfig::default()))
        .unwrap();
    node.sealer()
        .keystore()
        .unwrap()
        .key_for_sealing("prepared:subject", [9; 32], [3; 24], 1)
        .unwrap();
    runtime
        .block_on(node.snapshot("manual", node.local_operator_authority().unwrap()))
        .unwrap();
    let mut ship = ShipState::load(src.path()).unwrap();
    runtime
        .block_on(ship_once(&env, &remote, src.path(), "main", &mut ship))
        .unwrap();
    runtime
        .block_on(ship_keystore(
            &env,
            &remote,
            src.path(),
            &mut ship,
            1_700_000_000_000,
            Duration::from_secs(86400),
            [7; 24],
            node.key_source().unwrap(),
            node.sealer().keystore().unwrap(),
        ))
        .unwrap();
    let dst = tempfile::tempdir().unwrap();
    let key = dst.path().join("source.key");
    std::fs::copy(src.path().join("keys/master.key"), &key).unwrap();
    let keys = kronik_privacy::key_source::Keys {
        master_key_file: Some(key.clone()),
        ..Default::default()
    };
    let held = kronik_privacy::key_source::lock_data(dst.path()).unwrap();
    let bad = dst.path().join("wrong.key");
    std::fs::write(&bad, [0x42; 32]).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).unwrap();
    let wrong = kronik_privacy::key_source::Keys {
        master_key_file: Some(bad.clone()),
        ..Default::default()
    };
    assert!(
        runtime
            .block_on(kronik_ship::root_phase(
                &remote,
                dst.path(),
                &env,
                &wrong,
                KeystoreMode::Require
            ))
            .is_err()
    );
    assert_eq!(std::fs::read(&bad).unwrap(), [0x42; 32]);
    assert_eq!(
        std::fs::read_dir(dst.path()).unwrap().count(),
        2,
        "wrong source cannot create destination files"
    );
    std::fs::remove_file(bad).unwrap();
    let phase = runtime
        .block_on(kronik_ship::root_phase(
            &remote,
            dst.path(),
            &env,
            &keys,
            KeystoreMode::Require,
        ))
        .unwrap();
    assert!(
        !dst.path().join(".restore").exists(),
        "the root phase must not write into the destination"
    );
    assert!(!dst.path().join("branches").exists());
    assert!(matches!(
        kronik_privacy::key_source::lock_data(dst.path()),
        Err(kronik_privacy::key_source::KeySourceError::DataInUse)
    ));
    // The source key is gone: the owner's phase uses the key and the keystore
    // backup of the root phase, and never loads the source again.
    std::fs::remove_file(&key).unwrap();
    let report = runtime
        .block_on(kronik_ship::restore_as_owner(
            &remote,
            dst.path(),
            "main",
            false,
            &env,
            phase,
            &held,
        ))
        .unwrap();
    assert_eq!(report.keystore, "installed");
    assert!(dst.path().join("branches/main/state.db").exists());
    assert!(matches!(
        kronik_privacy::key_source::lock_data(dst.path()),
        Err(kronik_privacy::key_source::KeySourceError::DataInUse)
    ));
}

#[test]
fn a_failed_restore_in_two_phases_leaves_an_empty_destination_empty() {
    let bucket = tempfile::tempdir().unwrap();
    let dst = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let runtime = rt();
    let result = restore_two_phases(
        &runtime,
        &remote,
        dst.path(),
        false,
        &Default::default(),
        KeystoreMode::Require,
    );
    assert!(result.is_err());
    assert_eq!(std::fs::read_dir(dst.path()).unwrap().count(), 0);
}
