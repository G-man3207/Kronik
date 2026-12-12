//! The two phases of a restore (docs/design/m6-storage.md §6): what needs the
//! authority of the caller (the key, the keystore backup), and what the owner
//! of the data directory does with them (the downloads, the checks of the
//! directory's own stores, the install). `restore` runs both in one process;
//! `kronik restore` runs them on either side of a drop of privileges.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{audit, guest, message, restore_main, restore_two_phases, rt, tempdir};
use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_privacy::key_source::{Keys, lock_data};
use kronik_proto::log::v1 as pb;
use kronik_sched::snapshots::StorageConfig;
use kronik_sched::{NodeConfig, start_local};
use kronik_ship::{
    KeystoreMode, Remote, RestoreReport, ShipError, ShipState, restore, restore_as_owner,
    root_phase, ship_keystore, ship_once,
};

/// A bucket that a node shipped into: a snapshot, the log and, if asked, a
/// keystore backup. The node's master key is kept aside, as an operator does.
struct Shipped {
    bucket: tempfile::TempDir,
    remote: Remote,
    key: Vec<u8>,
}

fn shipped(keystore_backup: bool) -> Shipped {
    shipped_with(keystore_backup, false)
}

/// With `late_subject`, the node also seals a value for a subject whose key
/// it made after the keystore backup was shipped, and ships a snapshot that
/// holds that value: the bucket's newest backup lacks that subject's key.
fn shipped_with(keystore_backup: bool, late_subject: bool) -> Shipped {
    let src = tempdir("split-src-");
    let bucket = tempdir("split-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    let node = rt.block_on(async {
        start_local(
            env.clone(),
            src.path(),
            NodeConfig {
                storage: Some(StorageConfig::new(src.path().to_path_buf())),
                segment_max_bytes: Some(4096),
                ..NodeConfig::default()
            },
        )
        .await
        .unwrap()
    });
    rt.block_on(node.deploy(
        &guest("counter"),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    ))
    .unwrap();
    for i in 0..5 {
        let reply = rt
            .block_on(node.send(
                ActorRef::parse(&format!("counter/c{}", i % 2)).unwrap(),
                message("increment", ""),
                audit(),
                false,
                node.local_operator_authority().unwrap(),
            ))
            .unwrap()
            .unwrap();
        assert!(reply.committed(), "{reply:?}");
    }
    rt.block_on(node.snapshot("manual", node.local_operator_authority().unwrap()))
        .unwrap();
    let mut state = ShipState::load(src.path()).unwrap();
    rt.block_on(ship_once(&env, &remote, src.path(), "main", &mut state))
        .unwrap();
    if keystore_backup {
        node.sealer()
            .keystore()
            .unwrap()
            .key_for_sealing("user:1", [9; 32], [3; 24], 1)
            .unwrap();
        rt.block_on(ship_keystore(
            &env,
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
    }
    if late_subject {
        rt.block_on(node.set_privacy_mode(
            pb::PrivacyState::On,
            audit(),
            false,
            node.local_operator_authority().unwrap(),
        ))
        .unwrap();
        let reply = rt
            .block_on(node.send(
                ActorRef::parse("counter/on").unwrap(),
                message("subject", ""),
                audit(),
                false,
                node.local_operator_authority().unwrap(),
            ))
            .unwrap()
            .unwrap();
        assert!(reply.committed(), "{reply:?}");
        rt.block_on(node.snapshot("manual", node.local_operator_authority().unwrap()))
            .unwrap();
        rt.block_on(ship_once(&env, &remote, src.path(), "main", &mut state))
            .unwrap();
    }
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(node);
    Shipped {
        bucket,
        remote,
        key,
    }
}

impl Shipped {
    /// The newest snapshot's directory in the bucket.
    fn snapshot_dir(&self) -> PathBuf {
        let mut all: Vec<_> = std::fs::read_dir(self.bucket.path().join("main/snapshots"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        all.sort();
        all.pop().unwrap()
    }

    /// Takes the secret store out of the newest snapshot, or puts one in
    /// (`bytes`), in the manifest and as an object, so that it is the only
    /// thing that changes about what the snapshot holds.
    fn set_secret_store(&self, bytes: Option<&[u8]>) {
        let dir = self.snapshot_dir();
        let manifest_path = dir.join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        let files = manifest["files"].as_array_mut().unwrap();
        files.retain(|f| f["path"] != "secrets.db");
        let object = dir.join("secrets.db.zst");
        let _ = std::fs::remove_file(&object);
        if let Some(bytes) = bytes {
            files.push(serde_json::json!({
                "path": "secrets.db",
                "size": bytes.len(),
                "blake3": blake3::hash(bytes).to_hex().to_string(),
            }));
            std::fs::write(&object, zstd::encode_all(bytes, 3).unwrap()).unwrap();
        }
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    }

    fn destination(&self) -> tempfile::TempDir {
        common::destination("split-dst-", &self.key)
    }
}

fn listing(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            out.push(
                entry
                    .path()
                    .strip_prefix(root)
                    .unwrap()
                    .display()
                    .to_string(),
            );
            if entry.file_type().unwrap().is_dir() {
                walk(root, &entry.path(), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn same(a: &RestoreReport, b: &RestoreReport) {
    assert_eq!(a.snapshot_lsn, b.snapshot_lsn);
    assert_eq!(a.snapshot_id, b.snapshot_id);
    assert_eq!(a.state_hash, b.state_hash);
    assert_eq!(a.segments, b.segments);
    assert_eq!(a.log_first_lsn, b.log_first_lsn);
    assert_eq!(a.log_last_lsn, b.log_last_lsn);
    assert_eq!(a.snapshots_skipped, b.snapshots_skipped);
    assert_eq!(a.components, b.components);
    assert_eq!(a.keystore, b.keystore);
    assert_eq!(a.keys_missing, b.keys_missing);
}

fn missing_key() -> Keys {
    Keys {
        master_key_file: Some(PathBuf::from("/nonexistent/kronik/master.key")),
        ..Keys::default()
    }
}

#[test]
fn the_two_phases_restore_what_one_call_restores() {
    let shipped = shipped(true);
    let rt = rt();
    let whole = shipped.destination();
    let one = restore_main(&shipped.remote, whole.path()).unwrap();
    let split = shipped.destination();
    let two = restore_two_phases(
        &rt,
        &shipped.remote,
        split.path(),
        false,
        &Keys::default(),
        KeystoreMode::Require,
    )
    .unwrap();
    assert_eq!(one.keystore, "installed");
    same(&one, &two);
    assert_eq!(listing(whole.path()), listing(split.path()));
    for file in ["branches/main/state.db", "keys/keystore.db"] {
        assert_eq!(
            std::fs::read(whole.path().join(file)).unwrap().len(),
            std::fs::read(split.path().join(file)).unwrap().len(),
            "{file}"
        );
    }
}

#[test]
fn the_root_phase_writes_nothing_and_leaves_the_stores_of_the_directory_to_the_owner() {
    let shipped = shipped(true);
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    let dst = shipped.destination();
    // Stores that are not the key's: the owner's check must find them, and the
    // root phase must not have looked.
    std::fs::write(
        dst.path().join("keys/secrets.db"),
        b"not a database of this key",
    )
    .unwrap();
    let before = listing(dst.path());
    let ownership = lock_data(dst.path()).unwrap();
    let phase = rt
        .block_on(root_phase(
            &shipped.remote,
            dst.path(),
            &env,
            &Keys::default(),
            KeystoreMode::Require,
        ))
        .unwrap();
    assert_eq!(listing(dst.path()), before, "the root phase wrote");
    let error = rt
        .block_on(restore_as_owner(
            &shipped.remote,
            dst.path(),
            "main",
            false,
            &env,
            phase,
            &ownership,
        ))
        .unwrap_err();
    assert!(
        matches!(error, ShipError::Key(_) | ShipError::KeySource(_)),
        "{error:?}"
    );
    assert_eq!(
        listing(dst.path()),
        before,
        "the failed restore left something"
    );
}

#[test]
fn a_restore_needs_a_key_for_a_backup_at_once_and_for_a_secret_store_only_when_it_is_there() {
    // A backup to decrypt: the key is needed before anything else happens.
    let with_backup = shipped(true);
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    let dst = with_backup.destination();
    let error = rt
        .block_on(root_phase(
            &with_backup.remote,
            dst.path(),
            &env,
            &missing_key(),
            KeystoreMode::Require,
        ))
        .err()
        .expect("the root phase needs the key for the backup");
    assert!(matches!(error, ShipError::KeySource(_)), "{error:?}");

    // No backup, no secret store: no key is needed, and none is read.
    let plain = shipped(false);
    plain.set_secret_store(None);
    let dst = plain.destination();
    let report = restore_two_phases(
        &rt,
        &plain.remote,
        dst.path(),
        false,
        &missing_key(),
        KeystoreMode::Require,
    )
    .unwrap();
    assert_eq!(report.keystore, "none_in_bucket");

    // No backup, but a secret store in the snapshot: the key is needed after
    // all, and the error that the root phase kept is the one reported, before
    // anything is installed.
    plain.set_secret_store(Some(b"a secret store of some key"));
    let dst = plain.destination();
    let before = listing(dst.path());
    let error = restore_two_phases(
        &rt,
        &plain.remote,
        dst.path(),
        false,
        &missing_key(),
        KeystoreMode::Require,
    )
    .unwrap_err();
    assert!(matches!(error, ShipError::KeySource(_)), "{error:?}");
    assert!(error.to_string().contains("master key"), "{error}");
    assert_eq!(listing(dst.path()), before);
}

#[test]
fn without_the_keystore_no_key_is_read_at_all() {
    let shipped = shipped(true);
    let rt = rt();
    let dst = shipped.destination();
    let report = restore_two_phases(
        &rt,
        &shipped.remote,
        dst.path(),
        false,
        &missing_key(),
        KeystoreMode::Without,
    )
    .unwrap();
    assert_eq!(report.keystore, "skipped");
}

#[test]
fn a_directory_that_was_replaced_after_it_was_locked_is_not_restored_into() {
    let shipped = shipped(false);
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    let dst = shipped.destination();
    let ownership = lock_data(dst.path()).unwrap();
    let phase = rt
        .block_on(root_phase(
            &shipped.remote,
            dst.path(),
            &env,
            &Keys::default(),
            KeystoreMode::Require,
        ))
        .unwrap();
    // Another directory at the same path.
    let moved = dst.path().with_extension("moved");
    std::fs::rename(dst.path(), &moved).unwrap();
    std::fs::create_dir(dst.path()).unwrap();
    let error = rt
        .block_on(restore_as_owner(
            &shipped.remote,
            dst.path(),
            "main",
            false,
            &env,
            phase,
            &ownership,
        ))
        .unwrap_err();
    assert!(error.to_string().contains("was replaced"), "{error}");
    assert!(
        listing(dst.path()).is_empty(),
        "something was written into the other directory"
    );
    let _ = std::fs::remove_dir_all(&moved);
}

#[test]
fn a_stage_left_by_a_restore_that_was_killed_is_removed_by_the_next_and_is_not_data() {
    let shipped = shipped(false);
    let rt = rt();
    let dst = shipped.destination();
    // What a kill in the middle leaves: a stage with part of a download in it.
    let stage = dst.path().join(".restore");
    std::fs::create_dir_all(stage.join("snapshot")).unwrap();
    std::fs::write(stage.join("snapshot/state.db"), b"half a database").unwrap();
    std::fs::create_dir_all(stage.join("branch")).unwrap();
    std::fs::write(stage.join("branch/state.db"), b"another half").unwrap();
    // A node starting on the directory does not read it as data, and leaves it
    // alone. (Its own runtime, so that the node is gone when the block ends.)
    {
        let other = self::rt();
        let started = other.block_on(async {
            start_local(
                Env::real(tokio::runtime::Handle::current()),
                dst.path(),
                NodeConfig::default(),
            )
            .await
            .map(|node| node.applied_lsn())
        });
        assert!(started.is_ok(), "{:?}", started.err());
    }
    assert_eq!(
        std::fs::read(stage.join("snapshot/state.db")).unwrap(),
        b"half a database",
        "the start touched the stage"
    );
    // The next restore starts from nothing and leaves no stage.
    std::fs::remove_dir_all(dst.path().join("branches")).ok();
    let report = restore_two_phases(
        &rt,
        &shipped.remote,
        dst.path(),
        true,
        &Keys::default(),
        KeystoreMode::Require,
    )
    .unwrap();
    assert!(report.snapshot_lsn > 0);
    assert!(!stage.exists(), "the stage was left behind");
}

/// Restores `shipped` into a fresh destination in one process and in the two
/// phases, in the keystore mode `mode`, and returns what each said.
fn both_flows(
    shipped: &Shipped,
    mode: KeystoreMode,
) -> (
    Result<RestoreReport, ShipError>,
    Result<RestoreReport, ShipError>,
    Vec<String>,
) {
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    let whole = shipped.destination();
    let one = rt.block_on(restore(
        &shipped.remote,
        whole.path(),
        "main",
        false,
        &env,
        &Keys::default(),
        mode,
        false,
        &|_| Ok(()),
    ));
    let split = shipped.destination();
    let before = listing(split.path());
    let two = restore_two_phases(
        &rt,
        &shipped.remote,
        split.path(),
        false,
        &Keys::default(),
        mode,
    );
    // What a refused restore leaves must be what it found, in both flows.
    if two.is_err() {
        assert_eq!(listing(split.path()), before);
        assert_eq!(listing(whole.path()), before);
    }
    (one, two, listing(split.path()))
}

#[test]
fn a_backup_that_lacks_a_key_is_refused_in_both_flows_and_nothing_is_installed() {
    let shipped = shipped_with(true, true);
    let (one, two, _) = both_flows(&shipped, KeystoreMode::Require);
    for result in [one, two] {
        let Err(ShipError::KeystoreIncomplete(message)) = result else {
            panic!("expected KEYSTORE_INCOMPLETE, got {result:?}");
        };
        assert!(message.contains("user:2"), "{message}");
    }
}

/// Issue #1638: a refusal names the backup the restore opened, and when the
/// bucket also holds backups under smaller names, names them too: a shipper
/// whose clock had stepped back may have written the keys there.
#[test]
fn a_refusal_names_the_backup_it_opened_and_those_under_smaller_names() {
    let shipped = shipped_with(true, true);
    let opened = "keystore/1700000000000.bin";
    let (one, two, _) = both_flows(&shipped, KeystoreMode::Require);
    for result in [one, two] {
        let Err(ShipError::KeystoreIncomplete(message)) = result else {
            panic!("expected KEYSTORE_INCOMPLETE, got {result:?}");
        };
        assert!(message.contains(opened), "{message}");
        assert!(!message.contains("smaller"), "{message}");
    }
    let keystore = shipped.bucket.path().join("keystore");
    for smaller in ["1600000000000", "1699999999999"] {
        std::fs::copy(
            keystore.join("1700000000000.bin"),
            keystore.join(format!("{smaller}.bin")),
        )
        .unwrap();
    }
    let (one, two, _) = both_flows(&shipped, KeystoreMode::Require);
    for result in [one, two] {
        let Err(ShipError::KeystoreIncomplete(message)) = result else {
            panic!("expected KEYSTORE_INCOMPLETE, got {result:?}");
        };
        assert!(message.contains(opened), "{message}");
        assert!(
            message.contains("keystore/1699999999999.bin, keystore/1600000000000.bin"),
            "{message}"
        );
    }
}

#[test]
fn allow_missing_keys_installs_the_backup_and_names_the_subjects_in_both_flows() {
    let shipped = shipped_with(true, true);
    let (one, two, _) = both_flows(&shipped, KeystoreMode::AllowMissingKeys);
    let (one, two) = (one.unwrap(), two.unwrap());
    assert_eq!(one.keystore, "installed");
    assert!(one.keys_missing.contains(&"user:2".to_string()), "{one:?}");
    same(&one, &two);
}

#[test]
fn without_the_keystore_installs_none_in_both_flows() {
    let shipped = shipped_with(true, true);
    let (one, two, files) = both_flows(&shipped, KeystoreMode::Without);
    let (one, two) = (one.unwrap(), two.unwrap());
    assert_eq!(one.keystore, "skipped");
    same(&one, &two);
    assert!(
        !files.iter().any(|f| f == "keys/keystore.db"),
        "a keystore was installed: {files:?}"
    );
}

/// Issue #1375: a `keystore/` that cannot be listed is a store error, not a
/// bucket without a keystore backup. The restore fails with it in every mode
/// and in both flows, and writes nothing (`both_flows` checks).
#[test]
fn a_keystore_listing_that_fails_fails_the_restore_and_is_not_a_missing_backup() {
    let shipped = shipped(true);
    // A link to itself: listing it fails for root as well as for anyone else.
    let keystore = shipped.bucket.path().join("keystore");
    std::fs::remove_dir_all(&keystore).unwrap();
    std::os::unix::fs::symlink("keystore", &keystore).unwrap();
    for mode in [
        KeystoreMode::Require,
        KeystoreMode::AllowMissingKeys,
        KeystoreMode::Without,
    ] {
        let (one, two, _) = both_flows(&shipped, mode);
        for result in [one, two] {
            let error = result.expect_err("a failed keystore listing was a missing backup");
            assert!(matches!(error, ShipError::Store(_)), "{mode:?}: {error:?}");
            assert!(error.to_string().contains("keystore"), "{mode:?}: {error}");
        }
    }
}

/// Issue #1374: a forced restore over a directory that holds a keystore and a
/// secret store, from a snapshot without a secret store, with
/// `--without-keystore`, leaves neither store, nor a WAL or index of one.
#[test]
fn without_the_keystore_a_forced_restore_leaves_none_of_the_stores_the_directory_had() {
    let shipped = shipped(true);
    let rt = rt();
    let dst = shipped.destination();
    let first = restore_main(&shipped.remote, dst.path()).unwrap();
    assert_eq!(first.keystore, "installed");
    let keys = dst.path().join("keys");
    for name in ["keystore.db", "secrets.db"] {
        assert!(keys.join(name).is_file(), "{name}");
        // What a node killed with the store open leaves beside it.
        for suffix in ["-wal", "-shm"] {
            std::fs::write(keys.join(format!("{name}{suffix}")), b"old").unwrap();
        }
    }
    shipped.set_secret_store(None);
    let report = restore_two_phases(
        &rt,
        &shipped.remote,
        dst.path(),
        true,
        &Keys::default(),
        KeystoreMode::Without,
    )
    .unwrap();
    assert_eq!(report.keystore, "skipped");
    let left = listing(&keys);
    assert!(
        !left
            .iter()
            .any(|f| f.contains("keystore.db") || f.contains("secrets.db")),
        "{left:?}"
    );
    assert!(keys.join("master.key").is_file());
}
