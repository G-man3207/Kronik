//! The root phase's local bucket reader (`Bucket::local`): what a bucket that
//! another user owns may hold in place of an object, and what is read. And
//! its remote one: the same bounds on what is read (#1631).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use kronik_core::env::Env;
use kronik_privacy::key_source::Keys;

use super::{
    Bucket, KEYSTORE_MAX_BYTES, KeystoreMode, Remote, ShipError, WRAPPED_MAX_BYTES, root_phase,
};

/// A bucket directory under `/var/tmp`, whose ancestors only root controls
/// (`/var/tmp` is sticky), with `wrapped/current.wrapped`, two keystore
/// backups and a name in `keystore` that is no backup.
fn bucket() -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("kronik-bucket-")
        .tempdir_in("/var/tmp")
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    for sub in ["wrapped", "keystore"] {
        std::fs::create_dir(dir.path().join(sub)).unwrap();
    }
    std::fs::write(
        dir.path().join("wrapped/current.wrapped"),
        b"{\"wrapped\":1}",
    )
    .unwrap();
    std::fs::write(dir.path().join("keystore/10.bin"), b"older").unwrap();
    std::fs::write(dir.path().join("keystore/20.bin"), b"newer").unwrap();
    std::fs::create_dir(dir.path().join("keystore/not-a-backup")).unwrap();
    dir
}

fn local(path: &Path) -> Bucket<'static> {
    Bucket::local(path).unwrap()
}

const MAX: u64 = 1 << 20;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

#[test]
fn objects_and_listings_of_a_local_bucket_are_read_by_descriptor() {
    let dir = bucket();
    let bucket = local(dir.path());
    let rt = runtime();
    assert_eq!(
        rt.block_on(bucket.get("wrapped/current.wrapped", MAX))
            .unwrap(),
        Some(b"{\"wrapped\":1}".to_vec())
    );
    let mut names = rt.block_on(bucket.list("keystore")).unwrap();
    names.sort();
    // Files only: the directory in `keystore` is no object.
    assert_eq!(names, ["10.bin", "20.bin"]);
    // What is missing is missing, not an error: a directory, an object.
    assert_eq!(
        rt.block_on(bucket.get("keystore/30.bin", MAX)).unwrap(),
        None
    );
    assert_eq!(rt.block_on(bucket.get("nowhere/x.bin", MAX)).unwrap(), None);
    // An object larger than the bound is refused, not read into memory.
    assert!(rt.block_on(bucket.get("keystore/20.bin", 2)).is_err());
    assert!(rt.block_on(bucket.list("nowhere")).unwrap().is_empty());
}

/// A link to a file of the host in place of an object, a FIFO (which would
/// hang a reader that opens it), a second link to a file and a linked
/// directory are refused, and the file a link names is not read.
#[test]
fn a_link_a_fifo_or_a_linked_directory_in_the_bucket_is_refused_without_blocking() {
    let dir = bucket();
    let secret = dir.path().join("root-only");
    std::fs::write(&secret, b"never read").unwrap();
    let rt = runtime();
    let object = dir.path().join("keystore/20.bin");
    std::fs::remove_file(&object).unwrap();
    symlink(&secret, &object).unwrap();
    let refused = rt.block_on(local(dir.path()).get("keystore/20.bin", MAX));
    assert!(
        matches!(refused, Err(ShipError::Restore(ref m)) if m.contains("symbolic link")),
        "{refused:?}"
    );
    std::fs::remove_file(&object).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&object)
        .status()
        .unwrap();
    assert!(made.success());
    let refused = rt.block_on(local(dir.path()).get("keystore/20.bin", MAX));
    assert!(matches!(refused, Err(ShipError::Restore(_))), "{refused:?}");
    std::fs::remove_file(&object).unwrap();
    std::fs::hard_link(&secret, &object).unwrap();
    let refused = rt.block_on(local(dir.path()).get("keystore/20.bin", MAX));
    assert!(
        matches!(refused, Err(ShipError::Restore(ref m)) if m.contains("hard links")),
        "{refused:?}"
    );
    // A linked directory is not followed, for an object nor for a listing.
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("current.wrapped"), b"planted").unwrap();
    std::fs::remove_dir_all(dir.path().join("wrapped")).unwrap();
    symlink(&elsewhere, dir.path().join("wrapped")).unwrap();
    let refused = rt.block_on(local(dir.path()).get("wrapped/current.wrapped", MAX));
    assert!(matches!(refused, Err(ShipError::Restore(_))), "{refused:?}");
    std::fs::remove_dir_all(dir.path().join("keystore")).unwrap();
    symlink(&elsewhere, dir.path().join("keystore")).unwrap();
    assert!(rt.block_on(local(dir.path()).list("keystore")).is_err());
}

/// Issue #1375: only a `keystore/` that lists and holds no backup is
/// `none_in_bucket`; a listing that fails is the restore's error.
#[test]
fn a_keystore_listing_that_fails_is_an_error_and_an_empty_one_is_no_backup() {
    let dir = bucket();
    let rt = runtime();
    let check = |dir: &Path| {
        rt.block_on(super::check_keystore_backup(&local(dir), None, true))
            .map(|status| status.err())
    };
    assert_eq!(check(dir.path()).unwrap(), Some("skipped"));
    let keystore = dir.path().join("keystore");
    std::fs::remove_dir_all(&keystore).unwrap();
    assert_eq!(check(dir.path()).unwrap(), Some("none_in_bucket"));
    std::fs::create_dir(&keystore).unwrap();
    assert_eq!(check(dir.path()).unwrap(), Some("none_in_bucket"));
    std::fs::remove_dir(&keystore).unwrap();
    symlink(dir.path().join("wrapped"), &keystore).unwrap();
    let refused = check(dir.path());
    assert!(matches!(refused, Err(ShipError::Restore(_))), "{refused:?}");
}

/// The bucket itself is reached without following a link and is never made.
#[test]
fn the_bucket_is_reached_without_a_link_and_never_created() {
    let dir = bucket();
    let link = dir.path().with_extension("link");
    symlink(dir.path(), &link).unwrap();
    assert!(Bucket::local(&link).is_err());
    std::fs::remove_file(&link).unwrap();
    let missing = dir.path().join("missing");
    assert!(Bucket::local(&missing).is_err());
    assert!(!missing.exists());
    // A bucket below another user's directory is reached, as a nonroot
    // installation's /var/lib/kronik-ship/<name> is: by descriptor, no link.
    let nested = dir.path().join("wrapped");
    assert!(Bucket::local(&nested).is_ok());
}

fn remote(dir: &Path) -> Remote {
    Remote::open(&format!("file://{}", dir.display()), None).unwrap()
}

/// A remote bucket's object is read as the store sends it, all of it; one
/// that is missing is missing, and one larger than the bound is refused
/// (#1631).
#[test]
fn an_object_of_a_remote_bucket_is_read_at_most_max_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let remote = remote(dir.path());
    let bucket = Bucket::Remote(&remote);
    let rt = runtime();
    // Many pieces of the store's stream.
    let object: Vec<u8> = (0..(16 << 20) + 5).map(|i: u64| (i % 251) as u8).collect();
    let len = object.len() as u64;
    rt.block_on(remote.put("keystore/20.bin", object.clone()))
        .unwrap();
    assert_eq!(
        rt.block_on(bucket.get("keystore/20.bin", len)).unwrap(),
        Some(object)
    );
    assert_eq!(
        rt.block_on(bucket.get("keystore/30.bin", MAX)).unwrap(),
        None
    );
    let refused = rt.block_on(bucket.get("keystore/20.bin", len - 1));
    assert!(
        matches!(&refused, Err(ShipError::Restore(m))
            if m.contains("keystore/20.bin") && m.contains(&format!("larger than {} bytes", len - 1))),
        "{refused:?}"
    );
}

/// The root phase reads a remote keystore backup and a remote wrapped key
/// with the caps a local bucket has, before it reads either: a backup of more
/// than 4 GiB fails the restore, here a sparse file that is never read
/// (#1631).
#[test]
fn a_remote_keystore_backup_or_wrapped_key_over_its_cap_fails_the_restore() {
    let dir = tempfile::tempdir().unwrap();
    let remote = remote(dir.path());
    for (rel, len) in [
        ("keystore/1.bin", KEYSTORE_MAX_BYTES + 1),
        ("wrapped/current.wrapped", WRAPPED_MAX_BYTES + 1),
    ] {
        let path = dir.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::File::create(&path).unwrap().set_len(len).unwrap();
    }
    let data = tempfile::tempdir().unwrap();
    // A master key (64 hex characters), so that the root phase goes on to
    // read the backup.
    let key = data.path().join("master.key");
    std::fs::write(&key, "42".repeat(32)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let keys = Keys {
        master_key_file: Some(key),
        ..Default::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let env = Env::real(rt.handle().clone());
    let refused = rt
        .block_on(root_phase(
            &remote,
            data.path(),
            &env,
            &keys,
            KeystoreMode::Require,
        ))
        .err();
    assert!(
        matches!(&refused, Some(ShipError::Restore(m))
            if m.contains("keystore/1.bin")
                && m.contains(&format!("larger than {KEYSTORE_MAX_BYTES} bytes"))),
        "{refused:?}"
    );
    // A KMS source's wrapped key, which the root phase reads the same way.
    let refused =
        rt.block_on(Bucket::Remote(&remote).get("wrapped/current.wrapped", WRAPPED_MAX_BYTES));
    assert!(
        matches!(&refused, Err(ShipError::Restore(m))
            if m.contains(&format!("larger than {WRAPPED_MAX_BYTES} bytes"))),
        "{refused:?}"
    );
}

#[test]
fn a_v1_segment_window_selects_only_the_published_log() {
    let dir = tempfile::tempdir().unwrap();
    let remote = remote(dir.path());
    let rt = runtime();
    let key = "main/segment-window.json";
    let fixture = include_bytes!("../tests/fixtures/segment-window-v1.json");
    rt.block_on(remote.put(key, fixture.to_vec())).unwrap();
    let window = rt.block_on(remote.segment_window(key)).unwrap().unwrap();
    let mut starts = vec![1, 17, 26, 35, 44];
    window.select(&mut starts).unwrap();
    assert_eq!(starts, [17, 26, 35]);

    for bad in [
        r#"{"version":2,"first":17,"last":35}"#,
        r#"{"version":1,"first":35,"last":17}"#,
        r#"{"version":1,"first":0,"last":17}"#,
        "{}",
    ] {
        rt.block_on(remote.put(key, bad.into())).unwrap();
        assert!(matches!(
            rt.block_on(remote.segment_window(key)),
            Err(ShipError::Damaged(_))
        ));
    }
}
