//! The order of a restore that gives up root after its root phase, with the
//! drop replaced by a witness. The drop itself, and what the process is after
//! it, is tested with the real binary in `tests/restore_drop.rs`.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::*;

#[path = "../../tests/support/bucket.rs"]
mod bucket;
#[path = "../../tests/support/s3_stub.rs"]
mod s3_stub;

struct Fixture {
    _dir: tempfile::TempDir,
    bucket: PathBuf,
    data: PathBuf,
}

fn fixture() -> Fixture {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let data = dir.path().join("data");
    std::fs::create_dir(&bucket).unwrap();
    std::fs::create_dir_all(data.join("keys")).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = bucket::ship_into(&bucket);
    std::fs::write(data.join("keys/master.key"), key).unwrap();
    Fixture {
        _dir: dir,
        bucket,
        data,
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

fn owner_of(path: &Path) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).unwrap();
    (meta.uid(), meta.gid())
}

/// Every restore of these tests gives its runtime's threads a name of its own,
/// so that the count is not disturbed by the other tests of the process, which
/// start and join threads of their own.
fn unique_name() -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "rt-test-{}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    )
}

/// How many threads of this process are called `name`.
fn threads_named(name: &str) -> u64 {
    let mut named = 0;
    for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let comm = std::fs::read_to_string(task.path().join("comm")).unwrap_or_default();
        if comm.trim() == name {
            named += 1;
        }
    }
    named
}

/// The same once it has settled to none: a thread that has been joined is
/// still listed by the kernel for a moment.
fn threads_named_settled(name: &str) -> Result<u64, ApiError> {
    let mut seen = threads_named(name);
    for _ in 0..400 {
        if seen == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        seen = threads_named(name);
    }
    Ok(seen)
}

/// What a run of `restore_dropping` did.
struct Run {
    result: Result<kronik_ship::RestoreReport, ApiError>,
    steps: Vec<Step>,
    /// What the data directory held at the moment of the drop, if it came to that.
    at_drop: Option<Vec<String>>,
}

/// Runs `restore_dropping` with a drop that is `drop_to` and no credentials.
fn run(
    job: &Job<'_>,
    data: &Path,
    expected: (u32, u32),
    drop_to: &dyn Fn() -> Result<(), ApiError>,
    name: &str,
) -> Run {
    run_with(
        job,
        data,
        expected,
        drop_to,
        &|_, _| Ok(RemoteCredentials::none()),
        name,
    )
}

type Credentials<'a> =
    &'a dyn Fn(&tokio::runtime::Runtime, &Job<'_>) -> Result<RemoteCredentials, ApiError>;

fn run_with(
    job: &Job<'_>,
    data: &Path,
    expected: (u32, u32),
    drop_to: &dyn Fn() -> Result<(), ApiError>,
    credentials: Credentials<'_>,
    name: &str,
) -> Run {
    let steps = RefCell::new(Vec::new());
    let at_drop = RefCell::new(None);
    let dropper = |_: u32, _: u32| {
        *at_drop.borrow_mut() = Some(listing(data));
        drop_to()
    };
    let mut witness = |step| steps.borrow_mut().push(step);
    let count = || threads_named_settled(name);
    let mut hooks = Hooks {
        drop_to: &dropper,
        seen: &mut witness,
        credentials,
        threads: &count,
        single: 0,
        thread_name: name,
    };
    let result = restore_dropping(job, expected, &mut hooks, false).map(|report| match report {
        Report::Single(report) => report,
        Report::Cluster(_) => panic!("a single-shard bucket returned a cluster cut"),
    });
    Run {
        result,
        steps: steps.into_inner(),
        at_drop: at_drop.into_inner(),
    }
}

fn file_job<'a>(
    f: &'a Fixture,
    url: &'a str,
    keys: &'a kronik_privacy::key_source::Keys,
) -> Job<'a> {
    Job {
        from: url,
        endpoint: None,
        data: &f.data,
        branch: "main",
        force: false,
        mode: kronik_ship::KeystoreMode::Require,
        keys,
        allow_missing_blobs: false,
    }
}

#[test]
fn the_steps_happen_in_one_order_and_nothing_is_written_before_the_drop() {
    let f = fixture();
    let name = unique_name();
    let before = listing(&f.data);
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &name,
    );
    let report = ran.result.unwrap();
    assert_eq!(report.keystore, "installed");
    assert_eq!(
        ran.steps,
        [
            Step::Locked,
            Step::CredentialsResolved,
            Step::RootPhase,
            Step::RuntimeJoined,
            Step::Dropped,
            Step::Reopened,
            Step::Installed,
        ]
    );
    assert_eq!(
        ran.at_drop.unwrap(),
        before,
        "something was written before root was given up"
    );
    assert!(!f.data.join(".restore").exists());
    assert!(f.data.join("branches/main/state.db").is_file());
}

#[test]
fn a_failure_of_the_root_phase_never_drops_and_writes_nothing() {
    let f = fixture();
    let name = unique_name();
    // The key is gone, and the bucket has a keystore backup that needs it.
    std::fs::remove_file(f.data.join("keys/master.key")).unwrap();
    let before = listing(&f.data);
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &name,
    );
    let error = ran.result.unwrap_err();
    assert!(error.message.contains("master key"), "{error:?}");
    assert_eq!(ran.steps, [Step::Locked, Step::CredentialsResolved]);
    assert!(
        ran.at_drop.is_none(),
        "root was given up although the root phase failed"
    );
    assert_eq!(listing(&f.data), before);
}

#[test]
fn a_drop_that_fails_stops_the_restore_before_a_byte_is_downloaded() {
    let f = fixture();
    let name = unique_name();
    let before = listing(&f.data);
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let refuse = || {
        Err(ApiError::new(
            ErrorCode::Internal,
            "becoming a service user requires valid nonroot IDs and one thread",
        ))
    };
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        owner_of(&f.data),
        &refuse,
        &name,
    );
    let error = ran.result.unwrap_err();
    assert!(error.message.contains("one thread"), "{error:?}");
    assert_eq!(
        ran.steps,
        [
            Step::Locked,
            Step::CredentialsResolved,
            Step::RootPhase,
            Step::RuntimeJoined
        ]
    );
    assert_eq!(listing(&f.data), before, "the owner's phase began");
}

#[test]
fn a_failure_after_the_drop_leaves_the_directory_as_it_was() {
    let f = fixture();
    let name = unique_name();
    std::fs::remove_dir_all(f.bucket.join("main/snapshots")).unwrap();
    let before = listing(&f.data);
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &name,
    );
    let error = ran.result.unwrap_err();
    assert!(error.message.contains("no snapshot"), "{error:?}");
    // An empty listing is the one case another snapshot fixes (#1380).
    assert_eq!(
        error.hint.as_deref(),
        Some("Take a snapshot and wait for it to ship, then restore again.")
    );
    assert!(ran.steps.contains(&Step::Dropped) && ran.steps.contains(&Step::Reopened));
    assert!(!ran.steps.contains(&Step::Installed));
    assert_eq!(
        listing(&f.data),
        before,
        "the failed restore left something"
    );
}

/// A log that reaches no snapshot has lost segment objects: the hint asks for
/// them back, since another snapshot does not cover the gap (#1380).
#[test]
fn a_log_that_reaches_no_snapshot_asks_for_the_lost_segments() {
    let f = fixture();
    let name = unique_name();
    std::fs::remove_dir_all(f.bucket.join("main/segments")).unwrap();
    let before = listing(&f.data);
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &name,
    );
    let error = ran.result.unwrap_err();
    assert_eq!(error.code, ErrorCode::BadRequest, "{error:?}");
    assert!(error.message.contains("covered by its log"), "{error:?}");
    let hint = error.hint.unwrap();
    assert!(hint.contains("segment objects"), "{hint}");
    assert!(!hint.contains("Take a snapshot"), "{hint}");
    assert_eq!(listing(&f.data), before, "the refusal wrote something");
}

/// The arguments of `kronik restore --dry-run --from <url> --data-dir <data>`.
fn dry_run_args(url: &str, data: &Path) -> RestoreArgs {
    RestoreArgs {
        from: url.to_owned(),
        endpoint: None,
        data_dir: Some(data.to_path_buf()),
        config: None,
        master_key_file: None,
        without_keystore: false,
        allow_missing_keys: false,
        allow_missing_blobs: false,
        branch: "main".into(),
        force: false,
        dry_run: true,
    }
}

#[test]
fn invalid_branches_are_refused_before_opening_the_bucket_even_on_a_dry_run() {
    let dir = tempfile::tempdir().unwrap();
    let missing = format!("file://{}/missing", dir.path().display());
    for branch in [".", "..", "", "a/b", "a\0b"] {
        for dry_run in [false, true] {
            let mut args = dry_run_args(&missing, dir.path());
            args.branch = branch.into();
            args.dry_run = dry_run;
            let err = execute(args).unwrap_err();
            assert_eq!(err.code, ErrorCode::BadRequest, "{err:?}");
            assert!(err.message.contains("--branch"), "{err:?}");
        }
    }
}

/// A dry run creates nothing: a `file://` directory that does not exist is
/// refused and still does not exist afterwards, whether it is opened by path
/// or, as root against another user's directory, by descriptor. The
/// credentials step of a restore as root does not make it either (#1381).
#[test]
fn a_dry_run_of_a_missing_file_bucket_does_not_create_it() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let missing = dir.path().join("gone/bucket");
    let url = format!("file://{}", missing.display());

    let error = execute(dry_run_args(&url, &data)).unwrap_err();
    assert!(
        error.message.contains(&missing.display().to_string()),
        "{error:?}"
    );
    let rt = runtime().unwrap();
    for as_root_of_another in [false, true] {
        let error = rt
            .block_on(check_bucket(&url, None, as_root_of_another))
            .unwrap_err();
        assert!(
            error.message.contains(&missing.display().to_string()),
            "{error:?}"
        );
    }
    let keys = Default::default();
    let job = Job {
        from: &url,
        endpoint: None,
        data: &data,
        branch: "main",
        force: false,
        mode: kronik_ship::KeystoreMode::Require,
        keys: &keys,
        allow_missing_blobs: false,
    };
    remotes_credentials(&rt, &job).unwrap_err();
    assert!(
        !dir.path().join("gone").exists(),
        "a dry run created the bucket directory"
    );
    assert_eq!(listing(&data), Vec::<String>::new());
}

/// A dry run reads no manifest, so it promises none: against a bucket whose
/// newest manifest is past its log, it neither names that snapshot nor says
/// the newest one would be installed, and the real restore skips it (#1381).
#[test]
fn a_dry_run_promises_no_snapshot_of_a_bucket_whose_newest_is_past_the_log() {
    let f = fixture();
    let name = unique_name();
    // A second manifest, far past the log's end: its files are never fetched.
    let snapshots = f.bucket.join("main/snapshots");
    let shipped = std::fs::read_dir(&snapshots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(shipped.join("manifest.json")).unwrap()).unwrap();
    let ahead: u64 = 1_000_000;
    manifest["lsn"] = ahead.into();
    let newest = snapshots.join(format!("{ahead:020}"));
    std::fs::create_dir(&newest).unwrap();
    std::fs::write(
        newest.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let url = format!("file://{}", f.bucket.display());
    let bucket_before = listing(&f.bucket);
    let before = listing(&f.data);

    let (text, output) = execute(dry_run_args(&url, &f.data)).unwrap();
    assert!(output.dry_run);
    assert_eq!(output.snapshot_lsn, None);
    assert!(output.snapshots_skipped.is_empty());
    assert!(text.contains("chooses no snapshot"), "{text}");
    assert!(
        text.contains("the newest snapshot the bucket's log reaches"),
        "{text}"
    );
    assert!(!text.contains("The newest snapshot"), "{text}");
    assert!(!text.contains(&ahead.to_string()), "{text}");
    assert_eq!(
        listing(&f.data),
        before,
        "the dry run wrote into the data directory"
    );
    assert_eq!(
        listing(&f.bucket),
        bucket_before,
        "the dry run wrote into the bucket"
    );

    let keys = Default::default();
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &name,
    );
    let report = ran.result.unwrap();
    assert_eq!(report.snapshots_skipped, vec![ahead], "{report:?}");
    assert!(report.snapshot_lsn < ahead, "{report:?}");
}

/// A damaged bucket object fails the restore while it stages, before the
/// directory that was there is replaced: the hint says so instead of telling
/// the operator not to serve it (#1380).
#[test]
fn a_damaged_bucket_object_leaves_the_previous_directory_servable() {
    let f = fixture();
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let job = file_job(&f, &url, &keys);
    let first = run(&job, &f.data, owner_of(&f.data), &|| Ok(()), &unique_name());
    first.result.unwrap();
    let state = f.data.join("branches/main/state.db");
    let previous = std::fs::read(&state).unwrap();
    // Every snapshot's files stop matching their manifest.
    for entry in std::fs::read_dir(f.bucket.join("main/snapshots")).unwrap() {
        let path = entry.unwrap().path().join("manifest.json");
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for file in manifest["files"].as_array_mut().unwrap() {
            file["blake3"] = "0".repeat(64).into();
        }
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    }
    let forced = Job { force: true, ..job };
    let ran = run(
        &forced,
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &unique_name(),
    );
    let error = ran.result.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCorrupt, "{error:?}");
    assert!(
        error.message.contains("does not match the manifest"),
        "{error:?}"
    );
    let hint = error.hint.unwrap();
    assert!(!hint.contains("Do not serve"), "{hint}");
    assert!(
        hint.contains("Nothing in the data directory was replaced"),
        "{hint}"
    );
    assert_eq!(std::fs::read(&state).unwrap(), previous);
    assert!(!f.data.join(".restore").exists());
}

/// A bucket object whose zstd frame does not decode is damaged, not a disk
/// error: `STORAGE_CORRUPT` naming the object, with the hint of a damaged
/// object, and the directory that was there is left servable (#1636).
#[test]
fn a_frame_that_does_not_decode_is_a_damaged_object() {
    let f = fixture();
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let job = file_job(&f, &url, &keys);
    let first = run(&job, &f.data, owner_of(&f.data), &|| Ok(()), &unique_name());
    first.result.unwrap();
    let state = f.data.join("branches/main/state.db");
    let previous = std::fs::read(&state).unwrap();
    let before = listing(&f.data);
    // The first byte of a segment object's magic number.
    let segment = listing(&f.bucket.join("main/segments")).remove(0);
    let object = f.bucket.join("main/segments").join(&segment);
    let mut packed = std::fs::read(&object).unwrap();
    packed[0] ^= 0xff;
    std::fs::write(&object, packed).unwrap();
    let forced = Job { force: true, ..job };
    let ran = run(
        &forced,
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &unique_name(),
    );
    let error = ran.result.unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageCorrupt, "{error:?}");
    assert!(
        error.message.contains(&format!("main/segments/{segment}")),
        "{error:?}"
    );
    let hint = error.hint.unwrap();
    assert!(hint.contains("is damaged"), "{hint}");
    assert!(!hint.contains("has room"), "{hint}");
    assert!(!hint.contains(".restore/previous"), "{hint}");
    assert_eq!(std::fs::read(&state).unwrap(), previous);
    assert_eq!(listing(&f.data), before);
}

/// A write under `.restore` that fails while the restore stages leaves the
/// directory as it was: the hint does not tell the operator to keep it
/// stopped, nor that a tree is kept in `.restore/previous` (#1532).
#[test]
fn an_io_error_while_staging_leaves_the_previous_directory_servable() {
    let f = fixture();
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let job = file_job(&f, &url, &keys);
    let first = run(&job, &f.data, owner_of(&f.data), &|| Ok(()), &unique_name());
    first.result.unwrap();
    let state = f.data.join("branches/main/state.db");
    let previous = std::fs::read(&state).unwrap();
    // Nothing can be created below a dangling link.
    std::os::unix::fs::symlink(f.data.join("gone"), f.data.join(".restore")).unwrap();
    let forced = Job { force: true, ..job };
    let ran = run(
        &forced,
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &unique_name(),
    );
    let error = ran.result.unwrap_err();
    assert!(error.message.starts_with("restore I/O"), "{error:?}");
    let hint = error.hint.unwrap();
    assert!(!hint.contains("Do not start"), "{hint}");
    assert!(!hint.contains(".restore/previous"), "{hint}");
    assert!(hint.contains("can be started again"), "{hint}");
    assert_eq!(std::fs::read(&state).unwrap(), previous);
}

/// Each I/O failure of a restore has the hint of where it stopped (#1532).
#[test]
fn a_restore_io_error_says_whether_the_directory_can_be_started() {
    let io = || std::io::Error::other("disk full");
    let staging = ship_error(ShipError::Io(io())).hint.unwrap();
    assert!(!staging.contains("Do not start"), "{staging}");
    assert!(!staging.contains(".restore/previous"), "{staging}");
    let replaced = ship_error(ShipError::Replaced(io())).hint.unwrap();
    assert!(replaced.contains("Do not start"), "{replaced}");
    assert!(!replaced.contains(".restore/previous"), "{replaced}");
    assert!(replaced.contains("removed"), "{replaced}");
    let kept = ship_error(ShipError::KeptAside(io())).hint.unwrap();
    assert!(kept.contains("Do not start"), "{kept}");
    assert!(
        kept.contains("kept in <data-dir>/.restore/previous"),
        "{kept}"
    );
    assert!(kept.contains("the next restore puts back first"), "{kept}");
    for e in [ShipError::Replaced(io()), ShipError::KeptAside(io())] {
        let error = ship_error(e);
        assert_eq!(error.code, ErrorCode::BadRequest);
        assert_eq!(error.message, "restore I/O: disk full");
    }
}

#[test]
fn a_directory_whose_owner_is_not_the_one_expected_is_refused_before_root_is_given_up() {
    let f = fixture();
    let name = unique_name();
    let (uid, gid) = owner_of(&f.data);
    let before = listing(&f.data);
    let url = format!("file://{}", f.bucket.display());
    let keys = Default::default();
    let ran = run(
        &file_job(&f, &url, &keys),
        &f.data,
        (uid.wrapping_add(1), gid),
        &|| Ok(()),
        &name,
    );
    let error = ran.result.unwrap_err();
    assert_eq!(error.code, ErrorCode::RootlessUnavailable, "{error:?}");
    assert!(error.message.contains("changed owner"), "{error:?}");
    assert!(ran.steps.is_empty(), "{:?}", ran.steps);
    assert!(ran.at_drop.is_none());
    assert_eq!(listing(&f.data), before);
}

#[test]
fn a_bucket_directory_the_owner_cannot_read_is_named_with_the_way_out() {
    let error = unreadable_bucket(
        "/srv/ship",
        (64999, 64999),
        &ShipError::Config("denied".into()),
    );
    assert_eq!(error.code, ErrorCode::BadRequest);
    for needle in [
        "/srv/ship",
        "cannot be read by user 64999",
        "the owner of the data directory",
    ] {
        assert!(error.message.contains(needle), "{needle}: {error:?}");
    }
    let hint = error.hint.unwrap();
    assert!(hint.contains("readable by that user"), "{hint}");
    assert!(hint.contains("s3://"), "{hint}");
}

/// The code of a refused restore comes from the error's variant, never from
/// words in its message (#1178).
#[test]
fn a_refused_restore_has_the_code_of_its_variant() {
    let damaged = ship_error(ShipError::Damaged(
        "segment 00000000000000000001: STORAGE_CORRUPT: segment 1 has no valid header".into(),
    ));
    assert_eq!(damaged.code, ErrorCode::StorageCorrupt, "{damaged:?}");
    assert!(damaged.hint.is_some_and(|h| h.contains("damaged")));
    let held = ship_error(ShipError::NotEmpty("/srv/kronik".into()));
    assert_eq!(held.code, ErrorCode::BadRequest);
    assert_eq!(
        held.message,
        "restore: /srv/kronik already holds state; restore into an empty data directory or \
         pass --force"
    );
    assert!(held.hint.is_some_and(|h| h.contains("--force")));
    let none = ship_error(ShipError::NoSnapshot("no snapshot in the bucket".into()));
    assert_eq!(none.code, ErrorCode::BadRequest);
    assert!(none.hint.is_some_and(|h| h.contains("Take a snapshot")));
    let short = ship_error(ShipError::LogShort(
        "the bucket's log ends at lsn 0, before its oldest snapshot at 7".into(),
    ));
    assert_eq!(short.code, ErrorCode::BadRequest);
    assert!(short.hint.is_some_and(|h| h.contains("segment objects")));
    // Words in the message choose neither the code nor a hint: the code's
    // default hint only.
    let default = ApiError::new(ErrorCode::BadRequest, "").hint;
    for text in [
        "component b3 does not match its name",
        "/srv/kronik already holds state",
        "no snapshot",
    ] {
        let plain = ship_error(ShipError::Restore(text.into()));
        assert_eq!(plain.code, ErrorCode::BadRequest, "{text}");
        assert_eq!(plain.hint, default, "{text}: {plain:?}");
    }
}

/// Gives a directory to another user, which only root can do; elsewhere the
/// test says so and ends, or fails under `KRONIK_FOREIGN_TESTS=require`.
fn root_only() -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    assert!(
        std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
        "KRONIK_FOREIGN_TESTS=require, but this test needs root to give a directory to another user"
    );
    eprintln!("skipped: needs root");
    false
}

#[test]
fn the_owner_to_drop_to_is_read_from_the_locked_descriptor_and_not_from_the_path() {
    if !root_only() {
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let data = base.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::os::unix::fs::chown(&data, Some(64_998), Some(64_998)).unwrap();
    let ownership = kronik_privacy::key_source::lock_data(&data).unwrap();
    // The path now names another directory, with another owner.
    std::fs::rename(&data, base.path().join("moved")).unwrap();
    std::fs::create_dir(&data).unwrap();
    std::os::unix::fs::chown(&data, Some(64_997), Some(64_997)).unwrap();
    assert_eq!(owner_of(&data), (64_997, 64_997));
    assert_eq!(locked_owner(&ownership).unwrap(), (64_998, 64_998));
}

/// A bucket served over HTTP, signed requests only, from the files of the
/// fixture; the client is the real one (`object_store` over `reqwest`).
fn s3(f: &Fixture) -> s3_stub::Stub {
    s3_stub::Stub::start(s3_stub::Settings {
        bucket: "proof".into(),
        root: f.bucket.clone(),
        region: "us-east-1".into(),
        access_key: "AKIAUNITTESTKEY1".into(),
        secret_key: "unit/test+secret=0123456789abcdefghijkl".into(),
        session_token: Some("unit-session-token".into()),
        endpoint_token: String::new(),
        anonymous: false,
    })
}

fn temporary_credentials(
    _: &tokio::runtime::Runtime,
    _: &Job<'_>,
) -> Result<RemoteCredentials, ApiError> {
    Ok(RemoteCredentials::new(
        "AKIAUNITTESTKEY1".into(),
        "unit/test+secret=0123456789abcdefghijkl".into(),
        Some("unit-session-token".into()),
    ))
}

fn s3_job<'a>(
    f: &'a Fixture,
    endpoint: &'a str,
    keys: &'a kronik_privacy::key_source::Keys,
) -> Job<'a> {
    Job {
        from: "s3://proof",
        endpoint: Some(endpoint),
        data: &f.data,
        branch: "main",
        force: false,
        mode: kronik_ship::KeystoreMode::Require,
        keys,
        allow_missing_blobs: false,
    }
}

#[test]
fn over_a_real_s3_client_the_runtime_leaves_no_thread_and_root_asks_only_for_the_keystore() {
    let f = fixture();
    let name = unique_name();
    let stub = s3(&f);
    let endpoint = stub.endpoint();
    let keys = Default::default();
    let job = s3_job(&f, &endpoint, &keys);
    let at_drop = RefCell::new(Vec::new());
    let ran = run_with(
        &job,
        &f.data,
        owner_of(&f.data),
        &|| {
            *at_drop.borrow_mut() = stub.seen();
            Ok(())
        },
        &temporary_credentials,
        &name,
    );
    let report = ran.result.unwrap();
    assert_eq!(report.keystore, "installed");
    assert!(ran.steps.contains(&Step::RuntimeJoined));
    // Before the drop, root asked for the listing of the keystore backups and
    // for the newest of them, and for nothing else: no manifest, no object
    // that names a path.
    let before = at_drop.into_inner();
    assert!(!before.is_empty());
    for seen in &before {
        let listing = seen.path.starts_with("/proof?") && seen.path.contains("prefix=keystore");
        let backup = seen.path.starts_with("/proof/keystore/") && seen.path.ends_with(".bin");
        assert!(listing || backup, "root asked for {}", seen.path);
        assert_eq!(seen.status, 200, "{seen:?}");
    }
    // After it, the owner fetched the snapshot, signing with the same
    // credentials.
    let after = stub.seen();
    assert!(after.len() > before.len());
    assert!(
        after
            .iter()
            .any(|s| s.path.contains("/snapshots/") && s.path.ends_with(".zst")),
        "{after:?}"
    );
    assert!(
        after.iter().all(|s| s.status == 200 || s.status == 404),
        "{after:?}"
    );
    assert!(f.data.join("branches/main/state.db").is_file());
}

#[test]
fn a_thread_left_behind_stops_the_restore_before_the_drop_and_before_any_download() {
    let f = fixture();
    let name = unique_name();
    let stub = s3(&f);
    let endpoint = stub.endpoint();
    let keys = Default::default();
    let job = s3_job(&f, &endpoint, &keys);
    let before = listing(&f.data);
    // A thread of the kind a runtime makes, that outlives it.
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let lingering = std::thread::Builder::new()
        .name(name.clone())
        .spawn(move || {
            let _ = parked.recv();
        })
        .unwrap();
    let ran = run_with(
        &job,
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &temporary_credentials,
        &name,
    );
    let error = ran.result.unwrap_err();
    assert!(
        error.message.contains("still has 1 threads")
            && error.message.contains("nothing was written"),
        "{error:?}"
    );
    assert_eq!(
        ran.steps,
        [Step::Locked, Step::CredentialsResolved, Step::RootPhase],
        "the restore went on although a thread was left"
    );
    assert!(
        ran.at_drop.is_none(),
        "root was given up with a thread left"
    );
    let asked = stub.seen();
    assert!(
        asked.iter().all(|s| !s.path.contains("/snapshots/")),
        "something was downloaded: {asked:?}"
    );
    assert_eq!(listing(&f.data), before);
    let _ = release.send(());
    lingering.join().unwrap();
}

#[test]
fn credentials_that_run_out_before_the_downloads_end_the_restore_clean_with_the_reason() {
    let f = fixture();
    let name = unique_name();
    let stub = s3(&f);
    stub.expire_at_first_download();
    let endpoint = stub.endpoint();
    let keys = Default::default();
    let job = s3_job(&f, &endpoint, &keys);
    let before = listing(&f.data);
    let ran = run_with(
        &job,
        &f.data,
        owner_of(&f.data),
        &|| Ok(()),
        &temporary_credentials,
        &name,
    );
    let error = ran.result.unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable, "{error:?}");
    for needle in [
        "ExpiredToken",
        "resolved before the restore dropped its privileges",
        "cannot be refreshed",
    ] {
        assert!(error.message.contains(needle), "{needle}: {error:?}");
    }
    let hint = error.hint.clone().unwrap();
    assert!(hint.contains("reads the credentials once"), "{hint}");
    assert!(hint.contains("as long as the restore takes"), "{hint}");
    assert!(ran.steps.contains(&Step::Reopened));
    assert!(!ran.steps.contains(&Step::Installed));
    assert_eq!(
        listing(&f.data),
        before,
        "the stage or something else was left in the directory"
    );
}
