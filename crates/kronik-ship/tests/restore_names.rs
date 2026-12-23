//! Names that a restore takes from a bucket. The manifest of a snapshot
//! lists the files to download; a restore refuses one whose paths are not
//! plain relative paths below the snapshot directory, writes nothing, and
//! leaves the destination as it was. It refuses the same way a file whose
//! content is not what the manifest says. The tests edit a `file://` bucket
//! to break each part of these rules.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use common::{guest, restore_two_phases, rt, start, tempdir};
use kronik_core::env::Env;
use kronik_sched::snapshots::{Manifest, SnapshotFile};
use kronik_ship::{KeystoreMode, Remote, RestoreReport, ShipError, ShipState, restore};
use tokio::runtime::Runtime;

/// What every test starts from: a bucket that holds one snapshot of a node
/// with SQL state, its log and its components, the master key of that node,
/// and the snapshot's manifest.
struct Shipped {
    bucket: tempfile::TempDir,
    key: Vec<u8>,
    /// `main/snapshots/<lsn>` in the bucket.
    base: String,
    manifest: Manifest,
    rt: Runtime,
    flow: Flow,
}

/// The two ways a restore runs, which have to refuse and accept the same
/// things: in one process (`restore`), and as the root phase followed by the
/// phase of the data directory's owner (`kronik restore` as root over a
/// nonroot installation, with the drop of privileges in between).
#[derive(Clone, Copy, Debug)]
enum Flow {
    Whole,
    Split,
}

fn shipped(flow: Flow) -> Shipped {
    let src = tempdir("names-src-");
    let bucket = tempdir("names-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.deploy("notes");
    for i in 0..6 {
        p.send(&format!("counter/c{}", i % 2), "increment", "");
        p.send(&format!("notes/n{}", i % 2), "add", &format!("note {i}"));
    }
    p.snapshot();
    p.ship(&remote, src.path());
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let rt = rt();
    let (_, snapshots) = rt.block_on(remote.list("main/snapshots")).unwrap();
    assert_eq!(snapshots.len(), 1, "{snapshots:?}");
    let base = format!("main/snapshots/{}", snapshots[0]);
    let bytes = rt
        .block_on(remote.get(&format!("{base}/manifest.json")))
        .unwrap();
    let manifest: Manifest = serde_json::from_slice(&bytes).unwrap();
    let nested = |f: &SnapshotFile| f.path.starts_with("sql/") && f.path.matches('/').count() == 2;
    assert!(manifest.files.iter().any(nested), "{:?}", manifest.files);
    // A snapshot lists database files only: no SQLite sidecar, in the manifest
    // or in the bucket.
    let sidecar = |name: &str| {
        let name = name.strip_suffix(".zst").unwrap_or(name);
        ["-wal", "-shm", "-journal"]
            .iter()
            .any(|s| name.ends_with(s))
    };
    assert!(
        manifest.files.iter().all(|f| !sidecar(&f.path)),
        "{:?}",
        manifest.files
    );
    let in_bucket = tree(bucket.path());
    assert!(
        in_bucket.keys().all(|p| !sidecar(&p.to_string_lossy())),
        "{in_bucket:?}"
    );
    Shipped {
        bucket,
        key,
        base,
        manifest,
        rt,
        flow,
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Every directory and file below `root`, with a digest of each file.
fn tree(root: &Path) -> BTreeMap<PathBuf, String> {
    fn walk(root: &Path, at: &Path, out: &mut BTreeMap<PathBuf, String>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = path.strip_prefix(root).unwrap().to_path_buf();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                out.insert(name, "dir".into());
                walk(root, &path, out);
            } else if kind.is_file() {
                let digest = blake3::hash(&std::fs::read(&path).unwrap()).to_hex();
                out.insert(name, digest.to_string());
            } else {
                out.insert(name, "other".into());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// A bucket of its own, a copy of the shipped one.
struct Bucket {
    _dir: tempfile::TempDir,
    remote: Remote,
}

impl Shipped {
    fn copy(&self) -> Bucket {
        let dir = tempdir("names-copy-");
        copy_dir(self.bucket.path(), dir.path());
        let remote = Remote::open(&format!("file://{}", dir.path().display()), None).unwrap();
        Bucket { _dir: dir, remote }
    }

    /// The names of the components in the bucket: `<hash>.wasm`.
    fn components(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.bucket.path().join("code"))
            .unwrap()
            .map(|e| {
                let name = e.unwrap().file_name().to_string_lossy().into_owned();
                name.strip_suffix(".zst").unwrap().to_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The object `code/<object>` in `bucket`, with `content` compressed.
    fn put_code(&self, bucket: &Bucket, object: &str, content: &[u8]) {
        let packed = zstd::stream::encode_all(content, 3).unwrap();
        self.rt
            .block_on(bucket.remote.put(&format!("code/{object}"), packed))
            .unwrap();
    }

    /// An entry for `path` whose object is in the bucket with the right size
    /// and BLAKE3, so that only the path can refuse it.
    fn entry(&self, bucket: &Bucket, path: &str, content: &[u8]) -> SnapshotFile {
        let object = format!("{}/{path}.zst", self.base);
        let packed = zstd::stream::encode_all(content, 3).unwrap();
        self.rt
            .block_on(bucket.remote.put(&object, packed))
            .unwrap();
        SnapshotFile {
            path: path.into(),
            size: content.len() as u64,
            blake3: blake3::hash(content).to_hex().to_string(),
        }
    }

    /// The manifest with its file list edited, in `bucket`.
    fn edit_manifest(&self, bucket: &Bucket, edit: impl FnOnce(&mut Vec<SnapshotFile>)) {
        let mut manifest = self.manifest.clone();
        edit(&mut manifest.files);
        self.rt
            .block_on(bucket.remote.put(
                &format!("{}/manifest.json", self.base),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            ))
            .unwrap();
    }

    /// A data directory in its own area, holding only the master key.
    fn destination(&self) -> (tempfile::TempDir, PathBuf) {
        destination_of(&self.key)
    }

    fn restore(
        &self,
        bucket: &Bucket,
        data: &Path,
        force: bool,
    ) -> Result<RestoreReport, ShipError> {
        restore_in(self.flow, &self.rt, &bucket.remote, data, force)
    }
}

/// A restore of `main` from `remote` into `data`, run the way `flow` says.
fn restore_in(
    flow: Flow,
    rt: &Runtime,
    remote: &Remote,
    data: &Path,
    force: bool,
) -> Result<RestoreReport, ShipError> {
    let env = Env::real(rt.handle().clone());
    match flow {
        Flow::Whole => rt.block_on(restore(
            remote,
            data,
            "main",
            force,
            &env,
            &Default::default(),
            KeystoreMode::Require,
            false,
            &|_| Ok(()),
        )),
        Flow::Split => restore_two_phases(
            rt,
            remote,
            data,
            force,
            &Default::default(),
            KeystoreMode::Require,
        ),
    }
}

fn refusal(result: Result<RestoreReport, ShipError>, what: &str) -> String {
    match result {
        Err(ShipError::Restore(message) | ShipError::Damaged(message)) => message,
        other => panic!("{what}: expected a refusal, got {other:?}"),
    }
}

/// A refusal of a damaged bucket copy, which `kronik restore` answers with
/// `STORAGE_CORRUPT` (#1178).
fn damaged(result: Result<RestoreReport, ShipError>, what: &str) -> String {
    match result {
        Err(ShipError::Damaged(message)) => message,
        other => panic!("{what}: expected a damaged bucket, got {other:?}"),
    }
}

fn restore_refuses_dot_branches_before_touching_the_destination(flow: Flow) {
    let bucket = tempdir("names-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let dst = tempdir("names-dst-");
    let data = dst.path();
    for name in ["branches/log", "branches/sql", "log", "sql", ".restore"] {
        let dir = data.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep"), name).unwrap();
    }
    let before = tree(data);
    let rt = rt();
    let env = Env::real(rt.handle().clone());
    let keys = Default::default();
    let mode = KeystoreMode::Require;
    for branch in [".", ".."] {
        let result = match flow {
            Flow::Whole => rt.block_on(restore(
                &remote,
                data,
                branch,
                true,
                &env,
                &keys,
                mode,
                false,
                &|_| Ok(()),
            )),
            Flow::Split => rt.block_on(async {
                let lock = kronik_privacy::key_source::lock_data(data)?;
                let phase = kronik_ship::root_phase(&remote, data, &env, &keys, mode).await?;
                kronik_ship::restore_as_owner(&remote, data, branch, true, &env, phase, &lock).await
            }),
        };
        assert_eq!(
            tree(data),
            before,
            "restore changed the data for {branch:?}"
        );
        let error = refusal(result, branch);
        assert!(error.contains("not a branch name"), "{error}");
    }
}

/// A stray prefix cannot stop a restore or appear as a skipped snapshot.
fn restore_ignores_non_snapshot_prefixes(flow: Flow) {
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let put = |dir: &str, bytes| {
        let object = format!("main/snapshots/{dir}/manifest.json");
        shipped
            .rt
            .block_on(bucket.remote.put(&object, bytes))
            .unwrap();
    };
    for dir in ["notes", "7", "+0000000000000000007", "18446744073709551616"] {
        put(dir, b"{".to_vec());
    }
    let mut future = shipped.manifest.clone();
    future.lsn = u64::MAX;
    put("extra", serde_json::to_vec(&future).unwrap());

    let (_area, data) = shipped.destination();
    let report = shipped.restore(&bucket, &data, false).unwrap();
    assert_eq!(report.snapshot_lsn, shipped.manifest.lsn);
    assert!(report.snapshots_skipped.is_empty(), "{report:?}");
}

/// The log reaches the snapshot's marker. A stray manifest at that LSN
/// must not supply a shorter file list for an incomplete snapshot (#1815).
fn a_stray_manifest_cannot_choose_the_snapshot_files(flow: Flow) {
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let mut stray = shipped.manifest.clone();
    stray.lsn += 1;
    stray.files.retain(|f| f.path == "state.db");
    let snapshots = bucket._dir.path().join("main/snapshots");
    let incomplete = snapshots.join(format!("{:020}", stray.lsn));
    std::fs::create_dir(&incomplete).unwrap();
    std::fs::copy(
        bucket._dir.path().join(&shipped.base).join("state.db.zst"),
        incomplete.join("state.db.zst"),
    )
    .unwrap();
    shipped
        .rt
        .block_on(bucket.remote.put(
            "main/snapshots/notes/manifest.json",
            serde_json::to_vec(&stray).unwrap(),
        ))
        .unwrap();

    let (_area, data) = shipped.destination();
    let report = shipped.restore(&bucket, &data, false).unwrap();
    assert!(report.log_last_lsn >= stray.lsn);
    assert_eq!(report.snapshot_lsn, shipped.manifest.lsn);
    let installed = data
        .join("snapshots/main")
        .join(format!("{:020}", report.snapshot_lsn));
    for file in &shipped.manifest.files {
        assert!(installed.join(&file.path).is_file(), "{}", file.path);
    }
}

/// Even beside a complete snapshot, a manifest under the wrong LSN is
/// damage. A forced restore must leave the previous installation intact.
fn a_snapshot_manifest_must_match_its_directory(flow: Flow) {
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let (area, data) = shipped.destination();
    shipped.restore(&bucket, &data, false).unwrap();
    let before = tree(area.path());
    let lsn = shipped.manifest.lsn;
    let object = format!("main/snapshots/{:020}/manifest.json", lsn + 1);
    let bytes = serde_json::to_vec(&shipped.manifest).unwrap();
    shipped
        .rt
        .block_on(bucket.remote.put(&object, bytes))
        .unwrap();

    let error = damaged(shipped.restore(&bucket, &data, true), &object);
    assert!(error.contains(&object), "{error}");
    assert!(error.contains(&format!("lsn {lsn}")), "{error}");
    assert_eq!(tree(area.path()), before, "the area changed");
}

/// The path a manifest names in each case. The snapshot directory is
/// `<data>/.restore/snapshots/<lsn>`, four levels below the area that holds
/// the data directory, so a path that leaves it lands inside the area, where
/// the comparison of the trees sees it. The last four are SQLite sidecars.
const UNSOUND: [&str; 17] = [
    "absolute",
    "parent directory",
    "parent directory below a name",
    "empty",
    "dot",
    "dot first",
    "dot inside",
    "empty part",
    "trailing slash",
    "NUL",
    "a file and a directory",
    "the manifest",
    "a path twice",
    "a write-ahead log",
    "a rollback journal",
    "a shared-memory file",
    "the log of an actor database",
];

fn unsound_path(what: &str, area: &Path) -> String {
    match what {
        "absolute" => format!("{}/outside/absolute.bin", area.display()),
        "parent directory" => "../../../up.bin".into(),
        "parent directory below a name" => "sql/../../../../up.bin".into(),
        "empty" => String::new(),
        "dot" => ".".into(),
        "dot first" => "./copy.db".into(),
        "dot inside" => "sql/./copy.db".into(),
        "empty part" => "sql//copy.db".into(),
        "trailing slash" => "sql/copy.db/".into(),
        "NUL" => "co\0py.db".into(),
        "a file and a directory" => "sql".into(),
        "the manifest" => "manifest.json".into(),
        "a path twice" => "state.db".into(),
        "a write-ahead log" => "state.db-wal".into(),
        "a rollback journal" => "state.db-journal".into(),
        "a shared-memory file" => "state.db-shm".into(),
        "the log of an actor database" => "sql/ab/extra-0123abcd.db-wal".into(),
        other => panic!("{other}"),
    }
}

fn a_manifest_with_unsound_paths_is_refused_and_nothing_is_written(flow: Flow) {
    let shipped = shipped(flow);
    for what in UNSOUND {
        let bucket = shipped.copy();
        let (area, data) = shipped.destination();
        let path = unsound_path(what, area.path());
        shipped.edit_manifest(&bucket, |files| {
            let entry = if what == "a path twice" {
                files.iter().find(|f| f.path == path).unwrap().clone()
            } else {
                shipped.entry(&bucket, &path, b"extra file")
            };
            files.push(entry);
        });

        let before = tree(area.path());
        let error = damaged(shipped.restore(&bucket, &data, false), what);
        assert!(error.contains("snapshot manifest"), "{what}: {error}");
        assert_eq!(tree(area.path()), before, "{what}: the area changed");
    }
}

fn a_refused_restore_leaves_existing_state_as_it_was(flow: Flow) {
    let shipped = shipped(flow);
    let (area, data) = shipped.destination();
    let good = shipped.copy();
    shipped.restore(&good, &data, false).unwrap();
    let before = tree(area.path());
    assert!(
        before
            .keys()
            .any(|p| p.starts_with("data/branches/main/sql") && p.extension().is_some()),
        "no SQL database was restored: {before:?}"
    );

    let bucket = shipped.copy();
    shipped.edit_manifest(&bucket, |files| {
        let outside = format!("{}/outside.bin", area.path().display());
        let entry = shipped.entry(&bucket, &outside, b"extra file");
        files.push(entry);
    });
    let error = damaged(shipped.restore(&bucket, &data, true), "forced restore");
    assert!(error.contains("snapshot manifest"), "{error}");
    assert_eq!(tree(area.path()), before);
}

/// A snapshot file whose content is not what the manifest says (a bit-rotted
/// or hostile bucket) is refused, whichever file it is, and the forced
/// restore leaves the node already in the data directory as it was.
fn a_snapshot_file_that_does_not_match_the_manifest_is_refused(flow: Flow) {
    let shipped = shipped(flow);
    let (area, data) = shipped.destination();
    shipped.restore(&shipped.copy(), &data, false).unwrap();
    let before = tree(area.path());
    assert!(shipped.manifest.files.len() > 1, "{:?}", shipped.manifest);
    for file in &shipped.manifest.files {
        let bucket = shipped.copy();
        let object = format!("{}/{}.zst", shipped.base, file.path);
        let packed = shipped.rt.block_on(bucket.remote.get(&object)).unwrap();
        let mut content = zstd::stream::decode_all(packed.as_slice()).unwrap();
        // One bit, then compressed again: the object still decompresses, so
        // only the comparison with the manifest can refuse it.
        let middle = content.len() / 2;
        content[middle] ^= 1;
        let packed = zstd::stream::encode_all(content.as_slice(), 3).unwrap();
        shipped
            .rt
            .block_on(bucket.remote.put(&object, packed))
            .unwrap();

        let error = damaged(shipped.restore(&bucket, &data, true), &file.path);
        assert!(
            error.contains(&format!("{} does not match the manifest", file.path)),
            "{}: {error}",
            file.path
        );
        assert_eq!(tree(area.path()), before, "{}: the area changed", file.path);
    }
}

/// A snapshot file whose object decodes to more than the manifest's size is
/// refused while it decodes, whichever file it is: restore writes it as it
/// decodes and never past that size, and the forced restore leaves the node
/// already in the data directory as it was (#1631).
fn a_snapshot_file_that_decodes_past_its_manifest_size_is_refused(flow: Flow) {
    let shipped = shipped(flow);
    let (area, data) = shipped.destination();
    shipped.restore(&shipped.copy(), &data, false).unwrap();
    let before = tree(area.path());
    for file in &shipped.manifest.files {
        let bucket = shipped.copy();
        let object = format!("{}/{}.zst", shipped.base, file.path);
        let packed = shipped.rt.block_on(bucket.remote.get(&object)).unwrap();
        let mut content = zstd::stream::decode_all(packed.as_slice()).unwrap();
        // One byte more than the manifest gives.
        content.push(0);
        let packed = zstd::stream::encode_all(content.as_slice(), 3).unwrap();
        shipped
            .rt
            .block_on(bucket.remote.put(&object, packed))
            .unwrap();

        let error = damaged(shipped.restore(&bucket, &data, true), &file.path);
        assert!(
            error.contains(&object)
                && error.contains(&format!("decodes to more than {} bytes", file.size)),
            "{}: {error}",
            file.path
        );
        assert_eq!(tree(area.path()), before, "{}: the area changed", file.path);
    }
}

/// A sparse manifest one byte over the limit fails on the GET, before
/// parsing (#1729). Beyond the end of the log there is no GET (#1816).
fn an_oversized_manifest_fails_the_restore(flow: Flow) {
    const MAX: u64 = 256 << 20;
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let object = format!("{}/manifest.json", shipped.base);
    std::fs::OpenOptions::new()
        .write(true)
        .open(bucket._dir.path().join(&object))
        .unwrap()
        .set_len(MAX + 1)
        .unwrap();
    let (area, data) = shipped.destination();
    let before = tree(area.path());
    let error = refusal(shipped.restore(&bucket, &data, false), &object);
    assert!(
        error.contains(&object) && error.contains(&format!("larger than {MAX} bytes")),
        "{error}"
    );
    assert_eq!(tree(area.path()), before, "the area changed");

    // Put the very same object beyond the log, beside the intact snapshot.
    let intact = shipped.copy();
    let newer = u64::MAX;
    let dir = intact
        ._dir
        .path()
        .join(format!("main/snapshots/{newer:020}"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::rename(bucket._dir.path().join(&object), dir.join("manifest.json")).unwrap();
    let report = shipped.restore(&intact, &data, false).unwrap();
    assert_eq!(report.snapshot_lsn, shipped.manifest.lsn);
    assert_eq!(report.snapshots_skipped, [newer]);
}

/// A small frame that expands past the component limit fails on size
/// before its hash is checked, even on a forced restore (#1729).
fn an_oversized_component_fails_the_restore(flow: Flow) {
    const MAX: u64 = 64 << 20;
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let (area, data) = shipped.destination();
    shipped.restore(&bucket, &data, false).unwrap();
    let before = tree(area.path());
    let object = format!("code/{}.zst", shipped.components()[0]);
    let packed = zstd::stream::encode_all(std::io::repeat(0).take(MAX + 1), 3).unwrap();
    shipped
        .rt
        .block_on(bucket.remote.put(&object, packed))
        .unwrap();
    let error = damaged(shipped.restore(&bucket, &data, true), &object);
    assert!(
        error.contains(&object) && error.contains(&format!("decodes to more than {MAX} bytes")),
        "{error}"
    );
    assert_eq!(tree(area.path()), before, "the area changed");
}

/// A segment in the bucket that does not decode is a damaged copy, as a
/// snapshot file that does not match the manifest is: refused, and nothing
/// is written.
fn a_segment_that_does_not_decode_is_refused_as_damaged(flow: Flow) {
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let (segments, _) = shipped
        .rt
        .block_on(bucket.remote.list("main/segments"))
        .unwrap();
    let first = segments.first().expect("a shipped segment");
    let packed = zstd::stream::encode_all(b"not a segment".as_slice(), 3).unwrap();
    shipped
        .rt
        .block_on(bucket.remote.put(&format!("main/segments/{first}"), packed))
        .unwrap();
    let (area, data) = shipped.destination();
    let before = tree(area.path());

    let error = damaged(shipped.restore(&bucket, &data, false), first);
    assert!(error.contains("STORAGE_CORRUPT"), "{error}");
    assert_eq!(tree(area.path()), before, "the area changed");
}

/// An object whose zstd frame does not decode is a damaged copy, not an I/O
/// error of the data directory: whichever object it is, the restore refuses
/// it as damage that names it, and the forced restore leaves the node
/// already in the data directory as it was (#1636).
fn an_object_whose_frame_does_not_decode_is_refused_as_damaged(flow: Flow) {
    let shipped = shipped(flow);
    let (area, data) = shipped.destination();
    shipped.restore(&shipped.copy(), &data, false).unwrap();
    let before = tree(area.path());
    let segment = shipped.segments(&shipped.copy()).remove(0);
    for object in [
        format!("main/segments/{segment}"),
        format!("{}/state.db.zst", shipped.base),
        format!("code/{}.zst", shipped.components()[0]),
    ] {
        let bucket = shipped.copy();
        let mut packed = shipped.rt.block_on(bucket.remote.get(&object)).unwrap();
        // The first byte of the frame's magic number.
        packed[0] ^= 0xff;
        shipped
            .rt
            .block_on(bucket.remote.put(&object, packed))
            .unwrap();

        let error = damaged(shipped.restore(&bucket, &data, true), &object);
        assert!(
            error.contains(&object) && error.contains("does not decode"),
            "{object}: {error}"
        );
        assert_eq!(tree(area.path()), before, "{object}: the area changed");
    }
}

impl Shipped {
    /// The segment objects in `bucket`, the lowest start first.
    fn segments(&self, bucket: &Bucket) -> Vec<String> {
        let (mut names, _) = self
            .rt
            .block_on(bucket.remote.list("main/segments"))
            .unwrap();
        names.sort();
        names
    }

    /// Puts segment object `name` back into `bucket` with one byte after its
    /// last entry, and returns the image it had.
    fn add_a_byte(&self, bucket: &Bucket, name: &str) -> Vec<u8> {
        let object = format!("main/segments/{name}");
        let packed = self.rt.block_on(bucket.remote.get(&object)).unwrap();
        let image = zstd::stream::decode_all(packed.as_slice()).unwrap();
        let mut torn = image.clone();
        torn.push(0);
        let packed = zstd::stream::encode_all(torn.as_slice(), 3).unwrap();
        self.rt
            .block_on(bucket.remote.put(&object, packed))
            .unwrap();
        image
    }
}

/// Bytes after the last record of a closed segment are damage, not a torn
/// tail: `kronik serve` refuses such a log. The restore refuses the bucket
/// before it replaces anything, even when the later segments reach the
/// snapshot (#1531).
fn a_closed_segment_with_a_tail_is_refused_as_damaged(flow: Flow) {
    let shipped = shipped(flow);
    let (area, data) = shipped.destination();
    shipped.restore(&shipped.copy(), &data, false).unwrap();
    let before = tree(area.path());
    let bucket = shipped.copy();
    let segments = shipped.segments(&bucket);
    assert!(segments.len() > 1, "{segments:?}");
    let first = &segments[0];
    shipped.add_a_byte(&bucket, first);

    let error = damaged(shipped.restore(&bucket, &data, true), first);
    assert!(error.contains("closed segment"), "{error}");
    assert!(error.contains("is invalid at offset"), "{error}");
    assert_eq!(tree(area.path()), before, "the area changed");
}

/// The highest segment is the active one, whose torn tail startup
/// truncates: the restore installs it as it is, and the restored node
/// starts, truncates it and appends after its last record (#1531).
fn the_active_segment_is_restored_with_its_torn_tail(flow: Flow) {
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    let segments = shipped.segments(&bucket);
    let last = segments.last().expect("a shipped segment");
    let image = shipped.add_a_byte(&bucket, last);
    let (_area, data) = shipped.destination();
    shipped.restore(&bucket, &data, false).unwrap();
    let name = last.strip_suffix(".zst").unwrap();
    let start_lsn: u64 = name.strip_suffix(".seg").unwrap().parse().unwrap();
    let installed = data.join("branches/main/log").join(name);
    let staged = std::fs::read(&installed).unwrap();
    assert_eq!(staged.len(), image.len() + 1);
    assert!(staged.starts_with(&image));

    let node = start(&data, None);
    node.send("counter/c0", "increment", "");
    drop(node);
    let served = std::fs::read(&installed).unwrap();
    assert!(served.starts_with(&image));
    let decoded = kronik_log::decode_segment_image(&served, "main", start_lsn, 0, u64::MAX, false);
    assert!(decoded.is_ok(), "{decoded:?}");
}

fn the_files_a_node_writes_are_restored(flow: Flow) {
    let shipped = shipped(flow);
    let (_area, data) = shipped.destination();
    let bucket = shipped.copy();
    let report = shipped.restore(&bucket, &data, false).unwrap();
    assert_eq!(report.snapshot_lsn, shipped.manifest.lsn);
    for file in &shipped.manifest.files {
        let installed = if let Some(rest) = file.path.strip_prefix("sql/") {
            data.join("branches/main/sql").join(rest)
        } else {
            data.join("snapshots/main")
                .join(format!("{:020}", shipped.manifest.lsn))
                .join(&file.path)
        };
        assert!(
            installed.is_file(),
            "{} is not at {}",
            file.path,
            installed.display()
        );
    }
    // A snapshot without sidecars restores without any: no database of the
    // restored branch has a write-ahead log, an index or a journal. (The
    // snapshot directory may hold the ones SQLite makes when the restore
    // opens `secrets.db` to check it.)
    let sidecars: Vec<PathBuf> = tree(&data.join("branches"))
        .into_keys()
        .filter(|p| {
            let name = p.to_string_lossy();
            ["-wal", "-shm", "-journal"]
                .iter()
                .any(|s| name.ends_with(s))
        })
        .collect();
    assert!(sidecars.is_empty(), "{sidecars:?}");
}

/// A node with one local snapshot whose manifest also names the file that
/// `entry(data_dir, snapshot_dir)` makes, shipped once to a bucket: the
/// snapshot's manifest, whether it was shipped, and the bucket's file names.
fn ship_a_manifest_with(
    entry: impl FnOnce(&Path, &Path) -> SnapshotFile,
) -> (Manifest, bool, Vec<String>) {
    let src = tempdir("names-ship-src-");
    let bucket = tempdir("names-ship-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    p.snapshot();
    let (dir, manifest) = kronik_sched::snapshots::list(src.path(), "main")
        .pop()
        .unwrap();
    let mut edited = manifest.clone();
    edited.files.push(entry(src.path(), &dir));
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&edited).unwrap(),
    )
    .unwrap();

    p.ship(&remote, src.path());
    let state = ShipState::load(src.path()).unwrap();
    let shipped = state.snapshots.contains(&manifest.lsn);
    (manifest, shipped, walk_names(bucket.path()))
}

/// The entry of a file with these bytes.
fn entry_of(path: String, bytes: &[u8]) -> SnapshotFile {
    SnapshotFile {
        path,
        size: bytes.len() as u64,
        blake3: blake3::hash(bytes).to_hex().to_string(),
    }
}

#[test]
fn shipping_does_not_read_files_a_manifest_names_outside_its_directory() {
    let (manifest, shipped, files) = ship_a_manifest_with(|data, _| {
        let neighbour = data.join("neighbour.txt");
        std::fs::write(&neighbour, b"not part of the snapshot").unwrap();
        entry_of(neighbour.display().to_string(), b"not part of the snapshot")
    });
    assert!(!shipped);
    assert!(files.iter().all(|n| !n.contains("neighbour")), "{files:?}");
    let manifest_object = format!("{:020}/manifest.json", manifest.lsn);
    assert!(
        files.iter().all(|n| !n.ends_with(&manifest_object)),
        "{files:?}"
    );
}

#[test]
fn shipping_does_not_ship_a_snapshot_whose_manifest_names_a_sidecar() {
    let (manifest, shipped, files) = ship_a_manifest_with(|_, dir| {
        std::fs::write(dir.join("state.db-wal"), b"not part of the snapshot").unwrap();
        entry_of("state.db-wal".into(), b"not part of the snapshot")
    });
    assert!(!shipped);
    assert!(
        files.iter().all(|n| !n.contains("state.db-wal")),
        "{files:?}"
    );
    let manifest_object = format!("{:020}/manifest.json", manifest.lsn);
    assert!(
        files.iter().all(|n| !n.ends_with(&manifest_object)),
        "{files:?}"
    );
}

/// The names of the files below `root`, as paths relative to it.
fn walk_names(root: &Path) -> Vec<String> {
    tree(root)
        .into_iter()
        .filter(|(_, kind)| kind != "dir")
        .map(|(path, _)| path.display().to_string())
        .collect()
}

/// Every `*.cwasm` below `root`.
fn precompiled_below(root: &Path) -> Vec<PathBuf> {
    tree(root)
        .into_keys()
        .filter(|p| p.extension().is_some_and(|e| e == "cwasm"))
        .collect()
}

fn a_code_object_that_is_not_a_component_named_by_its_hash_is_refused(flow: Flow) {
    let shipped = shipped(flow);
    let engine = shipped.manifest.engine_version.clone();
    let real = shipped.components()[0]
        .strip_suffix(".wasm")
        .unwrap()
        .to_owned();
    let content = guest("counter");
    let other = blake3::hash(b"another content").to_hex().to_string();
    // (what, object under code/, content, what the message says)
    let cases: Vec<(&str, String, Vec<u8>, &str)> = vec![
        (
            "a precompiled artifact of a component",
            format!("{real}.{engine}.cwasm.zst"),
            b"precompiled".to_vec(),
            "code/",
        ),
        (
            "a precompiled artifact of another component",
            format!("{other}.{engine}.cwasm.zst"),
            b"precompiled".to_vec(),
            "code/",
        ),
        (
            "a name that is no hash",
            "plain.wasm.zst".into(),
            content.clone(),
            "code/",
        ),
        (
            "an upper-case hash",
            format!("{}.wasm.zst", real.to_uppercase()),
            content.clone(),
            "code/",
        ),
        (
            "a short hash",
            format!("{}.wasm.zst", &real[..63]),
            content.clone(),
            "code/",
        ),
        (
            "no extension",
            format!("{real}.zst"),
            content.clone(),
            "code/",
        ),
        (
            "the name of a component with other content",
            format!("{real}.wasm.zst"),
            b"other content".to_vec(),
            "does not match its name",
        ),
    ];
    for (what, object, content, says) in &cases {
        let bucket = shipped.copy();
        shipped.put_code(&bucket, object, content);
        let (area, data) = shipped.destination();
        // The destination holds an artifact of its own, which a refusal leaves.
        let code = data.join("code");
        std::fs::create_dir_all(&code).unwrap();
        std::fs::write(code.join(format!("{real}.{engine}.cwasm")), b"held").unwrap();

        let before = tree(area.path());
        let error = refusal(shipped.restore(&bucket, &data, false), what);
        assert!(error.contains(says), "{what}: {error}");
        assert_eq!(tree(area.path()), before, "{what}: the area changed");
    }
}

fn a_restore_installs_the_components_and_no_precompiled_artifact(flow: Flow) {
    let shipped = shipped(flow);
    let engine = shipped.manifest.engine_version.clone();
    let components = shipped.components();
    let (area, data) = shipped.destination();
    let code = data.join("code");
    std::fs::create_dir_all(code.join("dir.cwasm")).unwrap();
    std::fs::write(code.join("dir.cwasm/inside"), b"held").unwrap();
    let held = [
        format!("{}.{engine}.cwasm", components[0].trim_end_matches(".wasm")),
        "0000.another-engine.cwasm".to_owned(),
        "stray.cwasm".to_owned(),
    ];
    for name in &held {
        std::fs::write(code.join(name), b"held").unwrap();
    }
    std::fs::write(code.join("notes.txt"), b"kept").unwrap();

    let bucket = shipped.copy();
    shipped.restore(&bucket, &data, false).unwrap();
    assert!(precompiled_below(area.path()).is_empty());
    assert_eq!(std::fs::read(code.join("notes.txt")).unwrap(), b"kept");
    // Every deployed component came back, as the bytes its name is the
    // hash of, and nothing else: the code directory holds exactly them.
    assert!(components.len() >= 2, "{components:?}");
    let mut installed: Vec<String> = std::fs::read_dir(&code)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".wasm"))
        .collect();
    installed.sort();
    assert_eq!(installed, components, "{installed:?} vs {components:?}");
    for name in &components {
        let bytes = std::fs::read(code.join(name)).unwrap();
        let hash = blake3::hash(&bytes).to_hex().to_string();
        assert_eq!(format!("{hash}.wasm"), *name);
    }
}

/// A data directory in its own area, holding only the master key: the
/// destination of a test that builds its own bucket.
fn destination_of(key: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let area = tempdir("names-area-");
    let data = area.path().join("data");
    std::fs::create_dir_all(data.join("keys")).unwrap();
    std::fs::write(data.join("keys/master.key"), key).unwrap();
    (area, data)
}

fn a_component_no_deployment_names_is_not_installed(flow: Flow) {
    let shipped = shipped(flow);
    let bucket = shipped.copy();
    // Well-named objects under code/ that no deployment names: one whose
    // content is what its name says, and one whose is not. Neither is
    // installed; the restore itself still succeeds.
    let honest = blake3::hash(b"an unreferenced component")
        .to_hex()
        .to_string();
    shipped.put_code(
        &bucket,
        &format!("{honest}.wasm.zst"),
        b"an unreferenced component",
    );
    let wrong = blake3::hash(b"another content").to_hex().to_string();
    shipped.put_code(&bucket, &format!("{wrong}.wasm.zst"), b"not that content");
    let (_area, data) = shipped.destination();

    let report = shipped.restore(&bucket, &data, false).unwrap();
    let components = shipped.components();
    let mut installed: Vec<String> = std::fs::read_dir(data.join("code"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    installed.sort();
    assert_eq!(installed, components, "{report:?}");
    assert_eq!(report.components, components.len(), "{report:?}");
}

fn a_deployment_component_the_bucket_lacks_is_refused(flow: Flow) {
    let shipped = shipped(flow);
    let components = shipped.components();
    let bucket = shipped.copy();
    let missing = components[1].clone();
    std::fs::remove_file(
        bucket
            ._dir
            .path()
            .join("code")
            .join(format!("{missing}.zst")),
    )
    .unwrap();
    let (area, data) = shipped.destination();

    let before = tree(area.path());
    let error = refusal(
        shipped.restore(&bucket, &data, false),
        "a named component is missing",
    );
    let hash = missing.strip_suffix(".wasm").unwrap();
    assert!(error.contains("code/") && error.contains(hash), "{error}");
    assert_eq!(tree(area.path()), before, "the area changed");
}

fn a_deployment_after_the_snapshot_names_its_component_from_the_segment(flow: Flow) {
    // A bucket whose newest snapshot predates the second deployment: the
    // snapshot's state names only the first component, and the segment
    // that carries the second deployment names the other one.
    let src = tempdir("names-post-src-");
    let bucket = tempdir("names-post-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    p.snapshot();
    p.ship(&remote, src.path());
    p.deploy("notes");
    p.send("notes/n0", "add", "note");
    p.ship(&remote, src.path());
    drop(p);
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let notes = format!("{}.wasm", blake3::hash(&guest("notes")).to_hex());

    // The whole set: the snapshot names counter, the segments name notes.
    let rt = rt();
    let (_area, data) = destination_of(&key);
    let report = restore_in(flow, &rt, &remote, &data, false).unwrap();
    assert_eq!(report.components, 2, "{report:?}");
    assert!(
        data.join("code").join(&notes).is_file(),
        "{notes} was not installed"
    );

    // The second component's object gone: the restore refuses and writes
    // nothing, although the snapshot's state does not name it.
    std::fs::remove_file(bucket.path().join("code").join(format!("{notes}.zst"))).unwrap();
    let (area, data) = destination_of(&key);
    let before = tree(area.path());
    let error = refusal(
        restore_in(flow, &rt, &remote, &data, false),
        "the segment's component is missing",
    );
    assert!(
        error.contains("code/") && error.contains(notes.trim_end_matches(".wasm")),
        "{error}"
    );
    assert_eq!(tree(area.path()), before, "the area changed");
}

/// A segment object whose name the log does not open (`<lsn>.seg.zst`
/// without the 20 digits) is not part of the restored log, so it cannot
/// cover a snapshot the canonical log does not reach. The restore refuses
/// the bucket as damaged before it scans a segment and writes nothing;
/// without the object, it installs the snapshot the canonical log reaches
/// (#1635).
fn a_segment_object_not_named_by_20_digits_is_refused(flow: Flow) {
    let src = tempdir("names-short-src-");
    let shipping = tempdir("names-short-ship-");
    let remote = Remote::open(&format!("file://{}", shipping.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    for _ in 0..3 {
        p.send("counter/a", "increment", "");
    }
    let covered = p.snapshot();
    p.ship(&remote, src.path());
    // The bucket as the first round left it: its log ends before the next
    // snapshot.
    let bucket = tempdir("names-short-bucket-");
    copy_dir(shipping.path(), bucket.path());
    for _ in 0..3 {
        p.send("counter/a", "increment", "");
    }
    let past = p.snapshot();
    p.ship(&remote, src.path());
    drop(p);
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();

    // The later snapshot beside it, which that log does not reach.
    let snapshot = format!("main/snapshots/{:020}", past.lsn);
    copy_dir(
        &shipping.path().join(&snapshot),
        &bucket.path().join(&snapshot),
    );
    let rt = rt();
    let restored = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let (_area, data) = destination_of(&key);
    let report = restore_in(flow, &rt, &restored, &data, false).unwrap();
    assert_eq!(report.snapshot_lsn, covered.lsn, "{report:?}");
    assert_eq!(report.snapshots_skipped, vec![past.lsn], "{report:?}");

    // The second round's segment that holds the later snapshot's LSN, under
    // a name that parses as that start but is not 20 digits.
    let segments = shipping.path().join("main/segments");
    let start = std::fs::read_dir(&segments)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            kronik_log::parse_segment_name(name.strip_suffix(".zst")?)
        })
        .filter(|&start| start <= past.lsn)
        .max()
        .unwrap();
    let short = format!("{start}.seg.zst");
    std::fs::copy(
        segments.join(format!("{}.zst", kronik_log::segment_name(start))),
        bucket.path().join("main/segments").join(&short),
    )
    .unwrap();
    let (area, data) = destination_of(&key);
    let before = tree(area.path());
    let error = damaged(restore_in(flow, &rt, &restored, &data, false), &short);
    assert!(
        error.contains(&short) && error.contains("not a segment name"),
        "{error}"
    );
    assert_eq!(tree(area.path()), before, "the area changed");
}

/// Every test that restores runs through both flows.
macro_rules! in_both_flows {
    ($($name:ident),* $(,)?) => {
        mod one_process {
            use super::*;
            $(#[test] fn $name() { super::$name(Flow::Whole) })*
        }
        mod two_phases {
            use super::*;
            $(#[test] fn $name() { super::$name(Flow::Split) })*
        }
    };
}

in_both_flows!(
    restore_refuses_dot_branches_before_touching_the_destination,
    restore_ignores_non_snapshot_prefixes,
    a_stray_manifest_cannot_choose_the_snapshot_files,
    a_snapshot_manifest_must_match_its_directory,
    a_manifest_with_unsound_paths_is_refused_and_nothing_is_written,
    a_refused_restore_leaves_existing_state_as_it_was,
    a_snapshot_file_that_does_not_match_the_manifest_is_refused,
    a_snapshot_file_that_decodes_past_its_manifest_size_is_refused,
    an_oversized_manifest_fails_the_restore,
    an_oversized_component_fails_the_restore,
    a_segment_that_does_not_decode_is_refused_as_damaged,
    an_object_whose_frame_does_not_decode_is_refused_as_damaged,
    a_closed_segment_with_a_tail_is_refused_as_damaged,
    the_active_segment_is_restored_with_its_torn_tail,
    the_files_a_node_writes_are_restored,
    a_code_object_that_is_not_a_component_named_by_its_hash_is_refused,
    a_restore_installs_the_components_and_no_precompiled_artifact,
    a_component_no_deployment_names_is_not_installed,
    a_deployment_component_the_bucket_lacks_is_refused,
    a_deployment_after_the_snapshot_names_its_component_from_the_segment,
    a_segment_object_not_named_by_20_digits_is_refused,
);
