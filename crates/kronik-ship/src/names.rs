//! What a restore accepts as a name. A bucket does not decide where a file
//! goes: a snapshot manifest lists plain relative paths below the snapshot
//! directory, each once and none an SQLite sidecar, and a component is
//! stored under the hash of its content.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use kronik_core::ids::Lsn;
use kronik_sched::snapshots::SnapshotFile;

use crate::ShipError;

/// How many characters of a name an error message shows.
const SHOWN: usize = 80;

/// A name from the bucket as an error message shows it: quoted, escaped and
/// cut short.
fn shown(name: &str) -> String {
    let head: String = name.chars().take(SHOWN).collect();
    let cut = if head.len() < name.len() { "..." } else { "" };
    format!("{head:?}{cut}")
}

/// What SQLite appends to the name of a database file for the files it keeps
/// beside it and reads when it opens the database: the write-ahead log, its
/// index, and a rollback journal.
const SQLITE_SIDECARS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Whether a part of `path` ends like an SQLite sidecar file. No file or
/// directory a node writes into a snapshot ends this way: the databases end
/// in `.db`, and the directories are `sql` and two hex digits.
fn is_sqlite_sidecar(path: &str) -> bool {
    path.split('/')
        .any(|part| SQLITE_SIDECARS.iter().any(|suffix| part.ends_with(suffix)))
}

/// Why `path` is not a plain relative path, or `None` when it is one: not
/// empty, no NUL, no leading `/`, and every part between slashes is a normal
/// name (not empty, `.` or `..`).
fn path_fault(path: &str) -> Option<&'static str> {
    if path.is_empty() {
        return Some("empty");
    }
    if path.contains('\0') {
        return Some("contains a NUL byte");
    }
    if path.starts_with('/') {
        return Some("absolute");
    }
    for part in path.split('/') {
        match part {
            "" => return Some("has an empty part"),
            "." | ".." => return Some("has a . or .. part"),
            _ => {}
        }
    }
    // The standard library must read the same parts.
    if Path::new(path)
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        None
    } else {
        Some("is not made of plain names")
    }
}

/// A restore uses the branch as one directory name under both `branches` and `snapshots`.
pub fn validate_restore_branch(branch: &str) -> Result<(), ShipError> {
    if branch.contains('/') || path_fault(branch).is_some() {
        return Err(ShipError::Restore(format!(
            "--branch {} is not a branch name",
            shown(branch)
        )));
    }
    Ok(())
}

/// Where the files of a manifest go below `dir`, in the manifest's order.
///
/// Refuses the whole manifest unless every path is a plain relative path,
/// each is listed once, none is also a directory of another, none is
/// `manifest.json`, which the restore writes itself, and none is an SQLite
/// sidecar file. A path that passes is its own normal form, so comparing the
/// strings compares the files.
pub fn snapshot_destinations(
    dir: &Path,
    files: &[SnapshotFile],
) -> Result<Vec<PathBuf>, ShipError> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(files.len());
    let mut destinations = Vec::with_capacity(files.len());
    for file in files {
        let path = file.path.as_str();
        let reserved = path == "manifest.json" || path.starts_with(".replacement/");
        let fault = path_fault(path).or(reserved.then_some("reserved"));
        if let Some(fault) = fault {
            return Err(ShipError::Damaged(format!(
                "the snapshot manifest names a file {} that is not a plain relative path ({fault})",
                shown(path)
            )));
        }
        if is_sqlite_sidecar(path) {
            return Err(ShipError::Damaged(format!(
                "the snapshot manifest names {}, which ends like an SQLite sidecar file; a \
                 snapshot lists database files only",
                shown(path)
            )));
        }
        if !seen.insert(path) {
            return Err(ShipError::Damaged(format!(
                "the snapshot manifest names the file {} more than once",
                shown(path)
            )));
        }
        let destination = dir.join(path);
        if !destination.starts_with(dir) {
            return Err(ShipError::Damaged(format!(
                "the snapshot manifest names a file {} outside the snapshot directory",
                shown(path)
            )));
        }
        destinations.push(destination);
    }
    for file in files {
        for (slash, _) in file.path.match_indices('/') {
            if let Some(parent) = file.path.get(..slash)
                && seen.contains(parent)
            {
                return Err(ShipError::Damaged(format!(
                    "the snapshot manifest names {} both as a file and as a directory",
                    shown(parent)
                )));
            }
        }
    }
    Ok(destinations)
}

/// The hash in the name of a component object (without its `.zst`):
/// `<64 lower-case hex digits>.wasm`, which is what `CodeStore` stores and
/// `ship_once` uploads. Any other name is refused.
pub(crate) fn component_hash(name: &str) -> Result<&str, ShipError> {
    name.strip_suffix(".wasm")
        .filter(|hash| {
            hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .ok_or_else(|| {
            ShipError::Restore(format!(
                "the bucket's code/ holds {}, which is not a component named by the BLAKE3 \
                 hash of its content (<64 hex digits>.wasm)",
                shown(name)
            ))
        })
}

/// Restore and prune recognize only the 20-digit snapshot directories the
/// shipper writes. Formatting the LSN again must give the same directory.
pub(crate) fn snapshot_lsn(dir: &str) -> Option<Lsn> {
    let lsn = dir.parse::<Lsn>().ok()?;
    (dir == format!("{lsn:020}")).then_some(lsn)
}

/// The start LSN in the name of a segment object (without its `.zst`): the
/// log's own rule, `<20 digits>.seg`, which is what `ship_once` uploads. A
/// name the log would not open is not part of the restored log, so it is
/// refused as damage rather than counted toward the snapshot it reaches
/// (#1635).
pub(crate) fn segment_start(name: &str) -> Result<Lsn, ShipError> {
    kronik_log::parse_segment_name(name).ok_or_else(|| {
        ShipError::Damaged(format!(
            "the bucket's segments/ holds {}, which is not a segment name (<20 digits>.seg.zst)",
            shown(&format!("{name}.zst"))
        ))
    })
}

/// Checks that a downloaded component is the content its name says.
pub(crate) fn component_content(hash: &str, digest: blake3::Hash) -> Result<(), ShipError> {
    if digest.to_hex().as_str() == hash {
        Ok(())
    } else {
        Err(ShipError::Damaged(format!(
            "component {hash} does not match its name"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kronik_core::ids::CodeHash;

    fn file(path: &str) -> SnapshotFile {
        SnapshotFile {
            path: path.into(),
            size: 0,
            blake3: String::new(),
        }
    }

    fn files(paths: &[&str]) -> Vec<SnapshotFile> {
        paths.iter().map(|p| file(p)).collect()
    }

    fn refused(paths: &[&str]) -> String {
        match snapshot_destinations(Path::new("/stage/snapshot"), &files(paths)) {
            Err(ShipError::Damaged(message)) => message,
            other => panic!("{paths:?} was not refused: {other:?}"),
        }
    }

    #[test]
    fn a_restore_branch_can_contain_dots() {
        for branch in [".archive", "v1.2", "..."] {
            validate_restore_branch(branch).unwrap();
        }
    }

    #[test]
    fn the_paths_a_node_writes_are_accepted_in_order() {
        let dir = Path::new("/stage/snapshot");
        let paths = [
            "state.db",
            "secrets.db",
            "sql/ab/notes~n0-0123abcd.db",
            "sql/cd/counter-c1-89abcdef.db",
        ];
        let destinations = snapshot_destinations(dir, &files(&paths)).unwrap();
        let want: Vec<PathBuf> = paths.iter().map(|p| dir.join(p)).collect();
        assert_eq!(destinations, want);
        assert!(snapshot_destinations(dir, &[]).unwrap().is_empty());
        // Names that are only unusual are not refused.
        for odd in [
            "a b.db",
            "sql/ü/ñ.db",
            "x..y",
            "sql/..db",
            "a.b/c",
            "-x",
            "~",
        ] {
            snapshot_destinations(dir, &files(&[odd])).unwrap();
        }
    }

    #[test]
    fn a_path_that_is_not_a_plain_relative_path_is_refused() {
        for (bad, reason) in [
            ("", "empty"),
            ("/", "absolute"),
            ("/etc/passwd", "absolute"),
            ("//x", "absolute"),
            ("/a/", "absolute"),
            ("..", "has a . or .. part"),
            (".", "has a . or .. part"),
            ("../x", "has a . or .. part"),
            ("a/..", "has a . or .. part"),
            ("a/../b", "has a . or .. part"),
            ("../../../x", "has a . or .. part"),
            ("sql/../../x", "has a . or .. part"),
            ("./x", "has a . or .. part"),
            ("a/./b", "has a . or .. part"),
            ("a/.", "has a . or .. part"),
            ("a//b", "has an empty part"),
            ("a/", "has an empty part"),
            ("x\0y", "contains a NUL byte"),
            ("manifest.json", "reserved"),
            (".replacement/state.db", "reserved"),
        ] {
            let message = refused(&[bad]);
            assert!(
                message.ends_with(&format!("is not a plain relative path ({reason})")),
                "{bad:?}: {message}"
            );
        }
        // One bad path refuses the whole manifest, wherever it is.
        refused(&["state.db", "../x", "secrets.db"]);
        refused(&["../x", "state.db"]);
    }

    #[test]
    fn an_sqlite_sidecar_file_is_refused() {
        for bad in [
            "state.db-wal",
            "state.db-shm",
            "state.db-journal",
            "secrets.db-journal",
            "sql/ab/notes-0123abcd.db-wal",
            "sql/ab/notes-0123abcd.db-shm",
            "sql/ab/notes-0123abcd.db-journal",
            "a/b/c.db-wal",
            "x-wal",
            "sql/ab-wal/notes-0123abcd.db",
            "state.db-journal/x.db",
        ] {
            let message = refused(&[bad]);
            assert!(
                message.contains("an SQLite sidecar file"),
                "{bad:?}: {message}"
            );
        }
        // Wherever it is in the manifest, next to its database or not.
        refused(&["state.db", "state.db-wal"]);
        refused(&["state.db-wal", "state.db"]);
        refused(&[
            "state.db",
            "sql/ab/notes-0123abcd.db",
            "sql/ab/notes-0123abcd.db-shm",
        ]);
        let dir = Path::new("/stage/snapshot");
        let fine = [
            "state.db",
            "secrets.db",
            "sql/ab/notes-0123abcd.db",
            "sql/ab/wal-0123abcd.db",
            "sql/ab/journal-0123abcd.db",
            "sql/ab/a-shm-0123abcd.db",
            "sql/ab/a~wal-0123abcd.db",
            "sql/walnut/x.db",
            "walnut.db",
            "wal",
            "journal",
            "shm.db",
            "x.wal",
        ];
        snapshot_destinations(dir, &files(&fine)).unwrap();
    }

    #[test]
    fn a_file_listed_twice_or_used_as_a_directory_is_refused() {
        assert!(refused(&["state.db", "secrets.db", "state.db"]).contains("more than once"));
        assert!(refused(&["sql", "sql/ab/x.db"]).contains("file and as a directory"));
        assert!(refused(&["sql/ab/x.db", "sql"]).contains("file and as a directory"));
        assert!(refused(&["sql/ab", "sql/ab/x.db"]).contains("file and as a directory"));
        // Siblings and prefixes of a name that are not a directory part are fine.
        let dir = Path::new("/stage/snapshot");
        snapshot_destinations(dir, &files(&["sql", "sql2/x.db", "sql.db"])).unwrap();
    }

    #[test]
    fn an_error_shows_a_name_quoted_and_cut() {
        let escaped = shown("\u{1b}[2J\n..");
        assert!(
            !escaped.contains('\u{1b}') && !escaped.contains('\n'),
            "{escaped:?}"
        );
        assert!(escaped.starts_with('"'), "{escaped}");
        let long = format!("../{}", "x".repeat(500));
        let message = refused(&[&long]);
        assert!(message.len() < 300, "{message}");
        assert!(message.contains("..."), "{message}");
    }

    #[test]
    fn a_component_is_named_by_the_hash_of_its_content() {
        let bytes = b"\0asm component";
        let hash = CodeHash::of(bytes).hex();
        assert_eq!(hash.len(), 64);
        assert_eq!(component_hash(&format!("{hash}.wasm")).unwrap(), hash);
        let digest = blake3::hash(bytes);
        component_content(&hash, digest).unwrap();
        let other = CodeHash::of(b"other").hex();
        assert!(
            matches!(component_content(&other, digest), Err(ShipError::Damaged(m)) if m.contains("does not match"))
        );
        let bad: Vec<String> = vec![
            String::new(),
            ".wasm".into(),
            "plain.wasm".into(),
            hash.clone(),
            format!("{hash}.cwasm"),
            format!("{hash}.kronik-0.4.1+wasmtime-50.0.1.cwasm"),
            format!("{hash}.wasm.wasm"),
            format!("{hash}.wasm.zst"),
            format!("{}.wasm", hash.to_uppercase()),
            format!("{}.wasm", &hash[1..]),
            format!("{hash}0.wasm"),
            format!("../{hash}.wasm"),
            format!("{hash}/x.wasm"),
            format!("{} .wasm", &hash[1..]),
            format!("{}g.wasm", &hash[1..]),
        ];
        for name in &bad {
            assert!(
                matches!(component_hash(name), Err(ShipError::Restore(_))),
                "{name:?} was accepted"
            );
        }
    }

    #[test]
    fn a_segment_is_named_as_the_log_names_it() {
        let canonical = kronik_log::segment_name(8);
        assert_eq!(segment_start(&canonical).unwrap(), 8);
        let largest = kronik_log::segment_name(Lsn::MAX);
        assert_eq!(segment_start(&largest).unwrap(), Lsn::MAX);
        // The log opens none of them, though the first four end in `.seg`
        // after a stem that `u64::from_str` reads.
        for name in [
            "8.seg",
            "0000000000000000008.seg",
            "000000000000000000008.seg",
            "+0000000000000000008.seg",
            " 0000000000000000008.seg",
            "99999999999999999999.seg",
            "00000000000000000008",
            "00000000000000000008.seg.seg",
            ".seg",
            "",
        ] {
            let refused = segment_start(name);
            assert!(
                matches!(&refused, Err(ShipError::Damaged(m)) if m.contains("not a segment name")),
                "{name:?}: {refused:?}"
            );
        }
    }
}
