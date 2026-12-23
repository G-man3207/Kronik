use std::path::{Path, PathBuf};

use super::Manifest;

pub fn user_rows(conn: &rusqlite::Connection) -> i64 {
    conn.query_row(
        "SELECT count(*) FROM notes WHERE _subject = 'user:1'",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

pub fn user_rows_at(path: &Path) -> i64 {
    user_rows(&rusqlite::Connection::open(path).unwrap())
}

pub fn relabel(dir: &Path, lsn: u64) {
    let path = dir.join("manifest.json");
    let mut m: Manifest = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    m.lsn = lsn;
    m.id = format!("{}-{lsn:020}", m.branch);
    for f in &mut m.files {
        let mut hash = blake3::Hasher::new();
        hash.update_reader(std::fs::File::open(dir.join(&f.path)).unwrap())
            .unwrap();
        f.size = hash.count();
        f.blake3 = hash.finalize().to_string();
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
}

pub fn install(clean: &Path, older: &Path, applied: u64) -> PathBuf {
    let head = clean.with_file_name(format!("{applied:020}"));
    std::fs::rename(clean, &head).unwrap();
    let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
    std::fs::copy(older, head.join(notes)).unwrap();
    relabel(&head, applied);
    assert!(kronik_store::snapshot::holds_erased_sql(&head).unwrap());
    head
}
