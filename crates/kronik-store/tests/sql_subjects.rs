//! Per-subject SQL changesets through the store (ADR 0005 §6,
//! `subjects/erasure`). One turn writes rows of two subjects, and the node
//! seals each changeset of its record under that changeset's subject.
//! Erasing one subject destroys its key, so its changeset cannot be read
//! again: the other subject's rows stay, live and in a rebuild from the log,
//! and a rebuild that stops before the erasure record holds no row of the
//! erased subject either. Filing every row under the turn's default subject
//! would leave the erased subject's rows readable in the other subject's
//! changeset.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use kronik_log::{Committed, Position};
use kronik_privacy::MasterKey;
use kronik_privacy::keystore::Keystore;
use kronik_privacy::sealer::{Opened, Sealer};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_store::Store;
use kronik_store::StoreError;
use kronik_store::sql::{ApplyError, MemOpener, SqlActor, TurnOpts, TurnSql, changeset_rows};

const SCHEMA: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
     _subject TEXT DEFAULT (kronik_subject()))";
/// The row the turn writes for its own subject, `user:1`.
const MINE: &str = "ROW-of-user-1-7f3a";
/// The row the same turn writes for `user:2`.
const THEIRS: &str = "ROW-of-user-2-9c1e";

fn turn_opts(seed: u8, subject: Option<&str>, migrate: bool) -> TurnOpts {
    TurnOpts {
        seed: [seed; 32],
        time_ms: i64::from(seed),
        default_subject: subject.map(str::to_owned),
        migrate,
        sql_budget: 50_000_000,
        max_bytes: 0,
    }
}

fn committed(lsn: u64, record: Record) -> Committed {
    Committed {
        lsn,
        pos: Position {
            segment: 0,
            offset: 0,
        },
        record,
    }
}

fn turn(lsn: u64, ddl: &[String], sql_changes: Vec<pb::SqlChangeset>) -> Committed {
    committed(
        lsn,
        Record::TurnRecord(pb::TurnRecord {
            actor: Some(pb::ActorRef {
                kind: "notes".into(),
                key: "n".into(),
            }),
            causal_key: Some(kronik_core::causal::root(format!("r{lsn}"))),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Http(pb::HttpInput {
                    method: "POST".into(),
                    path: "/notes".into(),
                    body: Some(pb::Body {
                        value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                            None,
                            Vec::new(),
                        ))),
                    }),
                    ..Default::default()
                })),
            }),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            sql_schema: ddl
                .iter()
                .map(|statement| pb::SqlSchemaChange {
                    statement: statement.clone(),
                })
                .collect(),
            sql_changes,
            ..Default::default()
        }),
    )
}

/// The records as a rebuild reads them back from the log: each one encoded
/// and decoded again.
fn from_log(records: &[Committed]) -> Vec<Committed> {
    records
        .iter()
        .map(|c| {
            let record = Record::decode(c.record.kind(), &c.record.encode()).unwrap();
            committed(c.lsn, record)
        })
        .collect()
}

/// A store that opens sealed changesets with `sealer`, after `records`.
fn store_after(sealer: &Arc<Sealer>, records: &[Committed]) -> Arc<Store> {
    let store = Store::memory().unwrap();
    store.set_sealer(sealer.clone());
    store.apply(records).unwrap();
    store
}

/// A sealer that seals with the keys of an in-memory keystore, as the node's
/// does. `seed` selects the master key.
fn sealer_on(seed: u8) -> Arc<Sealer> {
    let master = MasterKey::from_bytes([seed; 32]).unwrap();
    let sealer = Arc::new(Sealer::new(Arc::new(
        Keystore::open_memory(&master).unwrap(),
    )));
    sealer.set_on(true);
    sealer
}

/// The two columns of `sql`, read from the actor's database as its host.
fn select<A: rusqlite::types::FromSql, B: rusqlite::types::FromSql>(
    store: &Store,
    sql: &str,
) -> Vec<(A, B)> {
    let db = store.sql.get("notes/n").unwrap();
    let actor = db.lock().unwrap();
    actor.set_host();
    let mut st = actor.conn.prepare(sql).unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The actor's rows: (body, `_subject`).
fn rows(store: &Store) -> Vec<(String, String)> {
    select(store, "SELECT body, _subject FROM notes ORDER BY id")
}

fn row(body: &str, subject: &str) -> (String, String) {
    (body.to_owned(), subject.to_owned())
}

fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

const OLD_TAG: &str = "Blob([117, 115, 101, 114, 58, 49])";

/// A pre-#1759 plain changeset. SQLite records column positions, not
/// names, so capture the bytes with an ordinary column in the tag's slot.
fn legacy_blob_turn() -> Committed {
    let schema = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body BLOB, tag TEXT)";
    let turns = guest_turns(&[&[
        schema,
        "INSERT INTO notes VALUES (1, x'0102', CAST('user:1' AS BLOB))",
    ]]);
    let changeset = pb::Sealable::new_plain(Some(OLD_TAG.into()), turns[0].changesets[0].1.clone());
    turn(
        1,
        &[schema.replace("tag", "_subject")],
        vec![pb::SqlChangeset {
            changeset: Some(changeset),
        }],
    )
}

#[test]
fn erasure_finds_an_actor_indexed_only_by_a_legacy_blob_and_rebuilds() {
    let log = [legacy_blob_turn(), erasure_of(2, "user:1", 0)];
    let live = Store::memory().unwrap();
    live.apply(&log[..1]).unwrap();
    let read = |s: &Store| select::<Vec<u8>, Vec<u8>>(s, "SELECT body, _subject FROM notes");
    assert_eq!(read(&live), [(vec![1, 2], b"user:1".to_vec())]);
    // Upgrade in place: the old state.db only indexes the debug spelling.
    let updated = live
        .db()
        .conn()
        .execute(
            "UPDATE sql_subjects SET subject = ?1 WHERE subject = 'user:1'",
            [OLD_TAG],
        )
        .unwrap();
    assert_eq!(updated, 1);
    live.apply(&log[1..]).unwrap();
    assert!(read(&live).is_empty());
    let rebuilt = Store::memory().unwrap();
    rebuilt.apply(&from_log(&log)).unwrap();
    assert!(read(&rebuilt).is_empty());
}

#[test]
fn a_legacy_blob_subject_is_masked_the_same_from_snapshot_and_log() {
    let log = [legacy_blob_turn()];
    let mask = |subject: &str, _: &[u8]| subject.as_bytes().to_vec();
    let snapshot = Store::memory().unwrap();
    snapshot.apply(&log).unwrap();
    let db = snapshot.sql.get("notes/n").unwrap();
    db.lock().unwrap().pseudonymize_subject_cells(mask).unwrap();
    let replay = Store::memory().unwrap();
    replay.set_sql_rewrite(mask);
    replay.apply(&from_log(&log)).unwrap();
    for store in [snapshot, replay] {
        assert_eq!(
            select::<Vec<u8>, Vec<u8>>(&store, "SELECT body, _subject FROM notes"),
            [(b"user:1".to_vec(), b"user:1".to_vec())]
        );
    }
}

/// A literal text id can look like the old spelling. An unrelated blob
/// with those bytes must not put this changeset under somebody else's key.
#[test]
fn a_text_subject_that_looks_like_a_blob_is_not_retagged() {
    let t = guest_turns(&[&[
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body BLOB, _subject TEXT)",
        "INSERT INTO notes VALUES (1, x'41', 'Blob([65])')",
    ]]);
    let mut value = turn(
        1,
        &t[0].ddl,
        vec![pb::SqlChangeset {
            changeset: Some(pb::Sealable::new_plain(
                t[0].changesets[0].0.clone(),
                t[0].changesets[0].1.clone(),
            )),
        }],
    );
    let before = value.record.encode();
    kronik_store::sql::repair_legacy_subjects(&mut value.record);
    assert_eq!(value.record.encode(), before);
}

/// Warm the connection's column cache in an ordinary turn, then migrate
/// and insert in one turn on the same connection (#1758).
fn check_migration_subject(migration: &[&str], expected: &[(String, String)]) {
    let sealer = sealer_on(7);
    let live = store_after(&sealer, &[]);
    let db = live.sql.get("notes/n").unwrap();
    let schema =
        ["CREATE TABLE notes (id INTEGER PRIMARY KEY, extra TEXT, body TEXT, _subject TEXT)"];
    let first = ["INSERT INTO notes(body, _subject) VALUES ('first', 'user:1')"];
    let mut log = Vec::new();
    for (lsn, migrate, statements) in [
        (1, true, schema.as_slice()),
        (2, false, &first),
        (3, true, migration),
    ] {
        let mut actor = db.lock().unwrap();
        actor
            .begin_turn(&turn_opts(lsn as u8, None, migrate))
            .unwrap();
        for statement in statements {
            actor
                .query(statement, &[])
                .unwrap_or_else(|e| panic!("{statement}: {e:?}"));
        }
        let t = actor.end_turn(true).unwrap();
        drop(actor);
        if lsn > 1 {
            assert_eq!(subject_names(&t.changesets), [Some("user:1")]);
        }
        let record = turn(lsn, &t.ddl, seal_changes(&sealer, &t.changesets, lsn));
        live.apply(std::slice::from_ref(&record)).unwrap();
        log.push(record);
    }
    assert_eq!(rows(&live), expected);

    let version = sealer.erase("user:1", 4).unwrap();
    log.push(erasure_of(4, "user:1", version));
    live.apply(&log[3..]).unwrap();
    assert!(rows(&live).is_empty());

    // Stop before the erasure record so its DELETE cannot hide an insert
    // that was still readable under another subject's key.
    let records = from_log(&log);
    let Record::TurnRecord(migrated) = &records[2].record else {
        panic!("expected the migration turn");
    };
    let value = migrated.sql_changes[0].changeset.as_ref().unwrap();
    assert!(matches!(sealer.open(value), Opened::Erased { subject } if subject == "user:1"));
    let rebuilt = store_after(&sealer, &records[..3]);
    assert!(rows(&rebuilt).is_empty());
    rebuilt.apply(&records[3..]).unwrap();
    assert_eq!(actor_hash(&rebuilt), actor_hash(&live));
}

#[test]
fn a_migration_dropping_a_column_reads_the_new_subject_position() {
    check_migration_subject(
        &[
            "ALTER TABLE notes DROP COLUMN extra",
            "INSERT INTO notes(body, _subject) VALUES ('second', 'user:1')",
        ],
        &[row("first", "user:1"), row("second", "user:1")],
    );
}

#[test]
fn a_migration_recreating_a_table_reads_the_new_subject_position() {
    check_migration_subject(
        &[
            "ALTER TABLE notes RENAME TO old_notes",
            "CREATE TABLE notes (_subject TEXT, id INTEGER PRIMARY KEY, extra TEXT, body TEXT)",
            "INSERT INTO notes(body, _subject) VALUES ('second', 'user:1')",
        ],
        &[row("second", "user:1")],
    );
}

#[test]
fn erasing_one_subject_of_a_turn_keeps_the_other_subjects_rows_live_and_rebuilt() {
    let sealer = sealer_on(5);
    let insert_mine = format!("INSERT INTO notes(body) VALUES ('{MINE}')");
    let insert_theirs = format!("INSERT INTO notes(body, _subject) VALUES ('{THEIRS}', 'user:2')");
    let schema: &[&str] = &[SCHEMA];
    let writes: &[&str] = &[insert_mine.as_str(), insert_theirs.as_str()];
    let turns = guest_turns(&[schema, writes]);
    let sealed = seal_changes(&sealer, &turns[1].changesets, 2);
    let subjects: Vec<Option<&str>> = sealed
        .iter()
        .map(|c| c.changeset.as_ref().and_then(|v| v.subject.as_deref()))
        .collect();
    assert_eq!(subjects, [Some("user:1"), Some("user:2")]);
    let mut log = vec![
        turn(1, &turns[0].ddl, Vec::new()),
        turn(2, &[], sealed.clone()),
    ];

    let live = store_after(&sealer, &log);
    assert_eq!(
        rows(&live),
        [row(MINE, "user:1"), row(THEIRS, "user:2")],
        "both subjects' rows before the erasure"
    );

    let key_version = sealer.erase("user:2", 3).unwrap();
    log.push(committed(
        3,
        Record::Erasure(pb::Erasure {
            epoch: 1,
            subject: "user:2".into(),
            key_version,
            ..Default::default()
        }),
    ));
    live.apply(&log[2..]).unwrap();
    assert_eq!(
        rows(&live),
        [row(MINE, "user:1")],
        "live, after the erasure"
    );

    // What the log keeps of the turn: `user:2`'s row only in its own
    // changeset, which no one can open any more; the changeset that still
    // opens holds `user:1`'s row and nothing of `user:2`'s.
    for change in &sealed {
        let value = change.changeset.as_ref().unwrap();
        match sealer.open(value) {
            Opened::Value(bytes) => {
                assert_eq!(value.subject.as_deref(), Some("user:1"));
                assert!(holds(&bytes, MINE));
                assert!(
                    !holds(&bytes, THEIRS),
                    "an erased subject's row is readable in another subject's changeset"
                );
            }
            Opened::Erased { subject } => assert_eq!(subject, "user:2"),
            Opened::Unreadable { subject, why } => panic!("{subject}: {why}"),
        }
    }

    let rebuilt = store_after(&sealer, &from_log(&log));
    assert_eq!(
        rows(&rebuilt),
        [row(MINE, "user:1")],
        "rebuilt from the log"
    );
    let hash = |store: &Store| {
        let db = store.sql.get("notes/n").unwrap();
        let actor = db.lock().unwrap();
        actor.canonical_hash().unwrap()
    };
    assert_eq!(hash(&live), hash(&rebuilt));

    // A rebuild that stops before the Erasure record, as a fork from that
    // point starts, has no row of `user:2` either: its changeset is skipped
    // as erased, and nothing else holds the row.
    let before = store_after(&sealer, &from_log(&log[..2]));
    assert_eq!(
        rows(&before),
        [row(MINE, "user:1")],
        "rebuilt to a point before the erasure record"
    );
}

fn actor_applied(store: &Store) -> u64 {
    let db = store.sql.get("notes/n").unwrap();
    db.lock().unwrap().applied_lsn().unwrap()
}

type SubjectChanges = Vec<(Option<String>, Vec<u8>)>;

fn sealable_changes(changes: SubjectChanges) -> Vec<pb::SqlChangeset> {
    changes
        .into_iter()
        .map(|(subject, cs)| pb::SqlChangeset {
            changeset: Some(pb::Sealable::new_plain(subject, cs)),
        })
        .collect()
}

fn account_line(store: &Store) -> Vec<(i64, String)> {
    select(store, "SELECT id, _subject FROM account ORDER BY id")
}

const FK_SCHEMA: &[&str] = &[
    "CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)",
    "CREATE TABLE line (id INTEGER PRIMARY KEY, \
     account_id INTEGER NOT NULL REFERENCES account(id), _subject TEXT)",
];

/// A cross-subject reference is not `STORAGE_CORRUPT`. Apply refuses it,
/// leaves the rows, and a second apply (a restart of that record) does too.
#[test]
fn a_cross_subject_reference_is_not_a_corrupt_erasure() {
    let inserts = [
        "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
        "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')",
    ];
    let turns = guest_turns(&[FK_SCHEMA, &inserts]);
    let sealer = Arc::new(Sealer::plain());
    let log = [
        turn(1, &turns[0].ddl, Vec::new()),
        turn(2, &[], sealable_changes(turns[1].changesets.clone())),
        committed(
            3,
            Record::Erasure(pb::Erasure {
                epoch: 1,
                subject: "user:1".into(),
                ..Default::default()
            }),
        ),
    ];
    let live = store_after(&sealer, &log[..2]);
    let blocked = live.erasure_blocked("user:1").unwrap().unwrap();
    assert!(blocked.contains("line"), "{blocked}");
    assert!(blocked.contains("user:1"), "{blocked}");
    for _ in 0..2 {
        let err = live.apply(&log[2..]).unwrap_err();
        assert!(
            matches!(err, StoreError::Constraint(_)),
            "foreign-key failure must not be STORAGE_CORRUPT: {err}"
        );
        assert!(!err.to_string().contains("STORAGE_CORRUPT"), "{err}");
    }
    assert_eq!(
        account_line(&live),
        [(1, "user:1".into())],
        "a refused erasure deleted the parent"
    );
    assert_eq!(actor_applied(&live), 2);
}

/// Issue #1451: a same-subject child whose `ON DELETE SET NULL` would null a
/// NOT NULL column, or `SET DEFAULT` to NULL. Whichever table sorts first,
/// the check lets the erasure through and its apply deletes both of the
/// subject's rows, keeps the other subject's, and is not `STORAGE_CORRUPT`. A rebuild of the log, and one that applies the erasure
/// in a new process, reach the same actor hash.
#[test]
fn a_same_subject_set_null_child_erases_in_any_table_order() {
    for (child, action) in [
        ("line", "SET NULL"),
        ("a_line", "SET NULL"),
        ("line", "SET DEFAULT"),
    ] {
        let schema = [
            FK_SCHEMA[0].to_owned(),
            format!(
                "CREATE TABLE {child} (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL \
                 REFERENCES account(id) ON DELETE {action}, _subject TEXT)"
            ),
        ];
        let inserts = [
            "INSERT INTO account(id, _subject) VALUES (1, 'user:1'), (2, 'user:2')".to_owned(),
            format!(
                "INSERT INTO {child}(id, account_id, _subject) \
                 VALUES (1, 1, 'user:1'), (2, 2, 'user:2')"
            ),
        ];
        let schema: Vec<&str> = schema.iter().map(String::as_str).collect();
        let inserts: Vec<&str> = inserts.iter().map(String::as_str).collect();
        let turns = guest_turns(&[&schema, &inserts]);
        let sealer = Arc::new(Sealer::plain());
        let log = [
            turn(1, &turns[0].ddl, Vec::new()),
            turn(2, &[], sealable_changes(turns[1].changesets.clone())),
            erasure_of(3, "user:1", 0),
        ];
        let lines = format!("SELECT account_id, _subject FROM {child} ORDER BY id");

        let live_dir = tempfile::tempdir().unwrap();
        let live = file_store(live_dir.path());
        live.set_sealer(sealer.clone());
        live.apply(&log[..2]).unwrap();
        assert_eq!(live.erasure_blocked("user:1").unwrap(), None, "{child}");
        live.apply(&log[2..])
            .unwrap_or_else(|e| panic!("{child} {action}: erasure apply: {e}"));
        assert_eq!(account_line(&live), [(2, "user:2".into())], "{child}");
        assert_eq!(
            select::<i64, String>(&live, &lines),
            [(2, "user:2".into())],
            "{child}: the other subject's row changed"
        );
        assert_eq!(actor_applied(&live), 3, "{child}");
        let hash = actor_hash(&live);

        let rebuilt_dir = tempfile::tempdir().unwrap();
        let rebuilt = file_store(rebuilt_dir.path());
        rebuilt.set_sealer(sealer.clone());
        rebuilt.apply(&from_log(&log)).unwrap();
        assert_eq!(actor_hash(&rebuilt), hash, "{child}: rebuild");

        let split_dir = tempfile::tempdir().unwrap();
        {
            let split = file_store(split_dir.path());
            split.set_sealer(sealer.clone());
            split.apply(&from_log(&log[..2])).unwrap();
        }
        let split = file_store(split_dir.path());
        split.set_sealer(sealer.clone());
        split.apply(&from_log(&log[2..])).unwrap();
        assert_eq!(actor_hash(&split), hash, "{child}: erasure after a restart");
        assert_eq!(actor_applied(&split), 3, "{child}");
    }
}

/// Issue #1859: a successful action must not move a child out of reach of
/// its own DELETE. Read all rows, not just those still tagged `user:1`.
fn check_subject_action(child: &str, schema: &[&str], inserts: &[&str]) {
    let sealer = sealer_on(5);
    let turns = guest_turns(&[schema, inserts]);
    let mut log = vec![
        turn(1, &turns[0].ddl, Vec::new()),
        turn(2, &[], sealable_changes(turns[1].changesets.clone())),
    ];
    sealer
        .seal_record(
            &mut log[1].record,
            &|b| {
                b.fill(9);
                Ok(())
            },
            2,
        )
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let live = file_store(dir.path());
    live.set_sealer(sealer.clone());
    live.apply(&log).unwrap();
    let lines = format!("SELECT body, _subject FROM {child} ORDER BY id");
    let kept = [
        ("other".to_owned(), Some("user:2".to_owned())),
        ("unowned".to_owned(), None),
    ];
    let before = select::<String, Option<String>>(&live, &lines);
    assert_eq!(before[0], ("line-secret".into(), Some("user:1".into())));
    assert_eq!(before[1..], kept);
    assert_eq!(live.erasure_blocked("user:1").unwrap(), None);

    let version = sealer.erase("user:1", 3).unwrap();
    log.push(erasure_of(3, "user:1", version));
    live.apply(&log[2..]).unwrap();
    assert_eq!(
        select::<String, Option<String>>(&live, &lines),
        kept,
        "{schema:?}"
    );
    assert_eq!(
        select::<String, i64>(
            &live,
            "SELECT _subject, count(*) FROM account GROUP BY _subject"
        ),
        [("user:2".into(), 1)]
    );
    assert_eq!(actor_applied(&live), 3);
    let hash = actor_hash(&live);
    drop(live);

    let restarted = file_store(dir.path());
    restarted.set_sealer(sealer.clone());
    restarted.apply(&from_log(&log[2..])).unwrap();
    assert_eq!(actor_hash(&restarted), hash);
    let rebuilt = store_after(&sealer, &from_log(&log));
    assert_eq!(actor_hash(&rebuilt), hash);
    assert_eq!(actor_applied(&rebuilt), 3);
}

#[test]
fn erasure_set_null_keeps_the_subject_until_the_child_is_deleted() {
    for child in ["line", "a_line"] {
        let schema = [
            "CREATE TABLE account (id INTEGER, _subject TEXT, PRIMARY KEY (id, _subject))",
            &format!(
                "CREATE TABLE {child} (id INTEGER PRIMARY KEY, account_id INTEGER, body TEXT, \
                 _subject TEXT, FOREIGN KEY (account_id, _subject) \
                 REFERENCES account(id, _subject) ON DELETE SET NULL)"
            ),
        ];
        let inserts = [
            "INSERT INTO account VALUES (1, 'user:1'), (2, 'user:2')",
            &format!(
                "INSERT INTO {child} VALUES (10, 1, 'line-secret', 'user:1'), \
                 (20, 2, 'other', 'user:2'), (30, NULL, 'unowned', NULL)"
            ),
        ];
        check_subject_action(child, &schema, &inserts);
    }
}

#[test]
fn erasure_set_default_neither_retags_the_child_nor_needs_a_default_parent() {
    for child in ["line", "a_line"] {
        for default in ["nobody", "user:2"] {
            let schema = [
                "CREATE TABLE account (id TEXT PRIMARY KEY, _subject TEXT)",
                &format!(
                    "CREATE TABLE {child} (id INTEGER PRIMARY KEY, body TEXT, \
                     _Subject TEXT DEFAULT '{default}' REFERENCES account(id) ON DELETE SET DEFAULT)"
                ),
            ];
            let inserts = [
                "INSERT INTO account VALUES ('user:1', 'user:1'), ('user:2', 'user:2')",
                &format!(
                    "INSERT INTO {child} VALUES (10, 'line-secret', 'user:1'), \
                     (20, 'other', 'user:2'), (30, 'unowned', NULL)"
                ),
            ];
            check_subject_action(child, &schema, &inserts);
        }
    }
}

type FkRows = (Vec<(i64, String)>, Vec<(i64, i64, String)>);

fn guest_turns(turns: &[&[&str]]) -> Vec<TurnSql> {
    let mut actor = SqlActor::open(&MemOpener, "notes/n").unwrap();
    let mut out = Vec::new();
    for (i, stmts) in turns.iter().enumerate() {
        let migrate = i == 0;
        actor
            .begin_turn(&turn_opts(
                (i + 1) as u8,
                (!migrate).then_some("user:1"),
                migrate,
            ))
            .unwrap();
        for statement in *stmts {
            actor
                .query(statement, &[])
                .unwrap_or_else(|e| panic!("{statement}: {e:?}"));
        }
        let recorded = actor.end_turn(true).unwrap();
        actor
            .apply(&recorded, (i + 1) as u64, &BTreeSet::new())
            .unwrap_or_else(|e| panic!("guest apply: {e}"));
        out.push(recorded);
    }
    out
}

fn subject_names(changes: &[(Option<String>, Vec<u8>)]) -> Vec<Option<&str>> {
    changes
        .iter()
        .map(|(subject, _)| subject.as_deref())
        .collect()
}

fn read_fk(conn: &rusqlite::Connection) -> FkRows {
    let accounts = conn
        .prepare("SELECT id, _subject FROM account ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let lines = conn
        .prepare("SELECT id, account_id, _subject FROM line ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    (accounts, lines)
}

fn store_fk(store: &Store) -> FkRows {
    let db = store.sql.get("notes/n").unwrap();
    let actor = db.lock().unwrap();
    actor.set_host();
    read_fk(&actor.conn)
}

fn direct_fk(statements: &[&str]) -> FkRows {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    for statement in statements {
        conn.execute(statement, []).unwrap();
    }
    read_fk(&conn)
}

fn seal_changes(
    sealer: &Sealer,
    changes: &[(Option<String>, Vec<u8>)],
    lsn: u64,
) -> Vec<pb::SqlChangeset> {
    changes
        .iter()
        .map(|(subject, cs)| {
            let mut value = pb::Sealable::new_plain(subject.clone(), cs.clone());
            sealer
                .seal_value(
                    &mut value,
                    &|b| {
                        b.fill(9);
                        Ok(())
                    },
                    lsn,
                )
                .unwrap();
            assert!(
                matches!(value.value, Some(pb::sealable::Value::Sealed(_))),
                "sealing must keep a per-subject ciphertext"
            );
            pb::SqlChangeset {
                changeset: Some(value),
            }
        })
        .collect()
}

/// Issue #242: a parent for `z` and a child for `a` in one turn. Apply used
/// to insert `a` first and fail the foreign-key check after the record was
/// durable. The rows match a direct execution, a restart, and an erasure of
/// the child still opens only that subject's changeset.
#[test]
fn a_cross_subject_parent_insert_commits_and_survives_restart() {
    let inserts = [
        "INSERT INTO account(id, _subject) VALUES (1, 'z')",
        "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'a')",
    ];
    let turns = guest_turns(&[FK_SCHEMA, &inserts]);
    let changes = &turns[1].changesets;
    assert_eq!(subject_names(changes), [Some("a"), Some("z")]);
    for (subject, cs) in changes {
        let rows = changeset_rows(cs).unwrap();
        assert_eq!(rows.len(), 1, "{subject:?}");
        assert_eq!(rows[0].op, "insert");
        assert_eq!(
            rows[0].table,
            match subject.as_deref() {
                Some("a") => "line",
                Some("z") => "account",
                other => panic!("unexpected subject {other:?}"),
            }
        );
    }
    let sealer = sealer_on(9);
    let sealed = seal_changes(&sealer, changes, 2);
    assert_eq!(
        sealed
            .iter()
            .map(|c| c.changeset.as_ref().and_then(|v| v.subject.as_deref()))
            .collect::<Vec<_>>(),
        [Some("a"), Some("z")]
    );
    let mut log = vec![
        turn(1, &turns[0].ddl, Vec::new()),
        turn(2, &[], sealed.clone()),
    ];
    let expect = direct_fk(&[FK_SCHEMA[0], FK_SCHEMA[1], inserts[0], inserts[1]]);
    let live = store_after(&sealer, &log);
    assert_eq!(store_fk(&live), expect, "live apply");
    assert_eq!(
        store_fk(&store_after(&sealer, &from_log(&log))),
        expect,
        "restart"
    );
    let blocked = live.erasure_blocked("z").unwrap().unwrap();
    assert!(blocked.contains("line"), "{blocked}");
    assert!(live.erasure_blocked("a").unwrap().is_none());

    let key_version = sealer.erase("a", 3).unwrap();
    log.push(committed(
        3,
        Record::Erasure(pb::Erasure {
            epoch: 1,
            subject: "a".into(),
            key_version,
            ..Default::default()
        }),
    ));
    live.apply(&log[2..])
        .expect("erasing the child must still apply");
    assert_eq!(store_fk(&live), (vec![(1, "z".into())], vec![]));
    for change in &sealed {
        let value = change.changeset.as_ref().unwrap();
        match sealer.open(value) {
            Opened::Value(bytes) => {
                assert_eq!(value.subject.as_deref(), Some("z"));
                let rows = changeset_rows(&bytes).unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].table, "account");
            }
            Opened::Erased { subject } => assert_eq!(subject, "a"),
            Opened::Unreadable { subject, why } => panic!("{subject}: {why}"),
        }
    }
    assert_eq!(
        store_fk(&store_after(&sealer, &from_log(&log))),
        store_fk(&live),
        "restart after erasure"
    );
}

/// Issue #242: delete the child for `z` and the parent for `a` in one turn.
/// Apply used to delete `a` first. A row of another subject stays.
#[test]
fn a_cross_subject_parent_delete_commits_and_survives_restart() {
    let setup = [
        "INSERT INTO account(id, _subject) VALUES (1, 'a')",
        "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'z')",
        "INSERT INTO account(id, _subject) VALUES (2, 'keep')",
    ];
    let deletes = [
        "DELETE FROM line WHERE id = 1",
        "DELETE FROM account WHERE id = 1",
    ];
    let turns = guest_turns(&[FK_SCHEMA, &setup, &deletes]);
    let delete = &turns[2].changesets;
    assert_eq!(subject_names(delete), [Some("a"), Some("z")]);
    for (subject, cs) in delete {
        let rows = changeset_rows(cs).unwrap();
        assert_eq!(rows.len(), 1, "{subject:?}");
        assert_eq!(rows[0].op, "delete");
        assert_eq!(
            rows[0].table,
            match subject.as_deref() {
                Some("a") => "account",
                Some("z") => "line",
                other => panic!("unexpected subject {other:?}"),
            }
        );
    }
    let log: Vec<Committed> = turns
        .iter()
        .enumerate()
        .map(|(i, t)| turn(i as u64 + 1, &t.ddl, sealable_changes(t.changesets.clone())))
        .collect();
    let expect = direct_fk(&[
        FK_SCHEMA[0],
        FK_SCHEMA[1],
        setup[0],
        setup[1],
        setup[2],
        deletes[0],
        deletes[1],
    ]);
    let sealer = Arc::new(Sealer::plain());
    assert_eq!(store_fk(&store_after(&sealer, &log)), expect, "live apply");
    assert_eq!(
        store_fk(&store_after(&sealer, &from_log(&log))),
        expect,
        "restart"
    );
    assert_eq!(expect.0, [(2, "keep".into())]);
    assert!(expect.1.is_empty());
}

#[test]
fn a_full_actor_database_keeps_the_apply_error_and_replays_after_space_is_freed() {
    use rusqlite::{DEFAULT_NAME, FileControl, MAIN_DB, serialize::Data};

    let mut turns = guest_turns(&[
        &[SCHEMA],
        &["INSERT INTO notes(body) VALUES (zeroblob(65536))"],
    ]);
    let insert = turn(2, &[], sealable_changes(turns.pop().unwrap().changesets));
    for at_release in [false, true] {
        let store = Store::memory().unwrap();
        store.apply(&[turn(1, &turns[0].ddl, vec![])]).unwrap();
        let db = store.sql.get("notes/n").unwrap();
        {
            let mut actor = db.lock().unwrap();
            let conn = &mut actor.conn;
            if at_release {
                let Data::Owned(image) = conn.serialize(MAIN_DB).unwrap() else {
                    panic!("expected an ordinary in-memory database");
                };
                conn.deserialize(MAIN_DB, image, false).unwrap();
                conn.file_control(DEFAULT_NAME, FileControl::SizeLimit(&mut 0))
                    .unwrap();
                conn.pragma_update(None, "cache_spill", false).unwrap();
            } else {
                conn.pragma_update(None, "max_page_count", 1).unwrap();
            }
        }
        let err = store.apply(std::slice::from_ref(&insert)).unwrap_err();
        let StoreError::SqlStorage {
            context,
            source: ApplyError::Sqlite { operation, source },
        } = &err
        else {
            panic!("expected a storage failure: {err}");
        };
        assert!(context.contains("notes/n at lsn 2"), "{err}");
        assert_eq!(
            source.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        assert_eq!(
            operation,
            if at_release {
                "release SQL apply"
            } else {
                "changeset apply"
            }
        );
        assert!(
            err.to_string().contains("database or disk is full"),
            "{err}"
        );
        assert_eq!(actor_applied(&store), 1);
        assert_eq!(store.db().applied_lsn().unwrap(), 1);
        assert!(rows(&store).is_empty());
        {
            let actor = db.lock().unwrap();
            assert!(actor.conn.is_autocommit());
            if at_release {
                actor
                    .conn
                    .file_control(DEFAULT_NAME, FileControl::SizeLimit(&mut 1_048_576))
                    .unwrap();
            } else {
                actor
                    .conn
                    .pragma_update(None, "max_page_count", 256)
                    .unwrap();
            }
        }
        store.apply(std::slice::from_ref(&insert)).unwrap();
        assert_eq!(actor_applied(&store), 2);
        assert_eq!(
            select::<i64, i64>(&store, "SELECT id, length(body) FROM notes"),
            [(1, 65536)]
        );
    }
}

#[test]
fn an_extended_io_error_during_sql_apply_is_not_corruption() {
    use rusqlite::{ffi, functions::FunctionFlags};

    let store = Store::memory().unwrap();
    let db = store.sql.get("notes/n").unwrap();
    db.lock()
        .unwrap()
        .conn
        .create_scalar_function("io_failure", 0, FunctionFlags::SQLITE_INNOCUOUS, |_| {
            Err::<i64, _>(rusqlite::Error::SqliteFailure(
                ffi::Error::new(ffi::SQLITE_IOERR_WRITE),
                None,
            ))
        })
        .unwrap();
    let mut turns = guest_turns(&[&[SCHEMA], &["INSERT INTO notes(body) VALUES ('row')"]]);
    let schema = SCHEMA.replace("NOT NULL", "NOT NULL CHECK(io_failure())");
    store.apply(&[turn(1, &[schema], vec![])]).unwrap();
    let insert = turn(2, &[], sealable_changes(turns.pop().unwrap().changesets));
    let err = store.apply(&[insert]).unwrap_err();
    assert!(
        matches!(&err, StoreError::SqlStorage { source: ApplyError::Sqlite { source, .. }, .. }
        if source.sqlite_extended_error_code() == Some(ffi::SQLITE_IOERR_WRITE)),
        "{err}"
    );
    assert_eq!(actor_applied(&store), 1);
    assert!(rows(&store).is_empty());
    assert!(db.lock().unwrap().conn.is_autocommit());
}

/// A --no-pii fork decodes rows before applying them. An iterator error
/// after the first row must not turn it into the entire changeset (#1764).
#[test]
fn a_truncated_changeset_does_not_advance_the_applied_lsn() {
    let turns = guest_turns(&[
        &[SCHEMA],
        &["INSERT INTO notes(body) VALUES ('first'), ('second')"],
    ]);
    let mut changes = turns[1].changesets.clone();
    changes[0].1.pop();
    let bad = from_log(&[turn(2, &[], sealable_changes(changes))]);
    let good = turn(2, &[], sealable_changes(turns[1].changesets.clone()));
    for rewrite in [false, true] {
        let store = Store::memory().unwrap();
        if rewrite {
            store.set_sql_rewrite(|_, _| b"masked".to_vec());
        }
        store.apply(&[turn(1, &turns[0].ddl, vec![])]).unwrap();
        let err = store.apply(&bad).unwrap_err();
        assert!(matches!(err, StoreError::Corrupt(_)), "{err}");
        assert!(rows(&store).is_empty());
        assert_eq!(actor_applied(&store), 1);
        assert_eq!(store.db().applied_lsn().unwrap(), 1);

        store.apply(std::slice::from_ref(&good)).unwrap();
        let bodies = if rewrite {
            ["masked", "masked"]
        } else {
            ["first", "second"]
        };
        assert_eq!(rows(&store), bodies.map(|body| row(body, "user:1")));
        assert_eq!(actor_applied(&store), 2);
    }
}

/// Issue #242: combining the changesets must not hide a conflict that is
/// still there. The apply rolls back, and a restart of that record fails
/// the same way.
#[test]
fn a_combined_changeset_conflict_fails_closed() {
    let turns = guest_turns(&[
        FK_SCHEMA,
        &["INSERT INTO account(id, _subject) VALUES (99, 'z')"],
        &[
            "INSERT INTO account(id, _subject) VALUES (1, 'z')",
            "INSERT INTO line(id, account_id, _subject) VALUES (1, 99, 'a')",
        ],
    ]);
    assert_eq!(subject_names(&turns[2].changesets), [Some("a"), Some("z")]);
    let sealer = Arc::new(Sealer::plain());
    let log = [
        turn(1, &turns[0].ddl, Vec::new()),
        turn(2, &[], sealable_changes(turns[2].changesets.clone())),
    ];
    let live = store_after(&sealer, &log[..1]);
    let again = from_log(&log[1..]);
    for record in [&log[1..], again.as_slice()] {
        let err = live.apply(record).unwrap_err();
        assert!(
            matches!(&err, StoreError::Corrupt(msg) if msg.contains("FOREIGN_KEY")),
            "a remaining foreign-key conflict must fail closed: {err}"
        );
        assert_eq!(store_fk(&live), (vec![], vec![]));
        assert_eq!(actor_applied(&live), 1);
        let db = live.sql.get("notes/n").unwrap();
        assert!(
            db.lock().unwrap().conn.is_autocommit(),
            "a failed apply left a transaction open"
        );
    }
}

const PARENT_SECRET: &str = "SECRET-user-1-7f3a";

const NOTE_SCHEMA: &[&str] = &[
    "CREATE TABLE account (id INTEGER PRIMARY KEY, note TEXT NOT NULL, _subject TEXT)",
    "CREATE TABLE line (id INTEGER PRIMARY KEY, \
     account_id INTEGER NOT NULL REFERENCES account(id), _subject TEXT)",
];

fn file_store(dir: &std::path::Path) -> Arc<Store> {
    std::fs::create_dir_all(dir).unwrap();
    Store::open(
        rusqlite::Connection::open(dir.join("state.db")).unwrap(),
        kronik_store::sql::SqlPool::new(
            Arc::new(kronik_store::sql::FileOpener {
                root: dir.join("sql"),
            }),
            4,
        ),
    )
    .unwrap()
}

fn actor_hash(store: &Store) -> String {
    let db = store.sql.get("notes/n").unwrap();
    db.lock().unwrap().canonical_hash().unwrap()
}

fn db_holds_secret(dir: &std::path::Path) -> bool {
    let path = kronik_store::sql::actor_file(&dir.join("sql"), "notes/n");
    let mut bytes = std::fs::read(&path).unwrap_or_default();
    if let Ok(wal) = std::fs::read(format!("{}-wal", path.display())) {
        bytes.extend(wal);
    }
    holds(&bytes, PARENT_SECRET)
}

fn account_notes(store: &Store) -> Vec<(String, String)> {
    select(store, "SELECT note, _subject FROM account ORDER BY id")
}

fn erasure_of(lsn: u64, subject: &str, key_version: u32) -> Committed {
    committed(
        lsn,
        Record::Erasure(pb::Erasure {
            epoch: 1,
            subject: subject.into(),
            key_version,
            ..Default::default()
        }),
    )
}

fn sealed_log(sealer: &Sealer, turns: &[TurnSql]) -> Vec<Committed> {
    turns
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let lsn = (i + 1) as u64;
            let changes = if t.changesets.is_empty() {
                Vec::new()
            } else {
                seal_changes(sealer, &t.changesets, lsn)
            };
            turn(lsn, &t.ddl, changes)
        })
        .collect()
}

/// Issue #1278: a parent for `user:1` and a child for `user:2`, then the
/// child is deleted and `user:1` is erased. A rebuild cannot open the
/// parent's changeset. It used to fail the foreign-key check on the child
/// insert and never reach the delete.
#[test]
fn an_erased_parent_insert_rebuilds_after_the_child_is_deleted() {
    let account =
        format!("INSERT INTO account(id, note, _subject) VALUES (1, '{PARENT_SECRET}', 'user:1')");
    let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')";
    let delete = "DELETE FROM line WHERE id = 1";
    let turns = guest_turns(&[NOTE_SCHEMA, &[account.as_str(), line], &[delete]]);
    let sealer = sealer_on(9);
    let mut log = sealed_log(&sealer, &turns);
    let live_dir = tempfile::tempdir().unwrap();
    let live = file_store(live_dir.path());
    live.set_sealer(sealer.clone());
    live.apply(&log).unwrap();
    assert_eq!(
        account_notes(&live),
        [(PARENT_SECRET.into(), "user:1".into())]
    );
    assert!(store_fk(&live).1.is_empty(), "the child is deleted");

    let key_version = sealer.erase("user:1", 4).unwrap();
    log.push(erasure_of(4, "user:1", key_version));
    live.apply(&log[3..]).unwrap();
    assert!(account_notes(&live).is_empty(), "live: user:1 is gone");
    assert!(store_fk(&live).1.is_empty(), "live: the line is gone");
    let hash = actor_hash(&live);

    let rebuilt_dir = tempfile::tempdir().unwrap();
    let rebuilt = file_store(rebuilt_dir.path());
    rebuilt.set_sealer(sealer.clone());
    rebuilt.apply(&from_log(&log)).unwrap();
    assert_eq!(actor_hash(&rebuilt), hash, "rebuild");
    assert!(account_notes(&rebuilt).is_empty());
    assert!(
        !db_holds_secret(rebuilt_dir.path()),
        "erased plaintext written"
    );

    // The delete is a later batch, after the process that applied the insert
    // is gone. The omission has to survive in the actor file.
    let split_dir = tempfile::tempdir().unwrap();
    {
        let split = file_store(split_dir.path());
        split.set_sealer(sealer.clone());
        split.apply(&from_log(&log[..2])).unwrap();
        assert!(
            account_notes(&split).is_empty(),
            "the omitted parent was written"
        );
        assert!(!db_holds_secret(split_dir.path()));
        assert_eq!(
            store_fk(&split).1.len(),
            1,
            "the child is kept until its delete"
        );
    }
    let split = file_store(split_dir.path());
    split.set_sealer(sealer.clone());
    split.apply(&from_log(&log[2..])).unwrap();
    assert_eq!(actor_hash(&split), hash, "rebuild across a restart");
    assert!(!db_holds_secret(split_dir.path()));
}

/// The child is inserted and deleted in the turn that inserts the parent,
/// and the parent is erased afterwards.
#[test]
fn an_erased_parent_rebuilds_when_the_child_is_deleted_in_the_same_turn() {
    let account =
        format!("INSERT INTO account(id, note, _subject) VALUES (1, '{PARENT_SECRET}', 'user:1')");
    let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')";
    let delete = "DELETE FROM line WHERE id = 1";
    let turns = guest_turns(&[NOTE_SCHEMA, &[account.as_str(), line, delete]]);
    let sealer = sealer_on(8);
    let mut log = sealed_log(&sealer, &turns);
    let live = Store::memory().unwrap();
    live.set_sealer(sealer.clone());
    live.apply(&log).unwrap();
    let key_version = sealer.erase("user:1", 3).unwrap();
    log.push(erasure_of(3, "user:1", key_version));
    live.apply(&log[2..]).unwrap();
    assert!(account_notes(&live).is_empty());
    assert!(store_fk(&live).1.is_empty());

    let dir = tempfile::tempdir().unwrap();
    let rebuilt = file_store(dir.path());
    rebuilt.set_sealer(sealer.clone());
    rebuilt.apply(&from_log(&log)).unwrap();
    assert_eq!(actor_hash(&rebuilt), actor_hash(&live));
    assert!(!db_holds_secret(dir.path()));
}

/// The parent is its own turn. The child's insert is the one that fails the
/// foreign key, because the omitted changeset is not in that record.
#[test]
fn an_earlier_erased_parent_insert_rebuilds_after_the_child_is_deleted() {
    let account =
        format!("INSERT INTO account(id, note, _subject) VALUES (1, '{PARENT_SECRET}', 'user:1')");
    let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')";
    let delete = "DELETE FROM line WHERE id = 1";
    let turns = guest_turns(&[NOTE_SCHEMA, &[account.as_str()], &[line], &[delete]]);
    let sealer = sealer_on(7);
    let mut log = sealed_log(&sealer, &turns);
    let live = Store::memory().unwrap();
    live.set_sealer(sealer.clone());
    live.apply(&log).unwrap();
    let key_version = sealer.erase("user:1", 5).unwrap();
    log.push(erasure_of(5, "user:1", key_version));
    live.apply(&log[4..]).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let rebuilt = file_store(dir.path());
    rebuilt.set_sealer(sealer.clone());
    for record in from_log(&log) {
        rebuilt.apply(std::slice::from_ref(&record)).unwrap();
    }
    assert_eq!(actor_hash(&rebuilt), actor_hash(&live));
    assert!(account_notes(&rebuilt).is_empty());
    assert!(!db_holds_secret(dir.path()));
}

/// The child is never deleted. The erasure is in the log anyway. Rebuild
/// stays `STORAGE_CORRUPT`, and the erasure is not applied.
#[test]
fn a_forced_erasure_of_a_referenced_parent_stays_corrupt() {
    let account =
        format!("INSERT INTO account(id, note, _subject) VALUES (1, '{PARENT_SECRET}', 'user:1')");
    let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')";
    let turns = guest_turns(&[NOTE_SCHEMA, &[account.as_str(), line]]);
    let sealer = sealer_on(6);
    let mut log = sealed_log(&sealer, &turns);
    let key_version = sealer.erase("user:1", 3).unwrap();
    log.push(erasure_of(3, "user:1", key_version));
    let records = from_log(&log);

    let dir = tempfile::tempdir().unwrap();
    let rebuilt = file_store(dir.path());
    rebuilt.set_sealer(sealer.clone());
    for _ in 0..2 {
        let err = rebuilt.apply(&records).unwrap_err();
        assert!(
            matches!(&err, StoreError::Corrupt(msg) if msg.contains("foreign key still fails")),
            "{err}"
        );
        assert_eq!(actor_applied(&rebuilt), 2, "the erasure was applied");
        assert!(account_notes(&rebuilt).is_empty(), "erased parent written");
        assert!(!db_holds_secret(dir.path()));
        let db = rebuilt.sql.get("notes/n").unwrap();
        assert!(db.lock().unwrap().conn.is_autocommit());
    }
}

const ALICE_SECRET: &str = "SECRET-alice-4b2d";

/// Bob's account and Carol's line referencing it, then Alice's account,
/// with Alice's erasure, the line's delete and Bob's erasure after them, as
/// numbered in the log. `delete` false leaves the line in place. `live`
/// applies each record before the next key is erased, as the node did.
fn two_omitted_parents(sealer: &Sealer, delete: bool, live: Option<&Store>) -> Vec<Committed> {
    let bob = format!(
        "INSERT INTO account(id, note, _subject) VALUES (1, '{PARENT_SECRET}', 'user:bob')"
    );
    let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:carol')";
    let alice = format!(
        "INSERT INTO account(id, note, _subject) VALUES (2, '{ALICE_SECRET}', 'user:alice')"
    );
    let (first, second) = ([bob.as_str(), line], [alice.as_str()]);
    let delete_line: &[&str] = &["DELETE FROM line WHERE id = 1"];
    let steps = [NOTE_SCHEMA, &first, &second, delete_line];
    let turns = guest_turns(&steps[..if delete { 4 } else { 3 }]);
    let at = |lsn: u64, t: &TurnSql| {
        let changes = if t.changesets.is_empty() {
            Vec::new()
        } else {
            seal_changes(sealer, &t.changesets, lsn)
        };
        turn(lsn, &t.ddl, changes)
    };
    let apply = |records: &[Committed]| {
        if let Some(live) = live {
            live.apply(records).unwrap();
        }
    };
    let mut log: Vec<Committed> = turns[..3]
        .iter()
        .enumerate()
        .map(|(i, t)| at(i as u64 + 1, t))
        .collect();
    apply(&log);
    let alice_version = sealer.erase("user:alice", 4).unwrap();
    log.push(erasure_of(4, "user:alice", alice_version));
    if delete {
        log.push(at(5, &turns[3]));
    }
    apply(&log[3..]);
    let lsn = log.len() as u64 + 1;
    let bob_version = sealer.erase("user:bob", lsn).unwrap();
    log.push(erasure_of(lsn, "user:bob", bob_version));
    apply(&log[log.len() - 1..]);
    log
}

fn holds_alice(dir: &std::path::Path) -> bool {
    let path = kronik_store::sql::actor_file(&dir.join("sql"), "notes/n");
    let mut bytes = std::fs::read(&path).unwrap_or_default();
    if let Ok(wal) = std::fs::read(format!("{}-wal", path.display())) {
        bytes.extend(wal);
    }
    holds(&bytes, ALICE_SECRET)
}

/// Issue #1453: Alice's erasure is applied while Carol's line still
/// references Bob's account. A rebuild omits both accounts, so that
/// violation is still there at Alice's erasure. It is Bob's, whose erasure
/// is later in the log, and the line is deleted before it.
#[test]
fn an_erasure_rebuilds_while_another_omitted_subjects_child_is_present() {
    let sealer = sealer_on(5);
    let live_dir = tempfile::tempdir().unwrap();
    let live = file_store(live_dir.path());
    live.set_sealer(sealer.clone());
    let log = two_omitted_parents(&sealer, true, Some(&live));
    assert!(account_notes(&live).is_empty());
    assert!(store_fk(&live).1.is_empty());
    let hash = actor_hash(&live);

    let dir = tempfile::tempdir().unwrap();
    let rebuilt = file_store(dir.path());
    rebuilt.set_sealer(sealer.clone());
    rebuilt.apply(&from_log(&log)).unwrap();
    assert_eq!(actor_hash(&rebuilt), hash, "rebuild");
    assert_eq!(actor_applied(&rebuilt), 6);
    assert!(account_notes(&rebuilt).is_empty());
    assert!(store_fk(&rebuilt).1.is_empty(), "the line is deleted");
    assert!(!db_holds_secret(dir.path()) && !holds_alice(dir.path()));

    // Stopped after any record and continued in a new process: the
    // omissions are remembered in the actor file.
    for cut in 1..log.len() {
        let dir = tempfile::tempdir().unwrap();
        {
            let first = file_store(dir.path());
            first.set_sealer(sealer.clone());
            first.apply(&from_log(&log[..cut])).unwrap();
        }
        let second = file_store(dir.path());
        second.set_sealer(sealer.clone());
        second.apply(&from_log(&log[cut..])).unwrap();
        assert_eq!(actor_hash(&second), hash, "rebuild cut after {cut}");
        assert!(!db_holds_secret(dir.path()) && !holds_alice(dir.path()));
    }
}

/// The line is never deleted. Alice's erasure is applied, because Bob's
/// omitted account can be the missing parent until Bob's erasure. That one
/// is `STORAGE_CORRUPT` and not applied.
#[test]
fn the_last_omitted_subjects_erasure_stays_corrupt() {
    let sealer = sealer_on(4);
    let records = from_log(&two_omitted_parents(&sealer, false, None));
    let dir = tempfile::tempdir().unwrap();
    let rebuilt = file_store(dir.path());
    rebuilt.set_sealer(sealer.clone());
    for _ in 0..2 {
        let err = rebuilt.apply(&records).unwrap_err();
        assert!(
            matches!(&err, StoreError::Corrupt(msg)
                if msg.contains("foreign key still fails") && msg.contains("lsn 5")),
            "{err}"
        );
        assert_eq!(actor_applied(&rebuilt), 4, "Alice's erasure only");
        assert_eq!(store_fk(&rebuilt).1.len(), 1, "the line is kept");
        assert!(!db_holds_secret(dir.path()) && !holds_alice(dir.path()));
        let db = rebuilt.sql.get("notes/n").unwrap();
        assert!(db.lock().unwrap().conn.is_autocommit());
    }
}

/// A foreign key the omitted subject could not have satisfied is not applied.
#[test]
fn an_omitted_subject_does_not_apply_an_unexplained_foreign_key() {
    let schema = [
        "CREATE TABLE parent (id INTEGER PRIMARY KEY)",
        "CREATE TABLE child (id INTEGER PRIMARY KEY, \
         parent_id INTEGER NOT NULL REFERENCES parent(id), _subject TEXT)",
        "INSERT INTO parent(id) VALUES (1)",
    ];
    let turns = guest_turns(&[
        &schema,
        &["INSERT INTO child(id, parent_id, _subject) VALUES (1, 1, 'user:2')"],
    ]);
    let mut dst = SqlActor::open(&MemOpener, "notes/unexplained").unwrap();
    dst.apply(
        &TurnSql {
            ddl: turns[0].ddl.clone(),
            ..TurnSql::default()
        },
        1,
        &BTreeSet::new(),
    )
    .unwrap();
    let err = dst
        .apply(
            &TurnSql {
                changesets: turns[1].changesets.clone(),
                ..TurnSql::default()
            },
            2,
            &BTreeSet::from(["user:1".to_string()]),
        )
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("not an omitted erased subject's row"),
        "{err}"
    );
    assert_eq!(dst.applied_lsn().unwrap(), 1);
    dst.set_host();
    let n: i64 = dst
        .conn
        .query_row("SELECT count(*) FROM child", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0, "the unexplained insert was applied");
    assert!(dst.conn.is_autocommit());
}

/// A non-foreign-key conflict is not kept just because some subject was omitted.
#[test]
fn an_omitted_subject_does_not_apply_a_non_foreign_key_conflict() {
    let schema = ["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)"];
    let turns = guest_turns(&[
        &schema,
        &["INSERT INTO notes(id, body, _subject) VALUES (1, 'x', 'user:2')"],
        &["UPDATE notes SET body = 'y' WHERE id = 1"],
    ]);
    let mut dst = SqlActor::open(&MemOpener, "notes/notfound").unwrap();
    dst.apply(&turns[0], 1, &BTreeSet::new()).unwrap();
    let err = dst
        .apply(&turns[2], 2, &BTreeSet::from(["user:1".to_string()]))
        .unwrap_err();
    assert!(
        matches!(
            err,
            ApplyError::Conflict {
                kind: rusqlite::ffi::SQLITE_CHANGESET_NOTFOUND,
                ..
            }
        ),
        "{err}"
    );
    assert_eq!(dst.applied_lsn().unwrap(), 1);
    dst.set_host();
    let n: i64 = dst
        .conn
        .query_row("SELECT count(*) FROM notes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}
