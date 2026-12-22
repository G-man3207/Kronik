//! M1 SQL acceptance checks on the real module (ported from spike E).

use std::collections::BTreeSet;

use rusqlite::types::Value;

use super::*;

fn opts(seed: u8, time_ms: i64, migrate: bool) -> TurnOpts {
    TurnOpts {
        seed: [seed; 32],
        time_ms,
        default_subject: None,
        migrate,
        sql_budget: 50_000_000,
        max_bytes: 0,
    }
}

fn actor(name: &str) -> SqlActor {
    SqlActor::open(&MemOpener, name).unwrap()
}

/// Runs one turn and applies it when every statement succeeded; returns the
/// turn and the results.
fn commit(
    a: &mut SqlActor,
    o: &TurnOpts,
    stmts: &[&str],
    lsn: u64,
) -> (TurnSql, Vec<SqlResult<Rows>>) {
    a.begin_turn(o).unwrap();
    let res: Vec<_> = stmts.iter().map(|q| a.query(q, &[])).collect();
    let ok = res.iter().all(Result::is_ok);
    let t = a.end_turn(ok).unwrap();
    if ok {
        a.apply(&t, lsn, &BTreeSet::new()).unwrap();
    }
    (t, res)
}

/// [`commit`], asserting that every statement succeeded.
#[track_caller]
fn commit_ok(a: &mut SqlActor, o: &TurnOpts, stmts: &[&str], lsn: u64) -> TurnSql {
    let (t, res) = commit(a, o, stmts, lsn);
    assert!(res.iter().all(|r| r.is_ok()), "{res:?}");
    t
}

const SCHEMA: &[&str] = &[
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
     _subject TEXT DEFAULT (kronik_subject()))",
    "ALTER TABLE notes ADD COLUMN tag TEXT",
    "CREATE INDEX notes_body ON notes(body)",
];

#[test]
fn ddl_is_recorded_and_a_rebuild_has_the_same_hash() {
    let mut live = actor("live");
    let mut log = Vec::new();
    let t = commit_ok(&mut live, &opts(1, 1_000, true), SCHEMA, 1);
    assert_eq!(t.ddl, SCHEMA);
    log.push(t);
    for i in 0..20u64 {
        let mut o = opts(i as u8, 2_000 + i as i64, false);
        o.default_subject = Some(format!("user:{}", i % 3));
        let stmts = [
            format!(
                "INSERT INTO notes(body, tag) VALUES ('note {i}', 't{}')",
                i % 2
            ),
            "UPDATE notes SET tag = 'x' WHERE id % 5 = 0".to_string(),
            format!("DELETE FROM notes WHERE id = {}", i / 2),
        ];
        let stmts: Vec<&str> = stmts.iter().map(String::as_str).collect();
        let t = commit_ok(&mut live, &o, &stmts, i + 2);
        log.push(t);
    }
    let mut rebuilt = actor("rebuilt");
    for (i, t) in log.iter().enumerate() {
        rebuilt.apply(t, i as u64 + 1, &BTreeSet::new()).unwrap();
    }
    assert_eq!(
        live.canonical_hash().unwrap(),
        rebuilt.canonical_hash().unwrap()
    );
    assert_eq!(rebuilt.applied_lsn().unwrap(), 21);
    // Subjects come from the _subject column (default kronik_subject()).
    let q = "SELECT count(DISTINCT _subject) FROM notes";
    rebuilt.begin_turn(&opts(0, 0, false)).unwrap();
    let r = rebuilt.query(q, &[]).unwrap();
    rebuilt.end_turn(false).unwrap();
    assert_eq!(r.values[0][0], Value::Integer(3));
    // One changeset per subject.
    assert!(
        log[1..]
            .iter()
            .all(|t| t.changesets.iter().all(|(s, _)| s.is_some()))
    );
}

#[test]
fn changeset_readers_reject_a_truncated_second_row() {
    let mut a = actor("truncated");
    commit_ok(&mut a, &opts(1, 1, true), SCHEMA, 1);
    let t = commit_ok(
        &mut a,
        &opts(2, 2, false),
        &["INSERT INTO notes(body) VALUES ('first'), ('second')"],
        2,
    );
    let cs = &t.changesets[0].1;
    assert_eq!(ffi::changes(cs).unwrap().len(), 2);
    assert_eq!(ffi::tables(cs).unwrap(), BTreeSet::from(["notes".into()]));
    assert_eq!(ffi::split(cs, |_| Ok(())).unwrap().len(), 1);

    // The first row is complete. None of the readers may return that prefix.
    let short = &cs[..cs.len() - 1];
    let mut seen = 0;
    let split = ffi::split(short, |_| {
        seen += 1;
        Ok(())
    });
    assert_eq!(seen, 1);
    for err in [
        ffi::changes(short).unwrap_err(),
        ffi::tables(short).unwrap_err(),
    ] {
        assert_eq!(
            err.sqlite_error().unwrap().extended_code,
            rusqlite::ffi::SQLITE_CORRUPT
        );
    }
    assert_eq!(
        split.unwrap_err(),
        format!("sqlite3changeset_next: {}", rusqlite::ffi::SQLITE_CORRUPT)
    );
}

#[test]
fn ddl_outside_migrate_or_after_dml_is_denied() {
    let mut a = actor("ddl");
    commit(&mut a, &opts(1, 1, true), &SCHEMA[..1], 1);
    let (_, res) = commit(&mut a, &opts(1, 2, false), &["CREATE TABLE x (y)"], 2);
    assert!(
        matches!(&res[0], Err(SqlError::Denied(m)) if m.contains("only allowed in migrate")),
        "{res:?}"
    );
    let (_, res) = commit(
        &mut a,
        &opts(1, 3, true),
        &[
            "INSERT INTO notes(body) VALUES ('a')",
            "ALTER TABLE notes ADD COLUMN z",
        ],
        3,
    );
    assert!(res[0].is_ok());
    assert!(
        matches!(&res[1], Err(SqlError::Denied(m)) if m.contains("before the first DML")),
        "{res:?}"
    );
}

#[test]
fn random_and_now_are_deterministic() {
    let probe = |seed: u8, time: i64| {
        let mut a = actor("probe");
        commit(&mut a, &opts(1, 1, true), &["CREATE TABLE t (x)"], 1);
        a.begin_turn(&opts(seed, time, false)).unwrap();
        let out: Vec<_> = [
            "SELECT random(), hex(randomblob(8))",
            "SELECT datetime('now'), strftime('%s','now'), date('now','localtime')",
            "SELECT julianday('now')",
        ]
        .iter()
        .map(|q| a.query(q, &[]).unwrap().values)
        .collect();
        a.end_turn(false).unwrap();
        out
    };
    let a = probe(7, 1_761_300_000_000);
    assert_eq!(a, probe(7, 1_761_300_000_000));
    assert_ne!(a[0], probe(8, 1_761_300_000_000)[0]);
    assert_eq!(a[1][0][0], Value::Text("2025-10-24 10:00:00".into()));
}

#[test]
fn storage_affecting_statements_are_denied() {
    let mut a = actor("deny");
    commit(&mut a, &opts(1, 1, true), &SCHEMA[..1], 1);
    for q in [
        "SELECT load_extension('/tmp/x.so')",
        "ATTACH DATABASE '/tmp/other.db' AS other",
        "VACUUM",
        "ANALYZE",
        "PRAGMA journal_mode = DELETE",
        "PRAGMA synchronous = OFF",
        "PRAGMA foreign_keys = OFF",
        "PRAGMA writable_schema = ON",
        "BEGIN",
        "SAVEPOINT x",
        "CREATE TEMP TABLE scratch (x)",
        "SELECT * FROM _kronik_meta",
        "UPDATE notes SET _subject = 'user:9'",
    ] {
        a.begin_turn(&opts(2, 2, false)).unwrap();
        let r = a.query(q, &[]);
        a.end_turn(false).unwrap();
        assert!(matches!(r, Err(SqlError::Denied(_))), "{q} -> {r:?}");
    }
}

/// #1460: only TEMP objects are denied. A non-TEMP index, view and trigger
/// commit in `migrate`, and the trigger's effect on an ordinary turn is in
/// the changeset, so a rebuild (which applies with triggers off) has it once.
#[test]
fn only_temp_objects_are_denied() {
    let schema = [
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)",
        "CREATE TABLE copy (body TEXT)",
        "CREATE INDEX notes_body ON notes(body)",
        "CREATE VIEW bodies AS SELECT body FROM notes",
        "CREATE TRIGGER copy_body AFTER INSERT ON notes \
         BEGIN INSERT INTO copy(body) VALUES (new.body); END",
    ];
    let mut live = actor("objects");
    let schema_turn = commit_ok(&mut live, &opts(1, 1, true), &schema, 1);
    // A TEMP index needs a TEMP table, which is denied first.
    for q in [
        "CREATE TEMP TABLE scratch (x)",
        "CREATE TEMP VIEW scratch AS SELECT 1",
        "CREATE TEMP TRIGGER scratch AFTER INSERT ON notes BEGIN SELECT 1; END",
    ] {
        let (_, res) = commit(&mut live, &opts(2, 2, true), &[q], 2);
        assert!(
            matches!(&res[0], Err(SqlError::Denied(m)) if m.contains("TEMP")),
            "{q} -> {res:?}"
        );
    }
    let inserted = commit_ok(
        &mut live,
        &opts(3, 3, false),
        &["INSERT INTO notes(body) VALUES ('a')"],
        2,
    );
    let mut rebuilt = actor("objects-rebuilt");
    rebuilt.apply(&schema_turn, 1, &BTreeSet::new()).unwrap();
    rebuilt.apply(&inserted, 2, &BTreeSet::new()).unwrap();
    assert_eq!(table_texts(&mut rebuilt, "SELECT body FROM copy"), ["a"]);
    assert_eq!(table_texts(&mut rebuilt, "SELECT body FROM bodies"), ["a"]);
}

/// #1276: `_KRONIK_…` is reserved like `_kronik_…`, and a table already stored
/// under that spelling is still scrubbed, erased and included in the hash.
#[test]
fn a_case_variant_kronik_table_is_reserved_and_still_scrubbed() {
    let mut a = actor("case-deny");
    let before = a.canonical_hash().unwrap();
    a.set_host();
    a.conn
        .execute("UPDATE _kronik_meta SET v = 42 WHERE k = 'applied_lsn'", [])
        .unwrap();
    assert_eq!(
        a.canonical_hash().unwrap(),
        before,
        "_kronik_meta must stay out of the hash"
    );
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"],
        1,
    );
    for q in [
        "CREATE TABLE \"_KRONIK_notes\" (body TEXT)",
        "CREATE TABLE _KRONIK_notes (body TEXT)",
        "CREATE TABLE _kronik_meta (x)",
    ] {
        a.begin_turn(&opts(2, 2, true)).unwrap();
        let err = a.query(q, &[]).unwrap_err();
        a.end_turn(false).unwrap();
        assert!(
            matches!(&err, SqlError::Denied(m) if m.contains("_kronik")),
            "{q} -> {err:?}"
        );
    }
    commit_ok(
        &mut a,
        &opts(3, 3, true),
        &["ALTER TABLE notes RENAME TO pages"],
        2,
    );
    for q in [
        "ALTER TABLE pages RENAME TO \"_KRONIK_notes\"",
        "ALTER TABLE pages RENAME TO _KRONIK_pages",
        "ALTER TABLE pages RENAME TO \"_kronik_hidden\"",
    ] {
        let (_, res) = commit(&mut a, &opts(4, 4, true), &[q], 3);
        assert!(
            matches!(&res[0], Err(SqlError::Denied(m)) if m.contains("_kronik")),
            "{q} -> {res:?}"
        );
    }
    a.set_host();
    let still_pages: i64 = a
        .conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'pages'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(still_pages, 1, "a denied rename must not stick");
    a.conn
        .execute_batch(
            "CREATE TABLE \"_KRONIK_notes\" (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)",
        )
        .unwrap();
    a.begin_turn(&opts(5, 5, false)).unwrap();
    let read = a.query("SELECT body FROM \"_KRONIK_notes\"", &[]);
    a.end_turn(false).unwrap();
    assert!(matches!(read, Err(SqlError::Denied(_))), "{read:?}");
    a.begin_turn(&opts(6, 6, false)).unwrap();
    let write = a.query(
        "INSERT INTO \"_KRONIK_notes\" (body) VALUES ('secret-value')",
        &[],
    );
    a.end_turn(false).unwrap();
    assert!(matches!(write, Err(SqlError::Denied(_))), "{write:?}");
    a.begin_turn(&opts(7, 7, true)).unwrap();
    let rename = a.query("ALTER TABLE \"_KRONIK_notes\" RENAME TO notes", &[]);
    a.end_turn(false).unwrap();
    assert!(matches!(rename, Err(SqlError::Denied(_))), "{rename:?}");

    let secret = "sk-live-0123456789";
    let schema = "CREATE TABLE \"_KRONIK_notes\" (\
         id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
         _subject TEXT DEFAULT (kronik_subject()))";
    let mut src = actor("case-src");
    src.set_host();
    src.conn.execute_batch(schema).unwrap();
    src.begin_turn(&opts(2, 2, false)).unwrap();
    src.conn
        .execute(
            "INSERT INTO \"_KRONIK_notes\" (body, _subject) VALUES (?1, 'user:1')",
            [secret],
        )
        .unwrap();
    src.scrub(&[("api", secret.as_bytes())]).unwrap();
    let captured = src.end_turn(true).unwrap();
    assert_eq!(captured.changesets.len(), 1, "{captured:?}");
    assert_eq!(captured.changesets[0].0.as_deref(), Some("user:1"));
    assert!(
        !holds(&captured.changesets[0].1, secret.as_bytes()),
        "the changeset kept the secret"
    );
    let turn = TurnSql {
        ddl: vec![schema.to_string()],
        changesets: captured.changesets,
        ..TurnSql::default()
    };
    let mut live = actor("case-live");
    live.apply(&turn, 2, &BTreeSet::new()).unwrap();
    assert_ne!(
        live.canonical_hash().unwrap(),
        actor("case-empty").canonical_hash().unwrap(),
        "the case-variant table is missing from the hash"
    );
    live.set_host();
    let body: String = live
        .conn
        .query_row("SELECT body FROM \"_KRONIK_notes\"", [], |r| r.get(0))
        .unwrap();
    assert_eq!(body, "[secret:api]");
    assert_eq!(live.erase_subject("user:1", 3).unwrap(), 1);
    let left: i64 = live
        .conn
        .query_row("SELECT count(*) FROM \"_KRONIK_notes\"", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0, "erasure left the case-variant row");

    let mut rebuilt = actor("case-rebuilt");
    rebuilt.apply(&turn, 2, &BTreeSet::new()).unwrap();
    assert_eq!(rebuilt.erase_subject("user:1", 3).unwrap(), 1);
    assert_eq!(
        live.canonical_hash().unwrap(),
        rebuilt.canonical_hash().unwrap()
    );
}

/// #2133: a view, index or trigger under a `_kronik` name, in any case, or on
/// a `_kronik` table, is denied like a table and leaves no object. A scrubbed
/// write and an erasure after each attempt still apply.
#[test]
fn reserved_names_are_denied_for_views_indexes_and_triggers() {
    let secret = "sk-live-0123456789";
    let mut a = actor("reserved-objects");
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, \
           _subject TEXT DEFAULT (kronik_subject()))"],
        1,
    );
    let schema = |a: &SqlActor| -> Vec<(String, String)> {
        a.set_host();
        a.conn
            .prepare("SELECT type, name FROM sqlite_schema ORDER BY type, name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    let mut lsn = 1;
    for q in [
        "CREATE VIEW _kronik_scrubbed AS \
         SELECT '' AS name, zeroblob(32) AS value_hash WHERE 0",
        "CREATE VIEW \"_KRONIK_omitted\" AS SELECT 'user:1' AS subject",
        "CREATE INDEX _kronik_omitted ON notes(body)",
        "CREATE INDEX _Kronik_Notes ON notes(body)",
        "CREATE INDEX meta_v ON _kronik_meta(v)",
        "CREATE TRIGGER _kronik_scrubbed AFTER INSERT ON notes BEGIN SELECT 1; END",
        "CREATE TRIGGER \"_KRONIK_meta\" AFTER INSERT ON notes BEGIN SELECT 1; END",
        "CREATE TRIGGER meta_lsn AFTER UPDATE ON _kronik_meta BEGIN SELECT 1; END",
    ] {
        let before = schema(&a);
        let (_, res) = commit(&mut a, &opts(2, 2, true), &[q], lsn);
        assert!(
            matches!(&res[0], Err(SqlError::Denied(m)) if m.contains("_kronik")),
            "{q} -> {res:?}"
        );
        assert_eq!(schema(&a), before, "{q} left an object");

        let mut o = opts(3, 3, false);
        o.default_subject = Some("user:1".into());
        a.begin_turn(&o).unwrap();
        a.execute(
            "INSERT INTO notes(body) VALUES (?1)",
            &[Value::Text(secret.into())],
        )
        .unwrap();
        a.scrub(&[("api", secret.as_bytes())]).unwrap();
        let t = a.end_turn(true).unwrap();
        assert!(
            t.changesets
                .iter()
                .all(|(_, cs)| !holds(cs, secret.as_bytes())),
            "after {q} the changeset kept the secret"
        );
        lsn += 1;
        a.apply(&t, lsn, &BTreeSet::new()).unwrap();
        lsn += 1;
        assert_eq!(a.erase_subject("user:1", lsn).unwrap(), 1, "after {q}");
    }
    assert_eq!(
        a.scrub_memory().0,
        [(
            "api".to_string(),
            *blake3::hash(secret.as_bytes()).as_bytes()
        )]
    );
}

/// #1456: v0.6.5 let a guest create `"_KRONIK_scrubbed"`, which SQLite takes
/// for `_kronik_scrubbed`. The host keeps its scrub memory in a table of its
/// own, and the guest table keeps its name, columns and place in the hash.
#[test]
fn a_case_variant_scrub_table_is_not_the_hosts_scrub_memory() {
    let dir = tempfile::tempdir().unwrap();
    let opener = FileOpener {
        root: dir.path().to_path_buf(),
    };
    let secret = "sk-live-0123456789";
    let id = (
        "api".to_string(),
        *blake3::hash(secret.as_bytes()).as_bytes(),
    );
    // A v0.6.5 migrate turn: the host replays its DDL, as a rebuild does.
    let mut log = vec![TurnSql {
        ddl: vec![
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)".into(),
            "CREATE TABLE \"_KRONIK_scrubbed\" (id INTEGER PRIMARY KEY)".into(),
        ],
        ..TurnSql::default()
    }];
    let mut a = SqlActor::open(&opener, "notes/n").unwrap();
    a.apply(&log[0], 1, &BTreeSet::new()).unwrap();
    for lsn in [2, 3] {
        // The second turn runs after a restart, with the secret remembered.
        drop(a);
        a = SqlActor::open(&opener, "notes/n").unwrap();
        a.begin_turn(&opts(lsn as u8, lsn as i64, false)).unwrap();
        a.execute(
            "INSERT INTO notes(body) VALUES (?1)",
            &[Value::Text(secret.into())],
        )
        .unwrap();
        a.scrub(&[("api", secret.as_bytes())]).unwrap();
        if lsn == 3 {
            assert_eq!(a.last_scrub_fullscan_steps, 0, "the restart scanned again");
        }
        let t = a.end_turn(true).unwrap();
        assert!(
            t.changesets
                .iter()
                .all(|(_, cs)| !holds(cs, secret.as_bytes())),
            "the changeset kept the secret"
        );
        a.apply(&t, lsn, &BTreeSet::new()).unwrap();
        assert_eq!(a.scrub_memory().0, std::slice::from_ref(&id));
        log.push(t);
    }
    a.set_host();
    let guest: (String, String) = a
        .conn
        .query_row(
            "SELECT name, (SELECT group_concat(name) FROM pragma_table_info(m.name)) \
             FROM sqlite_schema m WHERE name = '_kronik_scrubbed' COLLATE NOCASE",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(guest, ("_KRONIK_scrubbed".into(), "id".into()));
    let mut rebuilt = actor("rebuilt");
    for (i, t) in log.iter().enumerate() {
        rebuilt.apply(t, i as u64 + 1, &BTreeSet::new()).unwrap();
    }
    assert_eq!(
        a.canonical_hash().unwrap(),
        rebuilt.canonical_hash().unwrap(),
        "the live actor and its rebuild from the log differ"
    );
}

#[test]
fn physical_diagnostics_are_denied_in_guest_private_prepare_and_schema_replay() {
    let raw = rusqlite::Connection::open_in_memory().unwrap();
    for function in ["sqlite_filestat", "sqlite_walstat"] {
        let available: String = raw
            .query_row(
                &format!("SELECT {function}('__missing_kronik_schema__')"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(available, "{}", "the real pinned builtin must be enabled");
    }
    let root = tempfile::tempdir().unwrap();
    for pool in [
        SqlPool::new(Arc::new(MemOpener), 8),
        SqlPool::new(
            Arc::new(FileOpener {
                root: root.path().to_owned(),
            }),
            8,
        ),
    ] {
        let actor = pool.get("diagnostics/denied").unwrap();
        let mut actor = actor.lock().unwrap();
        actor
            .conn
            .execute_batch(
                "CREATE TABLE kept(id INTEGER PRIMARY KEY, value INTEGER NOT NULL);
             INSERT INTO kept VALUES(1,7);
             CREATE TABLE watched(id INTEGER PRIMARY KEY);",
            )
            .unwrap();
        for function in ["sqlite_filestat", "sqlite_walstat"] {
            let direct = format!("SELECT {function}('main')");
            assert!(
                actor.conn.prepare(&direct).is_err(),
                "host preparation must not bypass denial"
            );
            assert!(
                actor.conn.prepare_cached(&direct).is_err(),
                "private statement caching must not bypass denial"
            );
            for (setup, query) in [
                (String::new(), direct),
                (
                    String::new(),
                    format!("SELECT {}('main')", function.to_ascii_uppercase()),
                ),
                (
                    String::new(),
                    format!(
                        "WITH diagnostic(value) AS (SELECT {function}('main')) SELECT value FROM diagnostic"
                    ),
                ),
                (
                    format!("CREATE VIEW diagnostic_view AS SELECT {function}('main') AS value"),
                    "SELECT value FROM diagnostic_view".into(),
                ),
                (
                    format!(
                        "CREATE TRIGGER diagnostic_trigger AFTER INSERT ON watched BEGIN SELECT {function}('main'); END"
                    ),
                    "INSERT INTO watched VALUES(1)".into(),
                ),
            ] {
                actor.begin_turn(&opts(9, 9, true)).unwrap();
                let setup = if setup.is_empty() {
                    Ok(0)
                } else {
                    actor.execute(&setup, &[])
                };
                let result = setup.and_then(|_| {
                    actor.execute("UPDATE kept SET value=99 WHERE id=1", &[])?;
                    actor.query(&query, &[])
                });
                assert!(
                    matches!(&result,
                    Err(SqlError::Denied(message) | SqlError::Syntax(message))
                        if message.to_ascii_lowercase().contains(function)
                            && !message.contains("no such function")),
                    "{query}: {result:?}"
                );
                actor.end_turn(false).unwrap();
                actor.begin_turn(&opts(10, 10, false)).unwrap();
                let ordinary = actor.query(
                    "SELECT abs(-7), value, (SELECT count(*) FROM watched), 'sqlite_filestat', 'sqlite_walstat' FROM kept", &[],
                ).unwrap();
                assert_eq!(
                    ordinary.values,
                    vec![vec![
                        Value::Integer(7),
                        Value::Integer(7),
                        Value::Integer(0),
                        Value::Text("sqlite_filestat".into()),
                        Value::Text("sqlite_walstat".into())
                    ]]
                );
                actor.end_turn(false).unwrap();
            }
            let statement =
                format!("CREATE TABLE diagnostic_replay AS SELECT {function}('main') AS value");
            let replay = TurnSql {
                ddl: vec![statement],
                ..Default::default()
            };
            let error = actor.apply(&replay, 1, &BTreeSet::new()).unwrap_err();
            assert!(
                error.to_string().to_ascii_lowercase().contains(function),
                "{error}"
            );
            assert_eq!(
                actor.applied_lsn().unwrap(),
                0,
                "denied schema replay must roll back its checkpoint"
            );
            assert!(
                !actor
                    .conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='diagnostic_replay')",
                        [],
                        |row| row.get::<_, bool>(0),
                    )
                    .unwrap()
            );
        }
    }
}

#[test]
fn a_caught_sql_error_does_not_fail_the_turn() {
    let mut a = actor("recover");
    commit_ok(&mut a, &opts(1, 1, true), &SCHEMA[..1], 1);
    for bad in [
        "THIS IS NOT SQL",
        "VACUUM",
        "CREATE TABLE x(a)",
        "SELECT * FROM missing",
    ] {
        let mut o = opts(2, 2, false);
        o.max_bytes = 1 << 30;
        a.begin_turn(&o).unwrap();
        assert!(a.query(bad, &[]).is_err(), "{bad}");
        a.query("INSERT INTO notes(body) VALUES ('after')", &[])
            .unwrap();
        let t = a.end_turn(true).unwrap();
        assert_eq!(t.changesets.len(), 1, "{bad}");
        a.apply(&t, 2, &BTreeSet::new()).unwrap();
    }
    a.begin_turn(&opts(3, 3, false)).unwrap();
    let rows = a.query("SELECT count(*) FROM notes", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(rows.values[0][0], Value::Integer(4));
}

#[test]
fn a_caught_sql_error_without_tables_does_not_fail_the_turn() {
    let mut a = actor("empty");
    // With a per-kind size limit, as the scheduler always sets one.
    let mut o = opts(1, 1, false);
    o.max_bytes = 1 << 30;
    a.begin_turn(&o).unwrap();
    assert!(a.query("THIS IS NOT SQL", &[]).is_err());
    let t = a.end_turn(true).unwrap();
    assert!(t.changesets.is_empty());
}

/// ADR 0005 §5: a string or blob is at most 1 MiB (`SQLITE_LIMIT_LENGTH`),
/// and so is `randomblob`.
#[test]
fn a_value_over_one_mib_is_too_large() {
    let mut a = actor("value-size");
    a.begin_turn(&opts(1, 1, false)).unwrap();
    let mib = 1usize << 20;
    let blob = |n: usize| Value::Blob(vec![0; n]);
    let fits = a.query("SELECT length(?1)", &[blob(mib)]).unwrap();
    assert_eq!(fits.values[0][0], Value::Integer(mib as i64));
    let over = a.query("SELECT length(?1)", &[blob(mib + 1)]);
    assert_eq!(over, Err(SqlError::TooLarge), "a blob of one byte more");
    let over = a.query("SELECT length(?1)", &[Value::Text("x".repeat(mib + 1))]);
    assert_eq!(over, Err(SqlError::TooLarge), "a string of one byte more");
    let drawn = a.query("SELECT randomblob(?1)", &[Value::Integer(mib as i64 + 1)]);
    assert_eq!(drawn, Err(SqlError::TooLarge));
    a.end_turn(false).unwrap();
}

/// ADR 0005 §5: a turn that gives no size limit of its own gets 1 GiB.
#[test]
fn a_turn_without_a_size_limit_gets_one_gib() {
    let mut a = actor("size-cap");
    a.begin_turn(&opts(1, 1, false)).unwrap();
    let page_size: i64 = a
        .conn
        .query_row("PRAGMA page_size", [], |r| r.get(0))
        .unwrap();
    let max_page_count: i64 = a
        .conn
        .query_row("PRAGMA max_page_count", [], |r| r.get(0))
        .unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(max_page_count, (1 << 30) / page_size);
}

/// R1 (v0.1 re-review): a snapshot copy is taken while an actor turn has
/// `SAVEPOINT kronik_turn` open (between its statements). `VACUUM INTO`
/// on the actor's own connection refused that ("cannot VACUUM from within
/// a transaction"); the copy now comes from a fresh read-only connection,
/// and holds exactly the committed (applied) rows, not the turn's.
#[test]
fn a_copy_during_an_open_turn_holds_the_applied_rows() {
    let dir = tempfile::tempdir().unwrap();
    let opener = FileOpener {
        root: dir.path().to_path_buf(),
    };
    let mut a = SqlActor::open(&opener, "notes/n").unwrap();
    commit_ok(&mut a, &opts(1, 1_000, true), &SCHEMA[..1], 1);
    commit_ok(
        &mut a,
        &opts(2, 2_000, false),
        &["INSERT INTO notes(body) VALUES ('applied')"],
        2,
    );
    a.begin_turn(&opts(3, 3_000, false)).unwrap();
    a.query("INSERT INTO notes(body) VALUES ('in the turn')", &[])
        .unwrap();
    let copy = dir.path().join("copy.db");
    a.backup_to(&copy).unwrap();
    let rows: Vec<String> = rusqlite::Connection::open(&copy)
        .unwrap()
        .prepare("SELECT body FROM notes ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows, ["applied"]);
    a.query("INSERT INTO notes(body) VALUES ('after the copy')", &[])
        .unwrap();
    a.end_turn(true).unwrap();
}

/// Text and blob cells are replaced; an integer primary key and `_subject`
/// stay, and a later UPDATE still matches the rewritten old image.
#[test]
fn a_rewritten_changeset_applies_pseudonyms_and_keeps_the_primary_key() {
    let schema = [
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
         payload BLOB, _subject TEXT DEFAULT (kronik_subject()))",
    ];
    let mut live = actor("rewrite-live");
    commit_ok(&mut live, &opts(1, 1, true), &schema, 1);
    let mut o = opts(2, 2, false);
    o.default_subject = Some("user:1".into());
    let t = commit_ok(
        &mut live,
        &o,
        &[
            "INSERT INTO notes(body, payload) VALUES ('ROW-u1-5e2c', x'0102')",
            "INSERT INTO notes(body, payload) VALUES ('ROW-u1-5e2c', x'0102')",
            "UPDATE notes SET body = 'ROW-u1-5e2c-next' WHERE id = 1",
            "DELETE FROM notes WHERE id = 2",
        ],
        2,
    );
    let (subject, cs) = t.changesets.first().expect("one changeset");
    assert_eq!(subject.as_deref(), Some("user:1"));
    let subject_at: i64 = live
        .conn
        .query_row(
            "SELECT cid FROM pragma_table_info('notes') WHERE name = '_subject' COLLATE NOCASE",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let rewritten = pseudonymize_changeset(
        cs,
        &BTreeSet::from([("notes".to_string(), subject_at as usize)]),
        |v| match v {
            b"ROW-u1-5e2c" => b"pii:aaaa".to_vec(),
            b"ROW-u1-5e2c-next" => b"pii:bbbb".to_vec(),
            other => {
                let mut out = b"pii:".to_vec();
                out.extend_from_slice(&blake3::hash(other).as_bytes()[..6]);
                out
            }
        },
    )
    .unwrap();
    assert!(
        !rewritten
            .windows(b"ROW-u1-5e2c".len())
            .any(|w| w == b"ROW-u1-5e2c"),
        "rewritten changeset still holds the plaintext"
    );
    let mut fork = actor("rewrite-fork");
    fork.apply(
        &TurnSql {
            ddl: schema.iter().map(|s| (*s).to_string()).collect(),
            ..TurnSql::default()
        },
        1,
        &BTreeSet::new(),
    )
    .unwrap();
    fork.apply(
        &TurnSql {
            changesets: vec![(subject.clone(), rewritten)],
            ..TurnSql::default()
        },
        2,
        &BTreeSet::new(),
    )
    .unwrap();
    fork.begin_turn(&opts(0, 0, false)).unwrap();
    let rows = fork
        .query(
            "SELECT id, body, payload, _subject FROM notes ORDER BY id",
            &[],
        )
        .unwrap();
    fork.end_turn(false).unwrap();
    assert_eq!(rows.values.len(), 1, "{rows:?}");
    assert_eq!(rows.values[0][0], Value::Integer(1));
    assert_eq!(rows.values[0][1], Value::Text("pii:bbbb".into()));
    let Value::Blob(payload) = &rows.values[0][2] else {
        panic!("payload was not a blob: {rows:?}");
    };
    assert_ne!(payload.as_slice(), &[1, 2]);
    assert!(payload.starts_with(b"pii:"), "{payload:?}");
    assert_eq!(rows.values[0][3], Value::Text("user:1".into()));
}
/// Issue #244: a text cell equal to the subject id is not the subject
/// column. `_subject` is that column by name. An UPDATE whose body equals
/// the subject, and an INSERT where both do, keep `_subject` and rewrite
/// the body. Integer and real cells stay, so erasure still finds the row.
#[test]
fn a_text_cell_equal_to_the_subject_is_rewritten_and_subject_is_not() {
    // `_subject` is not last, so a positional guess cannot pass this.
    let schema = "CREATE TABLE notes (\
        id INTEGER PRIMARY KEY, \
        _subject TEXT DEFAULT (kronik_subject()), \
        body TEXT NOT NULL, \
        amount REAL NOT NULL)";
    let mut live = actor("equal-subject-live");
    commit_ok(&mut live, &opts(1, 1, true), &[schema], 1);
    let inserted = commit_ok(
        &mut live,
        &as_subject(2, "user:1"),
        &["INSERT INTO notes(body, amount) VALUES ('user:1', 1.5)"],
        2,
    );
    let seeded = commit_ok(
        &mut live,
        &as_subject(3, "user:2"),
        &["INSERT INTO notes(body, amount) VALUES ('hello', 2.25)"],
        3,
    );
    let updated = commit_ok(
        &mut live,
        &as_subject(4, "user:3"),
        &["UPDATE notes SET body = 'user:2' WHERE id = 2"],
        4,
    );
    assert_eq!(updated.changesets[0].0.as_deref(), Some("user:2"));

    let rewrite = |_: &str, value: &[u8]| {
        let mut out = b"pii:".to_vec();
        out.extend_from_slice(value);
        out
    };
    let mut fork = actor("equal-subject-fork");
    fork.apply(
        &TurnSql {
            ddl: vec![schema.to_string()],
            ..TurnSql::default()
        },
        1,
        &BTreeSet::new(),
    )
    .unwrap();
    for (lsn, turn) in [(2, &inserted), (3, &seeded), (4, &updated)] {
        fork.apply_rewriting(turn, lsn, &BTreeSet::new(), &rewrite)
            .unwrap();
    }
    fork.begin_turn(&opts(0, 0, false)).unwrap();
    let rows = fork
        .query(
            "SELECT id, body, amount, _subject FROM notes ORDER BY id",
            &[],
        )
        .unwrap();
    fork.end_turn(false).unwrap();
    assert_eq!(
        rows.values,
        [
            vec![
                Value::Integer(1),
                Value::Text("pii:user:1".into()),
                Value::Real(1.5),
                Value::Text("user:1".into()),
            ],
            vec![
                Value::Integer(2),
                Value::Text("pii:user:2".into()),
                Value::Real(2.25),
                Value::Text("user:2".into()),
            ],
        ],
        "a body equal to the subject must be rewritten; _subject, id and amount stay"
    );
    assert_eq!(
        fork.erase_subject("user:1", 5).unwrap(),
        1,
        "rewriting _subject would hide the row from erasure"
    );
    assert_eq!(fork.erase_subject("user:2", 6).unwrap(), 1);
}

const SUBJECT_TABLE: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
     _subject TEXT DEFAULT (kronik_subject()))";

/// A turn on behalf of `subject`.
fn as_subject(seed: u8, subject: &str) -> TurnOpts {
    let mut o = opts(seed, i64::from(seed), false);
    o.default_subject = Some(subject.to_owned());
    o
}

/// An actor with [`SUBJECT_TABLE`], created at LSN 1.
fn subject_actor(name: &str) -> SqlActor {
    let mut a = actor(name);
    commit_ok(&mut a, &opts(1, 1, true), &[SUBJECT_TABLE], 1);
    a
}

/// Every row of a table, with no subject in force: (id, body, _subject).
fn subject_rows(a: &mut SqlActor) -> Vec<(i64, String, String)> {
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let rows = a
        .query("SELECT id, body, _subject FROM notes ORDER BY id", &[])
        .unwrap();
    a.end_turn(false).unwrap();
    rows.values
        .into_iter()
        .map(|row| match row.as_slice() {
            [Value::Integer(id), Value::Text(body), Value::Text(subject)] => {
                (*id, body.clone(), subject.clone())
            }
            other => panic!("unexpected row {other:?}"),
        })
        .collect()
}

/// (op, body, `_subject`) of each change in a changeset of [`SUBJECT_TABLE`];
/// an UPDATE's `_subject` is its unchanged old one, absent from the record.
fn subject_changes(cs: &[u8]) -> Vec<(ffi::Op, Option<String>, Option<String>)> {
    let text = |v: Option<&Option<ffi::Val>>| match v {
        Some(Some(ffi::Val::Text(t))) => Some(String::from_utf8(t.clone()).unwrap()),
        _ => None,
    };
    ffi::changes(cs)
        .unwrap()
        .into_iter()
        .map(|c| {
            let image = if c.op == ffi::Op::Delete {
                &c.old
            } else {
                &c.new
            };
            (c.op, text(image.get(1)), text(image.get(2)))
        })
        .collect()
}

/// `subjects/split` (ADR 0005 §6): one turn with the default subject
/// `user:1` writes a row of its own and rows that name `user:2` and
/// `user:3`. Each subject gets one changeset that holds its rows and no
/// other's, and that applies on its own. Filing every row under the turn's
/// default subject would put `user:2`'s and `user:3`'s rows in `user:1`'s
/// changeset, which an erasure of `user:2` leaves readable.
#[test]
fn subjects_split_one_turn_into_a_changeset_per_row_subject() {
    let mut live = subject_actor("split-live");
    let t = commit_ok(
        &mut live,
        &as_subject(2, "user:1"),
        &[
            "INSERT INTO notes(body) VALUES ('one')",
            "INSERT INTO notes(body, _subject) VALUES ('two', 'user:2')",
            "INSERT INTO notes(body, _subject) VALUES ('three', 'user:3')",
        ],
        2,
    );
    let subjects: Vec<Option<&str>> = t.changesets.iter().map(|(s, _)| s.as_deref()).collect();
    assert_eq!(
        subjects,
        [Some("user:1"), Some("user:2"), Some("user:3")],
        "one changeset per row subject"
    );
    for ((subject, cs), body) in t.changesets.iter().zip(["one", "two", "three"]) {
        assert_eq!(
            subject_changes(cs),
            [(ffi::Op::Insert, Some(body.to_owned()), subject.clone())],
            "the changeset of {subject:?} holds its row and no other"
        );
        // Applicable on its own, as a rebuild after another subject's
        // erasure applies it.
        let mut alone = subject_actor("split-alone");
        alone
            .apply(
                &TurnSql {
                    changesets: vec![(subject.clone(), cs.clone())],
                    ..TurnSql::default()
                },
                2,
                &BTreeSet::new(),
            )
            .unwrap();
        let rows = subject_rows(&mut alone);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            (rows[0].1.as_str(), Some(rows[0].2.as_str())),
            (body, subject.as_deref())
        );
    }
    assert_eq!(
        subject_rows(&mut live),
        [
            (1, "one".to_owned(), "user:1".to_owned()),
            (2, "two".to_owned(), "user:2".to_owned()),
            (3, "three".to_owned(), "user:3".to_owned()),
        ]
    );
}

/// `subjects/row-subject-wins` (ADR 0005 §6): an UPDATE record carries only
/// the changed columns, so the subject of an updated row is looked up by
/// key; a DELETE carries the old row. A change to `user:2`'s row in a turn
/// whose default subject is `user:3` goes to `user:2`'s changeset.
#[test]
fn subjects_row_subject_wins_over_the_turns_default_subject() {
    let mut a = subject_actor("row-subject");
    commit_ok(
        &mut a,
        &as_subject(2, "user:2"),
        &["INSERT INTO notes(body) VALUES ('two')"],
        2,
    );
    let t = commit_ok(
        &mut a,
        &as_subject(3, "user:3"),
        &["UPDATE notes SET body = 'two, edited' WHERE id = 1"],
        3,
    );
    assert_eq!(t.changesets.len(), 1, "{t:?}");
    assert_eq!(t.changesets[0].0.as_deref(), Some("user:2"));
    assert_eq!(
        subject_changes(&t.changesets[0].1),
        [(ffi::Op::Update, Some("two, edited".to_owned()), None)]
    );
    let t = commit_ok(
        &mut a,
        &as_subject(4, "user:3"),
        &["DELETE FROM notes WHERE id = 1"],
        4,
    );
    assert_eq!(t.changesets.len(), 1, "{t:?}");
    assert_eq!(t.changesets[0].0.as_deref(), Some("user:2"));
    assert_eq!(
        subject_changes(&t.changesets[0].1),
        [(
            ffi::Op::Delete,
            Some("two, edited".to_owned()),
            Some("user:2".to_owned())
        )]
    );
}

/// A captured migration can be discarded before apply. Neither schema's
/// column positions may leak into the other one's changeset (#1758).
#[test]
fn an_unapplied_migration_does_not_move_the_next_turns_subject() {
    let mut a = subject_actor("recreate");
    let insert = "INSERT INTO notes(body, _subject) VALUES ('body', 'user:1')";
    commit_ok(&mut a, &opts(2, 2, false), &[insert], 2);

    a.begin_turn(&opts(3, 3, true)).unwrap();
    // SQLite authorizes DROP TABLE as a DELETE too, so the guest cannot
    // issue it. Drop it as the host inside the same turn savepoint.
    a.set_host();
    a.conn.execute_batch("DROP TABLE notes").unwrap();
    a.query(
        "CREATE TABLE notes (_subject TEXT, id INTEGER PRIMARY KEY, body TEXT)",
        &[],
    )
    .unwrap();
    a.query(insert, &[]).unwrap();
    let migration = a.end_turn(true).unwrap();
    assert_eq!(migration.changesets[0].0.as_deref(), Some("user:1"));

    // end_turn rolled back both the drop and the create.
    let next = commit_ok(&mut a, &opts(4, 4, false), &[insert], 3);
    assert_eq!(next.changesets[0].0.as_deref(), Some("user:1"));
}

/// #1759: validate the storage class after SQLite applies column affinity.
/// A bad tag fails the whole turn, not just its row or its changeset.
#[test]
fn a_subject_must_be_utf8_text_or_null() {
    for affinity in ["TEXT", "BLOB", ""] {
        let mut a = actor("subject-type");
        let schema =
            format!("CREATE TABLE notes (id INTEGER PRIMARY KEY, body, _subject {affinity})");
        commit_ok(&mut a, &opts(1, 1, true), &[&schema], 1);
        let mut bad = vec![
            "CAST('user:1' AS BLOB)",
            "x'757365723a31'",
            "CAST(x'FF' AS TEXT)",
            "'kronik:credential headers'",
        ];
        if affinity != "TEXT" {
            bad.extend(["123", "1.5"]);
        }
        let before = a.canonical_hash().unwrap();
        for value in bad {
            a.begin_turn(&as_subject(2, "user:1")).unwrap();
            a.query("INSERT INTO notes VALUES (1, 'first', 'user:1')", &[])
                .unwrap();
            let insert = format!("INSERT INTO notes VALUES (2, 'second', {value})");
            a.query(&insert, &[]).unwrap();
            let error = a.end_turn(true).unwrap_err();
            assert!(
                error.contains("subjects/invalid-subject"),
                "{affinity}: {insert}: {error}"
            );
            assert_eq!(a.canonical_hash().unwrap(), before);
        }
        // A genuine replacement character is valid; ordinary blob cells
        // and a NULL tag are not subject to the UTF-8 check.
        let good = commit_ok(
            &mut a,
            &opts(3, 3, false),
            &["INSERT INTO notes VALUES (1, x'FF', NULL), (2, 'body', '\u{fffd}')"],
            2,
        );
        assert_eq!(good.changesets[0].0, None);
        assert_eq!(good.changesets[1].0.as_deref(), Some("\u{fffd}"));
    }
}

/// The foreign-key preflight and the delete must agree about legacy tags.
#[test]
fn a_legacy_blob_subject_is_checked_before_a_cascade() {
    let mut a = actor("legacy-fk");
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &[
            "CREATE TABLE parent (id INTEGER PRIMARY KEY, _subject TEXT)",
            "CREATE TABLE child (id INTEGER PRIMARY KEY REFERENCES parent ON DELETE CASCADE, _subject)",
        ],
        1,
    );
    a.set_host();
    a.conn
        .execute_batch(
            "INSERT INTO parent VALUES (1, CAST('user:1' AS BLOB));
                          INSERT INTO child VALUES (1, 'user:2');",
        )
        .unwrap();
    assert!(connection_holds_subject(&a.conn, "user:1").unwrap());
    assert_eq!(a.distinct_subjects().unwrap(), ["user:1", "user:2"]);
    assert!(a.erasure_blocked_by("user:1").unwrap().is_some());
    assert!(a.erase_subject("user:1", 2).is_err());
    a.set_host();
    a.conn
        .execute("UPDATE child SET _subject = 'user:1'", [])
        .unwrap();
    assert!(a.erasure_blocked_by("user:1").unwrap().is_none());
    a.erase_subject("user:1", 2).unwrap();
    assert!(a.distinct_subjects().unwrap().is_empty());
}

/// `subjects/move-detected` (ADR 0005 §6): a row cannot move to another
/// subject. An UPDATE of `_subject`, an upsert's too, is denied when the
/// statement runs. A REPLACE, or a DELETE and an INSERT of the same key in
/// one turn, is recorded as one UPDATE whose old values are one subject's
/// and new values another's: the turn fails when it ends, and nothing is
/// written. Deleting the row in one turn and inserting it in a later one
/// moves it, each change in its own subject's changeset.
#[test]
fn subjects_move_detected() {
    let mut a = subject_actor("move");
    commit_ok(
        &mut a,
        &as_subject(2, "user:1"),
        &["INSERT INTO notes(body) VALUES ('one')"],
        2,
    );

    for statements in [
        &["INSERT OR REPLACE INTO notes(id, body, _subject) VALUES (1, 'moved', 'user:2')"][..],
        &[
            "DELETE FROM notes WHERE id = 1",
            "INSERT INTO notes(id, body, _subject) VALUES (1, 'moved', 'user:2')",
        ][..],
    ] {
        a.begin_turn(&as_subject(3, "user:2")).unwrap();
        for q in statements {
            a.query(q, &[]).unwrap();
        }
        let err = a.end_turn(true).unwrap_err();
        assert!(
            err.contains("subjects/move-detected"),
            "{statements:?}: {err}"
        );
        assert!(err.contains("notes"), "{err}");
    }

    a.begin_turn(&as_subject(4, "user:2")).unwrap();
    let err = a
        .query(
            "INSERT INTO notes(id, body, _subject) VALUES (1, 'moved', 'user:2') \
             ON CONFLICT(id) DO UPDATE SET _subject = excluded._subject",
            &[],
        )
        .unwrap_err();
    assert!(format!("{err:?}").contains("_subject"), "{err:?}");
    let t = a.end_turn(true).unwrap();
    assert!(t.changesets.is_empty(), "{t:?}");
    assert_eq!(
        subject_rows(&mut a),
        [(1, "one".to_owned(), "user:1".to_owned())]
    );

    let deleted = commit_ok(
        &mut a,
        &as_subject(5, "user:1"),
        &["DELETE FROM notes WHERE id = 1"],
        3,
    );
    let inserted = commit_ok(
        &mut a,
        &as_subject(6, "user:2"),
        &["INSERT INTO notes(id, body) VALUES (1, 'moved')"],
        4,
    );
    assert_eq!(deleted.changesets[0].0.as_deref(), Some("user:1"));
    assert_eq!(inserted.changesets[0].0.as_deref(), Some("user:2"));
    assert_eq!(
        subject_rows(&mut a),
        [(1, "moved".to_owned(), "user:2".to_owned())]
    );
}

/// A turn with a default subject may not write a table that has no
/// `_subject` column. A turn without a subject may. Erasure of a tagged
/// row is unchanged.
#[test]
fn a_subject_turn_cannot_write_a_table_without_subject_column() {
    let schema = [
        "CREATE TABLE tagged (id INTEGER PRIMARY KEY, body TEXT, \
         _subject TEXT DEFAULT (kronik_subject()))",
        "CREATE TABLE plain (id INTEGER PRIMARY KEY, body TEXT)",
    ];
    let mut a = actor("untagged");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);

    let mut with_subject = opts(2, 2, false);
    with_subject.default_subject = Some("user:1".into());
    a.begin_turn(&with_subject).unwrap();
    assert!(
        a.query("INSERT INTO plain(body) VALUES ('secret')", &[])
            .is_ok()
    );
    let err = a.end_turn(true).unwrap_err();
    assert!(err.contains("subjects/table-without-subject"), "{err}");
    assert!(err.contains("plain"), "{err}");

    a.begin_turn(&opts(3, 3, false)).unwrap();
    let left = a.query("SELECT count(*) FROM plain", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(left.values[0][0], Value::Integer(0), "{left:?}");

    let t = commit_ok(
        &mut a,
        &opts(4, 4, false),
        &["INSERT INTO plain(body) VALUES ('system')"],
        2,
    );
    assert!(!t.changesets.is_empty());

    let t = commit_ok(
        &mut a,
        &with_subject,
        &["INSERT INTO tagged(body) VALUES ('kept')"],
        3,
    );
    assert!(
        t.changesets
            .iter()
            .any(|(s, _)| s.as_deref() == Some("user:1")),
        "{t:?}"
    );
    let erased = a.erase_subject("user:1", 4).unwrap();
    assert!(erased >= 1, "tagged row was not erased");

    a.begin_turn(&opts(5, 5, false)).unwrap();
    let tagged = a.query("SELECT count(*) FROM tagged", &[]).unwrap();
    let plain = a.query("SELECT body FROM plain", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(tagged.values[0][0], Value::Integer(0), "{tagged:?}");
    assert_eq!(plain.values, [[Value::Text("system".into())]]);
}

/// The write path already treats any ASCII case of `_subject` as the subject
/// column. Erasure, `has_table_without_subject`, and `--no-pii` must too:
/// a declared `_Subject` is not a table without a subject column.
#[test]
fn a_subject_column_of_any_ascii_case_is_erased_and_pseudonymized() {
    let schema = [
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
         payload BLOB, \"_Subject\" TEXT DEFAULT (kronik_subject()))",
    ];
    let mut a = actor("case-subject");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    assert!(
        !a.has_table_without_subject().unwrap(),
        "a case-variant subject column is still a subject column"
    );

    let mut first = opts(2, 2, false);
    first.default_subject = Some("user:1".into());
    commit_ok(
        &mut a,
        &first,
        &["INSERT INTO notes(body, payload) VALUES ('ROW-secret', x'0102')"],
        2,
    );
    let mut second = opts(3, 3, false);
    second.default_subject = Some("user:2".into());
    commit_ok(
        &mut a,
        &second,
        &["INSERT INTO notes(body, payload) VALUES ('ROW-other', x'0304')"],
        3,
    );

    a.pseudonymize_subject_cells(|_, value| {
        let mut out = b"pii:".to_vec();
        out.extend_from_slice(value);
        out
    })
    .unwrap();
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let rows = a
        .query(
            "SELECT body, payload, \"_Subject\" FROM notes ORDER BY id",
            &[],
        )
        .unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        rows.values,
        [
            vec![
                Value::Text("pii:ROW-secret".into()),
                Value::Blob(b"pii:\x01\x02".to_vec()),
                Value::Text("user:1".into()),
            ],
            vec![
                Value::Text("pii:ROW-other".into()),
                Value::Blob(b"pii:\x03\x04".to_vec()),
                Value::Text("user:2".into()),
            ],
        ],
        "text and blob cells are rewritten; the subject id is not"
    );

    let n = a.erase_subject("user:1", 4).unwrap();
    assert_eq!(n, 1, "the case-variant row was not erased");
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let left = a
        .query("SELECT body, \"_Subject\" FROM notes", &[])
        .unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        left.values,
        [[
            Value::Text("pii:ROW-other".into()),
            Value::Text("user:2".into())
        ]]
    );
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// #37: a revealed secret is scrubbed from blob cells as from text cells,
/// so neither the changeset (the log) nor the applied database holds it. A
/// blob stays a blob, and a secret that is not UTF-8 is scrubbed from blobs.
#[test]
fn scrubbing_covers_blob_cells_and_binary_secrets() {
    let mut a = actor("scrub-blobs");
    let schema = ["CREATE TABLE keys (id INTEGER PRIMARY KEY, t TEXT, b BLOB)"];
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    let text = "sk-live-0123456789";
    let binary: &[u8] = &[0x00, 0xff, 0x10, 0x80, 0x7f, 0x01];
    let blob = |parts: &[&[u8]]| Value::Blob(parts.concat());
    a.begin_turn(&opts(2, 2, false)).unwrap();
    for (sql, params) in [
        (
            "INSERT INTO keys(t, b) VALUES (?1, ?2)",
            vec![
                Value::Text(format!("x{text}y")),
                blob(&[b"pre-", text.as_bytes(), b"-post"]),
            ],
        ),
        (
            "INSERT INTO keys(t, b) VALUES ('binary', ?1)",
            vec![blob(&[b"\x00\x01", binary, b"\x02", binary])],
        ),
        (
            "INSERT INTO keys(t, b) VALUES ('cast', CAST(?1 AS BLOB))",
            vec![Value::Text(text.into())],
        ),
    ] {
        a.execute(sql, &params).unwrap();
    }
    let changed = a
        .scrub(&[("api", text.as_bytes()), ("bin", binary)])
        .unwrap();
    assert_eq!(changed, 4, "the text cell and three blob cells");
    let t = a.end_turn(true).unwrap();
    for (_, cs) in &t.changesets {
        assert!(!holds(cs, text.as_bytes()), "the log holds the text secret");
        assert!(!holds(cs, binary), "the log holds the binary secret");
    }
    a.apply(&t, 2, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(3, 3, false)).unwrap();
    let rows = a
        .query("SELECT t, typeof(b), b FROM keys ORDER BY id", &[])
        .unwrap();
    assert!(
        a.query("SELECT kronik_scrub_replace(x'01', x'01', 'x')", &[])
            .is_err()
    );
    a.end_turn(false).unwrap();
    assert_eq!(
        rows.values,
        [
            vec![
                Value::Text("x[secret:api]y".into()),
                Value::Text("blob".into()),
                blob(&[b"pre-[secret:api]-post"]),
            ],
            vec![
                Value::Text("binary".into()),
                Value::Text("blob".into()),
                blob(&[b"\x00\x01[secret:bin]\x02[secret:bin]"]),
            ],
            vec![
                Value::Text("cast".into()),
                Value::Text("blob".into()),
                blob(&[b"[secret:api]"]),
            ],
        ]
    );
}

/// Issue #1281: `[secret:<name>]` contains `secret`, and it contains the
/// name. `replace` leaves that value in the cell. The cell and the changeset
/// must not. A value the marker does not contain is still `[secret:<name>]`.
#[test]
fn a_marker_that_contains_the_secret_does_not_keep_it() {
    let mut a = actor("scrub-marker");
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &["CREATE TABLE keys (id INTEGER PRIMARY KEY, t TEXT, b BLOB)"],
        1,
    );
    let secret: &[u8] = b"secret";
    let named: &[u8] = b"token";
    a.begin_turn(&opts(2, 2, false)).unwrap();
    a.execute(
        "INSERT INTO keys(t, b) VALUES (?1, ?2)",
        &[
            Value::Text("please secret".into()),
            Value::Blob(b"xxsecretyy".to_vec()),
        ],
    )
    .unwrap();
    a.execute(
        "INSERT INTO keys(t, b) VALUES (?1, ?2)",
        &[
            Value::Text("pre-token-post".into()),
            Value::Blob(named.to_vec()),
        ],
    )
    .unwrap();
    let changed = a.scrub(&[("api", secret), ("token", named)]).unwrap();
    assert_eq!(changed, 4, "two text cells and two blob cells");
    let t = a.end_turn(true).unwrap();
    for (_, cs) in &t.changesets {
        assert!(!holds(cs, secret), "the changeset kept secret");
        assert!(!holds(cs, named), "the changeset kept the name");
    }
    a.apply(&t, 2, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(3, 3, false)).unwrap();
    let rows = a
        .query("SELECT t, typeof(b), b FROM keys ORDER BY id", &[])
        .unwrap();
    a.end_turn(false).unwrap();
    let wipe = Value::Text("[~]".into());
    let wipe_blob = Value::Blob(b"[~]".to_vec());
    assert_eq!(
        rows.values,
        [
            vec![wipe.clone(), Value::Text("blob".into()), wipe_blob.clone()],
            vec![wipe, Value::Text("blob".into()), wipe_blob],
        ]
    );

    let ordinary = b"sk-live-0123456789";
    a.begin_turn(&opts(4, 4, false)).unwrap();
    a.execute(
        "INSERT INTO keys(t) VALUES (?1)",
        &[Value::Text(format!(
            "x{}y",
            str::from_utf8(ordinary).unwrap()
        ))],
    )
    .unwrap();
    a.scrub(&[("kept", ordinary)]).unwrap();
    let ordinary_turn = a.end_turn(true).unwrap();
    for (_, cs) in &ordinary_turn.changesets {
        assert!(
            !holds(cs, ordinary),
            "the ordinary secret stayed in the log"
        );
        assert!(
            holds(cs, b"[secret:kept]"),
            "a value outside the marker was not replaced with it"
        );
    }
    a.apply(&ordinary_turn, 4, &BTreeSet::new()).unwrap();

    a.begin_turn(&opts(5, 5, false)).unwrap();
    a.execute("INSERT INTO keys(t) VALUES ('again')", &[])
        .unwrap();
    a.scrub(&[("api", secret), ("token", named)]).unwrap();
    assert_eq!(
        a.last_scrub_fullscan_steps, 0,
        "a replacement that did not stick forced another scan"
    );
    a.end_turn(false).unwrap();
}

/// Inserts each cell as text and as a blob, scrubs `secrets`, applies the
/// turn, and returns the rows written. Neither the changesets nor any cell
/// of the database may hold a value of the call.
#[track_caller]
fn scrub_cells(
    a: &mut SqlActor,
    lsn: u64,
    cells: &[&str],
    secrets: &[(&str, &[u8])],
) -> Vec<Vec<Value>> {
    a.begin_turn(&opts(lsn as u8, lsn as i64, false)).unwrap();
    let before = a.query("SELECT count(*) FROM keys", &[]).unwrap().values[0][0].clone();
    for cell in cells {
        a.execute(
            "INSERT INTO keys(t, b) VALUES (?1, ?2)",
            &[
                Value::Text((*cell).into()),
                Value::Blob(cell.as_bytes().to_vec()),
            ],
        )
        .unwrap();
    }
    a.scrub(secrets).unwrap();
    let t = a.end_turn(true).unwrap();
    a.apply(&t, lsn, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(lsn as u8, lsn as i64, false)).unwrap();
    let all = a
        .query("SELECT t, b FROM keys ORDER BY id", &[])
        .unwrap()
        .values;
    a.end_turn(false).unwrap();
    for (_, value) in secrets {
        for (_, cs) in &t.changesets {
            assert!(!holds(cs, value), "the changeset kept {value:?}");
        }
        for cell in all.iter().flatten() {
            let bytes = match cell {
                Value::Text(s) => s.as_bytes(),
                Value::Blob(b) => b,
                other => panic!("expected text or blob, got {other:?}"),
            };
            assert!(!holds(bytes, value), "{cell:?} kept {value:?}");
        }
    }
    let Value::Integer(before) = before else {
        panic!("count(*) is {before:?}")
    };
    all[usize::try_from(before).unwrap()..].to_vec()
}

/// Issue #1454: one secret's marker can hold another value of the same call
/// (`[secret:password]` holds `pass`, every ordinary marker holds `secr`), and
/// a marker next to the cell's other bytes can spell a value with `[` or `]`.
/// In either order, on the first sighting and after it, no cell and no
/// changeset keeps a value. A cell holding none of them keeps its marker,
/// and a later turn does not scan again.
#[test]
fn a_marker_that_contains_another_secret_does_not_put_it_back() {
    let pass: (&str, &[u8]) = ("k", b"pass");
    let horse: (&str, &[u8]) = ("password", b"CORRECTHORSE");
    let secr: (&str, &[u8]) = ("s", b"secr");
    let api: (&str, &[u8]) = ("api", b"sk-live-0123456789");
    let hunter: (&str, &[u8]) = ("a", b"hunter2");
    let edge: (&str, &[u8]) = ("b", b"a]yz");
    let own: (&str, &[u8]) = ("a", b"a]a]");
    let cases: [(&str, &[&str], Vec<_>, &[&str]); 6] = [
        (
            "pass first",
            &["CORRECTHORSE", "a pass"],
            vec![pass, horse],
            &["[~]", "a [secret:k]"],
        ),
        (
            "CORRECTHORSE first",
            &["CORRECTHORSE", "a pass"],
            vec![horse, pass],
            &["[~]", "a [secret:k]"],
        ),
        (
            "secr first",
            &["x-sk-live-0123456789-y"],
            vec![secr, api],
            &["[~]"],
        ),
        (
            "secr last",
            &["x-sk-live-0123456789-y"],
            vec![api, secr],
            &["[~]"],
        ),
        (
            "a marker's edge spells another value",
            &["hunter2yz", "a]yz!"],
            vec![edge, hunter],
            &["[~]", "[secret:b]!"],
        ),
        (
            "a marker's edge spells its own value",
            &["a]a]a]"],
            vec![own],
            &["[~]"],
        ),
    ];
    for (case, cells, secrets, expected) in cases {
        let mut a = actor(&format!("scrub-other-marker-{case}"));
        commit_ok(
            &mut a,
            &opts(1, 1, true),
            &["CREATE TABLE keys (id INTEGER PRIMARY KEY, t TEXT, b BLOB)"],
            1,
        );
        let want: Vec<Vec<Value>> = expected
            .iter()
            .map(|e| vec![Value::Text((*e).into()), Value::Blob(e.as_bytes().to_vec())])
            .collect();
        assert_eq!(
            scrub_cells(&mut a, 2, cells, &secrets),
            want,
            "{case}: first sighting"
        );
        a.begin_turn(&opts(3, 3, false)).unwrap();
        a.execute("INSERT INTO keys(t) VALUES ('again')", &[])
            .unwrap();
        a.scrub(&secrets).unwrap();
        assert_eq!(
            a.last_scrub_fullscan_steps, 0,
            "{case}: a seen secret scanned again"
        );
        a.end_turn(false).unwrap();
        assert_eq!(
            scrub_cells(&mut a, 4, cells, &secrets),
            want,
            "{case}: seen"
        );
    }

    // CORRECTHORSE seen alone, then with pass: the turn scans for pass, and
    // the seen secret's marker in the row it wrote must not bring pass back.
    // (A cell turn 2 had set to `[secret:password]` would be rewritten by
    // that scan, and its old image is in the changeset, which ADR 0158
    // accepts; turn 2 writes none.)
    let mut a = actor("scrub-other-marker-mixed");
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &["CREATE TABLE keys (id INTEGER PRIMARY KEY, t TEXT, b BLOB)"],
        1,
    );
    scrub_cells(&mut a, 2, &["probe"], &[horse]);
    let rows = scrub_cells(&mut a, 3, &["CORRECTHORSE", "a pass"], &[pass, horse]);
    assert_eq!(rows[0][0], Value::Text("[~]".into()));
    assert_eq!(rows[1][0], Value::Text("a [secret:k]".into()));
}

/// #198: a turn that uses a secret and does not write SQL does not run `instr`.
#[test]
fn a_read_only_sql_turn_does_not_scrub() {
    let mut a = actor("no-write");
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"],
        1,
    );
    let text = "sk-live-0123456789";
    commit_ok(
        &mut a,
        &opts(2, 2, false),
        &[&format!("INSERT INTO notes(body) VALUES ('{text}')")],
        2,
    );
    a.begin_turn(&opts(3, 3, false)).unwrap();
    a.query("SELECT body FROM notes", &[]).unwrap();
    assert_eq!(a.scrub(&[("api", text.as_bytes())]).unwrap(), 0);
    assert_eq!(a.last_scrub_fullscan_steps, 0);
    a.end_turn(true).unwrap();
    a.begin_turn(&opts(4, 4, false)).unwrap();
    let rows = a.query("SELECT body FROM notes", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(rows.values, [[Value::Text(text.into())]]);
}

/// #2134: DDL is recorded and replayed as written, so scrub cannot replace a
/// value in it. A migration that puts a value in a table default, a view, a
/// trigger or an index fails the scrub, and the discarded turn leaves no
/// schema that holds it. The same DDL without the value commits, and a
/// rebuild has the same hash.
#[test]
fn a_secret_value_in_ddl_fails_the_scrub() {
    let secret = "sk-live-0123456789";
    let notes = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)";
    for ddl in [
        format!("CREATE TABLE kept (x TEXT DEFAULT '{secret}')"),
        format!("CREATE VIEW shown AS SELECT '{secret}' AS v"),
        format!("CREATE TRIGGER noted AFTER INSERT ON notes BEGIN SELECT '{secret}'; END"),
        format!("CREATE INDEX picked ON notes(body) WHERE body <> '{secret}'"),
    ] {
        let mut a = actor("ddl-secret");
        a.begin_turn(&opts(1, 1, true)).unwrap();
        a.execute(notes, &[]).unwrap();
        a.execute(&ddl, &[]).unwrap();
        let err = a
            .scrub(&[
                ("public", b"not-in-it".as_slice()),
                ("api", secret.as_bytes()),
            ])
            .unwrap_err();
        assert!(err.contains("(api)") && !err.contains(secret), "{err}");
        a.end_turn(false).unwrap();
        a.begin_turn(&opts(2, 2, false)).unwrap();
        let held = a
            .query(
                "SELECT count(*) FROM sqlite_schema WHERE instr(sql, ?1) > 0",
                &[Value::Text(secret.into())],
            )
            .unwrap();
        a.end_turn(false).unwrap();
        assert_eq!(held.values, [[Value::Integer(0)]], "{ddl}");

        let public = ddl.replace(secret, "public-value");
        a.begin_turn(&opts(3, 3, true)).unwrap();
        a.execute(notes, &[]).unwrap();
        a.execute(&public, &[]).unwrap();
        assert_eq!(a.scrub(&[("api", secret.as_bytes())]), Ok(0), "{ddl}");
        let t = a.end_turn(true).unwrap();
        assert_eq!(t.ddl, [notes, public.as_str()]);
        a.apply(&t, 1, &BTreeSet::new()).unwrap();
        let mut rebuilt = actor("rebuilt");
        rebuilt.apply(&t, 1, &BTreeSet::new()).unwrap();
        assert_eq!(
            a.canonical_hash().unwrap(),
            rebuilt.canonical_hash().unwrap()
        );
    }
}

/// #198: the first write that sees a secret removes it from cells that turn
/// did not write, and a rebuild applies the same replacement.
#[test]
fn the_first_write_that_sees_a_secret_scrubs_untouched_cells() {
    let mut a = actor("once");
    let schema = ["CREATE TABLE keys (id INTEGER PRIMARY KEY, t TEXT, b BLOB)"];
    let schema_turn = commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    let text = "sk-live-0123456789";
    let binary: &[u8] = &[0x00, 0xff, 0x10, 0x80, 0x7f, 0x01];
    a.begin_turn(&opts(2, 2, false)).unwrap();
    a.execute(
        "INSERT INTO keys(t, b) VALUES (?1, ?2)",
        &[
            Value::Text(format!("x{text}y")),
            Value::Blob([&b"\x00\x01"[..], binary, &b"\x02"[..]].concat()),
        ],
    )
    .unwrap();
    let seed = a.end_turn(true).unwrap();
    a.apply(&seed, 2, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(3, 3, false)).unwrap();
    a.execute("INSERT INTO keys(t) VALUES ('other')", &[])
        .unwrap();
    let changed = a
        .scrub(&[("api", text.as_bytes()), ("bin", binary)])
        .unwrap();
    assert!(changed >= 2, "the untouched text and blob cells");
    assert!(
        a.last_scrub_fullscan_steps > 0,
        "the first sighting did not scan"
    );
    let scan = a.end_turn(true).unwrap();
    a.apply(&scan, 3, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(4, 4, false)).unwrap();
    let rows = a.query("SELECT t, b FROM keys ORDER BY id", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        rows.values[0][0],
        Value::Text("x[secret:api]y".into()),
        "the untouched text cell kept the secret"
    );
    assert!(
        !holds(&blob_of(&rows.values[0][1]), binary),
        "the untouched blob cell kept the secret"
    );
    let mut rebuilt = actor("once-rebuilt");
    for (i, t) in [&schema_turn, &seed, &scan].into_iter().enumerate() {
        rebuilt.apply(t, i as u64 + 1, &BTreeSet::new()).unwrap();
    }
    rebuilt.begin_turn(&opts(5, 5, false)).unwrap();
    let again = rebuilt
        .query("SELECT t, b FROM keys ORDER BY id", &[])
        .unwrap();
    rebuilt.end_turn(false).unwrap();
    assert_eq!(again.values, rows.values);
}

/// #2051: the first sighting reads a table once per value to find the
/// columns that hold one, then runs the passes of those columns only. The
/// passes alone read a table twice per column and value: 16 times for 8
/// columns and one secret. A full scan steps forward once per row after the
/// first.
#[test]
fn a_first_sighting_reads_each_row_once_per_value() {
    const ROWS: u64 = 100;
    let api: (&str, &[u8]) = ("api", b"sk-live-0123456789");
    let bin: (&str, &[u8]) = ("bin", &[0x00, 0xff, 0x10, 0x80]);
    let reads = |probe: bool, secrets: &[(&str, &[u8])], held: Option<&str>| {
        let mut a = actor("scan-reads");
        a.scrub_without_probe = !probe;
        let schema = ["CREATE TABLE wide (c1 TEXT, c2 TEXT, c3 TEXT, c4 TEXT, \
                       c5 TEXT, c6 BLOB, c7 BLOB, c8 TEXT)"];
        commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
        a.begin_turn(&opts(2, 2, false)).unwrap();
        for i in 1..ROWS {
            let text = Value::Text(format!("cell {i}"));
            let blob = Value::Blob(format!("blob {i}").into_bytes());
            a.execute(
                "INSERT INTO wide VALUES (?1, ?1, ?1, ?1, ?1, ?2, ?2, ?1)",
                &[text, blob],
            )
            .unwrap();
        }
        if let Some(cell) = held {
            a.execute(
                "UPDATE wide SET c3 = ?1 WHERE rowid = 50",
                &[Value::Text(cell.into())],
            )
            .unwrap();
        }
        let seed = a.end_turn(true).unwrap();
        a.apply(&seed, 2, &BTreeSet::new()).unwrap();
        a.begin_turn(&opts(3, 3, false)).unwrap();
        a.execute("INSERT INTO wide (c1) VALUES ('new')", &[])
            .unwrap();
        let changed = a.scrub(secrets).unwrap();
        let reads = a.last_scrub_fullscan_steps;
        a.end_turn(false).unwrap();
        (reads, changed)
    };
    let read = ROWS - 1;
    assert_eq!(
        reads(false, &[api], None),
        (16 * read, 0),
        "the passes alone"
    );
    assert_eq!(reads(true, &[api], None), (read, 0), "one secret");
    assert_eq!(reads(true, &[api, bin], None), (2 * read, 0), "two secrets");
    assert_eq!(
        reads(true, &[api], Some("x-sk-live-0123456789-y")),
        (2 * read, 1),
        "the probe and the text pass of c3"
    );
}

/// #2051: a table whose probe would be longer than SQLite allows a statement
/// runs every pass, each a full scan of three rows, and the secret is still
/// replaced.
#[test]
fn a_table_too_wide_to_probe_runs_every_pass() {
    const COLUMNS: u64 = 200;
    let mut a = actor("scan-too-wide");
    let name = |i: u64| format!("c{i}_{}", "x".repeat(1_000));
    let cols: Vec<String> = (0..COLUMNS).map(|i| format!("{} TEXT", name(i))).collect();
    let schema = format!("CREATE TABLE wide ({})", cols.join(", "));
    let last = name(COLUMNS - 1);
    let insert = format!("INSERT INTO wide ({last}) VALUES ('x-sk-live-0123456789-y')");
    commit_ok(&mut a, &opts(1, 1, true), &[&schema], 1);
    commit_ok(&mut a, &opts(2, 2, false), &[&insert, &insert], 2);
    a.begin_turn(&opts(3, 3, false)).unwrap();
    a.execute(
        &format!("INSERT INTO wide ({}) VALUES ('new')", name(0)),
        &[],
    )
    .unwrap();
    assert_eq!(a.scrub(&[("api", b"sk-live-0123456789")]).unwrap(), 2);
    assert_eq!(a.last_scrub_fullscan_steps, 2 * COLUMNS * 2);
    let cells = a
        .query(&format!("SELECT {last} FROM wide WHERE rowid < 3"), &[])
        .unwrap();
    a.end_turn(false).unwrap();
    let scrubbed = vec![Value::Text("x-[secret:api]-y".into())];
    assert_eq!(cells.values, [scrubbed.clone(), scrubbed]);
}

/// #2051: the probe skips only passes that change no row. With it and
/// without it, a first sighting changes the same cells and records the same
/// changesets, byte for byte. (A changed row's old image holds the value, as
/// ADR 0158 accepts.) The session orders a table's rows by their
/// first change, so the rows here hold values in earlier columns at higher
/// rowids, in the same hash bucket. A WITHOUT ROWID table is updated in
/// index order, the values are wiped, and one is not UTF-8. A foreign key
/// action writes a blob that holds a secret into a later column after the
/// probe read it: that column still runs its passes.
#[test]
fn the_probe_records_the_same_changesets_byte_for_byte() {
    let api: (&str, &[u8]) = ("api", b"sk-live-0123456789");
    let bin: (&str, &[u8]) = ("bin", &[0x00, 0xff, 0x10, 0x80]);
    let hunter: (&str, &[u8]) = ("a", b"hunter2");
    let edge: (&str, &[u8]) = ("b", b"a]yz");
    let secrets = [api, bin, hunter, edge];
    let hex: String = api.1.iter().map(|b| format!("{b:02x}")).collect();
    let schema = [
        "CREATE TABLE wide (a TEXT, b BLOB, c TEXT, d TEXT, _subject TEXT)".to_string(),
        "CREATE INDEX wide_c ON wide(c)".to_string(),
        "CREATE TABLE keyed (k TEXT PRIMARY KEY, v TEXT, w BLOB) WITHOUT ROWID".to_string(),
        "CREATE INDEX keyed_v ON keyed(v)".to_string(),
        format!(
            "CREATE TABLE fk (k TEXT PRIMARY KEY, ref BLOB DEFAULT x'{hex}' \
             REFERENCES fk(k) ON UPDATE SET DEFAULT DEFERRABLE INITIALLY DEFERRED)"
        ),
    ];
    let schema: Vec<&str> = schema.iter().map(String::as_str).collect();
    let held = |kind: usize| match kind % 4 {
        0 => Value::Text("x-sk-live-0123456789-y".into()),
        1 => Value::Text("hunter2yz".into()),
        2 => Value::Blob([&[0x01][..], bin.1, &[0x02]].concat()),
        _ => Value::Blob(b"pre-sk-live-0123456789-post".to_vec()),
    };
    let run = |probe: bool| {
        let mut a = actor("probe-same");
        a.scrub_without_probe = !probe;
        commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
        a.begin_turn(&opts(2, 2, false)).unwrap();
        for j in 0..32_usize {
            let mut row: Vec<Value> = (0..4)
                .map(|c| Value::Text(format!("plain {j} {c}")))
                .collect();
            row[3 - j % 4] = held(j / 4);
            row.push(Value::Integer(1 + 4096 * j as i64));
            a.execute(
                "INSERT INTO wide (a, b, c, d, rowid) VALUES (?1, ?2, ?3, ?4, ?5)",
                &row,
            )
            .unwrap();
            a.execute(
                "INSERT INTO keyed VALUES (?1, ?2, ?3)",
                &[
                    Value::Text(format!("k{:02}", 31 - j)),
                    if j % 3 == 0 {
                        held(j)
                    } else {
                        Value::Text(format!("v{j}"))
                    },
                    if j % 5 == 0 { held(j + 2) } else { Value::Null },
                ],
            )
            .unwrap();
        }
        a.execute(
            "INSERT INTO fk VALUES ('x-sk-live-0123456789', 'x-sk-live-0123456789')",
            &[],
        )
        .unwrap();
        let seed = a.end_turn(true).unwrap();
        a.apply(&seed, 2, &BTreeSet::new()).unwrap();
        a.begin_turn(&opts(3, 3, false)).unwrap();
        a.execute("INSERT INTO wide (a) VALUES ('new')", &[])
            .unwrap();
        let changed = a.scrub(&secrets).unwrap();
        let mut cells = Vec::new();
        for sql in [
            "SELECT a, b, c, d FROM wide ORDER BY rowid",
            "SELECT k, v, w FROM keyed",
            "SELECT k, ref FROM fk",
        ] {
            cells.extend(a.query(sql, &[]).unwrap().values.into_iter().flatten());
        }
        (changed, cells, a.end_turn(true).unwrap().changesets)
    };
    let probed = run(true);
    assert_eq!(probed, run(false));
    let (changed, cells, _) = probed;
    assert!(changed > 32, "{changed} cells changed");
    for (_, value) in secrets {
        for cell in &cells {
            let bytes = match cell {
                Value::Text(s) => s.as_bytes(),
                Value::Blob(b) => b,
                _ => continue,
            };
            assert!(!holds(bytes, value), "{cell:?} kept {value:?}");
        }
    }
}

/// #198: once a secret has been seen, SQL end of a one-row update does not
/// scan a large table, and a text or blob cell that turn wrote loses the secret.
#[test]
fn a_seen_secret_is_scrubbed_from_written_cells_without_scanning() {
    let mut a = actor("seen");
    let schema = [
        "CREATE TABLE keys (id INTEGER PRIMARY KEY, t TEXT, b BLOB)",
        "CREATE TABLE loose (body TEXT)",
    ];
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    let text = "sk-live-0123456789";
    let binary: &[u8] = &[0x00, 0xff, 0x10, 0x80, 0x7f, 0x01];
    a.begin_turn(&opts(2, 2, false)).unwrap();
    a.execute("INSERT INTO keys(t) VALUES ('warm')", &[])
        .unwrap();
    a.execute("INSERT INTO loose(body) VALUES ('warm')", &[])
        .unwrap();
    a.scrub(&[("api", text.as_bytes()), ("bin", binary)])
        .unwrap();
    let warm = a.end_turn(true).unwrap();
    a.apply(&warm, 2, &BTreeSet::new()).unwrap();

    a.begin_turn(&opts(3, 3, false)).unwrap();
    for i in 0..1_000 {
        a.execute(
            "INSERT INTO keys(t) VALUES (?1)",
            &[Value::Text(format!("row-{i}"))],
        )
        .unwrap();
    }
    a.execute(
        "INSERT INTO keys(t, b) VALUES (?1, ?2)",
        &[
            Value::Text(format!("x{text}y")),
            Value::Blob(text.as_bytes().to_vec()),
        ],
    )
    .unwrap();
    let seeded = a.end_turn(true).unwrap();
    a.apply(&seeded, 3, &BTreeSet::new()).unwrap();

    a.begin_turn(&opts(4, 4, false)).unwrap();
    let written_blob = [&b"aa"[..], binary, &b"bb"[..]].concat();
    a.execute(
        "INSERT INTO keys(t, b) VALUES (?1, ?2)",
        &[
            Value::Text(format!("pre-{text}-post")),
            Value::Blob(written_blob.clone()),
        ],
    )
    .unwrap();
    a.execute(
        "INSERT INTO loose(body) VALUES (?1)",
        &[Value::Text(text.into())],
    )
    .unwrap();
    let changed = a
        .scrub(&[("api", text.as_bytes()), ("bin", binary)])
        .unwrap();
    assert!(
        changed >= 3,
        "the written text cell, its blob, and the rowid-table cell"
    );
    assert_eq!(a.last_scrub_fullscan_steps, 0, "SQL end scanned the table");
    let t = a.end_turn(true).unwrap();
    for (_, cs) in &t.changesets {
        assert!(!holds(cs, text.as_bytes()), "the log holds the text secret");
        assert!(!holds(cs, binary), "the log holds the binary secret");
    }
    a.apply(&t, 4, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(5, 5, false)).unwrap();
    let rows = a
        .query(
            "SELECT t, b FROM keys WHERE t LIKE 'pre-%' OR t LIKE 'x%' ORDER BY id",
            &[],
        )
        .unwrap();
    let loose = a
        .query("SELECT body FROM loose ORDER BY rowid", &[])
        .unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(rows.values.len(), 2);
    assert_eq!(rows.values[0][0], Value::Text(format!("x{text}y")));
    assert!(holds(&blob_of(&rows.values[0][1]), text.as_bytes()));
    assert_eq!(
        rows.values[1][0],
        Value::Text("pre-[secret:api]-post".into())
    );
    assert_eq!(
        blob_of(&rows.values[1][1]),
        [&b"aa"[..], b"[secret:bin]", &b"bb"[..]].concat()
    );
    assert!(!holds(&blob_of(&rows.values[1][1]), binary));
    assert_eq!(
        loose.values,
        [
            vec![Value::Text("warm".into())],
            vec![Value::Text("[secret:api]".into())]
        ]
    );
}

/// #1450: a seen secret in a text or blob primary key is replaced in that key
/// and in every other cell of the row, whatever the key's place in the table.
/// An integer key, and a text key without the secret, still find the row.
#[test]
fn a_seen_secret_in_a_primary_key_is_scrubbed_from_the_whole_row() {
    let text = "sk-live-0123456789";
    let other = "pk-test-9876543210";
    let secrets: &[(&str, &[u8])] = &[("api", text.as_bytes()), ("pub", other.as_bytes())];
    let blob = |s: &str| Value::Blob(s.as_bytes().to_vec());
    let txt = |s: &str| Value::Text(s.into());
    let bytes = |v: &Value| match v {
        Value::Text(t) => t.as_bytes().to_vec(),
        Value::Blob(b) => b.clone(),
        _ => Vec::new(),
    };
    let cases: &[(&str, &str, &str, Vec<Value>)] = &[
        (
            "text key first",
            "CREATE TABLE note (id TEXT PRIMARY KEY, body TEXT)",
            "INSERT INTO note(id, body) VALUES (?1, ?2)",
            vec![txt(text), txt(&format!("a {text} b"))],
        ),
        (
            "blob key first",
            "CREATE TABLE note (id BLOB PRIMARY KEY, body BLOB)",
            "INSERT INTO note(id, body) VALUES (?1, ?2)",
            vec![blob(text), blob(&format!("a {text} b"))],
        ),
        (
            "text key between",
            "CREATE TABLE note (body TEXT, id TEXT PRIMARY KEY, tail TEXT)",
            "INSERT INTO note(body, id, tail) VALUES (?1, ?2, ?3)",
            vec![txt(text), txt(text), txt(text)],
        ),
        (
            "composite key, two secrets",
            "CREATE TABLE note (a TEXT, b BLOB, body TEXT, PRIMARY KEY (a, b)) WITHOUT ROWID",
            "INSERT INTO note(a, b, body) VALUES (?1, ?2, ?3)",
            vec![
                txt(&format!("{text}/{other}")),
                blob(&format!("{other}{text}")),
                txt(&format!("{other} {text}")),
            ],
        ),
        (
            "text key without the secret",
            "CREATE TABLE note (id TEXT PRIMARY KEY, body TEXT)",
            "INSERT INTO note(id, body) VALUES (?1, ?2)",
            vec![txt("plain"), txt(text)],
        ),
        (
            "integer key",
            "CREATE TABLE note (id INTEGER PRIMARY KEY, body TEXT)",
            "INSERT INTO note(id, body) VALUES (?1, ?2)",
            vec![Value::Integer(7), txt(text)],
        ),
    ];
    for (name, create, insert, values) in cases {
        let mut a = actor("pk");
        commit_ok(
            &mut a,
            &opts(1, 1, true),
            &[create, "CREATE TABLE warm (x TEXT)"],
            1,
        );
        a.begin_turn(&opts(2, 2, false)).unwrap();
        a.execute("INSERT INTO warm(x) VALUES ('warm')", &[])
            .unwrap();
        a.scrub(secrets).unwrap();
        let warm = a.end_turn(true).unwrap();
        a.apply(&warm, 2, &BTreeSet::new()).unwrap();
        assert_eq!(
            a.scrub_memory().0.len(),
            2,
            "{name}: the secrets are not seen"
        );

        a.begin_turn(&opts(3, 3, false)).unwrap();
        a.execute(insert, values).unwrap();
        let changed = a.scrub(secrets).unwrap();
        let cells = values
            .iter()
            .filter(|v| holds(&bytes(v), text.as_bytes()) || holds(&bytes(v), other.as_bytes()))
            .count() as u64;
        assert!(
            changed >= cells,
            "{name}: {changed} of {cells} cells changed"
        );
        let t = a.end_turn(true).unwrap();
        for (_, cs) in &t.changesets {
            assert!(
                !holds(cs, text.as_bytes()),
                "{name}: the log holds the secret"
            );
            assert!(
                !holds(cs, other.as_bytes()),
                "{name}: the log holds the other"
            );
        }
        a.apply(&t, 3, &BTreeSet::new()).unwrap();
        a.begin_turn(&opts(4, 4, false)).unwrap();
        let rows = a.query("SELECT * FROM note", &[]).unwrap();
        a.end_turn(false).unwrap();
        assert_eq!(rows.values.len(), 1, "{name}: the row is gone");
        for cell in &rows.values[0] {
            let cell_bytes = bytes(cell);
            assert!(!holds(&cell_bytes, text.as_bytes()), "{name}: {cell:?}");
            assert!(!holds(&cell_bytes, other.as_bytes()), "{name}: {cell:?}");
        }
    }
}

/// #1455: scrub leaves `_subject`, in any ASCII case, as pseudonymization
/// does. A secret inside a stored subject does not fail the turn with
/// `subjects/move-detected`, on the first sighting's scan or on a later
/// turn's written row; the other cells still lose it, and erasure still
/// finds the rows.
#[test]
fn scrub_leaves_a_subject_that_holds_the_secret() {
    let secret = "alice@example.com";
    let subject = "user:alice@example.com";
    for col in ["_subject", "_Subject"] {
        let mut a = actor(&format!("scrub-subject-{col}"));
        let ddl = format!("CREATE TABLE note (id INTEGER PRIMARY KEY, body TEXT, {col} TEXT)");
        commit_ok(&mut a, &opts(1, 1, true), &[&ddl], 1);
        let mut o = opts(2, 2, false);
        o.default_subject = Some(subject.into());
        let first = format!("INSERT INTO note(body, {col}) VALUES ('hello', '{subject}')");
        commit_ok(&mut a, &o, &[&first], 2);
        let turns = [
            // The first sighting scans every cell.
            format!("INSERT INTO note(body, {col}) VALUES ('mail {secret}', '{subject}')"),
            // A seen secret is replaced in the rows the turn wrote.
            format!("UPDATE note SET body = 'again {secret}' WHERE id = 1"),
        ];
        for (lsn, stmt) in (3u8..).zip(&turns) {
            let mut o = opts(lsn, lsn.into(), false);
            o.default_subject = Some(subject.into());
            a.begin_turn(&o).unwrap();
            a.execute(stmt, &[]).unwrap();
            assert!(a.scrub(&[("mail", secret.as_bytes())]).unwrap() >= 1);
            let t = a
                .end_turn(true)
                .unwrap_or_else(|e| panic!("{col}: {stmt}: {e}"));
            assert!(
                t.changesets
                    .iter()
                    .all(|(s, _)| s.as_deref() == Some(subject)),
                "{col}: {stmt}: {:?}",
                t.changesets.iter().map(|(s, _)| s).collect::<Vec<_>>()
            );
            a.apply(&t, lsn.into(), &BTreeSet::new()).unwrap();
        }
        a.begin_turn(&opts(5, 5, false)).unwrap();
        let rows = a
            .query(&format!("SELECT body, {col} FROM note ORDER BY id"), &[])
            .unwrap();
        a.end_turn(false).unwrap();
        let text = |s: &str| Value::Text(s.into());
        assert_eq!(
            rows.values,
            [
                vec![text("again [secret:mail]"), text(subject)],
                vec![text("mail [secret:mail]"), text(subject)],
            ],
            "{col}"
        );
        assert_eq!(a.erase_subject(subject, 5).unwrap(), 2, "{col}");
    }
}

/// #198: the one-time scan is remembered in the actor database, so a restart
/// does not scan again.
#[test]
fn reopening_an_actor_does_not_rescan_a_scrubbed_secret() {
    let dir = tempfile::tempdir().unwrap();
    let opener = FileOpener {
        root: dir.path().to_path_buf(),
    };
    let text: &[u8] = b"sk-live-0123456789";
    {
        let mut a = SqlActor::open(&opener, "notes/n").unwrap();
        commit_ok(
            &mut a,
            &opts(1, 1, true),
            &["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"],
            1,
        );
        a.begin_turn(&opts(2, 2, false)).unwrap();
        a.execute("INSERT INTO notes(body) VALUES ('warm')", &[])
            .unwrap();
        a.scrub(&[("api", text)]).unwrap();
        let t = a.end_turn(true).unwrap();
        a.apply(&t, 2, &BTreeSet::new()).unwrap();
    }
    let mut a = SqlActor::open(&opener, "notes/n").unwrap();
    a.begin_turn(&opts(3, 3, false)).unwrap();
    a.execute("UPDATE notes SET body = 'later' WHERE id = 1", &[])
        .unwrap();
    a.scrub(&[("api", text)]).unwrap();
    assert_eq!(
        a.last_scrub_fullscan_steps, 0,
        "a restart scanned for a secret already scrubbed"
    );
    a.end_turn(false).unwrap();
}

/// #1284: replacing the database must not keep the discarded connection's
/// memory of which secrets were scanned.
#[test]
fn a_replaced_database_reloads_scrub_memory() {
    let leaked = b"sk-live-0123456789";
    let kept = b"sk-kept-0123456789";
    let schema = ["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"];

    let mut old = actor("old");
    reveal(&mut old, leaked, "leaked", 2);
    // A scan whose changeset is not applied yet must not survive the copy.
    old.begin_turn(&opts(3, 3, false)).unwrap();
    old.execute("INSERT INTO notes(body) VALUES ('pending')", &[])
        .unwrap();
    old.scrub(&[("pending", b"pending-secret-xx")]).unwrap();
    let _pending = old.end_turn(true).unwrap();
    assert!(old.scrub_memory().1, "the unapplied scan was not pending");

    let mut src = actor("src");
    commit_ok(&mut src, &opts(1, 1, true), &schema, 1);
    src.begin_turn(&opts(2, 2, false)).unwrap();
    src.execute(
        "INSERT INTO notes(body) VALUES (?1)",
        &[Value::Text(std::str::from_utf8(leaked).unwrap().into())],
    )
    .unwrap();
    let planted = src.end_turn(true).unwrap();
    src.apply(&planted, 2, &BTreeSet::new()).unwrap();
    reveal(&mut src, kept, "kept", 3);
    src.begin_turn(&opts(4, 4, false)).unwrap();
    src.execute(
        "INSERT INTO notes(body) VALUES (?1)",
        &[Value::Text(std::str::from_utf8(kept).unwrap().into())],
    )
    .unwrap();
    let later = src.end_turn(true).unwrap();
    src.apply(&later, 4, &BTreeSet::new()).unwrap();

    old.copy_from(&src).unwrap();
    assert_scrub_memory(&old);
    scrub_copied_secret(&mut old, leaked, 5);
    assert_kept_is_not_scanned_again(&mut old, kept);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("src.db");
    src.backup_to(&path).unwrap();
    let mut restored = actor("restored");
    reveal(&mut restored, leaked, "leaked", 2);
    restored.begin_turn(&opts(3, 3, false)).unwrap();
    restored
        .execute("INSERT INTO notes(body) VALUES ('pending')", &[])
        .unwrap();
    restored
        .scrub(&[("pending", b"pending-secret-xx")])
        .unwrap();
    let _pending = restored.end_turn(true).unwrap();
    restored.restore_from(&path).unwrap();
    assert_scrub_memory(&restored);
    scrub_copied_secret(&mut restored, leaked, 4);

    let mut cleared = actor("cleared");
    reveal(&mut cleared, leaked, "leaked", 2);
    assert!(!cleared.scrub_memory().0.is_empty());
    cleared.clear_at(3).unwrap();
    let (ids, pending) = cleared.scrub_memory();
    assert!(ids.is_empty(), "clear_at kept the discarded scan: {ids:?}");
    assert!(!pending);
}

fn reveal(a: &mut SqlActor, secret: &[u8], name: &str, lsn: u64) {
    if a.applied_lsn().unwrap() == 0 {
        commit_ok(
            a,
            &opts(1, 1, true),
            &["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"],
            1,
        );
    }
    a.begin_turn(&opts(lsn as u8, lsn as i64, false)).unwrap();
    a.execute("INSERT INTO notes(body) VALUES ('warm')", &[])
        .unwrap();
    a.scrub(&[(name, secret)]).unwrap();
    let t = a.end_turn(true).unwrap();
    a.apply(&t, lsn, &BTreeSet::new()).unwrap();
}

fn table_scrubbed(a: &SqlActor) -> Vec<(String, [u8; 32])> {
    a.set_host();
    let exists: i64 = a
        .conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name = '_kronik_scrubbed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    if exists == 0 {
        return Vec::new();
    }
    let mut st = a
        .conn
        .prepare("SELECT name, value_hash FROM _kronik_scrubbed")
        .unwrap();
    let mut rows = st
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .map(|(name, hash)| (name, <[u8; 32]>::try_from(hash).unwrap()))
        .collect::<Vec<_>>();
    rows.sort();
    rows
}

fn assert_scrub_memory(a: &SqlActor) {
    let (ids, pending) = a.scrub_memory();
    assert!(
        !pending,
        "a scan from the discarded database stayed pending"
    );
    assert_eq!(
        ids,
        table_scrubbed(a),
        "scan memory is not the copied table"
    );
    assert!(
        ids.iter().all(|(name, _)| name != "leaked"),
        "the discarded scan was kept: {ids:?}"
    );
    assert!(
        ids.iter().any(|(name, _)| name == "kept"),
        "the copied scan was dropped: {ids:?}"
    );
}

fn note_bodies(a: &mut SqlActor) -> Vec<String> {
    a.begin_turn(&opts(9, 9, false)).unwrap();
    let rows = a.query("SELECT body FROM notes ORDER BY id", &[]).unwrap();
    a.end_turn(false).unwrap();
    rows.values
        .into_iter()
        .map(|row| match &row[0] {
            Value::Text(s) => s.clone(),
            other => panic!("expected text, got {other:?}"),
        })
        .collect()
}

fn scrub_copied_secret(a: &mut SqlActor, secret: &[u8], lsn: u64) {
    a.begin_turn(&opts(lsn as u8, lsn as i64, false)).unwrap();
    a.execute("INSERT INTO notes(body) VALUES ('probe')", &[])
        .unwrap();
    let changed = a.scrub(&[("leaked", secret)]).unwrap();
    assert!(
        changed >= 1,
        "the copied cell still held the discarded secret"
    );
    assert!(
        a.last_scrub_fullscan_steps > 0,
        "the discarded scan was remembered"
    );
    let t = a.end_turn(true).unwrap();
    a.apply(&t, lsn, &BTreeSet::new()).unwrap();
    let bodies = note_bodies(a);
    assert!(
        bodies.iter().all(|b| !holds(b.as_bytes(), secret)),
        "the copied cell kept the secret: {bodies:?}"
    );

    a.begin_turn(&opts(8, 8, false)).unwrap();
    a.execute("INSERT INTO notes(body) VALUES ('again')", &[])
        .unwrap();
    a.scrub(&[("leaked", secret)]).unwrap();
    assert_eq!(
        a.last_scrub_fullscan_steps, 0,
        "the scan of the copied file was not remembered"
    );
    a.end_turn(false).unwrap();
}

fn assert_kept_is_not_scanned_again(a: &mut SqlActor, kept: &[u8]) {
    a.begin_turn(&opts(7, 7, false)).unwrap();
    a.execute(
        "INSERT INTO notes(body) VALUES (?1)",
        &[Value::Text(format!(
            "pre-{}-post",
            std::str::from_utf8(kept).unwrap()
        ))],
    )
    .unwrap();
    a.scrub(&[("kept", kept)]).unwrap();
    assert_eq!(
        a.last_scrub_fullscan_steps, 0,
        "a secret the copied file had scanned was scanned again"
    );
    let t = a.end_turn(true).unwrap();
    for (_, cs) in &t.changesets {
        assert!(!holds(cs, kept), "the written cell kept the scanned secret");
    }
    a.apply(&t, 7, &BTreeSet::new()).unwrap();
    let bodies = note_bodies(a);
    assert!(
        bodies.iter().any(|b| holds(b.as_bytes(), kept)),
        "the untouched cell was rewritten, so the seen path scanned: {bodies:?}"
    );
    assert!(
        bodies.iter().any(|b| b.contains("[secret:kept]")),
        "the written cell was not replaced: {bodies:?}"
    );
}

fn blob_of(value: &Value) -> Vec<u8> {
    match value {
        Value::Blob(b) => b.clone(),
        other => panic!("expected a blob, got {other:?}"),
    }
}

/// Found with #72: an erasure applied while a turn of the actor has its
/// savepoint open. Before, the deletes ran inside the savepoint, so the
/// turn's end rolled them back (and the applied LSN with them): the
/// subject's rows stayed in the live database, which a rebuild deletes. Now
/// the erasure runs right after the turn's savepoint is rolled back, and the
/// turn's changeset holds only its own changes.
#[test]
fn an_erasure_during_a_turn_is_not_rolled_back_by_its_end() {
    let mut a = actor("mid-turn");
    commit_ok(&mut a, &opts(1, 1, true), &SCHEMA[..1], 1);
    let mut o = opts(2, 2, false);
    o.default_subject = Some("user:1".into());
    commit_ok(
        &mut a,
        &o,
        &["INSERT INTO notes(body) VALUES ('personal')"],
        2,
    );
    let mut o = opts(3, 3, false);
    o.default_subject = Some("user:2".into());
    a.begin_turn(&o).unwrap();
    a.query("INSERT INTO notes(body) VALUES ('other')", &[])
        .unwrap();
    a.erase_subject("user:1", 4).unwrap();
    let t = a.end_turn(true).unwrap();
    assert!(
        t.changesets
            .iter()
            .all(|(s, _)| s.as_deref() == Some("user:2")),
        "the erasure's deletes became the turn's changes: {t:?}"
    );
    assert_eq!(a.applied_lsn().unwrap(), 4, "the erasure was rolled back");
    a.apply(&t, 5, &BTreeSet::new()).unwrap();
    a.begin_turn(&opts(6, 6, false)).unwrap();
    let rows = a
        .query("SELECT body, _subject FROM notes ORDER BY id", &[])
        .unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        rows.values,
        [[Value::Text("other".into()), Value::Text("user:2".into())]]
    );
}

/// Issue #1452: a deferred erasure whose delete fails stays queued, with the
/// one after it, and runs before the next turn reads the rows.
#[test]
fn a_failed_deferred_erasure_stays_queued_and_runs_before_the_next_turn() {
    let mut a = subject_actor("deferred-fails");
    commit_ok(
        &mut a,
        &as_subject(2, "user:1"),
        &["INSERT INTO notes(body) VALUES ('one')"],
        2,
    );
    commit_ok(
        &mut a,
        &as_subject(3, "user:2"),
        &["INSERT INTO notes(body) VALUES ('two')"],
        3,
    );
    a.begin_turn(&opts(4, 4, false)).unwrap();
    a.erase_subject("user:1", 4).unwrap();
    a.erase_subject("user:2", 5).unwrap();
    // A write that fails, not on a constraint (the issue's I/O error).
    a.conn.pragma_update(None, "query_only", true).unwrap();
    let err = a.end_turn(false).unwrap_err();
    assert!(err.contains("readonly"), "{err}");
    assert!(a.erasure_deferred(), "the failed erasure was dropped");
    assert_eq!(a.applied_lsn().unwrap(), 3);
    a.conn.pragma_update(None, "query_only", false).unwrap();
    assert_eq!(subject_rows(&mut a), []);
    assert!(!a.erasure_deferred());
    assert_eq!(a.applied_lsn().unwrap(), 5);
}

/// A rebase switch replaces the file: an erasure still queued for the old
/// content must not write its older LSN over the new one (#1452).
#[test]
fn a_switch_drops_an_erasure_queued_for_the_old_content() {
    let mut a = subject_actor("deferred-switch");
    commit_ok(
        &mut a,
        &as_subject(2, "user:1"),
        &["INSERT INTO notes(body) VALUES ('one')"],
        2,
    );
    a.begin_turn(&opts(3, 3, false)).unwrap();
    a.erase_subject("user:1", 3).unwrap();
    a.conn.pragma_update(None, "query_only", true).unwrap();
    a.end_turn(false).unwrap_err();
    a.conn.pragma_update(None, "query_only", false).unwrap();
    a.clear_at(9).unwrap();
    assert!(!a.erasure_deferred());
    a.begin_turn(&opts(4, 4, false)).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(a.applied_lsn().unwrap(), 9);
}

/// A migrate may create a table whose name or primary-key column contains
/// `"`. Erasure, subject lookup on an UPDATE, and the actor database hash
/// must quote those names. The erasure deletes the subject's rows, advances
/// the applied LSN, and a replay of the same records (what a restart applies)
/// still answers queries.
#[test]
fn a_quoted_table_name_erases_splits_and_hashes() {
    let schema = [
        "CREATE TABLE \"a\"\"b\" (\"id\"\"x\" INTEGER PRIMARY KEY, body TEXT NOT NULL, \
         _subject TEXT DEFAULT (kronik_subject()))",
        "CREATE TABLE \"c\"\"d\" (body TEXT NOT NULL, \
         _subject TEXT DEFAULT (kronik_subject()))",
    ];
    let mut live = actor("quoted-live");
    let schema_turn = commit_ok(&mut live, &opts(1, 1, true), &schema, 1);

    let inserts = [
        "INSERT INTO \"a\"\"b\"(body) VALUES ('pk-mine')",
        "INSERT INTO \"a\"\"b\"(body, _subject) VALUES ('pk-theirs', 'user:2')",
        "INSERT INTO \"c\"\"d\"(body) VALUES ('row-mine')",
        "INSERT INTO \"c\"\"d\"(body, _subject) VALUES ('row-theirs', 'user:2')",
    ];
    let inserted = commit_ok(&mut live, &as_subject(2, "user:1"), &inserts, 2);

    let updates = [
        "UPDATE \"a\"\"b\" SET body = 'pk-edited' WHERE \"id\"\"x\" = 1",
        "UPDATE \"c\"\"d\" SET body = 'row-edited' WHERE rowid = 1",
    ];
    let updated = commit_ok(&mut live, &as_subject(3, "user:3"), &updates, 3);
    assert!(
        updated
            .changesets
            .iter()
            .all(|(s, _)| s.as_deref() == Some("user:1")),
        "subject lookup must attribute the update to the row's subject: {updated:?}"
    );
    let before = live.canonical_hash().unwrap();
    assert!(
        live.table_rows()
            .unwrap()
            .iter()
            .any(|(name, _)| name.contains('"')),
        "inspect must read a quoted table name"
    );
    assert!(
        live.canonical_rows()
            .unwrap()
            .iter()
            .any(|table| table.name.contains('"')),
        "a behavior diff must read a quoted table name"
    );

    let erased = live.erase_subject("user:1", 4).unwrap();
    assert!(erased >= 2, "quoted tables were not erased: {erased}");
    assert_eq!(live.applied_lsn().unwrap(), 4);
    assert!(live.conn.is_autocommit());
    assert_eq!(quoted_bodies(&mut live), ["pk-theirs", "row-theirs"]);

    let mut rebuilt = actor("quoted-rebuilt");
    for (lsn, turn) in [schema_turn, inserted, updated].into_iter().enumerate() {
        rebuilt
            .apply(&turn, lsn as u64 + 1, &BTreeSet::new())
            .unwrap();
    }
    assert_eq!(rebuilt.canonical_hash().unwrap(), before);
    rebuilt.erase_subject("user:1", 4).unwrap();
    assert_eq!(rebuilt.applied_lsn().unwrap(), 4);
    assert_eq!(
        rebuilt.canonical_hash().unwrap(),
        live.canonical_hash().unwrap()
    );
    assert_eq!(quoted_bodies(&mut rebuilt), ["pk-theirs", "row-theirs"]);
}

fn quoted_bodies(a: &mut SqlActor) -> Vec<String> {
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let mut bodies = Vec::new();
    for sql in [
        "SELECT body FROM \"a\"\"b\" ORDER BY \"id\"\"x\"",
        "SELECT body FROM \"c\"\"d\" ORDER BY rowid",
    ] {
        let rows = a.query(sql, &[]).unwrap();
        bodies.extend(rows.values.into_iter().map(|row| match row.as_slice() {
            [Value::Text(body)] => body.clone(),
            other => panic!("unexpected row {other:?}"),
        }));
    }
    a.end_turn(false).unwrap();
    bodies
}

/// A statement that fails during erasure rolls `kronik_apply` back before
/// the error is returned. The failure is a foreign-key action that cannot
/// null a NOT NULL column in two rows that reference each other, so no
/// delete order avoids it (#1451), not parent-before-child order. The
/// applied LSN does not move, the savepoint is not left open, triggers are
/// back on, and a later erasure of the same quoted parent and child still
/// deletes both.
#[test]
fn a_failed_erasure_statement_rolls_the_savepoint_back() {
    let schema = [
        "CREATE TABLE early (id INTEGER PRIMARY KEY, body TEXT NOT NULL, \
         _subject TEXT DEFAULT (kronik_subject()))",
        "CREATE TABLE fired (n INTEGER, _subject TEXT)",
        "CREATE TRIGGER mark AFTER INSERT ON early \
         BEGIN INSERT INTO fired(n, _subject) VALUES (1, new._subject); END",
        "CREATE TABLE hold (id INTEGER PRIMARY KEY, \
         early_id INTEGER NOT NULL REFERENCES early(id) ON DELETE SET NULL, \
         up INTEGER NOT NULL REFERENCES hold(id) ON DELETE SET NULL, _subject TEXT)",
        "CREATE TABLE \"m\"\"parent\" (id INTEGER PRIMARY KEY, _subject TEXT)",
        "CREATE TABLE \"z\"\"child\" (id INTEGER PRIMARY KEY, \
         parent INTEGER NOT NULL REFERENCES \"m\"\"parent\"(id), _subject TEXT)",
    ];
    let mut a = actor("erasure-rollback");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    let inserts = [
        "INSERT INTO early(body) VALUES ('kept')",
        "INSERT INTO early(body, _subject) VALUES ('other', 'user:2')",
        "INSERT INTO hold(id, early_id, up, _subject) VALUES (1, 1, 2, 'user:1'), (2, 1, 1, 'user:1')",
        "INSERT INTO \"m\"\"parent\"(id, _subject) VALUES (1, 'user:1')",
        "INSERT INTO \"z\"\"child\"(id, parent, _subject) VALUES (1, 1, 'user:1')",
    ];
    commit_ok(&mut a, &as_subject(2, "user:1"), &inserts, 2);

    let err = a.erase_subject("user:1", 3).unwrap_err();
    assert!(err.is_constraint(), "not a corrupt database: {err}");
    assert!(
        matches!(&err, ApplyError::Sqlite { source, .. }
            if source.sqlite_extended_error_code() == Some(rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL)),
        "a nulling action, not delete order, fails the statement: {err}"
    );
    assert!(
        a.conn.is_autocommit(),
        "kronik_apply was left open after {err}"
    );
    assert_eq!(
        a.applied_lsn().unwrap(),
        2,
        "a failed erasure advanced the LSN"
    );
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let kept = a.query("SELECT body FROM early ORDER BY id", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        kept.values,
        [[Value::Text("kept".into())], [Value::Text("other".into())]],
        "the earlier delete in the same erasure was committed"
    );
    a.begin_turn(&opts(8, 8, false)).unwrap();
    a.execute(
        "INSERT INTO early(body, _subject) VALUES ('later', 'user:9')",
        &[],
    )
    .unwrap();
    let fired = a.query("SELECT count(*) FROM fired", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        fired.values,
        [[Value::Integer(3)]],
        "a failed erasure left triggers off"
    );

    a.set_host();
    // The drop's implicit delete would hit the same cycle.
    a.conn
        .execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE hold; PRAGMA foreign_keys = ON;")
        .unwrap();
    let n = a.erase_subject("user:1", 3).unwrap();
    assert!(n >= 3, "erasure after the rollback did not delete: {n}");
    assert_eq!(a.applied_lsn().unwrap(), 3);
    assert!(a.conn.is_autocommit());
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let left = a.query("SELECT body FROM early ORDER BY id", &[]).unwrap();
    let parents = a.query("SELECT id FROM \"m\"\"parent\"", &[]).unwrap();
    let children = a.query("SELECT id FROM \"z\"\"child\"", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(left.values, [[Value::Text("other".into())]]);
    assert!(parents.values.is_empty() && children.values.is_empty());
}

/// Issue #241: a parent and child of the same subject erase together even
/// though the parent table sorts first. The other subject's row stays. A
/// fresh actor applying the same turns and erasure (a restart) matches.
#[test]
fn a_same_subject_parent_and_child_erase_together() {
    let schema = [
        "CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)",
        "CREATE TABLE line (id INTEGER PRIMARY KEY, \
         account_id INTEGER NOT NULL REFERENCES account(id), _subject TEXT)",
    ];
    let inserts = [
        "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
        "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:1')",
        "INSERT INTO account(id, _subject) VALUES (2, 'user:2')",
        "INSERT INTO line(id, account_id, _subject) VALUES (2, 2, 'user:2')",
    ];
    let mut live = actor("fk-live");
    let schema_turn = commit_ok(&mut live, &opts(1, 1, true), &schema, 1);
    let inserted = commit_ok(&mut live, &as_subject(2, "user:1"), &inserts, 2);

    let n = live.erase_subject("user:1", 3).unwrap();
    assert!(n >= 2, "parent and child were not both deleted: {n}");
    assert_eq!(live.applied_lsn().unwrap(), 3);
    assert!(live.conn.is_autocommit());
    assert_eq!(fk_rows(&mut live), [(2, 2, "user:2".into())]);

    let mut rebuilt = actor("fk-rebuilt");
    rebuilt.apply(&schema_turn, 1, &BTreeSet::new()).unwrap();
    rebuilt.apply(&inserted, 2, &BTreeSet::new()).unwrap();
    rebuilt.erase_subject("user:1", 3).unwrap();
    assert_eq!(rebuilt.applied_lsn().unwrap(), 3);
    assert_eq!(fk_rows(&mut rebuilt), fk_rows(&mut live));
}

fn fk_rows(a: &mut SqlActor) -> Vec<(i64, i64, String)> {
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let rows = a
        .query(
            "SELECT a.id, l.id, l._subject FROM line l JOIN account a ON a.id = l.account_id \
             ORDER BY l.id",
            &[],
        )
        .unwrap();
    a.end_turn(false).unwrap();
    rows.values
        .into_iter()
        .map(|row| match row.as_slice() {
            [
                Value::Integer(account),
                Value::Integer(line),
                Value::Text(subject),
            ] => (*account, *line, subject.clone()),
            other => panic!("unexpected row {other:?}"),
        })
        .collect()
}

fn defer_foreign_keys(a: &SqlActor) -> i64 {
    a.set_host();
    a.conn
        .query_row("PRAGMA defer_foreign_keys", [], |r| r.get(0))
        .unwrap()
}

/// Runs one guest statement and returns its result, the turn, and the
/// `line` ids 8 and 9 visible before the turn savepoint rolls back.
fn guest_line(a: &mut SqlActor, sql: &str) -> (SqlResult<Rows>, TurnSql, Vec<Vec<Value>>) {
    a.begin_turn(&as_subject(9, "user:3")).unwrap();
    let res = a.query(sql, &[]);
    let seen = a
        .query(
            "SELECT id FROM line WHERE id = 8 OR id = 9 ORDER BY id",
            &[],
        )
        .unwrap();
    let turn = a.end_turn(res.is_ok()).unwrap();
    (res, turn, seen.values)
}

const FK_SCHEMA: &[&str] = &[
    "CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)",
    "CREATE TABLE line (id INTEGER PRIMARY KEY, \
     account_id INTEGER NOT NULL REFERENCES account(id), _subject TEXT)",
];

const FK_INSERTS: &[&str] = &[
    "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
    "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:1')",
    "INSERT INTO account(id, _subject) VALUES (2, 'user:2')",
    "INSERT INTO line(id, account_id, _subject) VALUES (2, 2, 'user:2')",
];

fn fk_actor(name: &str) -> SqlActor {
    let mut a = actor(name);
    commit_ok(&mut a, &opts(1, 1, true), FK_SCHEMA, 1);
    commit_ok(&mut a, &as_subject(2, "user:1"), FK_INSERTS, 2);
    a
}

/// Issue #1283: `RELEASE kronik_apply` does not clear `defer_foreign_keys`
/// when a fork overlay is the outer transaction. After the erasure, a guest
/// statement is accepted or rejected as it is in production, and a dangling
/// insert is not in the changeset.
#[test]
fn an_erasure_inside_an_overlay_restores_immediate_foreign_keys() {
    let mut prod = fk_actor("fk-overlay-prod");
    let n = prod.erase_subject("user:1", 3).unwrap();
    assert!(n >= 2, "parent and child were not both deleted: {n}");
    assert_eq!(defer_foreign_keys(&prod), 0);
    assert!(prod.conn.is_autocommit());
    let dangling = "INSERT INTO line(id, account_id, _subject) VALUES (9, 99, 'user:3')";
    let (prod_err, prod_turn, prod_seen) = guest_line(&mut prod, dangling);
    assert!(
        matches!(&prod_err, Err(SqlError::Constraint(m)) if m.contains("FOREIGN KEY")),
        "{prod_err:?}"
    );
    assert!(
        prod_seen.is_empty(),
        "production kept the row: {prod_seen:?}"
    );
    assert!(prod_turn.changesets.is_empty(), "{prod_turn:?}");
    let valid = "INSERT INTO line(id, account_id, _subject) VALUES (8, 2, 'user:3')";
    let (prod_ok, prod_cs, _) = guest_line(&mut prod, valid);
    assert!(prod_ok.is_ok(), "{prod_ok:?}");
    assert!(!prod_cs.changesets.is_empty());

    let mut fork = fk_actor("fk-overlay-fork");
    fork.overlay_begin().unwrap();
    let n = fork.erase_subject("user:1", 3).unwrap();
    assert!(n >= 2, "parent and child were not both deleted: {n}");
    assert!(
        !fork.conn.is_autocommit(),
        "the overlay savepoint was released"
    );
    assert_eq!(defer_foreign_keys(&fork), 0, "defer_foreign_keys stayed on");
    assert_eq!(fk_rows(&mut fork), [(2, 2, "user:2".into())]);
    let (fork_err, fork_turn, fork_seen) = guest_line(&mut fork, dangling);
    assert_eq!(fork_err, prod_err);
    assert!(
        fork_seen.is_empty(),
        "the overlay kept the dangling row: {fork_seen:?}"
    );
    assert!(
        fork_turn.changesets.is_empty(),
        "the dangling row entered the changeset: {fork_turn:?}"
    );
    let (fork_ok, fork_cs, _) = guest_line(&mut fork, valid);
    assert!(fork_ok.is_ok(), "{fork_ok:?}");
    assert_eq!(fork_cs.changesets, prod_cs.changesets);

    fork.overlay_rollback().unwrap();
    assert!(fork.conn.is_autocommit());
    assert_eq!(defer_foreign_keys(&fork), 0);
    assert_eq!(fork.applied_lsn().unwrap(), 2);
    assert_eq!(fk_rows(&mut fork).len(), 2);
}

/// The rollback path clears the pragma too. A nulling action between two
/// rows that reference each other aborts the delete inside the overlay; a
/// later dangling insert still fails.
#[test]
fn a_failed_erasure_inside_an_overlay_leaves_foreign_keys_immediate() {
    let mut a = actor("fk-overlay-rollback");
    let knot = "CREATE TABLE knot (id INTEGER PRIMARY KEY, \
                up INTEGER NOT NULL REFERENCES knot(id) ON DELETE SET NULL, _subject TEXT)";
    commit_ok(
        &mut a,
        &opts(1, 1, true),
        &[FK_SCHEMA[0], FK_SCHEMA[1], knot],
        1,
    );
    let knots = "INSERT INTO knot(id, up, _subject) VALUES (1, 2, 'user:1'), (2, 1, 'user:1')";
    commit_ok(
        &mut a,
        &as_subject(2, "user:1"),
        &[FK_INSERTS, &[knots]].concat(),
        2,
    );
    a.overlay_begin().unwrap();
    let err = a.erase_subject("user:1", 3).unwrap_err();
    assert!(
        err.is_constraint() && err.to_string().contains("NOT NULL"),
        "{err}"
    );
    assert!(
        !a.conn.is_autocommit(),
        "the overlay savepoint was released"
    );
    assert_eq!(defer_foreign_keys(&a), 0, "defer_foreign_keys stayed on");
    let (res, turn, seen) = guest_line(
        &mut a,
        "INSERT INTO line(id, account_id, _subject) VALUES (9, 99, 'user:3')",
    );
    assert!(
        matches!(&res, Err(SqlError::Constraint(m)) if m.contains("FOREIGN KEY")),
        "{res:?}"
    );
    assert!(seen.is_empty(), "{seen:?}");
    assert!(turn.changesets.is_empty(), "{turn:?}");
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let accounts = a.query("SELECT id FROM account ORDER BY id", &[]).unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        accounts.values,
        [[Value::Integer(1)], [Value::Integer(2)]],
        "the failed erasure committed a delete"
    );
}

/// #1275: an `AFTER DELETE` trigger must not copy an erased row into a table
/// the delete does not cover. A rebuild of the same log does not copy it
/// either, and a later guest insert still runs the trigger.
#[test]
fn a_guest_trigger_does_not_copy_an_erased_row() {
    let schema = [
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, _subject TEXT)",
        "CREATE TABLE archive (body TEXT)",
        "CREATE TRIGGER copy_notes AFTER DELETE ON notes \
         BEGIN INSERT INTO archive(body) VALUES (old.body); END",
    ];
    let mut live = actor("trigger-erase");
    let schema_turn = commit_ok(&mut live, &opts(1, 1, true), &schema, 1);
    let inserted = commit_ok(
        &mut live,
        &as_subject(2, "user:1"),
        &["INSERT INTO notes(id, body, _subject) VALUES (1, 'secret-row', 'user:1')"],
        2,
    );
    let n = live.erase_subject("user:1", 3).unwrap();
    assert!(n >= 1, "the notes row was not deleted: {n}");
    assert_eq!(live.applied_lsn().unwrap(), 3);
    assert!(
        table_texts(&mut live, "SELECT body FROM archive").is_empty(),
        "erasure copied the row"
    );
    assert!(table_texts(&mut live, "SELECT body FROM notes").is_empty());

    let mut rebuilt = actor("trigger-erase-rebuilt");
    rebuilt.apply(&schema_turn, 1, &BTreeSet::new()).unwrap();
    rebuilt.apply(&inserted, 2, &BTreeSet::new()).unwrap();
    rebuilt.erase_subject("user:1", 3).unwrap();
    assert_eq!(rebuilt.applied_lsn().unwrap(), 3);
    assert!(table_texts(&mut rebuilt, "SELECT body FROM archive").is_empty());
    live.set_host();
    rebuilt.set_host();
    assert_eq!(
        rebuilt.canonical_hash().unwrap(),
        live.canonical_hash().unwrap()
    );

    live.begin_turn(&opts(9, 9, false)).unwrap();
    live.execute(
        "INSERT INTO notes(id, body, _subject) VALUES (2, 'after', 'user:2')",
        &[],
    )
    .unwrap();
    live.execute("DELETE FROM notes WHERE id = 2", &[]).unwrap();
    let copied = live.query("SELECT body FROM archive", &[]).unwrap();
    live.end_turn(false).unwrap();
    assert_eq!(
        copied.values,
        [[Value::Text("after".into())]],
        "erasure left triggers off"
    );
}

fn table_texts(a: &mut SqlActor, sql: &str) -> Vec<String> {
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let rows = a.query(sql, &[]).unwrap();
    a.end_turn(false).unwrap();
    rows.values
        .into_iter()
        .map(|row| match row.as_slice() {
            [Value::Text(body)] => body.clone(),
            other => panic!("unexpected row {other:?}"),
        })
        .collect()
}

/// #1275: an `AFTER UPDATE` trigger must not copy a secret while scrub
/// rewrites the cell, on the first sighting or the already-seen path.
#[test]
fn a_guest_trigger_does_not_copy_a_secret_during_scrub() {
    let secret = "sk-live-0123456789";
    let schema = [
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, _subject TEXT)",
        "CREATE TABLE copy (id INTEGER PRIMARY KEY, body TEXT, _subject TEXT)",
        "CREATE TRIGGER copy_old AFTER UPDATE ON notes \
         BEGIN INSERT INTO copy(body, _subject) VALUES (old.body, old._subject); END",
    ];
    let mut a = actor("trigger-scrub");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);

    a.begin_turn(&as_subject(2, "user:1")).unwrap();
    a.execute(
        "INSERT INTO notes(id, body, _subject) VALUES (1, ?1, 'user:1')",
        &[Value::Text(secret.into())],
    )
    .unwrap();
    a.scrub(&[("api", secret.as_bytes())]).unwrap();
    let first = a.end_turn(true).unwrap();
    assert_no_secret(&first, secret);
    a.apply(&first, 2, &BTreeSet::new()).unwrap();
    assert_scrubbed(&mut a, secret);

    a.begin_turn(&as_subject(3, "user:1")).unwrap();
    a.execute(
        "INSERT INTO notes(id, body, _subject) VALUES (2, ?1, 'user:1')",
        &[Value::Text(secret.into())],
    )
    .unwrap();
    let changed = a.scrub(&[("api", secret.as_bytes())]).unwrap();
    assert!(changed >= 1, "the written cell was not scrubbed");
    assert_eq!(a.last_scrub_fullscan_steps, 0, "the seen path scanned");
    let second = a.end_turn(true).unwrap();
    assert_no_secret(&second, secret);
    a.apply(&second, 3, &BTreeSet::new()).unwrap();
    assert_scrubbed(&mut a, secret);
}

fn assert_no_secret(t: &TurnSql, secret: &str) {
    for (_, cs) in &t.changesets {
        assert!(!holds(cs, secret.as_bytes()), "a changeset kept the secret");
    }
}

fn assert_scrubbed(a: &mut SqlActor, secret: &str) {
    let notes = table_texts(a, "SELECT body FROM notes ORDER BY id");
    let copy = table_texts(a, "SELECT body FROM copy");
    assert!(copy.is_empty(), "the trigger copied a row: {copy:?}");
    for body in notes {
        assert!(!body.contains(secret), "a cell kept the secret: {body}");
    }
}

/// A row of another subject that references the erased parent is not
/// deleted, and the failure does not leave the savepoint open or advance
/// the applied LSN. Cascade would otherwise delete that row.
#[test]
fn another_subjects_reference_blocks_erasure() {
    let schema = [
        "CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)",
        "CREATE TABLE line (id INTEGER PRIMARY KEY, \
         account_id INTEGER REFERENCES account(id) ON DELETE CASCADE, _subject TEXT)",
        "CREATE TABLE \"z\"\"child\" (id INTEGER PRIMARY KEY, \
         account_id INTEGER REFERENCES account(id), _subject TEXT)",
    ];
    let inserts = [
        "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
        "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')",
        "INSERT INTO \"z\"\"child\"(id, account_id, _subject) VALUES (1, 1, 'user:2')",
    ];
    let mut a = actor("fk-blocked");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    commit_ok(&mut a, &as_subject(2, "user:1"), &inserts, 2);

    let err = a.erase_subject("user:1", 3).unwrap_err();
    assert!(
        err.is_constraint(),
        "a cross-subject reference is not a corrupt database: {err}"
    );
    assert!(a.conn.is_autocommit(), "savepoint left open after {err}");
    assert_eq!(a.applied_lsn().unwrap(), 2);
    a.begin_turn(&opts(0, 0, false)).unwrap();
    let accounts = a.query("SELECT id, _subject FROM account", &[]).unwrap();
    let lines = a.query("SELECT id, _subject FROM line", &[]).unwrap();
    let quoted = a
        .query("SELECT id, _subject FROM \"z\"\"child\"", &[])
        .unwrap();
    a.end_turn(false).unwrap();
    assert_eq!(
        accounts.values,
        [[Value::Integer(1), Value::Text("user:1".into())]]
    );
    assert_eq!(
        lines.values,
        [[Value::Integer(1), Value::Text("user:2".into())]]
    );
    assert_eq!(
        quoted.values,
        [[Value::Integer(1), Value::Text("user:2".into())]]
    );
}

/// `REFERENCES parent` leaves the parent column NULL, and an unquoted name
/// may not match the table's spelling. Same-subject rows still erase. A
/// cross-subject child is seen before any delete. A dangling key that was
/// already there is not this erasure's failure.
#[test]
fn an_implicit_parent_key_erases_and_a_cross_subject_child_blocks() {
    let schema = [
        "CREATE TABLE Account (id INTEGER PRIMARY KEY, _subject TEXT)",
        "CREATE TABLE line (id INTEGER PRIMARY KEY, \
         account_id INTEGER NOT NULL REFERENCES account, _subject TEXT)",
        "CREATE TABLE pair (a INTEGER NOT NULL, b INTEGER NOT NULL, _subject TEXT, \
         PRIMARY KEY (a, b))",
        "CREATE TABLE edge (id INTEGER PRIMARY KEY, x INTEGER, y INTEGER, _subject TEXT, \
         FOREIGN KEY (x, y) REFERENCES pair)",
        "CREATE TABLE dangling (id INTEGER PRIMARY KEY, \
         account_id INTEGER REFERENCES Account(id))",
    ];
    let mut live = actor("fk-implicit");
    commit_ok(&mut live, &opts(1, 1, true), &schema, 1);
    live.set_host();
    live.conn
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO dangling(id, account_id) VALUES (1, 99);
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
    let inserts = [
        "INSERT INTO Account(id, _subject) VALUES (1, 'user:1')",
        "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:1')",
        "INSERT INTO pair(a, b, _subject) VALUES (1, 2, 'user:1')",
        "INSERT INTO edge(id, x, y, _subject) VALUES (1, 1, 2, 'user:1')",
    ];
    commit_ok(&mut live, &as_subject(2, "user:1"), &inserts, 2);
    live.erase_subject("user:1", 3).unwrap();
    assert_eq!(live.applied_lsn().unwrap(), 3);
    assert!(live.conn.is_autocommit());
    live.begin_turn(&opts(0, 0, false)).unwrap();
    let left = live
        .query(
            "SELECT (SELECT count(*) FROM Account) + (SELECT count(*) FROM line) \
             + (SELECT count(*) FROM pair) + (SELECT count(*) FROM edge), \
             (SELECT count(*) FROM dangling)",
            &[],
        )
        .unwrap();
    live.end_turn(false).unwrap();
    assert_eq!(
        left.values,
        [[Value::Integer(0), Value::Integer(1)]],
        "a pre-existing dangling key blocked erasure, or a subject row remained"
    );

    let blocked = [
        (
            "fk-case",
            "line",
            &[
                "INSERT INTO Account(id, _subject) VALUES (1, 'user:1')",
                "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')",
            ][..],
        ),
        (
            "fk-composite",
            "edge",
            &[
                "INSERT INTO pair(a, b, _subject) VALUES (1, 2, 'user:1')",
                "INSERT INTO edge(id, x, y, _subject) VALUES (1, 1, 2, 'user:2')",
            ][..],
        ),
    ];
    for (name, needle, inserts) in blocked {
        let mut a = actor(name);
        let (_, res) = commit(&mut a, &opts(1, 1, true), &schema, 1);
        assert!(res.iter().all(Result::is_ok), "{name}: {res:?}");
        let (_, res) = commit(&mut a, &as_subject(2, "user:1"), inserts, 2);
        assert!(res.iter().all(Result::is_ok), "{name}: {res:?}");
        let why = a
            .erasure_blocked_by("user:1")
            .unwrap()
            .unwrap_or_else(|| panic!("{name}: pre-check missed the other subject's row"));
        assert!(
            why.contains(needle),
            "{name}: pre-check did not name {needle}: {why}"
        );
        let err = a.erase_subject("user:1", 3).unwrap_err();
        assert!(err.is_constraint(), "{name}: {err}");
        assert!(a.conn.is_autocommit(), "{name}: {err}");
        assert_eq!(a.applied_lsn().unwrap(), 2, "{name}");
    }
}

/// Issue #1120: an erasure's deletes run on the rows without an open turn's
/// changes, so a change that may hide a reference blocks it while the turn is
/// open, and one that cannot does not. The check leaves the turn as it is.
#[test]
fn an_open_turn_that_may_hide_a_reference_blocks_the_erasure() {
    let schema = [
        "CREATE TABLE account (id INTEGER PRIMARY KEY, name TEXT, _subject TEXT)",
        "CREATE TABLE line (account_id INTEGER REFERENCES account(id) ON DELETE CASCADE, \
         n INTEGER, _subject TEXT)",
        "CREATE INDEX line_n ON line(n)",
        "CREATE TABLE other (id INTEGER PRIMARY KEY, _subject TEXT)",
    ];
    let rows = [
        "INSERT INTO account VALUES (1, 'a', 'user:1'), (2, 'b', 'user:2')",
        "INSERT INTO line VALUES (2, 1, 'user:2'), (2, 2, 'user:3'), (1, 3, 'user:1')",
        "INSERT INTO other VALUES (1, 'user:1')",
    ];
    // (the open turn's statement, whether user:1's erasure is blocked)
    let cases = [
        ("DELETE FROM line WHERE n = 1", true),
        ("UPDATE line SET account_id = NULL WHERE n = 2", true),
        ("DELETE FROM account WHERE id = 1", true),
        ("UPDATE line SET n = 9 WHERE n = 2", false),
        ("UPDATE account SET name = 'c'", false),
        ("DELETE FROM line WHERE n = 3", false),
        ("DELETE FROM other", false),
        ("INSERT INTO line VALUES (2, 4, 'user:2')", false),
        ("INSERT INTO line VALUES (1, 4, 'user:2')", true),
    ];
    for (statement, blocked) in cases {
        let run = |check: bool| {
            let mut a = actor("fk-open-turn");
            commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
            commit_ok(&mut a, &opts(2, 2, false), &rows, 2);
            assert_eq!(a.erasure_blocked_by("user:1").unwrap(), None);
            a.begin_turn(&opts(3, 3, false)).unwrap();
            a.execute(statement, &[]).unwrap();
            if check {
                let why = a.erasure_blocked_by("user:1").unwrap();
                assert_eq!(why.is_some(), blocked, "{statement}: {why:?}");
            }
            let turn = a.end_turn(true).unwrap();
            assert_eq!(a.erasure_blocked_by("user:1").unwrap(), None);
            turn.changesets
        };
        assert_eq!(run(true), run(false), "{statement}");
    }
    let mut a = actor("fk-open-migration");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    for (statement, blocked) in [
        ("ALTER TABLE other ADD COLUMN extra TEXT", false),
        ("ALTER TABLE line RENAME TO lines", true),
        (
            "ALTER TABLE line RENAME COLUMN account_id TO other_id",
            true,
        ),
        ("DROP INDEX line_n", true),
    ] {
        a.begin_turn(&opts(2, 2, true)).unwrap();
        a.execute(statement, &[]).unwrap();
        let why = a.erasure_blocked_by("user:1").unwrap();
        assert_eq!(why.is_some(), blocked, "{statement}: {why:?}");
        a.end_turn(false).unwrap();
    }
}

/// Issue #1120: trying a turn's SQL says what its apply would, and changes
/// nothing.
#[test]
fn trying_a_turns_sql_changes_nothing() {
    let schema = [
        "CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)",
        "CREATE TABLE line (id INTEGER PRIMARY KEY, \
         account_id INTEGER NOT NULL REFERENCES account(id), _subject TEXT)",
    ];
    let mut a = actor("fk-try");
    commit_ok(&mut a, &opts(1, 1, true), &schema, 1);
    let account = ["INSERT INTO account VALUES (1, 'user:1')"];
    commit_ok(&mut a, &opts(2, 2, false), &account, 2);
    a.begin_turn(&opts(3, 3, true)).unwrap();
    for statement in [
        "CREATE TABLE late (id INTEGER PRIMARY KEY)",
        "INSERT INTO line VALUES (1, 1, 'user:2')",
    ] {
        a.execute(statement, &[]).unwrap();
    }
    let turn = a.end_turn(true).unwrap();
    let before = a.canonical_hash().unwrap();
    assert_eq!(a.apply_error(&turn).unwrap(), None);
    a.erase_subject("user:1", 3).unwrap();
    let erased = a.canonical_hash().unwrap();
    assert_ne!(erased, before);
    let why = a.apply_error(&turn).unwrap().unwrap();
    assert!(why.contains("FOREIGN_KEY"), "{why}");
    assert_eq!(a.canonical_hash().unwrap(), erased);
    assert_eq!(a.applied_lsn().unwrap(), 3);
    assert!(a.conn.is_autocommit());
}

#[test]
fn a_small_pool_still_evicts_when_nothing_asks_it_to_grow() {
    let pool = SqlPool::new(Arc::new(MemOpener), 1);
    drop(pool.get("a/1").unwrap());
    drop(pool.get("b/1").unwrap());
    let open = &pool.inner.lock().unwrap().open;
    assert_eq!(open.len(), 1);
    assert!(open.contains_key("b/1"));
    assert!(!open.contains_key("a/1"));
}

#[test]
fn eviction_visits_only_the_oldest_unpinned_actor() {
    for capacity in [8, 512] {
        let pool = SqlPool::new(Arc::new(MemOpener), capacity);
        let pinned: Vec<_> = (0..capacity - 2)
            .map(|i| pool.get(&format!("notes/{i}")).unwrap())
            .collect();
        drop(pool.get("notes/hot").unwrap());
        drop(pool.get("notes/old").unwrap());
        drop(pool.get("notes/hot").unwrap());
        drop(pool.get("notes/new").unwrap());

        assert_eq!(lock(&pool.inner).eviction_visits, 1, "capacity {capacity}");
        assert!(!pool.exists("notes/old"));
        assert!(pool.exists("notes/hot"));
        assert!(pool.exists("notes/new"));
        let first = pinned[0].clone();
        drop(pinned);
        drop(pool.get("notes/next").unwrap());
        assert!(pool.exists("notes/0"));
        assert!(!pool.exists("notes/1"));
        drop(first);
        drop(pool.get("notes/last").unwrap());
        assert!(!pool.exists("notes/0"));
        assert_eq!(lock(&pool.inner).eviction_visits, 3, "capacity {capacity}");
    }
}

#[test]
fn eviction_waits_for_an_overlay_to_roll_back() {
    let pool = SqlPool::new(Arc::new(MemOpener), 1);
    pool.overlay_begin();
    lock(&pool.get("notes/a").unwrap())
        .stamp_applied(7)
        .unwrap();
    drop(pool.get("notes/b").unwrap());
    assert_eq!(
        lock(&pool.get("notes/a").unwrap()).applied_lsn().unwrap(),
        7
    );
    pool.overlay_rollback().unwrap();
    assert_eq!(
        lock(&pool.get("notes/a").unwrap()).applied_lsn().unwrap(),
        0
    );
    assert!(!pool.exists("notes/b"));
}

#[test]
fn the_live_pool_can_grow_past_256() {
    let pool = SqlPool::for_node(Arc::new(MemOpener));
    let g = pool.inner.lock().unwrap();
    assert_eq!(g.capacity, 256);
    assert!(g.retain_max.is_some_and(|n| n >= 256));
}

// What ADR 0005 §4 and §5 rest on in the pinned SQLite, checked again on
// every upgrade of it (`kronik_runtime::SQLITE_VERSION`). Each check shows
// first that plain SQLite still behaves as the ADR says.

const LOCALTIME: &str = "SELECT datetime(0, 'unixepoch', 'localtime') || ' ' || \
                         datetime('1970-01-01 00:00:00', 'utc')";

#[test]
#[ignore = "a helper process of the localtime test"]
fn localtime_probe() {
    // Before the first actor database: its VFS installs the override for
    // the whole process.
    let raw = rusqlite::Connection::open_in_memory().unwrap();
    let plain: String = raw.query_row(LOCALTIME, [], |r| r.get(0)).unwrap();
    let mut a = actor("localtime");
    a.begin_turn(&opts(1, 0, false)).unwrap();
    let guest = a.query(LOCALTIME, &[]).unwrap();
    a.end_turn(false).unwrap();
    // After a newline: with one test thread libtest has begun a line.
    println!("\nplain {plain}\nguest {:?}", guest.values);
}

#[test]
fn localtime_is_utc_in_every_time_zone() {
    let probe = |tz: &str| {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sql::tests::localtime_probe",
                "--ignored",
                "--nocapture",
            ])
            .env("TZ", tz)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let line = |start: &str| {
            let found = text.lines().find_map(|l| l.strip_prefix(start));
            found.unwrap_or_else(|| panic!("{tz}: {text}")).to_owned()
        };
        (line("plain "), line("guest "))
    };
    let utc = "1970-01-01 00:00:00 1970-01-01 00:00:00";
    // POSIX zones, 14 hours east and 8 west: no time zone database needed.
    let zones = [
        ("UTC0", utc),
        ("EAST-14", "1970-01-01 14:00:00 1969-12-31 10:00:00"),
        ("WEST8", "1969-12-31 16:00:00 1970-01-01 08:00:00"),
    ];
    for (tz, plain) in zones {
        let guest = format!("[[Text({utc:?})]]");
        assert_eq!(probe(tz), (plain.to_owned(), guest), "TZ={tz}");
    }
}

/// From the sixth column of one name on, SQLite adds a random number to it.
#[test]
fn random_column_names_are_denied() {
    let columns = |n: usize| {
        let same = vec!["1 AS a"; n].join(", ");
        format!("SELECT * FROM (SELECT {same})")
    };
    let raw = rusqlite::Connection::open_in_memory().unwrap();
    let names = |sql: &str| -> Vec<String> {
        let st = raw.prepare(sql).unwrap();
        st.column_names().map(str::to_owned).collect()
    };
    let mut a = actor("columns");
    a.begin_turn(&opts(1, 1, false)).unwrap();
    let five = a.query(&columns(5), &[]).unwrap();
    assert_eq!(five.columns, ["a", "a:1", "a:2", "a:3", "a:4"]);
    for n in 6..=12 {
        let sql = columns(n);
        assert_ne!(names(&sql), names(&sql), "{n} columns");
        let r = a.query(&sql, &[]);
        assert!(
            matches!(&r, Err(SqlError::Denied(m)) if m.contains("duplicate column names")),
            "{n} columns: {r:?}"
        );
    }
    a.end_turn(false).unwrap();
}

/// `SQLITE_SESSION_OBJCONFIG_ROWID`: a session without it records nothing of
/// a table without a primary key, and the turn's writes would be lost.
#[test]
fn a_table_without_a_primary_key_rebuilds_exactly() {
    let turns: [&[&str]; 4] = [
        &["CREATE TABLE t (x, y)"],
        &["INSERT INTO t VALUES (1, 'a'), (1, 'a'), (2, NULL), (3, x'00')"],
        &[
            "INSERT INTO t SELECT x, y FROM t WHERE x < 3",
            "UPDATE t SET y = 'b' WHERE rowid = 2",
            "DELETE FROM t WHERE rowid = 1",
        ],
        &["UPDATE t SET x = x + 1"],
    ];
    let (mut live, mut rebuilt) = (actor("live"), actor("rebuilt"));
    for (lsn, stmts) in (1..).zip(turns) {
        let t = commit_ok(&mut live, &opts(1, 1, lsn == 1), stmts, lsn);
        assert_eq!(t.changesets.is_empty(), lsn == 1, "turn {lsn}");
        rebuilt.apply(&t, lsn, &BTreeSet::new()).unwrap();
    }
    let rows = |a: &SqlActor| {
        let mut st = a.conn.prepare("SELECT rowid, x, y FROM t").unwrap();
        let row = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?, r.get(2)?));
        let rows = st.query_map([], row).unwrap();
        rows.collect::<rusqlite::Result<Vec<(i64, i64, Value)>>>()
            .unwrap()
    };
    live.set_host();
    let text = |s: &str| Value::Text(s.into());
    assert_eq!(
        rows(&live),
        [
            (2, 2, text("b")),
            (3, 3, Value::Null),
            (4, 4, Value::Blob(vec![0])),
            (5, 2, text("a")),
            (6, 2, text("a")),
            (7, 3, Value::Null),
        ]
    );
    rebuilt.set_host();
    assert_eq!(rows(&rebuilt), rows(&live));
    assert_eq!(
        rebuilt.canonical_hash().unwrap(),
        live.canonical_hash().unwrap()
    );
}

/// #1282: the session records no row with a NULL in its primary key, and the
/// end of the turn keeps only the changeset, so such a row was lost. A
/// statement that leaves one, directly or through a trigger, fails with a
/// constraint and changes nothing, and the turn goes on. A key that is the
/// rowid, and a table without a key, take NULL as before. `DESC` makes an
/// `INTEGER PRIMARY KEY` a column of its own. The secret is seen before the
/// turn that writes NULL keys, so that turn scrubs only the rows it wrote.
#[test]
fn a_null_in_a_primary_key_fails_the_statement_that_writes_it() {
    let schema = [
        "CREATE TABLE notes (id TEXT PRIMARY KEY, body TEXT)",
        "CREATE TABLE pairs (a TEXT, b TEXT, body TEXT, PRIMARY KEY (a, b))",
        "CREATE TABLE ids (id INTEGER PRIMARY KEY DESC, body TEXT)",
        "CREATE TABLE named (rowid TEXT, _rowid_ TEXT, oid TEXT, id TEXT PRIMARY KEY)",
        "CREATE TABLE auto (id INTEGER PRIMARY KEY, body TEXT)",
        "CREATE TABLE loose (body TEXT)",
        "CREATE TRIGGER copy AFTER INSERT ON loose BEGIN \
         INSERT INTO notes VALUES (NEW.body, 'copied'); END",
        "CREATE TABLE parent (id TEXT PRIMARY KEY)",
        "CREATE TABLE child (pid TEXT PRIMARY KEY REFERENCES parent(id) ON DELETE SET NULL)",
    ];
    let secret = "sk-live-0123456789";
    let scrub = |a: &mut SqlActor| a.scrub(&[("api", secret.as_bytes())]).unwrap();
    let mut a = actor("null-key");
    let mut log = vec![commit_ok(&mut a, &opts(1, 1, true), &schema, 1)];
    a.begin_turn(&opts(2, 2, false)).unwrap();
    for sql in [
        "INSERT INTO notes VALUES ('k', 'kept')",
        "INSERT INTO parent VALUES ('p')",
        "INSERT INTO child VALUES ('p')",
    ] {
        a.execute(sql, &[]).unwrap();
    }
    scrub(&mut a);
    log.push(a.end_turn(true).unwrap());
    a.apply(&log[1], 2, &BTreeSet::new()).unwrap();

    a.begin_turn(&opts(3, 3, false)).unwrap();
    let refused = [
        (
            format!("INSERT INTO notes VALUES (NULL, '{secret}')"),
            "notes.id",
        ),
        (
            format!("INSERT INTO notes VALUES ('ok', 'x'), (NULL, '{secret}')"),
            "notes.id",
        ),
        (
            format!("UPDATE notes SET id = NULL, body = '{secret}' WHERE id = 'k'"),
            "notes.id",
        ),
        (
            format!("INSERT INTO pairs VALUES ('a', NULL, '{secret}')"),
            "pairs.b",
        ),
        (
            format!("INSERT INTO ids(body) VALUES ('{secret}')"),
            "ids.id",
        ),
        (
            format!("INSERT INTO named(oid) VALUES ('{secret}')"),
            "named.id",
        ),
        ("INSERT INTO loose VALUES (NULL)".to_string(), "notes.id"),
        ("DELETE FROM parent WHERE id = 'p'".to_string(), "child.pid"),
    ];
    for (sql, column) in &refused {
        match a.execute(sql, &[]) {
            Err(SqlError::Constraint(m)) => assert!(
                m.starts_with(&format!("NOT NULL constraint failed: {column} ")),
                "{sql}: {m}"
            ),
            other => panic!("{sql}: {other:?}"),
        }
    }
    for sql in [
        "INSERT INTO auto VALUES (NULL, 'a')",
        "INSERT INTO auto(body) VALUES ('b')",
        "INSERT INTO pairs VALUES ('a', 'b', 'x')",
        "INSERT INTO ids VALUES (7, 'x')",
        "INSERT INTO named(id) VALUES ('n')",
        "INSERT INTO loose VALUES ('c')",
    ] {
        assert_eq!(a.execute(sql, &[]), Ok(1), "{sql}");
    }
    scrub(&mut a);
    let t = a.end_turn(true).unwrap();
    assert!(
        t.changesets
            .iter()
            .all(|(_, cs)| !holds(cs, secret.as_bytes()))
    );
    a.apply(&t, 3, &BTreeSet::new()).unwrap();
    log.push(t);

    a.begin_turn(&opts(4, 4, false)).unwrap();
    let rows = |a: &mut SqlActor, sql: &str| a.query(sql, &[]).unwrap().values;
    let text = |s: &str| Value::Text(s.into());
    assert_eq!(
        rows(&mut a, "SELECT id, body FROM notes ORDER BY id"),
        [
            vec![text("c"), text("copied")],
            vec![text("k"), text("kept")]
        ]
    );
    assert_eq!(
        rows(
            &mut a,
            "SELECT (SELECT count(*) FROM auto), (SELECT count(*) FROM pairs), \
             (SELECT count(*) FROM ids), (SELECT count(*) FROM named), \
             (SELECT count(*) FROM child WHERE pid = 'p')"
        ),
        [[2, 1, 1, 1, 1].map(Value::Integer).to_vec()]
    );
    a.end_turn(false).unwrap();
    let mut rebuilt = actor("null-key-rebuilt");
    for (lsn, t) in (1..).zip(&log) {
        rebuilt.apply(t, lsn, &BTreeSet::new()).unwrap();
    }
    assert_eq!(
        rebuilt.canonical_hash().unwrap(),
        a.canonical_hash().unwrap()
    );
}

/// The actions that SQLite asks the authorizer about, for statements that
/// raise every one of them. `authorize` decides by these: a statement that an
/// upgrade gives another action, or a new one, needs its decision reviewed.
#[test]
fn statements_raise_the_authorizer_actions_they_did() {
    let schema = [
        (
            "CREATE TABLE t (a PRIMARY KEY, b)",
            "CreateIndex CreateTable Insert Read Update",
        ),
        ("CREATE INDEX i ON t (b)", "CreateIndex Insert Read Reindex"),
        (
            "CREATE TRIGGER g AFTER INSERT ON t BEGIN DELETE FROM t WHERE a = 0; END",
            "CreateTrigger Insert",
        ),
        (
            "CREATE VIEW v AS SELECT a FROM t",
            "CreateView Insert Read Update",
        ),
        (
            "CREATE TEMP TABLE tt (a)",
            "CreateTempTable Insert Read Update",
        ),
        (
            "CREATE INDEX temp.ti ON tt (a)",
            "CreateTempIndex Insert Read Reindex",
        ),
        (
            "CREATE TEMP TRIGGER tg AFTER INSERT ON tt BEGIN SELECT 1; END",
            "CreateTempTrigger Insert",
        ),
        (
            "CREATE TEMP VIEW tv AS SELECT 1",
            "CreateTempView Insert Read Update",
        ),
        (
            "CREATE VIRTUAL TABLE vt USING fts5(a)",
            "CreateIndex CreateTable CreateVtable Insert Read Select Update",
        ),
        (
            "ALTER TABLE t ADD COLUMN c",
            "AlterTable Function Read Update",
        ),
    ];
    let statements = [
        ("INSERT INTO t VALUES (1, 2, 3)", "Delete Insert Read"),
        ("UPDATE t SET b = 3", "Update"),
        ("DELETE FROM t", "Delete"),
        ("SELECT upper(a) FROM t", "Function Read Select"),
        (
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) \
             SELECT n FROM r",
            "Recursive Select",
        ),
        ("PRAGMA user_version", "Pragma"),
        (
            "ANALYZE",
            "Analyze CreateTable Function Insert Read Select Update",
        ),
        ("REINDEX i", "Reindex"),
        ("BEGIN", "Transaction"),
        ("COMMIT", "Transaction"),
        ("SAVEPOINT s", "Savepoint"),
        ("RELEASE s", "Savepoint"),
        ("ATTACH ':memory:' AS other", "Attach"),
        ("DETACH other", "Detach"),
    ];
    let drops = [
        ("DROP TRIGGER g", "Delete DropTrigger Read"),
        ("DROP VIEW v", "Delete DropView Read"),
        ("DROP INDEX i", "Delete DropIndex Read Update"),
        (
            "DROP TABLE vt",
            "Delete DropTable DropVtable Read Select Update",
        ),
        ("DROP TABLE t", "Delete DropTable Read Update"),
        ("DROP TRIGGER tg", "Delete DropTempTrigger Read"),
        ("DROP VIEW tv", "Delete DropTempView Read"),
        ("DROP INDEX temp.ti", "Delete DropTempIndex Read Update"),
        ("DROP TABLE tt", "Delete DropTempTable Read Update"),
    ];
    let raised = Arc::new(Mutex::new(BTreeSet::new()));
    let sink = raised.clone();
    let mut raw = rusqlite::Connection::open_in_memory().unwrap();
    raw.authorizer(Some(move |ctx: rusqlite::hooks::AuthContext<'_>| {
        let action = format!("{:?}", ctx.action);
        let name = action.split(' ').next().unwrap_or_default().to_owned();
        sink.lock().unwrap().insert(name);
        rusqlite::hooks::Authorization::Allow
    }))
    .unwrap();
    let mut all = BTreeSet::new();
    for (sql, expected) in schema.into_iter().chain(statements).chain(drops) {
        raw.execute_batch(sql).unwrap();
        let mut actions = std::mem::take(&mut *raised.lock().unwrap());
        let names: Vec<&str> = actions.iter().map(String::as_str).collect();
        assert_eq!(names.join(" "), expected, "{sql}");
        all.append(&mut actions);
    }
    // SQLITE_CREATE_INDEX (1) to SQLITE_RECURSIVE (33).
    assert_eq!(all.len(), 33, "{all:?}");
}
