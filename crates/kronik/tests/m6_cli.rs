//! The M6 operator commands against a real `kronik` binary: snapshot list
//! and create, integrity, upgrade check, and restore from a `file://` bucket.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::process::{Child, Stdio};
use std::time::Duration;

use common::{Out, command, ship_now, wait_until_shipped};
use serde_json::Value;

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const COUNTER_STEP2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-step2.wasm"
);

fn kronik(args: &[&str]) -> Out {
    command().args(args).output().unwrap().into()
}

struct Serve {
    child: Child,
    socket: std::path::PathBuf,
    data: std::path::PathBuf,
}

impl Serve {
    fn start(dir: &Path) -> Serve {
        Serve::start_at(&dir.join("data"), &dir.join("api.sock"))
    }

    /// Serves the data directory `data` on `socket`.
    fn start_at(data: &Path, socket: &Path) -> Serve {
        let (data, socket) = (data.to_path_buf(), socket.to_path_buf());
        let child = command()
            .arg("serve")
            .arg("--data-dir")
            .arg(&data)
            .arg("--api-socket")
            .arg(&socket)
            .arg("--http-listen")
            .arg("127.0.0.1:0")
            .env("KRONIK_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let serve = Serve {
            child,
            socket,
            data,
        };
        let up = (0..600).any(|_| {
            if kronik(&[
                "--socket",
                serve.socket.to_str().unwrap(),
                "--json",
                "actors",
                "list",
            ])
            .code
                == 0
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
            false
        });
        assert!(up, "the API did not come up on {}", serve.socket.display());
        serve
    }

    fn run(&self, args: &[&str]) -> Out {
        let mut all = vec!["--socket", self.socket.to_str().unwrap()];
        all.extend_from_slice(args);
        kronik(&all)
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn snapshot_list_create_and_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let serve = Serve::start(dir.path());

    let empty = serve.run(&["snapshot", "list"]);
    assert_eq!(empty.code, 0, "{empty:?}");
    assert!(empty.stdout.starts_with("No snapshots yet."), "{empty:?}");
    assert!(
        empty
            .stdout
            .contains("Next     kronik snapshot create --reason \"...\""),
        "{empty:?}"
    );

    let missing = serve.run(&["snapshot", "create"]);
    assert_eq!(missing.code, 1, "{missing:?}");
    assert!(missing.stderr.contains("REASON_REQUIRED"), "{missing:?}");

    let dry = serve.run(&["snapshot", "create", "--reason", "before", "--dry-run"]);
    assert_eq!(dry.code, 0, "{dry:?}");
    assert!(dry.stdout.contains("nothing was written"), "{dry:?}");
    assert!(
        dry.stdout
            .contains("Next     kronik snapshot create --reason before"),
        "{dry:?}"
    );
    let still = serve.run(&["--json", "snapshot", "list"]).json();
    assert_eq!(still["snapshots"].as_array().unwrap().len(), 0);

    let deployed = serve.run(&["deploy", COUNTER, "--reason", "test"]);
    assert_eq!(deployed.code, 0, "{deployed:?}");
    let sent = serve.run(&["send", "counter/a", "increment", "--reason", "test"]);
    assert_eq!(sent.code, 0, "{sent:?}");

    let created = serve.run(&["--json", "snapshot", "create", "--reason", "test"]);
    assert_eq!(created.code, 0, "{created:?}");
    let v = created.json();
    assert_eq!(v["dry_run"], false);
    let snap = &v["snapshot"];
    assert!(snap["id"].as_str().unwrap().starts_with("main-"), "{v}");
    assert!(snap["lsn"].as_u64().unwrap() > 0, "{v}");
    assert!(
        snap["state_hash"].as_str().unwrap().starts_with("b3:"),
        "{v}"
    );
    assert!(snap["bytes"].as_u64().unwrap() > 0, "{v}");

    let human = serve.run(&["snapshot", "list"]);
    assert_eq!(human.code, 0, "{human:?}");
    assert!(
        human.stdout.contains(snap["id"].as_str().unwrap()),
        "{human:?}"
    );
    assert!(
        human.stdout.contains(snap["state_hash"].as_str().unwrap()),
        "{human:?}"
    );
    assert!(
        human.stdout.contains("Next     kronik snapshot list")
            || human.stdout.contains("Next     kronik snapshot create"),
        "{human:?}"
    );

    let listed = serve.run(&["--json", "snapshot", "list"]).json();
    assert_eq!(listed["snapshots"][0], *snap);

    let integrity = serve.run(&["--json", "integrity"]);
    assert_eq!(integrity.code, 0, "{integrity:?}");
    let i = integrity.json();
    assert!(i["applied_lsn"].as_u64().unwrap() > snap["lsn"].as_u64().unwrap());
    assert!(i["state_hash"].as_str().unwrap().starts_with("b3:"));
    assert!(i["log_hash"].as_str().unwrap().starts_with("b3:"));

    let text = serve.run(&["integrity"]);
    assert_eq!(text.code, 0, "{text:?}");
    for label in ["Applied LSN", "State hash", "Log hash", "Window"] {
        assert!(text.stdout.contains(label), "{label}: {text:?}");
    }
    assert!(
        text.stdout.contains(i["state_hash"].as_str().unwrap()),
        "{text:?}"
    );
    assert!(
        text.stdout.contains(i["log_hash"].as_str().unwrap()),
        "{text:?}"
    );
    assert!(
        text.stdout.contains("Next     kronik snapshot list"),
        "{text:?}"
    );
}

#[test]
fn upgrade_check_writes_a_report_and_rejects_a_bad_window() {
    let bad = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--window",
        "nope",
        "--data-dir",
        "/tmp/kronik-upgrade-unused",
    ]);
    assert_eq!(bad.code, 1, "{bad:?}");
    assert_eq!(bad.json()["error"]["code"], "BAD_REQUEST");

    let empty = tempfile::tempdir().unwrap();
    let missing = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        empty.path().to_str().unwrap(),
    ]);
    assert_eq!(missing.code, 1, "{missing:?}");
    assert_eq!(missing.json()["error"]["code"], "BAD_REQUEST");
    assert!(
        missing.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("holds no log"),
        "{missing:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    let serve = Serve::start(dir.path());
    assert_eq!(serve.run(&["deploy", COUNTER, "--reason", "test"]).code, 0);
    assert_eq!(
        serve
            .run(&["send", "counter/a", "increment", "--reason", "test"])
            .code,
        0
    );
    let data = serve.data.clone();
    drop(serve);

    let dry = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        data.to_str().unwrap(),
        "--window",
        "6h",
        "--dry-run",
    ]);
    assert_eq!(dry.code, 0, "{dry:?}");
    let dry_v = dry.json();
    assert_eq!(dry_v["passed"], true, "{dry:?}");
    assert_eq!(dry_v["dry_run"], true);
    assert!(dry_v.get("report_path").is_none(), "{dry:?}");
    assert!(!data.join("upgrade").exists(), "dry-run wrote a report");

    let ran = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        data.to_str().unwrap(),
        "--window",
        "6h",
    ]);
    assert_eq!(ran.code, 0, "{ran:?}");
    let v = ran.json();
    assert_eq!(v["passed"], true, "{ran:?}");
    assert!(v["diff_hash"].as_str().unwrap().starts_with("b3:"), "{v}");
    let report = v["report_path"].as_str().unwrap();
    assert!(Path::new(report).is_file(), "{report}");
    assert!(
        report.contains("/upgrade/"),
        "report is not next to the data directory: {report}"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(report).unwrap()).unwrap();
    assert_eq!(file["passed"], true);
    assert_eq!(file["to_engine"], v["to_engine"]);
}

/// On a member of a cluster of several shards the check is of every shard
/// (#2001). A shard that has not written on this member yet has nothing to
/// replay: the check names it, and writes no report for it.
#[test]
fn upgrade_check_on_a_member_names_the_shards_it_has_no_log_of() {
    for shards in ["1", "2"] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let config = dir.path().join("kronik.toml");
        std::fs::write(&config, format!("[server]\ndata_dir = {data:?}\n")).unwrap();
        let config = config.to_str().unwrap();
        let init = kronik(&[
            "cluster",
            "init",
            "--config",
            config,
            "--advertise",
            "127.0.0.1:7480",
            "--shards",
            shards,
            "--reason",
            "check replay coverage",
        ]);
        assert_eq!(init.code, 0, "{init:?}");

        let dry = kronik(&[
            "--json",
            "upgrade",
            "check",
            "--data-dir",
            data.to_str().unwrap(),
            "--dry-run",
        ]);
        assert_eq!(dry.code, 0, "{dry:?}");
        let v = dry.json();
        assert_eq!(v["passed"], true, "{dry:?}");
        assert!(!data.join("upgrade").exists(), "{dry:?}");
        let ran = kronik(&["upgrade", "check", "--config", config]);
        assert_eq!(ran.code, 0, "{ran:?}");
        assert_eq!((dry.stderr.as_str(), ran.stderr.as_str()), ("", ""));
        assert!(ran.stdout.contains("Next     kronik serve"), "{ran:?}");
        assert!(data.join("upgrade").is_dir(), "{ran:?}");
        assert!(!data.join("shards").exists(), "{ran:?}");
        if shards == "2" {
            assert_eq!(v["shards"].as_array().unwrap().len(), 1, "{v}");
            assert_eq!(v["shards"][0]["shard"], 0, "{v}");
            assert_eq!(v["shards_without_log"], serde_json::json!([1]), "{v}");
            assert!(
                ran.stdout.contains(
                    "  Not checked   1: this member holds no log of them yet, and wrote no report\n"
                ),
                "{ran:?}"
            );
        } else {
            assert!(v.get("shards").is_none(), "{v}");
            assert!(v.get("shards_without_log").is_none(), "{v}");
            assert!(ran.stdout.contains("\n  Root inputs   0\n"), "{ran:?}");
        }
    }
}

/// F5: `upgrade check --workers 1`, the default on a one-CPU machine, over a
/// window with calls passes. Its instance pool had one instance per worker,
/// but a replayed call keeps its caller's instance while the callee runs:
/// the check reported `ENGINE_UPGRADE_DIVERGED`, and the start refused the
/// new engine.
#[test]
fn upgrade_check_with_one_worker_passes_over_calls() {
    let dir = tempfile::tempdir().unwrap();
    let serve = Serve::start(dir.path());
    assert_eq!(serve.run(&["deploy", COUNTER, "--reason", "test"]).code, 0);
    for (actor, body) in [
        ("counter/c", "counter/ledger increment"),
        ("counter/a", "counter/b call"),
    ] {
        let sent = serve.run(&["send", actor, "call", "--text", body, "--reason", "test"]);
        assert_eq!(sent.code, 0, "{sent:?}");
    }
    let data = serve.data.clone();
    drop(serve);

    let ran = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        data.to_str().unwrap(),
        "--workers",
        "1",
    ]);
    assert_eq!(ran.code, 0, "{ran:?}");
    let v = ran.json();
    assert_eq!(v["passed"], true, "{ran:?}");
    assert_eq!(v["root_inputs"], 2, "{ran:?}");
    let report = v["report_path"].as_str().unwrap();
    let file: Value = serde_json::from_str(&std::fs::read_to_string(report).unwrap()).unwrap();
    assert_eq!(file["passed"], true);
}

const NOTES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/notes.wasm");

/// A data directory whose log retention has compacted past the only SQL
/// change of `notes/n`, which is idle since: a node with no history,
/// small segments, one note, traffic of another actor, a snapshot, a turn of
/// a later millisecond (which makes the snapshot the window's base) and a
/// retention pass.
fn compacted_past_an_idle_actor(dir: &Path) {
    use kronik_proto::log::v1 as pb;
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let mut storage = kronik_sched::snapshots::StorageConfig::new(dir.to_path_buf());
        storage.history = Duration::ZERO;
        let node = kronik_sched::start_local(
            env,
            dir,
            kronik_sched::NodeConfig {
                concurrency: 8,
                storage: Some(storage),
                segment_max_bytes: Some(4096),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let audit = || pb::Audit {
            token_id: "test".into(),
            reason: "test".into(),
            wall_time_ms: 0,
        };
        let message = |name: &str, text: &str| pb::Message {
            name: name.into(),
            content_type: "text/plain".into(),
            body: Some(pb::Sealable::new_plain(None, text.as_bytes().to_vec())),
            blobs: Vec::new(),
            retained_compensation_source: None,
        };
        let owner = || node.local_operator_authority().unwrap();
        for guest in [COUNTER, NOTES] {
            node.deploy(&std::fs::read(guest).unwrap(), audit(), false, owner())
                .await
                .unwrap();
        }
        let send = |actor: &str, name: &str, text: &str| {
            node.send(
                kronik_core::ids::ActorRef::parse(actor).unwrap(),
                message(name, text),
                audit(),
                false,
                owner(),
            )
        };
        send("notes/n", "add", "hello").await.unwrap();
        for i in 0..80 {
            send(&format!("counter/k{}", i % 5), "increment", "")
                .await
                .unwrap();
            if i % 20 == 19 {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        node.snapshot("manual", owner()).await.unwrap();
        let storage = node.storage_config().unwrap().clone();
        let hwm = node.store().db().time_hwm().unwrap();
        while node.store().db().time_hwm().unwrap() <= hwm {
            std::thread::sleep(Duration::from_millis(2));
            send("counter/tick", "increment", "").await.unwrap();
        }
        node.compact(&storage).unwrap();
        assert!(
            node.log_first(&storage).unwrap() > 3,
            "nothing was compacted"
        );
    });
    drop(rt);
}

/// Sets the applied LSN of every actor database under `root` to `lsn`, as the
/// compaction of an older binary left them.
fn lower_actor_markers(root: &Path, lsn: i64) {
    let Ok(dirs) = std::fs::read_dir(root) else {
        return;
    };
    for d in dirs.flatten() {
        if d.file_type().unwrap().is_dir() {
            lower_actor_markers(&d.path(), lsn);
        } else if d.path().extension().is_some_and(|e| e == "db") {
            rusqlite::Connection::open(d.path())
                .unwrap()
                .execute(
                    "UPDATE _kronik_meta SET v = ?1 WHERE k = 'applied_lsn'",
                    [lsn],
                )
                .unwrap();
        }
    }
}

/// The start refuses a directory whose actor databases the log no
/// longer reaches unless a snapshot repairs it, and `kronik upgrade check` is
/// the step before the restart: it says so then, with the start's words, and
/// notes the repair when there is one.
#[test]
fn upgrade_check_asks_the_question_the_start_asks() {
    let dir = tempfile::tempdir().unwrap();
    compacted_past_an_idle_actor(dir.path());
    lower_actor_markers(&dir.path().join("branches/main/sql"), 4);
    for snapshot in std::fs::read_dir(dir.path().join("snapshots/main")).unwrap() {
        lower_actor_markers(&snapshot.unwrap().path().join("sql"), 4);
    }
    let data = dir.path().to_str().unwrap();

    // A snapshot reaches the log: it passes, and says what the start will do.
    let repairable = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        data,
        "--dry-run",
    ]);
    assert_eq!(repairable.code, 0, "{repairable:?}");
    assert_eq!(repairable.json()["passed"], true);
    assert!(
        repairable
            .stderr
            .contains("the first start installs the snapshot at lsn"),
        "{repairable:?}"
    );

    // None does: it refuses, with the words of the start.
    std::fs::remove_dir_all(dir.path().join("snapshots")).unwrap();
    let refused = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        data,
        "--dry-run",
    ]);
    assert_eq!(refused.code, 1, "{refused:?}");
    let error = refused.json();
    assert_eq!(error["error"]["code"], "STORAGE_CORRUPT", "{refused:?}");
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("state is at lsn 4, but the log starts at ")
            && message.contains("no snapshot reaches it"),
        "{message}"
    );
}

/// A running daemon holds an actor database exclusively. When that applied
/// LSN is behind the log and no snapshot reaches it, `kronik upgrade check`
/// must not exit 0: it reads the LSN without taking the lock, then refuses
/// with the start's own message.
#[test]
fn upgrade_check_does_not_pass_a_locked_actor_database_behind_the_log() {
    let dir = tempfile::tempdir().unwrap();
    compacted_past_an_idle_actor(dir.path());
    lower_actor_markers(&dir.path().join("branches/main/sql"), 4);
    std::fs::remove_dir_all(dir.path().join("snapshots")).unwrap();
    // Every actor database, not only the first: an unlocked one at the same
    // LSN would make the check refuse without proving the locked read.
    let files = actor_databases(&dir.path().join("branches/main/sql"));
    assert!(!files.is_empty(), "the idle actor database");
    let _holds: Vec<_> = files
        .iter()
        .map(|file| {
            let hold = rusqlite::Connection::open(file).unwrap();
            hold.pragma_update(None, "locking_mode", "EXCLUSIVE")
                .unwrap();
            hold.pragma_update(None, "journal_mode", "WAL").unwrap();
            hold.execute("UPDATE _kronik_meta SET v = v WHERE k = 'applied_lsn'", [])
                .unwrap();
            hold
        })
        .collect();

    let refused = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        dir.path().to_str().unwrap(),
        "--dry-run",
    ]);
    assert_ne!(refused.code, 0, "{refused:?}");
    let error = refused.json();
    assert_eq!(error["error"]["code"], "STORAGE_CORRUPT", "{refused:?}");
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("state is at lsn 4, but the log starts at ")
            && message.contains("no snapshot reaches it"),
        "{message}"
    );
}

/// Actor database files under `root`.
fn actor_databases(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(dirs) = std::fs::read_dir(root) else {
        return out;
    };
    for d in dirs.flatten() {
        if d.file_type().unwrap().is_dir() {
            out.extend(actor_databases(&d.path()));
        } else if d.path().extension().is_some_and(|e| e == "db") {
            out.push(d.path());
        }
    }
    out
}

/// The applied LSN of every actor database under `root`.
fn actor_markers(root: &Path) -> Vec<i64> {
    let mut out = Vec::new();
    let Ok(dirs) = std::fs::read_dir(root) else {
        return out;
    };
    for d in dirs.flatten() {
        if d.file_type().unwrap().is_dir() {
            out.extend(actor_markers(&d.path()));
        } else if d.path().extension().is_some_and(|e| e == "db") {
            let conn = rusqlite::Connection::open(d.path()).unwrap();
            out.push(
                conn.query_row(
                    "SELECT v FROM _kronik_meta WHERE k = 'applied_lsn'",
                    [],
                    |r| r.get(0),
                )
                .unwrap(),
            );
        }
    }
    out
}

/// A node whose retention compacted the log past the only SQL change of an
/// idle actor starts shipping only afterwards, so the bucket's log starts
/// mid-way and holds the snapshot taken before the compaction (whose copy of
/// the idle actor's database still says where its change was). `kronik
/// restore` into a fresh directory, `kronik upgrade check` on it and the first
/// `kronik serve` must work, with the actor's row and a new write.
#[test]
fn restore_onto_a_compacted_log_with_an_idle_sql_actor_then_check_and_serve() {
    let dir = tempfile::tempdir().unwrap();
    compacted_past_an_idle_actor(dir.path());
    let bucket = tempfile::tempdir().unwrap();
    let url = format!("file://{}", bucket.path().display());
    ship_now(dir.path(), &url);
    let first = std::fs::read_dir(bucket.path().join("main/segments"))
        .unwrap()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".seg.zst")?
                .parse::<i64>()
                .ok()
        })
        .min()
        .unwrap();
    assert!(
        first > 3,
        "the bucket's log starts at {first}: nothing was compacted"
    );

    // The master key is never in the bucket: it goes into place first.
    let dest = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dest.path().join("keys")).unwrap();
    std::fs::copy(
        dir.path().join("keys/master.key"),
        dest.path().join("keys/master.key"),
    )
    .unwrap();
    let restored = kronik(&[
        "--json",
        "restore",
        "--from",
        &url,
        "--data-dir",
        dest.path().to_str().unwrap(),
    ]);
    assert_eq!(restored.code, 0, "{restored:?}");
    let snapshot_lsn = restored.json()["snapshot_lsn"].as_i64().unwrap();
    assert!(snapshot_lsn + 1 >= first, "{restored:?}");

    // The scenario is the one it claims to be: the restored actor database
    // says where its change was, below the log the bucket kept.
    let sql = dest.path().join("branches/main/sql");
    let before = actor_markers(&sql);
    assert_eq!(before.len(), 1, "{before:?}");
    assert!(
        before[0] + 1 < first,
        "marker {}, log starts at {first}",
        before[0]
    );

    let check = kronik(&[
        "--json",
        "upgrade",
        "check",
        "--data-dir",
        dest.path().to_str().unwrap(),
    ]);
    assert_eq!(check.code, 0, "{check:?}");
    assert_eq!(check.json()["passed"], true, "{check:?}");
    assert!(
        check
            .stderr
            .contains("the first start installs the snapshot at lsn"),
        "{check:?}"
    );

    let serve = Serve::start_at(dest.path(), &dest.path().join("api.sock"));
    let send = |args: &[&str]| {
        let mut all = vec!["send", "notes/n"];
        all.extend_from_slice(args);
        all.extend_from_slice(&["--reason", "test"]);
        let out = serve.run(&all);
        assert_eq!(out.code, 0, "{out:?}");
        out.stdout
    };
    let list = send(&["list"]);
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    send(&["add", "--text", "after the restore"]);
    let list = send(&["list"]);
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    assert_eq!(list.matches("after the restore").count(), 1, "{list}");
    drop(serve);
    // The start installed the snapshot and stamped the database with its cut.
    let after = actor_markers(&sql);
    assert!(
        after[0] + 1 >= first,
        "marker {}, log starts at {first}",
        after[0]
    );
}

/// The one precompiled code artifact in `dir` (`code/<hash>.<engine>.cwasm`).
fn one_cwasm(dir: &Path) -> std::path::PathBuf {
    let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(dir.join("code"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "cwasm"))
        .collect();
    assert_eq!(found.len(), 1, "one cwasm expected in {}", dir.display());
    found.pop().unwrap()
}

#[test]
fn upgrade_check_diverged_writes_the_diff_and_exits_one() {
    // A history written by `counter` (+1), and a second data directory that
    // only deployed `counter-step2` (+2) to harvest its precompiled code
    // artifact. Copying that artifact over the first directory's cache
    // (same engine version, so it deserializes) makes the identity replay
    // run different code than the one that wrote the log — the disagreement
    // the check exists to catch, at the data level.
    let dir = tempfile::tempdir().unwrap();
    let serve = Serve::start(dir.path());
    assert_eq!(serve.run(&["deploy", COUNTER, "--reason", "test"]).code, 0);
    assert_eq!(
        serve
            .run(&["send", "counter/a", "increment", "--reason", "test"])
            .code,
        0
    );
    let data = serve.data.clone();
    drop(serve);

    let step2 = tempfile::tempdir().unwrap();
    let serve2 = Serve::start(step2.path());
    assert_eq!(
        serve2
            .run(&["deploy", COUNTER_STEP2, "--reason", "test"])
            .code,
        0
    );
    let other = serve2.data.clone();
    drop(serve2);

    let check = |data: &Path| {
        kronik(&[
            "--json",
            "upgrade",
            "check",
            "--data-dir",
            data.to_str().unwrap(),
            "--window",
            "6h",
        ])
    };
    assert_eq!(check(&data).code, 0, "the untampered history passes");
    std::fs::copy(one_cwasm(&other), one_cwasm(&data)).unwrap();

    let out = check(&data);
    assert_eq!(out.code, 1, "{out:?}");
    let v = out.json();
    assert_eq!(v["passed"], false, "{v}");
    assert_eq!(v["code"], "ENGINE_UPGRADE_DIVERGED");
    let diff = v["diff_path"].as_str().unwrap();
    assert!(diff.ends_with(".diff.json"), "{diff}");
    assert!(Path::new(diff).is_file(), "{diff}");
    assert!(Path::new(v["report_path"].as_str().unwrap()).is_file());
    // The replay disagreed with the recorded turn: the counter's state
    // holds n=1, the swapped code writes n=2.
    let d: Value = serde_json::from_slice(&std::fs::read(diff).unwrap()).unwrap();
    assert_eq!(d["schema"], "kronik.diff/v1");
    assert_eq!(d["summary"]["changed"], true);
    assert!(
        d["summary"]["divergent_turns"].as_u64().unwrap() > 0,
        "{}",
        d["summary"]
    );
    assert_eq!(
        d["state"]["continuous"][0]["keys"][0],
        serde_json::json!({"key": "n", "op": "set", "prod": "1", "fork": "2"}),
        "{}",
        d["state"]
    );
}

#[test]
fn restore_refuses_an_existing_directory_and_dry_run_writes_nothing() {
    let bucket = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    let url = format!("file://{}", bucket.path().display());
    let state = dest.path().join("branches/main/state.db");
    std::fs::create_dir_all(state.parent().unwrap()).unwrap();
    std::fs::write(&state, b"keep-me").unwrap();

    let refused = kronik(&[
        "--json",
        "restore",
        "--from",
        &url,
        "--data-dir",
        dest.path().to_str().unwrap(),
    ]);
    assert_eq!(refused.code, 1, "{refused:?}");
    assert_eq!(refused.json()["error"]["code"], "BAD_REQUEST");
    assert!(
        refused.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already holds state"),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(&state).unwrap(), b"keep-me");

    let fresh = tempfile::tempdir().unwrap();
    let marker = fresh.path().join("keep");
    std::fs::write(&marker, b"x").unwrap();
    let dry = kronik(&[
        "restore",
        "--from",
        &url,
        "--data-dir",
        fresh.path().to_str().unwrap(),
        "--dry-run",
    ]);
    assert_eq!(dry.code, 0, "{dry:?}");
    assert!(dry.stdout.contains("Nothing was written"), "{dry:?}");
    assert!(dry.stdout.contains("chooses no snapshot"), "{dry:?}");
    assert!(marker.is_file());
    assert!(
        !fresh.path().join("branches").exists(),
        "dry-run wrote into the data directory"
    );

    // A `file://` directory that does not exist is refused, not created
    // (as root, it would be root's) (#1381).
    let missing = bucket.path().join("absent/bucket");
    let gone = kronik(&[
        "--json",
        "restore",
        "--from",
        &format!("file://{}", missing.display()),
        "--data-dir",
        fresh.path().to_str().unwrap(),
        "--dry-run",
    ]);
    assert_eq!(gone.code, 1, "{gone:?}");
    assert!(
        !bucket.path().join("absent").exists(),
        "dry-run created the bucket directory"
    );
}

#[test]
fn restoring_main_sets_aside_proposals_from_the_previous_history() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let bucket = tempfile::tempdir().unwrap();
    let url = format!("file://{}", bucket.path().display());
    let deployments = |s: &Serve| s.run(&["--json", "deployments", "list"]).json();
    let serve = Serve::start(dir.path());
    assert_eq!(serve.run(&["deploy", COUNTER, "--reason", "v1"]).code, 0);
    assert_eq!(
        serve
            .run(&["send", "counter/a", "increment", "--reason", "traffic"])
            .code,
        0
    );
    let before = deployments(&serve);
    assert_eq!(
        serve
            .run(&["snapshot", "create", "--reason", "backup"])
            .code,
        0
    );
    drop(serve);
    ship_now(&data, &url);

    let propose = |s: &Serve| {
        let out = s.run(&["--json", "propose", COUNTER_STEP2, "--reason", "v2"]);
        assert_eq!(out.code, 0, "{out:?}");
        out.json()["proposal"]["id"].as_str().unwrap().to_owned()
    };
    let serve = Serve::start(dir.path());
    let id = propose(&serve);
    let promoted = serve.run(&["promote", &id, "--reason", "ship v2"]);
    assert_eq!(promoted.code, 0, "{promoted:?}");
    assert_eq!(deployments(&serve)["deployments"][1]["cause"], "promote");
    drop(serve);
    let local = data.join("branches").join(&id);
    let meta = std::fs::read(local.join("proposal.json")).unwrap();
    let diff = std::fs::read(local.join("diff.json")).unwrap();

    let dry_run = kronik(&[
        "restore",
        "--dry-run",
        "--force",
        "--from",
        &url,
        "--data-dir",
        data.to_str().unwrap(),
    ]);
    assert_eq!(dry_run.code, 0, "{dry_run:?}");
    assert!(dry_run.stdout.contains("would be set aside"));
    assert!(local.join("proposal.json").is_file());
    let force = |from: &str| {
        kronik(&[
            "--json",
            "restore",
            "--from",
            from,
            "--force",
            "--data-dir",
            data.to_str().unwrap(),
        ])
    };
    let empty = tempfile::tempdir().unwrap();
    let failed = force(&format!("file://{}", empty.path().display()));
    assert_eq!(failed.code, 1, "{failed:?}");
    assert!(
        failed.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no snapshot")
    );
    let serve = Serve::start(dir.path());
    let show = ["--json", "proposals", "show", &id];
    assert_eq!(serve.run(&show).json()["status"], "promoted");
    assert_eq!(serve.run(&["diff", "show", &id]).code, 0);
    drop(serve);

    let restored = force(&url);
    assert_eq!(restored.code, 0, "{restored:?}");
    let archive = data.join("pre-restore-forks-1");
    assert!(
        restored.stderr.contains(archive.to_str().unwrap()),
        "{restored:?}"
    );
    let saved = archive.join(&id);
    assert_eq!(std::fs::read(saved.join("proposal.json")).unwrap(), meta);
    assert_eq!(std::fs::read(saved.join("diff.json")).unwrap(), diff);

    let fresh = tempfile::tempdir().unwrap();
    let clean = fresh.path().join("data");
    std::fs::create_dir_all(clean.join("keys")).unwrap();
    std::fs::copy(data.join("keys/master.key"), clean.join("keys/master.key")).unwrap();
    let restored = kronik(&[
        "--json",
        "restore",
        "--from",
        &url,
        "--data-dir",
        clean.to_str().unwrap(),
    ]);
    assert_eq!(restored.code, 0, "{restored:?}");

    for root in [fresh.path(), dir.path()] {
        let serve = Serve::start(root);
        assert_eq!(deployments(&serve), before);
        let list = serve.run(&["--json", "proposals", "list"]).json();
        assert_eq!(list["proposals"], serde_json::json!([]));
        assert_eq!(
            serve.run(&show).json()["error"]["code"],
            "PROPOSAL_NOT_FOUND"
        );
    }
    let serve = Serve::start(dir.path());
    let new_id = propose(&serve);
    drop(serve);
    let serve = Serve::start(dir.path());
    let list = serve.run(&["--json", "proposals", "list"]).json();
    assert_eq!(list["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(list["proposals"][0]["id"], new_id);
}

#[test]
fn restore_from_a_file_bucket_lands_in_the_named_directory() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let url = format!("file://{}", bucket.path().display());
    let config = dir.path().join("kronik.toml");
    std::fs::write(&config, format!("[ship]\nenabled = true\nurl = {url:?}\n")).unwrap();
    let socket = dir.path().join("api.sock");
    let data = dir.path().join("data");
    let mut child = command()
        .arg("serve")
        .arg("--config")
        .arg(&config)
        .arg("--data-dir")
        .arg(&data)
        .arg("--api-socket")
        .arg(&socket)
        .arg("--http-listen")
        .arg("127.0.0.1:0")
        .env("KRONIK_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let up = (0..600).any(|_| {
        if kronik(&[
            "--socket",
            socket.to_str().unwrap(),
            "--json",
            "actors",
            "list",
        ])
        .code
            == 0
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
        false
    });
    assert!(up, "serve with shipping did not come up");
    let run = |args: &[&str]| {
        let mut all = vec!["--socket", socket.to_str().unwrap()];
        all.extend_from_slice(args);
        kronik(&all)
    };
    assert_eq!(run(&["deploy", COUNTER, "--reason", "test"]).code, 0);
    assert_eq!(
        run(&["send", "counter/a", "increment", "--reason", "test"]).code,
        0
    );
    let created = run(&["--json", "snapshot", "create", "--reason", "ship"]);
    assert_eq!(created.code, 0, "{created:?}");
    let lsn = created.json()["snapshot"]["lsn"].as_u64().unwrap();
    let hash = created.json()["snapshot"]["state_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let shipped = wait_until_shipped(&data, lsn);
    let _ = child.kill();
    let _ = child.wait();
    assert!(shipped, "the snapshot was not in the bucket after 45s");

    // The master key is never in the bucket: it goes into place first.
    let with_key = |dir: &Path| {
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::copy(data.join("keys/master.key"), dir.join("keys/master.key")).unwrap();
    };
    let dest = tempfile::tempdir().unwrap();
    with_key(dest.path());
    let restored = kronik(&[
        "--json",
        "restore",
        "--from",
        &url,
        "--data-dir",
        dest.path().to_str().unwrap(),
    ]);
    assert_eq!(restored.code, 0, "{restored:?}");
    let v = restored.json();
    assert_eq!(v["snapshot_lsn"], lsn, "{v}");
    assert_eq!(v["state_hash"], hash, "{v}");
    assert_eq!(v["data_dir"], dest.path().display().to_string());
    assert!(
        v["log_last_lsn"].as_u64().unwrap() >= lsn,
        "restore did not report the restored log's last LSN: {v}"
    );
    assert!(
        dest.path().join("branches/main/state.db").is_file(),
        "restore wrote state outside the named directory"
    );
    assert!(data.join("branches/main/state.db").is_file());

    // The next serve records the restore in the log and deletes the marker
    // (M28 review H4).
    let marker = dest.path().join("branches/main/restored.json");
    assert!(marker.is_file(), "restore left no marker");
    let dest_socket = dest.path().join("api.sock");
    let mut served = command()
        .arg("serve")
        .arg("--data-dir")
        .arg(dest.path())
        .arg("--api-socket")
        .arg(&dest_socket)
        .arg("--http-listen")
        .arg("127.0.0.1:0")
        .env("KRONIK_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let up = (0..600).any(|_| {
        let ok = kronik(&["--socket", dest_socket.to_str().unwrap(), "actors", "list"]).code == 0;
        if !ok {
            std::thread::sleep(Duration::from_millis(100));
        }
        ok
    });
    let _ = served.kill();
    let _ = served.wait();
    assert!(up, "serve on the restored directory did not come up");
    assert!(!marker.exists(), "the marker outlived the recorded restore");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let events = rt.block_on(async {
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let reader = kronik_log::LogReader::new(env, dest.path().join("branches/main/log"), "main");
        let mut out = Vec::new();
        reader
            .read(1, u64::MAX, |c| {
                if let kronik_proto::Record::AuditEvent(e) = c.record {
                    out.push(e);
                }
                Ok(())
            })
            .await
            .unwrap();
        out
    });
    let restore: Vec<_> = events.iter().filter(|e| e.action == "restore").collect();
    assert_eq!(restore.len(), 1, "{events:?}");
    let through: u64 = restore[0].details["through_lsn"].parse().unwrap();
    assert!(through >= lsn, "{events:?}");
    assert_eq!(restore[0].audit.as_ref().unwrap().token_id, "system");

    let again = kronik(&[
        "--json",
        "restore",
        "--from",
        &url,
        "--data-dir",
        dest.path().to_str().unwrap(),
    ]);
    assert_eq!(again.code, 1, "{again:?}");
    assert!(
        again.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--force")
            || again.json()["error"]["message"]
                .as_str()
                .unwrap()
                .contains("already holds state"),
        "{again:?}"
    );

    // A torn object must not be reported as a successful restore.
    let object = first_zst(bucket.path()).expect("the bucket has a shipped object");
    let mut bytes = std::fs::read(&object).unwrap();
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xff;
    }
    std::fs::write(&object, &bytes).unwrap();
    let other = tempfile::tempdir().unwrap();
    with_key(other.path());
    let bad = kronik(&[
        "--json",
        "restore",
        "--from",
        &url,
        "--data-dir",
        other.path().to_str().unwrap(),
    ]);
    assert_ne!(bad.code, 0, "{bad:?}");
    assert!(bad.json()["error"]["code"].is_string(), "{bad:?}");
}

fn first_zst(dir: &Path) -> Option<std::path::PathBuf> {
    let mut stack = vec![dir.to_owned()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "zst") {
                return Some(path);
            }
        }
    }
    None
}
