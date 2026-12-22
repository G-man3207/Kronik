//! Snapshots (docs/design/m6-storage.md §2-§3): consistency under
//! concurrent turns, startup from a snapshot without `state.db`, pruning,
//! the log's `SnapshotMarker`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{Proc, audit, guest, msg, wait_turn};
use kronik_core::env::{BoxFuture, Env};
use kronik_core::error::ApiError;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::snapshots::StorageConfig;
use kronik_sched::{Ingress, Node, NodeConfig, TurnResult, start_local};
use kronik_store::Store;
use kronik_store::sql::{MemOpener, SqlPool};
use tokio::runtime::Runtime;

fn start(dir: &Path, kept: usize) -> Proc {
    start_with(dir, kept, None, None, None)
}

fn start_with(
    dir: &Path,
    kept: usize,
    history: Option<std::time::Duration>,
    segment: Option<u64>,
    interval: Option<std::time::Duration>,
) -> Proc {
    let (rt, node) = try_start_with(dir, kept, history, segment, interval);
    Proc {
        rt,
        node: node.unwrap(),
    }
}

fn try_start_with(
    dir: &Path,
    kept: usize,
    history: Option<std::time::Duration>,
    segment: Option<u64>,
    interval: Option<std::time::Duration>,
) -> (Runtime, Result<Arc<Node>, kronik_sched::StartError>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let mut storage = StorageConfig::new(dir.to_path_buf());
        storage.snapshots_kept = kept;
        if let Some(h) = history {
            storage.history = h;
        }
        if let Some(i) = interval {
            storage.snapshot_interval = i;
        }
        start_local(
            env,
            dir,
            NodeConfig {
                concurrency: 8,
                storage: Some(storage),
                segment_max_bytes: segment,
                ..NodeConfig::default()
            },
        )
        .await
    });
    (rt, node)
}

impl Proc {
    fn send(&self, actor: &str, name: &str, body: &str) {
        let r = self
            .rt
            .block_on(self.node.send(
                ActorRef::parse(actor).unwrap(),
                msg(name, body),
                audit(),
                false,
                self.owner(),
            ))
            .unwrap()
            .unwrap();
        assert!(r.committed(), "{r:?}");
    }

    /// One turn of `counter/tick` in a later millisecond than every turn so
    /// far. With `history` 0 the window holds the fork points of the newest
    /// millisecond, so a snapshot becomes the window's base only once it is
    /// older than that: a fork point of its own millisecond may lie before it
    /// (docs/design/m6-storage.md section 5).
    fn age(&self) {
        let before = self.node.store().db().time_hwm().unwrap();
        loop {
            std::thread::sleep(Duration::from_millis(2));
            self.send("counter/tick", "increment", "");
            if self.node.store().db().time_hwm().unwrap() > before {
                return;
            }
        }
    }

    fn log_through(&self, upto: u64) -> Vec<kronik_log::Committed> {
        let mut out = Vec::new();
        self.rt
            .block_on(self.node.reader().read(1, upto, |c| {
                out.push(c);
                Ok(())
            }))
            .unwrap();
        out
    }

    /// The `SnapshotMarker` records in the log: every durable record, not
    /// only the applied ones (a snapshot's append resolves after its fsync,
    /// before its apply).
    fn markers(&self) -> usize {
        self.log_through(u64::MAX)
            .iter()
            .filter(|c| matches!(c.record, Record::SnapshotMarker(_)))
            .count()
    }

    /// Deploys the test guest `name`.
    fn deploy(&self, name: &str) {
        self.rt
            .block_on(self.node.deploy(&guest(name), audit(), false, self.owner()))
            .unwrap();
    }
}

/// Spawns `notes/n`'s `add-call` "in the turn" on a fresh lease, and waits
/// until the callee's turn committed: the caller then parks with its SQL
/// savepoint open, between its statements.
fn park_sql_call(p: &Proc) -> tokio::task::JoinHandle<Result<Option<TurnResult>, ApiError>> {
    let before = p.node.applied_lsn();
    let node = p.node.clone();
    let held = p.rt.spawn(async move {
        let to = ActorRef::parse("notes/n").unwrap();
        let original = node.local_operator_authority().unwrap();
        node.send(to, msg("add-call", "in the turn"), audit(), false, original)
            .await
    });
    // The callee's turn commits; the caller then parks with its row open.
    for _ in 0..500 {
        if p.node.applied_lsn() > before {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(p.node.applied_lsn() > before, "the call never answered");
    held
}

fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("snapshots-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

/// The state hash of a store rebuilt in memory from the log up to `upto`.
fn rebuilt_hash(records: &[kronik_log::Committed]) -> String {
    let store = Store::open(
        rusqlite::Connection::open_in_memory().unwrap(),
        SqlPool::new(Arc::new(MemOpener), usize::MAX),
    )
    .unwrap();
    store.apply(records).unwrap();
    store.state_hash().unwrap()
}

#[test]
fn snapshots_are_consistent_under_concurrent_turns_and_startup_uses_them() {
    let dir = tempdir();
    let p = start(dir.path(), 48);
    p.deploy("counter");
    p.deploy("notes");
    for i in 0..20 {
        p.send(&format!("counter/c{}", i % 4), "increment", "");
        p.send(&format!("notes/n{}", i % 3), "add", &format!("note {i}"));
    }
    // Turns keep running while the snapshot is taken.
    let node = p.node.clone();
    let busy = p.rt.spawn(async move {
        for i in 0..200 {
            let original = node.local_operator_authority().unwrap();
            let _ = node
                .send(
                    ActorRef::parse(&format!("counter/b{}", i % 8)).unwrap(),
                    msg("increment", ""),
                    audit(),
                    false,
                    original,
                )
                .await;
        }
    });
    let m = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    p.rt.block_on(busy).unwrap();
    assert!(m.files.iter().any(|f| f.path == "state.db"));
    assert_eq!(
        m.files
            .iter()
            .filter(|f| f.path.starts_with("sql/"))
            .count(),
        3
    );
    assert!(m.files.iter().any(|f| f.path == "secrets.db"));
    // The snapshot's state is exactly the log's up to its LSN.
    let upto = p.log_through(m.lsn);
    assert_eq!(rebuilt_hash(&upto), m.state_hash);
    let snap_dir = dir
        .path()
        .join("snapshots/main")
        .join(format!("{:020}", m.lsn));
    assert_eq!(
        Store::open_snapshot_in_memory(&snap_dir)
            .unwrap()
            .state_hash()
            .unwrap(),
        m.state_hash
    );
    let after = p.log_through(p.node.applied_lsn());
    assert!(after.iter().any(|c| matches!(&c.record, Record::SnapshotMarker(s) if s.lsn == m.lsn && s.snapshot_id == m.id)));
    // The same LSN twice gives the existing snapshot.
    let again = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    assert!(again.lsn >= m.lsn);
    let hash_before = p.node.store().state_hash().unwrap();
    drop(p);

    // Without state.db and the actor databases, startup installs the
    // newest snapshot and applies the rest of the log.
    let branch = dir.path().join("branches/main");
    for f in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(f));
    }
    std::fs::remove_dir_all(branch.join("sql")).unwrap();
    let p = start(dir.path(), 48);
    let now = p.node.store().state_hash().unwrap();
    // The second snapshot's marker (if any) was applied after the hash
    // above was taken; markers do not change state.
    assert_eq!(now, hash_before);
    p.send("counter/c0", "increment", "");
}

/// R1 (v0.1 re-review): a snapshot while an SQL turn has its savepoint
/// open (the test hook parks `add-call` after its call answered, between
/// its statements) succeeds and holds the applied rows only.
#[test]
fn a_snapshot_during_an_open_sql_turn_succeeds() {
    let dir = tempdir();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let config = NodeConfig {
            concurrency: 8,
            storage: Some(StorageConfig::new(dir.path().to_path_buf())),
            test_hold_after_call: true,
            ..NodeConfig::default()
        };
        start_local(env, dir.path(), config).await.unwrap()
    });
    let p = Proc { rt, node };
    for g in ["counter", "notes-sql-call"] {
        p.deploy(g);
    }
    p.send("notes/n", "add", "applied");
    let held = park_sql_call(&p);
    let m = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    assert_eq!(rebuilt_hash(&p.log_through(m.lsn)), m.state_hash);
    // The integrity hash (GET /v1/integrity) is the applied state's too
    // (v0.1 re-review M2).
    let applied = p.node.applied_lsn();
    let integrity = p.node.store().state_hash().unwrap();
    assert_eq!(integrity, rebuilt_hash(&p.log_through(applied)));
    let sql = dir.path().join("branches/main/sql");
    assert_eq!(sql_files(&sql, ".hash-copy-"), Vec::<String>::new());
    held.abort();
}

/// The files under `sql/<xx>/` whose names start with `prefix`.
fn sql_files(sql: &Path, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    for d in std::fs::read_dir(sql).unwrap().flatten() {
        for e in std::fs::read_dir(d.path()).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(prefix) {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// v0.1 re-review: copies an interrupted integrity hash left next to an
/// actor database (a file and a staging directory) are deleted at the
/// next start; the database stays.
#[test]
fn copies_an_interrupted_state_hash_left_are_swept_at_start() {
    let dir = tempdir();
    let sql = dir.path().join("branches/main/sql");
    {
        let p = start(dir.path(), 5);
        p.deploy("notes");
        p.send("notes/n", "add", "kept");
    }
    let db = std::fs::read_dir(&sql)
        .unwrap()
        .flatten()
        .next()
        .unwrap()
        .path();
    std::fs::write(db.join(".hash-copy-n.db.tmp"), b"rows").unwrap();
    std::fs::create_dir(db.join(".hash-copy-n.db.committed")).unwrap();
    assert_eq!(sql_files(&sql, ".hash-copy-").len(), 2);
    let p = start(dir.path(), 5);
    assert_eq!(sql_files(&sql, ".hash-copy-"), Vec::<String>::new());
    let r =
        p.rt.block_on(p.node.send(
            ActorRef::parse("notes/n").unwrap(),
            msg("count", ""),
            audit(),
            false,
            p.owner(),
        ))
        .unwrap()
        .unwrap();
    assert!(r.committed(), "{r:?}");
}

/// R1 (v0.1 re-review): an erasure whose snapshot fails still succeeds
/// (the Erasure is committed), and the snapshot is retried until one at
/// or after the erasure exists.
#[test]
fn an_erasure_whose_snapshot_fails_succeeds_and_retries_it() {
    let dir = tempdir();
    let p = start(dir.path(), 5);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    // Snapshots cannot be written while their directory is a file.
    let snapshots = kronik_sched::snapshots::snapshots_dir(dir.path(), "main");
    let _ = std::fs::remove_dir_all(&snapshots);
    std::fs::create_dir_all(snapshots.parent().unwrap()).unwrap();
    std::fs::write(&snapshots, b"not a directory").unwrap();
    let done =
        p.rt.block_on(p.node.erase_subject("user:1", audit(), false, p.owner()))
            .unwrap();
    let erased = done.lsn.unwrap();
    std::fs::remove_file(&snapshots).unwrap();
    // The background retry runs every 30 s.
    for _ in 0..450 {
        if kronik_sched::snapshots::list(dir.path(), "main")
            .iter()
            .any(|(_, m)| m.lsn >= erased)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("no snapshot at or after the erasure at {erased}");
}

/// Pruning keeps the newest `snapshots_kept`, and the oldest snapshot as
/// the history window's base to be: no snapshot is older than the 7-day
/// window yet, and one must be when retention first deletes log (#66).
#[test]
fn old_snapshots_are_pruned_to_the_number_kept() {
    let dir = tempdir();
    let p = start(dir.path(), 2);
    p.deploy("counter");
    let mut lsns = Vec::new();
    for i in 0..4 {
        p.send(&format!("counter/k{i}"), "increment", "");
        lsns.push(
            p.rt.block_on(p.node.snapshot("manual", p.owner()))
                .unwrap()
                .lsn,
        );
    }
    let kept: Vec<u64> = p.node.snapshots().unwrap().iter().map(|m| m.lsn).collect();
    assert_eq!(kept, vec![lsns[0], lsns[2], lsns[3]]);
    drop(p);
    // With no history window the newest snapshot is the base: only the
    // newest `snapshots_kept` stay.
    let p = start_with(dir.path(), 2, Some(Duration::ZERO), None, None);
    p.send("counter/k9", "increment", "");
    let newest =
        p.rt.block_on(p.node.snapshot("manual", p.owner()))
            .unwrap()
            .lsn;
    let kept: Vec<u64> = p.node.snapshots().unwrap().iter().map(|m| m.lsn).collect();
    assert_eq!(kept, vec![lsns[3], newest]);
}

/// The stop of `kronik serve` (`Node::shutdown_snapshot`, then the node
/// goes): two stops with no turn in between write one snapshot and one
/// marker; a turn in between makes the next stop snapshot again.
#[test]
fn an_idle_restart_takes_no_shutdown_snapshot() {
    let dir = tempdir();
    let p = start(dir.path(), 48);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    let first = p.rt.block_on(p.node.shutdown_snapshot()).unwrap().unwrap();
    drop(p);

    let p = start(dir.path(), 48);
    assert!(p.rt.block_on(p.node.shutdown_snapshot()).unwrap().is_none());
    assert_eq!(p.node.snapshots().unwrap().len(), 1);
    assert_eq!(p.markers(), 1);
    drop(p);

    let p = start(dir.path(), 48);
    p.send("counter/a", "increment", "");
    let second = p.rt.block_on(p.node.shutdown_snapshot()).unwrap().unwrap();
    assert!(second.lsn > first.lsn, "{} {}", second.lsn, first.lsn);
    assert_eq!(p.node.snapshots().unwrap().len(), 2);
    assert_eq!(p.markers(), 2);
}

/// The interval task: an idle node takes no snapshot, interval after
/// interval; a turn makes the next interval snapshot again.
#[test]
fn an_idle_node_takes_no_interval_snapshot() {
    let dir = tempdir();
    // The setup runs before the task's first tick (the default is an hour).
    let p = start(dir.path(), 48);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    drop(p);

    let every = Duration::from_millis(20);
    let p = start_with(dir.path(), 48, None, None, Some(every));
    // Snapshots and markers once the task has taken `n` and then let 20
    // more intervals pass.
    let after = |n: usize| {
        for _ in 0..1000 {
            if p.node.snapshots().unwrap().len() >= n {
                break;
            }
            std::thread::sleep(every / 2);
        }
        std::thread::sleep(every * 20);
        (p.node.snapshots().unwrap().len(), p.markers())
    };
    assert_eq!(after(1), (1, 1));
    p.send("counter/a", "increment", "");
    assert_eq!(after(2), (2, 2));
}

#[test]
fn retention_deletes_old_segments_a_snapshot_covers() {
    let dir = tempdir();
    let log_dir = dir.path().join("branches/main/log");
    let p = start_with(dir.path(), 2, Some(Duration::ZERO), Some(4096), None);
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
        if i % 20 == 19 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    let before = kronik_log::segment_starts(&log_dir).unwrap();
    assert!(before.len() > 3, "{before:?}");
    assert_eq!(before[0], 1);
    let trees_below = |p: &Proc, lsn: i64| -> i64 {
        p.node
            .store()
            .db()
            .conn()
            .query_row("SELECT count(*) FROM trees WHERE lsn < ?1", [lsn], |r| {
                r.get(0)
            })
            .unwrap()
    };
    let trees = trees_below(&p, i64::MAX);
    assert!(trees > 0, "the turns have causal trees");
    // Without a snapshot nothing is deleted.
    let storage = StorageConfig {
        history: std::time::Duration::ZERO,
        ..StorageConfig::new(dir.path().to_path_buf())
    };
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    // A snapshot covers them, and once a later turn has put it behind the
    // window it is the base: closed segments past the window go. Before
    // that, a fork point of its own millisecond may lie before it.
    let m = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    p.age();
    p.node.compact(&storage).unwrap();
    let after = kronik_log::segment_starts(&log_dir).unwrap();
    assert!(
        after[0] > 1 && after[0] <= m.lsn + 1,
        "{after:?} snapshot {}",
        m.lsn
    );
    let hash = p.node.store().state_hash().unwrap();
    // The index forgets what the deleted segments held, the causal trees
    // too: their `segments` rows went, so the `trees` delete ran (#981).
    let early = p.node.store().db().turn(2).unwrap();
    assert!(early.is_none());
    assert_eq!(trees_below(&p, after[0] as i64), 0);
    assert!(
        trees_below(&p, i64::MAX) < trees,
        "the segments held causal trees"
    );
    p.send("counter/k0", "increment", "");
    let hash_after_send = p.node.store().state_hash().unwrap();
    drop(p);
    // A restart with state.db works on the compacted log.
    let p = start_with(dir.path(), 2, Some(Duration::ZERO), Some(4096), None);
    assert_eq!(p.node.store().state_hash().unwrap(), hash_after_send);
    drop(p);
    // Without state.db the snapshot is installed and the log applied.
    let branch = dir.path().join("branches/main");
    for f in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(f));
    }
    let _ = std::fs::remove_dir_all(branch.join("sql"));
    let p = start_with(dir.path(), 2, Some(Duration::ZERO), Some(4096), None);
    assert_eq!(p.node.store().state_hash().unwrap(), hash_after_send);
    assert_ne!(hash, hash_after_send);
    drop(p);
    // Without state.db and without snapshots the gap is reported.
    for f in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(f));
    }
    std::fs::remove_dir_all(dir.path().join("snapshots")).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(async {
            start_local(
                Env::real(tokio::runtime::Handle::current()),
                dir.path(),
                NodeConfig::default(),
            )
            .await
        })
        .err()
        .unwrap();
    assert!(err.to_string().contains("no snapshot reaches it"), "{err}");
}

/// A node with small segments, no history window and `[log] disk_reserve`
/// set to `disk_reserve`, its log filled with closed segments that a
/// snapshot covers, which a later turn has made the window's base.
fn held(dir: &Path, disk_reserve: u64) -> Proc {
    held_on(dir, disk_reserve, None)
}

/// [`held`] on a disk whose free space is `free` (when given), with
/// snapshots an hour apart.
fn held_on(dir: &Path, disk_reserve: u64, free: Option<Arc<AtomicU64>>) -> Proc {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let mut storage = StorageConfig::new(dir.to_path_buf());
        storage.history = Duration::ZERO;
        storage.snapshot_interval = Duration::from_secs(3600);
        let mut env = Env::real(tokio::runtime::Handle::current());
        if let Some(free) = free {
            env.fs = Arc::new(TestDisk {
                inner: env.fs.clone(),
                free,
            });
        }
        start_local(
            env,
            dir,
            NodeConfig {
                concurrency: 8,
                storage: Some(storage),
                segment_max_bytes: Some(4096),
                disk_reserve,
                ..NodeConfig::default()
            },
        )
        .await
        .unwrap()
    });
    let p = Proc { rt, node };
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
        if i % 20 == 19 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // The snapshot that covers them, put behind the window: the base of
    // every later pass.
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    p.age();
    p
}

/// ADR 0005 §7: an actor that does not change for a snapshot interval gives
/// its WAL back, also when it went idle before the node's start and nothing
/// opened its database since.
#[test]
fn the_wal_of_an_idle_actor_is_reclaimed_after_an_interval() {
    let dir = tempdir();
    let sql = dir.path().join("branches/main/sql");
    let wal = |actor: &str| {
        let mut file = kronik_store::sql::actor_file(&sql, actor).into_os_string();
        file.push("-wal");
        std::fs::metadata(file).unwrap().len()
    };
    {
        let p = start(dir.path(), 5);
        p.deploy("notes");
        p.send("notes/before", "add", "hello");
        assert!(wal("notes/before") > 0);
    }
    assert!(wal("notes/before") > 0, "a stop does not checkpoint");
    let p = start_with(dir.path(), 5, None, None, Some(Duration::from_millis(200)));
    p.send("notes/n", "add", "hello");
    let hash = p.node.store().state_hash().unwrap();
    for _ in 0..200 {
        if wal("notes/before") == 0 && wal("notes/n") == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!((wal("notes/before"), wal("notes/n")), (0, 0));
    assert_eq!(p.node.store().state_hash().unwrap(), hash);
}

/// The audit hold (ADR 0084): retention keeps every segment past the
/// export's floor; once free disk is below `[audit] hold_release` it
/// deletes as before, and root inputs are still admitted (review H2).
#[test]
fn the_audit_hold_keeps_segments_until_disk_runs_low() {
    let dir = tempdir();
    let log_dir = dir.path().join("branches/main/log");
    let p = held(dir.path(), 1);
    let hold = p.node.retention_hold();
    hold.configure(0, Duration::ZERO);
    hold.set(1, p.node.env().clock.wall_ms());
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    assert_eq!(kronik_log::segment_starts(&log_dir).unwrap()[0], 1);
    // More than any disk has free: released.
    hold.configure(u64::MAX, Duration::ZERO);
    let storage = p.node.storage_config().unwrap().clone();
    let first = p.node.compact(&storage).unwrap();
    assert!(first > 2, "{first}");
    assert_eq!(p.node.log_first(&storage).unwrap(), first);
    assert_eq!(p.node.disk_below_reserve(), None);
    p.send("counter/k0", "increment", "");
}

/// Review M4: with `[log] disk_reserve = 0` free disk is still measured for
/// the hold, so `hold_release` still gives way.
#[test]
fn the_audit_hold_gives_way_without_a_disk_reserve() {
    let dir = tempdir();
    let p = held(dir.path(), 0);
    let hold = p.node.retention_hold();
    // More than any disk has free: released.
    hold.configure(u64::MAX, Duration::ZERO);
    hold.set(1, p.node.env().clock.wall_ms());
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    let storage = p.node.storage_config().unwrap().clone();
    let first = p.node.log_first(&storage).unwrap();
    assert!(first > 2, "{first}");
    assert_eq!(p.node.disk_free(), None);
}

/// The shipper's hold (ADR 0084, amended): retention keeps every segment the
/// bucket lacks, whatever the audit export has delivered, until free disk is
/// below `[ship] hold_release`. The two holds give way on their own.
#[test]
fn the_ship_hold_keeps_segments_until_disk_runs_low() {
    let dir = tempdir();
    let p = held(dir.path(), 1);
    let storage = p.node.storage_config().unwrap().clone();
    let now = p.node.env().clock.wall_ms();
    let ship = p.node.ship_hold();
    ship.configure(0, Duration::ZERO);
    ship.set(1, now);
    // The export has delivered everything, and would give way besides.
    let audit = p.node.retention_hold();
    audit.configure(u64::MAX, Duration::ZERO);
    audit.set(p.node.applied_lsn(), now);
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    // The other way around: the bucket has everything, the export has not.
    audit.configure(0, Duration::ZERO);
    audit.set(1, now);
    ship.configure(u64::MAX, Duration::ZERO);
    ship.set(p.node.applied_lsn(), now);
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    // Both hold, and only the shipper's gives way.
    ship.set(1, now);
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    // More than any disk has free: released.
    audit.set(p.node.applied_lsn(), now);
    let first = p.node.compact(&storage).unwrap();
    assert!(first > 2, "{first}");
    assert_eq!(p.node.disk_below_reserve(), None);
    p.send("counter/k0", "increment", "");
}

/// A segment goes as soon as the bucket has it: the floor moves with what is
/// durable there, also while the shipper is behind, which its age shows.
#[test]
fn the_ship_hold_moves_with_the_bucket() {
    let dir = tempdir();
    let p = held(dir.path(), 0);
    let storage = p.node.storage_config().unwrap().clone();
    let now = p.node.env().clock.wall_ms();
    let ship = p.node.ship_hold();
    assert_eq!((ship.floor(), ship.age_ms(now)), (None, None));
    ship.set(0, now);
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    let starts = kronik_log::segment_starts(&dir.path().join("branches/main/log")).unwrap();
    ship.advance(starts[2] - 1);
    assert_eq!(ship.age_ms(now + 5_000), Some(5_000));
    assert_eq!(p.node.compact(&storage).unwrap(), starts[2]);
    ship.set(starts[2] - 1, now + 5_000);
    assert_eq!(ship.age_ms(now + 5_000), Some(0));
}

/// The real file system, with the free space the test sets.
struct TestDisk {
    inner: Arc<dyn kronik_core::env::Fs>,
    free: Arc<AtomicU64>,
}

impl kronik_core::env::Fs for TestDisk {
    fn create_dir_all(&self, p: PathBuf) -> BoxFuture<'static, std::io::Result<()>> {
        self.inner.create_dir_all(p)
    }
    fn open(
        &self,
        p: PathBuf,
        mode: kronik_core::env::OpenMode,
    ) -> BoxFuture<'static, std::io::Result<Arc<dyn kronik_core::env::File>>> {
        self.inner.open(p, mode)
    }
    fn exists(&self, p: PathBuf) -> BoxFuture<'static, std::io::Result<bool>> {
        self.inner.exists(p)
    }
    fn read_dir(&self, p: PathBuf) -> BoxFuture<'static, std::io::Result<Vec<String>>> {
        self.inner.read_dir(p)
    }
    fn rename(&self, from: PathBuf, to: PathBuf) -> BoxFuture<'static, std::io::Result<()>> {
        self.inner.rename(from, to)
    }
    fn remove_file(&self, p: PathBuf) -> BoxFuture<'static, std::io::Result<()>> {
        self.inner.remove_file(p)
    }
    fn sync_dir(&self, p: PathBuf) -> BoxFuture<'static, std::io::Result<()>> {
        self.inner.sync_dir(p)
    }
    fn available(&self, _: PathBuf) -> BoxFuture<'static, std::io::Result<u64>> {
        let free = self.free.load(Ordering::SeqCst);
        Box::pin(async move { Ok(free) })
    }
}

/// Perf review R2: once free disk is below `hold_release`, the hold gives
/// way within seconds, not at the next snapshot pass an hour away, so a
/// busy node does not reach the disk reserve in between.
#[test]
fn the_audit_hold_gives_way_between_snapshot_passes() {
    const RESERVE: u64 = 1 << 20;
    let dir = tempdir();
    let free = Arc::new(AtomicU64::new(1 << 40));
    let p = held_on(dir.path(), RESERVE, Some(free.clone()));
    let hold = p.node.retention_hold();
    hold.configure(2 * RESERVE, Duration::ZERO);
    hold.set(1, p.node.env().clock.wall_ms());
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    let storage = p.node.storage_config().unwrap().clone();
    assert_eq!(p.node.log_first(&storage).unwrap(), 1, "held");
    free.store(RESERVE + RESERVE / 2, Ordering::SeqCst);
    let mut first = 1;
    for _ in 0..100 {
        first = p.node.log_first(&storage).unwrap();
        if first > 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(first > 2, "the hold never gave way: log_first {first}");
    assert_eq!(p.node.disk_below_reserve(), None);
    p.send("counter/k0", "increment", "");
    // perf review R2-cost: minutes of the disk loop with nothing left to
    // delete compact the index rows at most once, not every minute.
    std::thread::sleep(Duration::from_millis(200));
    let before = p.node.db_compactions();
    for _ in 0..5 {
        assert!(p.rt.block_on(p.node.retain_if_released(RESERVE + RESERVE / 2)));
    }
    let ran = p.node.db_compactions() - before;
    assert!(ran <= 1, "the index rows were compacted {ran} times");
}

/// The same for the shipper's hold, also when the audit export's holds
/// nothing: a node whose bucket is out of reach does not reach the disk
/// reserve before the next snapshot pass.
#[test]
fn the_ship_hold_gives_way_between_snapshot_passes() {
    const RESERVE: u64 = 1 << 20;
    let dir = tempdir();
    let free = Arc::new(AtomicU64::new(1 << 40));
    let p = held_on(dir.path(), RESERVE, Some(free.clone()));
    let hold = p.node.ship_hold();
    hold.configure(2 * RESERVE, Duration::ZERO);
    hold.set(0, p.node.env().clock.wall_ms());
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    let storage = p.node.storage_config().unwrap().clone();
    assert_eq!(p.node.log_first(&storage).unwrap(), 1, "held");
    assert!(!p.rt.block_on(p.node.retain_if_released(2 * RESERVE)));
    free.store(RESERVE + RESERVE / 2, Ordering::SeqCst);
    let mut first = 1;
    for _ in 0..100 {
        first = p.node.log_first(&storage).unwrap();
        if first > 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(first > 2, "the hold never gave way: log_first {first}");
    assert_eq!(p.node.disk_below_reserve(), None);
    p.send("counter/k0", "increment", "");
}

/// Issue #162: the hourly pass (`compact`, which retention calls) does not
/// delete `trees` or ingress keys when no segment went and no ingress key
/// is past TTL. `db_compactions` increments only immediately before that
/// locked delete, so an unchanged count means the state.db mutex was not
/// held for a scan of the large `trees` table. That delete scans, so it
/// runs only when a segment went (#981).
#[test]
fn a_noop_hourly_retention_does_not_scan_trees_under_the_store_lock() {
    let dir = tempdir();
    let p = start(dir.path(), 2);
    const ROWS: i64 = 20_000;
    {
        let db = p.node.store().db();
        let tx = db.conn().unchecked_transaction().unwrap();
        {
            let mut insert = tx
                .prepare("INSERT INTO trees (root, lsn) VALUES (?1, ?2)")
                .unwrap();
            for n in 1..=ROWS {
                insert.execute((format!("r{n}"), n)).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let storage = p.node.storage_config().unwrap().clone();
    let before = p.node.db_compactions();
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    assert_eq!(
        p.node.db_compactions(),
        before,
        "a no-op pass held the store lock for the index deletes"
    );
    let left: i64 = p
        .node
        .store()
        .db()
        .conn()
        .query_row("SELECT count(*) FROM trees", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, ROWS);
}

/// An ingress key past TTL is still deleted when no segment went. A key at
/// the high-water mark stays, and so do the `trees` rows: their delete
/// scans and waits for a segment to go (#981). A row below the log's first
/// LSN joins no `turn_index` row, so no causal tree shows it.
#[test]
fn hourly_retention_deletes_an_ingress_key_past_ttl_without_a_segment() {
    let dir = tempdir();
    let p = start(dir.path(), 2);
    // A thousand days past the default 24h TTL. The kept key is at the mark.
    const HWM: i64 = 1_000 * 24 * 3600 * 1000;
    {
        let db = p.node.store().db();
        db.conn()
            .execute("UPDATE meta SET v = ?1 WHERE k = 'time_hwm'", [HWM])
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO ingress_keys
                   (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome)
                 VALUES ('counter', 'a', 'old', x'', 1, 1, x''),
                        ('counter', 'a', 'new', x'', 2, ?1, x'')",
                [HWM],
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO trees (root, lsn) VALUES ('gone', 0), ('kept', 5)",
                [],
            )
            .unwrap();
    }
    let storage = p.node.storage_config().unwrap().clone();
    let before = p.node.db_compactions();
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    assert_eq!(p.node.db_compactions(), before + 1);
    let db = p.node.store().db();
    let keys: Vec<String> = db
        .conn()
        .prepare("SELECT idem_key FROM ingress_keys ORDER BY idem_key")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(keys, ["new"]);
    let roots: Vec<String> = db
        .conn()
        .prepare("SELECT root FROM trees ORDER BY root")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(roots, ["gone", "kept"]);
}

/// A node whose `[gateway] idempotency_ttl` is `ttl`, with the counter
/// deployed, and the time mark after an idempotent increment under `old`,
/// then `ttl` later one under `new`: `old` is past the TTL, `new` is not.
fn old_and_new_responses(dir: &Path, ttl: Duration) -> Proc {
    let p = common::start_proc(
        dir,
        NodeConfig {
            concurrency: 8,
            storage: Some(StorageConfig::new(dir.to_path_buf())),
            ingress_ttl: ttl,
            ..NodeConfig::default()
        },
    );
    p.deploy("counter");
    assert!(keyed_increment(&p, "old").unwrap().committed());
    let old = p.node.store().db().ingress("counter", "a", "old").unwrap();
    std::thread::sleep(ttl * 2);
    assert!(keyed_increment(&p, "new").unwrap().committed());
    let hwm = p.node.store().db().time_hwm().unwrap();
    assert!(old.unwrap().logical_time_ms + (ttl.as_millis() as u64) < hwm);
    p
}

/// The idempotency keys `store` holds, in order.
fn idempotency_keys(store: &Store) -> Vec<String> {
    let db = store.db();
    let mut st = db
        .conn()
        .prepare("SELECT idem_key FROM ingress_keys ORDER BY idem_key")
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Retention deletes a saved response past the TTL without a log record. A
/// rebuild from the retained log inserts it again, and the start deletes it
/// before the node serves: the rebuilt state has the live rows and the live
/// state hash (#1563). The response inside the TTL is kept by both.
#[test]
fn a_rebuild_from_the_log_drops_the_responses_retention_deleted() {
    let dir = tempdir();
    let live = {
        let p = old_and_new_responses(dir.path(), Duration::from_millis(200));
        let storage = p.node.storage_config().unwrap().clone();
        p.node.compact(&storage).unwrap();
        assert_eq!(idempotency_keys(p.node.store()), ["new"]);
        p.node.store().state_hash().unwrap()
    };
    let branch = dir.path().join("branches/main");
    std::fs::remove_file(branch.join("state.db")).unwrap();
    let _ = std::fs::remove_file(branch.join("state.db-wal"));
    let _ = std::fs::remove_file(branch.join("state.db-shm"));
    let p = common::start_proc(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            storage: Some(StorageConfig::new(dir.path().to_path_buf())),
            ingress_ttl: Duration::from_millis(200),
            ..NodeConfig::default()
        },
    );
    assert_eq!(idempotency_keys(p.node.store()), ["new"]);
    assert_eq!(p.node.store().state_hash().unwrap(), live);
}

/// The call message ids of the orphans `store` holds, resolved or not.
fn orphan_ids(store: &Store) -> Vec<String> {
    let rows = store.db().orphans(true).unwrap();
    rows.into_iter().map(|o| o.call_message_id).collect()
}

/// Compaction forgets an orphan resolved below the log's first LSN and keeps
/// an unresolved one. A snapshot copied before that compaction still has the
/// resolved one, and a start from it deletes it after the replay: the
/// rebuilt state holds the live orphans (#2054).
#[test]
fn compaction_and_the_start_forget_the_orphans_resolved_before_the_log() {
    let dir = tempdir();
    let log_dir = dir.path().join("branches/main/log");
    let p = start_with(dir.path(), 2, Some(Duration::ZERO), Some(4096), None);
    p.deploy("counter");
    let fail = |body: &str| {
        let to = ActorRef::parse("counter/a").unwrap();
        let r =
            p.rt.block_on(
                p.node
                    .send(to, msg("call-fail", body), audit(), false, p.owner()),
            )
            .unwrap()
            .unwrap();
        assert!(!r.committed(), "{r:?}");
    };
    fail("counter/b increment increment");
    for _ in 0..500 {
        if p.node.store().db().orphans(false).unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let resolved = p.node.store().db().orphans(true).unwrap();
    assert_eq!(resolved.len(), 1, "{resolved:?}");
    let resolved_lsn = resolved[0]
        .resolved_lsn
        .expect("the compensation resolved it");
    fail("counter/c increment");
    let unresolved = p.node.store().db().orphans(false).unwrap();
    assert_eq!(unresolved.len(), 1, "{unresolved:?}");
    let live = vec![unresolved[0].call_message_id.clone()];
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    let m = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    p.age();
    let storage = p.node.storage_config().unwrap().clone();
    let first = p.node.compact(&storage).unwrap();
    assert_eq!(kronik_log::segment_starts(&log_dir).unwrap()[0], first);
    assert!(
        resolved_lsn < first && first <= m.lsn + 1,
        "{resolved_lsn} {first} {}",
        m.lsn
    );
    assert_eq!(orphan_ids(p.node.store()), live);
    let snapshot = Store::open_snapshot_in_memory(
        &dir.path()
            .join("snapshots/main")
            .join(format!("{:020}", m.lsn)),
    )
    .unwrap();
    assert_eq!(orphan_ids(&snapshot).len(), 2);
    drop(p);
    let branch = dir.path().join("branches/main");
    for f in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(f));
    }
    let _ = std::fs::remove_dir_all(branch.join("sql"));
    let p = start_with(dir.path(), 2, Some(Duration::ZERO), Some(4096), None);
    assert_eq!(orphan_ids(p.node.store()), live);
}

/// A snapshot pass deletes the saved responses past the TTL before it copies
/// the state, not after: the snapshot it publishes does not keep an outcome
/// the live node no longer has, and its hash is the live one (#1563).
#[test]
fn a_snapshot_holds_no_response_its_pass_deletes() {
    let dir = tempdir();
    let p = old_and_new_responses(dir.path(), Duration::from_millis(200));
    assert_eq!(idempotency_keys(p.node.store()), ["new", "old"]);
    let m = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    assert_eq!(idempotency_keys(p.node.store()), ["new"]);
    assert_eq!(m.state_hash, p.node.store().state_hash().unwrap());
    let snapshot = Store::open_snapshot_in_memory(
        &dir.path()
            .join("snapshots/main")
            .join(format!("{:020}", m.lsn)),
    )
    .unwrap();
    assert_eq!(idempotency_keys(&snapshot), ["new"]);
    assert_eq!(snapshot.state_hash().unwrap(), m.state_hash);
}

/// A failed expiry must not publish the expired response under a new
/// snapshot hash. The next pass can retry, and its copy can rebuild the
/// state without bringing back the response (#1762).
#[test]
fn a_failed_ingress_expiry_leaves_the_previous_snapshot_in_place() {
    let dir = tempdir();
    let previous = {
        let p = start(dir.path(), 48);
        p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap()
    };
    let p = old_and_new_responses(dir.path(), Duration::from_millis(200));
    let snapshot = || p.rt.block_on(p.node.snapshot("manual", p.owner()));
    let markers = p.markers();
    p.node
        .store()
        .db()
        .conn()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_expiry BEFORE DELETE ON ingress_keys
             BEGIN SELECT RAISE(ABORT, 'failed ingress expiry'); END;",
        )
        .unwrap();
    let error = snapshot().unwrap_err();
    assert!(error.message.contains("failed ingress expiry"), "{error:?}");
    assert_eq!(p.markers(), markers);
    assert_eq!(
        p.node.snapshots().unwrap().last().unwrap().lsn,
        previous.lsn
    );
    let root = dir.path().join("snapshots/main");
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    assert_eq!(idempotency_keys(p.node.store()), ["new", "old"]);

    p.node
        .store()
        .db()
        .conn()
        .execute_batch("DROP TRIGGER fail_expiry")
        .unwrap();
    let m = snapshot().unwrap();
    assert!(m.lsn > previous.lsn);
    assert_eq!(idempotency_keys(p.node.store()), ["new"]);
    assert_eq!(m.state_hash, p.node.store().state_hash().unwrap());
    drop(p);

    let branch = dir.path().join("branches/main");
    for file in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(file));
    }
    assert_eq!(
        kronik_sched::snapshots::prepare_state(dir.path(), "main").unwrap(),
        Some(m.lsn)
    );
    let p = start(dir.path(), 48);
    assert_eq!(idempotency_keys(p.node.store()), ["new"]);
    assert_eq!(p.node.store().state_hash().unwrap(), m.state_hash);
}

/// A rewind during delivery holds its cut until matching durable completion.
#[test]
fn a_rewind_holds_retention_past_a_batch_in_flight() {
    let dir = tempdir();
    let p = held(dir.path(), 0);
    let hold = p.node.retention_hold();
    let now = p.node.env().clock.wall_ms();
    hold.configure(0, Duration::ZERO);
    hold.set(40, now);
    // The rewind comes while the batch 41.. is at the sink; it completes.
    hold.rewind([1; 16], 2, now);
    hold.set(40, now);
    assert_eq!(hold.floor(), Some(2));
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    let storage = p.node.storage_config().unwrap().clone();
    // Everything after the rewind's point is kept.
    let first = p.node.log_first(&storage).unwrap();
    assert!(first <= 3, "{first}");
    // Starting below the cut, or a stale ACK, cannot complete the rewind.
    hold.set(1, now);
    hold.set(60, now);
    hold.complete_rewind([0; 16], 60, now);
    assert_eq!(hold.floor(), Some(2));
    hold.complete_rewind([1; 16], 60, now);
    assert_eq!(hold.floor(), Some(60));
    assert!(p.node.compact(&storage).unwrap() > 2);
}

#[test]
fn rewind_completion_matches_the_latest_generation_and_keeps_the_earliest_cut() {
    let hold = kronik_sched::snapshots::RetentionHold::default();
    hold.set(100, 1);
    hold.rewind([1; 16], 20, 2);
    hold.rewind([2; 16], 40, 3);
    assert_eq!(hold.floor(), Some(20));
    hold.complete_rewind([1; 16], 100, 4);
    assert_eq!(hold.floor(), Some(20));
    hold.set(10, 5);
    assert_eq!(hold.floor(), Some(10));
    hold.set(100, 6);
    assert_eq!(hold.floor(), Some(20));
    hold.rewind([3; 16], 5, 7);
    hold.complete_rewind([2; 16], 100, 8);
    assert_eq!(hold.floor(), Some(5));
    assert_eq!(hold.age_ms(9), Some(1));
    hold.complete_rewind([3; 16], 100, 10);
    assert_eq!(hold.floor(), Some(100));
    assert_eq!(hold.age_ms(11), Some(1));
}

#[test]
fn a_failed_rewind_restores_only_its_own_pending_control() {
    let hold = kronik_sched::snapshots::RetentionHold::default();
    hold.set(100, 1);
    hold.rewind([1; 16], 20, 2);
    hold.rewind([2; 16], 5, 3);
    hold.restore_control([2; 16], Some(([1; 16], 20)), 100, 4);
    assert_eq!(hold.floor(), Some(20));
    hold.complete_rewind([2; 16], 100, 5);
    assert_eq!(hold.floor(), Some(20));
    hold.rewind([3; 16], 10, 6);
    hold.restore_control([2; 16], None, 100, 7);
    assert_eq!(hold.floor(), Some(10));
    hold.restore_control([3; 16], None, 100, 8);
    assert_eq!(hold.floor(), Some(100));
}

/// `[audit] max_hold`: a floor that has not moved for longer is released.
#[test]
fn the_audit_hold_gives_way_after_max_hold() {
    let dir = tempdir();
    let p = held(dir.path(), 1);
    let hold = p.node.retention_hold();
    let now = p.node.env().clock.wall_ms();
    hold.configure(0, Duration::from_secs(60));
    hold.set(1, now);
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    let storage = p.node.storage_config().unwrap().clone();
    assert_eq!(p.node.compact(&storage).unwrap(), 1);
    assert_eq!(hold.age_ms(now + 61_000), Some(61_000));
    hold.set(1, now - 61_000);
    assert!(p.node.compact(&storage).unwrap() > 2);
}

/// What `state.db` holds after the log is applied: the state hash and the
/// tables it leaves out.
fn applied_state(p: &Proc) -> Vec<String> {
    let mut out = vec![p.node.store().state_hash().unwrap()];
    let store = p.node.store();
    let db = store.db();
    for table in [
        "turn_index",
        "trees",
        "open_turns",
        "open_effects",
        "segments",
        "meta",
    ] {
        let mut st = db
            .conn()
            .prepare(&format!("SELECT * FROM {table}"))
            .unwrap();
        let n = st.column_count();
        let mut rows: Vec<String> = st
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .map(|r| format!("{table} {:?}", r.unwrap()))
            .collect();
        rows.sort();
        out.extend(rows);
    }
    out
}

fn has_actor_index(p: &Proc) -> bool {
    let store = p.node.store();
    let db = store.db();
    db.conn()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'turn_index_actor'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

const SEGMENT: Option<u64> = Some(256 * 1024);

/// A snapshot, then a log past the bulk threshold over many segments:
/// segments of simple HTTP turns and some with message, SQL and call turns,
/// at least one call turn with its `TurnBegin` and `TurnRecord` in
/// different segments (the startup replay applies each segment on its
/// own). Returns the live node's applied state; state.db and sql/ are
/// removed.
fn record_long_gap(dir: &Path) -> Vec<String> {
    let p = start_with(dir, 2, None, SEGMENT, None);
    p.deploy("counter");
    p.deploy("notes");
    let snapshot = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    for round in 0.. {
        if round >= 40 && a_turn_spans_segments(&p, dir) {
            break;
        }
        assert!(round < 200, "no call turn spans two segments");
        if round % 10 == 5 {
            p.send("counter/k0", "increment", "");
            p.send("notes/n0", "add", &format!("note {round}"));
        }
        // Calls into actors the round's requests also increment: the call
        // turn ends behind them, many records after it began.
        let calls: Vec<_> = (0..4)
            .map(|i| {
                let node = p.node.clone();
                let callee = format!("counter/k{} increment", (round * 7 + i * 61) % 256);
                p.rt.spawn(async move {
                    let original = node.local_operator_authority().unwrap();
                    node.send(
                        ActorRef::parse(&format!("counter/c{i}")).unwrap(),
                        msg("call", &callee),
                        audit(),
                        false,
                        original,
                    )
                    .await
                })
            })
            .collect();
        let mut waiters = Vec::new();
        for a in 0..256 {
            let key = format!("k{a}");
            let http = pb::HttpInput {
                method: "POST".into(),
                path: format!("/counter/{key}/increment"),
                params: vec![
                    pb::Param {
                        name: "key".into(),
                        value: key.clone(),
                        sealed_value: None,
                    },
                    pb::Param {
                        name: "op".into(),
                        value: "increment".into(),
                        sealed_value: None,
                    },
                ],
                route: "/counter/{key}/{op}".into(),
                ..Default::default()
            };
            let actor = ActorRef::parse(&format!("counter/{key}")).unwrap();
            match p.node.ingress(actor, http, None).unwrap() {
                Ingress::Started(w) | Ingress::Joined(w) => waiters.push(w),
                Ingress::Done(_) => {}
            }
        }
        for w in waiters {
            assert!(p.rt.block_on(w.wait()).unwrap().committed());
        }
        for c in calls {
            let r = p.rt.block_on(c).unwrap().unwrap().unwrap();
            assert!(r.committed(), "{r:?}");
        }
    }
    let last = p.log_through(u64::MAX).last().unwrap().lsn;
    p.rt.block_on(p.node.store().applied.wait(last));
    assert!(last - snapshot.lsn > 8_192, "{last}");
    let segments = kronik_log::segment_starts(&dir.join("branches/main/log")).unwrap();
    assert!(segments.len() > 4, "{segments:?}");
    // Every node has the actor history index, not only after a bulk replay.
    assert!(has_actor_index(&p));
    let live = applied_state(&p);
    drop(p);
    let branch = dir.join("branches/main");
    for f in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(f));
    }
    std::fs::remove_dir_all(branch.join("sql")).unwrap();
    live
}

/// Whether a turn's `TurnBegin` and `TurnRecord` are in different segments.
fn a_turn_spans_segments(p: &Proc, dir: &Path) -> bool {
    let segments = kronik_log::segment_starts(&dir.join("branches/main/log")).unwrap();
    let segment = |lsn: u64| segments.iter().rposition(|s| *s <= lsn);
    let mut begun = std::collections::HashMap::new();
    p.log_through(u64::MAX).iter().any(|c| match &c.record {
        Record::TurnBegin(b) => {
            begun.insert(b.execution_id.clone(), c.lsn);
            false
        }
        Record::TurnRecord(t) => begun
            .get(&t.execution_id)
            .is_some_and(|&b| segment(b) != segment(c.lsn)),
        _ => false,
    })
}

/// A bulk replay that fails partway (here at a damaged closed segment,
/// after it applied the segments before it) keeps its marker: journaling
/// was off, so the next start must rebuild state.db rather than trust it.
#[test]
fn a_failed_bulk_replay_keeps_its_marker() {
    let dir = tempdir();
    record_long_gap(dir.path());
    let log = dir.path().join("branches/main/log");
    let segments = kronik_log::segment_starts(&log).unwrap();
    let damaged = log.join(kronik_log::segment_name(segments[segments.len() - 2]));
    let mut bytes = std::fs::read(&damaged).unwrap();
    let mid = bytes.len() / 2;
    for b in &mut bytes[mid..mid + 64] {
        *b ^= 0xff;
    }
    std::fs::write(&damaged, bytes).unwrap();
    let (_rt, node) = try_start_with(dir.path(), 2, None, SEGMENT, None);
    assert!(node.is_err(), "the damaged segment was replayed");
    assert!(dir.path().join("branches/main/state.db-bulk").exists());
}

/// Run by `a_crash_during_a_bulk_replay_rebuilds_on_the_next_start` in a
/// child process, which it kills during the startup replay.
#[test]
#[ignore = "a helper process of the bulk replay crash test"]
fn bulk_replay_child() {
    let dir = std::env::var("KRONIK_TEST_CRASH_DIR")
        .expect("run by a_crash_during_a_bulk_replay_rebuilds_on_the_next_start");
    let _p = start_with(Path::new(&dir), 2, None, SEGMENT, None);
    std::thread::sleep(std::time::Duration::from_secs(600));
}

/// A crash during a bulk replay (journaling off) leaves its marker; the
/// next start discards the half-applied, possibly torn state.db and gets
/// the state a clean replay gives. That replay is the one a long gap gets:
/// its state is the live state, with the actor index.
#[test]
fn a_crash_during_a_bulk_replay_rebuilds_on_the_next_start() {
    let dir = tempdir();
    let live = record_long_gap(dir.path());
    let branch = dir.path().join("branches/main");
    let state = branch.join("state.db");
    let marker = branch.join("state.db-bulk");
    let mut crashed = false;
    for _attempt in 0..5 {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "bulk_replay_child",
                "--exact",
                "--ignored",
                "--test-threads=1",
            ])
            .env("KRONIK_TEST_CRASH_DIR", dir.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Kill it once the replay has committed some of the log.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let mut seen = false;
        while std::time::Instant::now() < deadline {
            let present = marker.exists();
            if (seen && !present) || child.try_wait().unwrap().is_some() {
                break;
            }
            seen |= present;
            // `immutable`: no locks, so the child never waits on us.
            let applied = if present {
                rusqlite::Connection::open_with_flags(
                    format!("file:{}?immutable=1", state.display()),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_URI,
                )
                .and_then(|c| {
                    c.query_row("SELECT v FROM meta WHERE k = 'applied_lsn'", [], |r| {
                        r.get::<_, i64>(0)
                    })
                })
                .unwrap_or(0)
            } else {
                0
            };
            if applied > 2_000 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        if marker.exists() {
            crashed = true;
            break;
        }
        // The replay finished first: start over from the snapshot.
        for f in ["state.db", "state.db-wal", "state.db-shm"] {
            let _ = std::fs::remove_file(branch.join(f));
        }
        let _ = std::fs::remove_dir_all(branch.join("sql"));
    }
    assert!(crashed, "no attempt crashed during the replay");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&state)
            .unwrap();
        f.seek(SeekFrom::Start(65_536)).unwrap();
        f.write_all(&[0xA5; 4096]).unwrap();
    }
    let p = start_with(dir.path(), 2, None, SEGMENT, None);
    assert!(!marker.exists());
    assert!(applied_state(&p) == live, "the rebuilt state differs");
    assert!(has_actor_index(&p));
    p.send("counter/k0", "increment", "");
}

fn start_reserving(dir: &Path, kept: usize, disk_reserve: u64) -> Proc {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let mut storage = StorageConfig::new(dir.to_path_buf());
        storage.snapshots_kept = kept;
        start_local(
            env,
            dir,
            NodeConfig {
                concurrency: 8,
                storage: Some(storage),
                disk_reserve,
                ..NodeConfig::default()
            },
        )
        .await
        .unwrap()
    });
    Proc { rt, node }
}

/// An HTTP increment with an `Idempotency-Key` (request hash v2).
fn keyed_increment(
    p: &Proc,
    key: &str,
) -> Result<kronik_sched::TurnResult, kronik_core::error::ApiError> {
    let http = pb::HttpInput {
        method: "POST".into(),
        path: "/counter/a/increment".into(),
        params: vec![
            pb::Param {
                name: "key".into(),
                value: "a".into(),
                sealed_value: None,
            },
            pb::Param {
                name: "op".into(),
                value: "increment".into(),
                sealed_value: None,
            },
        ],
        route: "/counter/{key}/{op}".into(),
        idempotency_key: key.into(),
        request_hash: [&[kronik_sched::INGRESS_HASH_VERSION][..], &[7; 32]].concat(),
        ..Default::default()
    };
    p.rt.block_on(async {
        wait_turn(
            p.node
                .ingress(ActorRef::parse("counter/a").unwrap(), http, None)?,
        )
        .await
    })
}

/// Below `[log] disk_reserve` new work is refused and a deploy is refused
/// naming the setting, but what an incident needs still works: rollback,
/// `foreign remove`, revoke, limits, erasure, a guard record and an
/// idempotent retry (it writes nothing). Retention deletes old snapshots
/// although no new one is taken, so the node can climb back above the
/// reserve.
#[test]
fn below_the_disk_reserve_incident_actions_and_retention_still_work() {
    let dir = tempfile::tempdir().unwrap();
    {
        let p = start_reserving(dir.path(), 10, 0);
        p.deploy("counter");
        for _ in 0..3 {
            p.send("counter/a", "increment", "");
            p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
        }
        p.rt.block_on(p.node.grant(
            "counter",
            "http:example.com",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap();
        let foreign = pb::ForeignActor {
            name: "pay".into(),
            image: format!("oci-layout:/srv/pay@sha256:{}", "0".repeat(64)),
            port: 8080,
            isolation: pb::Isolation::Gvisor as i32,
            platform: "systrap".into(),
            ..Default::default()
        };
        p.rt.block_on(p.node.foreign_add(foreign, audit(), false, p.owner(), ()))
            .unwrap();
        assert!(keyed_increment(&p, "k1").unwrap().committed());
    }
    // More than any disk has: the reserve is never met.
    let p = start_reserving(dir.path(), 1, u64::MAX);
    assert!(p.node.disk_below_reserve().is_some());
    let refused =
        p.rt.block_on(p.node.send(
            ActorRef::parse("counter/a").unwrap(),
            msg("increment", ""),
            audit(),
            false,
            p.owner(),
        ))
        .unwrap_err();
    assert_eq!(refused.code, kronik_core::error::ErrorCode::Unavailable);
    // No new snapshot, but the one beyond `snapshots_kept` that retention
    // does not need goes (the oldest stays as the history window's base to
    // be, #66).
    assert_eq!(p.node.snapshots().unwrap().len(), 3);
    p.rt.block_on(p.node.snapshot("interval", p.owner()))
        .unwrap_err();
    assert_eq!(p.node.snapshots().unwrap().len(), 2);
    // The saved response of the retry, not a 503.
    assert!(keyed_increment(&p, "k1").unwrap().committed());
    let bytes = guest("counter-step2");
    let (hash, _, manifest) =
        p.rt.block_on(p.node.prepare_code(&bytes, true, p.owner()))
            .unwrap();
    let rollback = kronik_sched::CodeSwitch {
        kinds: vec![pb::KindVersion {
            kind: manifest.kind.clone(),
            code_hash: hash.0.to_vec(),
            schema_version: manifest.schema_version,
            manifest: Some(manifest),
            code_size: bytes.len() as u64,
        }],
        pinned: vec![],
        cause: pb::DeploymentCause::Rollback,
        verified_through_lsn: 0,
        proposal_id: String::new(),
        rollback_of_epoch: 1,
    };
    p.rt.block_on(p.node.switch_code(rollback, audit(), false, p.owner()))
        .unwrap();
    p.rt.block_on(
        p.node
            .revoke("counter", "http:example.com", audit(), false, p.owner()),
    )
    .unwrap();
    let limits = pb::Limits {
        kind: "counter".into(),
        ..Default::default()
    };
    p.rt.block_on(p.node.set_limits(limits, audit(), false, p.owner()))
        .unwrap();
    p.rt.block_on(p.node.foreign_remove("pay", audit(), false, p.owner()))
        .unwrap();
    let e =
        p.rt.block_on(p.node.deploy(&guest("notes"), audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(e.code, kronik_core::error::ErrorCode::Unavailable, "{e}");
    assert!(e.message.contains("disk_reserve"), "{e}");
    p.rt.block_on(p.node.erase_subject("user:1", audit(), false, p.owner()))
        .unwrap();
    // A watch's guard record is an incident record too (W-M1).
    p.rt.block_on(p.node.record_guard(pb::GuardTriggered {
        audit: Some(audit()),
        action: pb::GuardAction::Alert as i32,
        outcome: pb::GuardOutcome::Alerted as i32,
        ..Default::default()
    }))
    .unwrap();
    assert_eq!(p.node.fatal(), None);
}

/// What a failed or interrupted snapshot leaves (`.tmp-*` copies, a
/// snapshot directory without its manifest) is deleted: at the next start,
/// and by retention also when the snapshot itself is refused below the
/// reserve. Before, nothing deleted them and they held their space forever.
#[test]
fn partial_snapshots_are_swept() {
    let dir = tempfile::tempdir().unwrap();
    let root = kronik_sched::snapshots::snapshots_dir(dir.path(), "main");
    let leave_partials = || {
        std::fs::create_dir_all(root.join(".tmp-0011223344556677/sql")).unwrap();
        std::fs::write(root.join(".tmp-0011223344556677/state.db"), b"partial").unwrap();
        // An LSN no snapshot of this test has: a directory without manifest.
        std::fs::create_dir_all(root.join("00000000000000000099")).unwrap();
        std::fs::write(root.join("00000000000000000099/state.db"), b"partial").unwrap();
    };
    let names = || -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    {
        let p = start_reserving(dir.path(), 10, 0);
        p.deploy("counter");
        p.send("counter/a", "increment", "");
        p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
        leave_partials();
    }
    let p = start_reserving(dir.path(), 10, 0);
    assert_eq!(names().len(), 1, "{:?}", names());
    drop(p);
    leave_partials();
    std::fs::create_dir_all(root.join(".tmp-later")).unwrap();
    let p = start_reserving(dir.path(), 10, u64::MAX);
    std::fs::create_dir_all(root.join(".tmp-8899aabbccddeeff")).unwrap();
    p.rt.block_on(p.node.snapshot("interval", p.owner()))
        .unwrap_err();
    assert_eq!(names().len(), 1, "{:?}", names());
    assert_eq!(p.node.snapshots().unwrap().len(), 1);
}

// -------------------------------------------------------------------------
// Retention versus an actor database that has not changed for a long
// time. An actor database's applied LSN is where its last change was, and the
// start replays from the lowest of them; retention deleted the log below the
// newest snapshot without asking, so the first restart after it refused
// (`state is at lsn N, but the log starts at M (compacted)`) and the recovery
// that installed a snapshot copied the same low number back.

/// A node that compacts as soon as it can: no history, small segments.
fn compacting(dir: &Path) -> Proc {
    start_with(
        dir,
        48,
        Some(Duration::ZERO),
        Some(4096),
        Some(Duration::from_secs(3600)),
    )
}

/// The text of a reply to `name`.
fn reply(p: &Proc, actor: &str, name: &str) -> String {
    let r =
        p.rt.block_on(p.node.send(
            ActorRef::parse(actor).unwrap(),
            msg(name, ""),
            audit(),
            false,
            p.owner(),
        ))
        .unwrap()
        .unwrap();
    assert!(r.committed(), "{r:?}");
    match r.outcome.output {
        Some(pb::outcome::Output::Reply(m)) => match m.body.as_ref().and_then(|b| b.value.as_ref())
        {
            Some(pb::sealable::Value::Plain(bytes)) => String::from_utf8(bytes.clone()).unwrap(),
            other => panic!("no plain reply: {other:?}"),
        },
        other => panic!("no reply: {other:?}"),
    }
}

/// Builds a directory whose log was compacted past the only SQL change of
/// `notes/n`, which is idle since: one note, then traffic of other actors
/// until segments have rolled and time has moved, then a snapshot, a later
/// turn and a retention pass. Returns the LSN of the note and the log's
/// first LSN afterwards. The node is stopped.
fn compacted_past_an_idle_actor(dir: &Path) -> (u64, u64) {
    let p = compacting(dir);
    p.deploy("counter");
    p.deploy("notes");
    p.send("notes/n", "add", "hello");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
        if i % 20 == 19 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    let storage = p.node.storage_config().unwrap().clone();
    // The snapshot is the base once a later turn has put it behind the
    // window; the next pass compacts.
    p.age();
    p.node.compact(&storage).unwrap();
    let first = p.node.log_first(&storage).unwrap();
    let note = p
        .node
        .store()
        .db()
        .actor("notes", "n")
        .unwrap()
        .unwrap()
        .last_lsn;
    assert!(first > note + 1, "first {first}, the note's lsn {note}");
    // Prevention: the node's own replay start is not below the log it kept.
    assert!(
        p.node.store().replay_from().unwrap() + 1 >= first,
        "replay would start at {} but the log starts at {first}",
        p.node.store().replay_from().unwrap()
    );
    drop(p);
    (note, first)
}

/// Sets the applied LSN of every actor database under `root` (a branch's
/// `sql/` or a snapshot's) to `lsn`, as the old compaction left them.
fn lower_markers(root: &Path, lsn: u64) -> usize {
    let mut n = 0;
    if let Ok(dirs) = std::fs::read_dir(root) {
        for d in dirs.flatten() {
            if d.file_type().unwrap().is_dir() {
                n += lower_markers(&d.path(), lsn);
            } else if d.path().extension().is_some_and(|e| e == "db") {
                rusqlite::Connection::open(d.path())
                    .unwrap()
                    .execute(
                        "UPDATE _kronik_meta SET v = ?1 WHERE k = 'applied_lsn'",
                        [lsn as i64],
                    )
                    .unwrap();
                n += 1;
            }
        }
    }
    n
}

/// A directory as the old compaction left it: the live databases and those in
/// every snapshot say the actor's last change, below the log.
fn made_stuck(dir: &Path, note: u64) {
    assert_eq!(lower_markers(&dir.join("branches/main/sql"), note), 1);
    for s in std::fs::read_dir(dir.join("snapshots/main")).unwrap() {
        lower_markers(&s.unwrap().path().join("sql"), note);
    }
}

#[test]
fn an_idle_sql_actor_does_not_stop_the_restart_after_a_compaction() {
    let dir = tempdir();
    let (_note, _first) = compacted_past_an_idle_actor(dir.path());
    assert_eq!(
        kronik_sched::snapshots::prepare_state(dir.path(), "main").unwrap(),
        None
    );
    let p = compacting(dir.path());
    // Once: the replay of the log tail skips what the raised database holds.
    assert_eq!(reply(&p, "notes/n", "list").matches("hello").count(), 1);
    p.send("notes/n", "add", "after the restart");
    let list = reply(&p, "notes/n", "list");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    assert_eq!(list.matches("after the restart").count(), 1, "{list}");
}

#[test]
fn a_directory_an_older_binary_compacted_is_repaired_by_the_next_start() {
    let dir = tempdir();
    let (note, first) = compacted_past_an_idle_actor(dir.path());
    made_stuck(dir.path(), note);

    // The question the start asks, asked before it, read-only: it will install
    // the newest snapshot, which reaches the log.
    let plan = kronik_sched::snapshots::plan_state(dir.path(), "main", true).unwrap();
    let (_, lowest) = plan.state.unwrap();
    assert_eq!(lowest, note);
    let (_, snapshot) = plan.install.expect("a snapshot repairs it");
    assert!(snapshot.lsn + 1 >= first);

    let p = compacting(dir.path());
    let list = reply(&p, "notes/n", "list");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    p.send("notes/n", "add", "after the repair");
    let list = reply(&p, "notes/n", "list");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    assert_eq!(list.matches("after the repair").count(), 1, "{list}");
    assert!(p.node.store().replay_from().unwrap() + 1 >= first);
}

/// Issue #1630: a snapshot past the log's last record is not this log's
/// history (a forced restore of an older backup once left the node's later
/// snapshot beside the restored log). The start installs the newest one
/// within the log, not that one and then refuses the state it installed.
#[test]
fn a_snapshot_past_the_logs_last_record_is_not_installed() {
    let dir = tempdir();
    let (note, first) = compacted_past_an_idle_actor(dir.path());
    made_stuck(dir.path(), note);
    let (within, m) = kronik_sched::snapshots::list(dir.path(), "main")
        .pop()
        .unwrap();
    // A copy of it as a later snapshot: its manifest and its state.db say an
    // LSN far past the log's end.
    let far = m.lsn + 1_000_000;
    let past = dir.path().join(format!("snapshots/main/{far:020}"));
    std::fs::create_dir_all(&past).unwrap();
    kronik_store::snapshot::copy_tree(&within, &past).unwrap();
    let mut manifest = m.clone();
    manifest.lsn = far;
    std::fs::write(
        past.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    rusqlite::Connection::open(past.join("state.db"))
        .unwrap()
        .execute(
            "UPDATE meta SET v = ?1 WHERE k = 'applied_lsn'",
            [far as i64],
        )
        .unwrap();

    let plan = kronik_sched::snapshots::plan_state(dir.path(), "main", true).unwrap();
    assert_eq!(plan.install.map(|(_, s)| s.lsn), Some(m.lsn));
    let p = compacting(dir.path());
    assert!(p.node.applied_lsn() < far);
    let list = reply(&p, "notes/n", "list");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    assert!(p.node.store().replay_from().unwrap() + 1 >= first);
}

#[test]
fn a_stuck_directory_no_snapshot_reaches_says_so_before_and_at_the_start() {
    let dir = tempdir();
    let (note, first) = compacted_past_an_idle_actor(dir.path());
    made_stuck(dir.path(), note);
    std::fs::remove_dir_all(dir.path().join("snapshots")).unwrap();

    let check = kronik_sched::snapshots::plan_state(dir.path(), "main", true).unwrap_err();
    assert!(
        check.contains(&format!(
            "state is at lsn {note}, but the log starts at {first}"
        )),
        "{check}"
    );
    let start = kronik_sched::snapshots::prepare_state(dir.path(), "main").unwrap_err();
    assert_eq!(start, check);
    let (_rt, node) = try_start_with(dir.path(), 48, Some(Duration::ZERO), Some(4096), None);
    assert!(
        matches!(node, Err(kronik_sched::StartError::Corrupt(m)) if m == check),
        "the start must refuse with the same words"
    );
}

#[test]
fn the_read_only_plan_does_not_wait_for_a_node_that_holds_its_databases() {
    let dir = tempdir();
    compacted_past_an_idle_actor(dir.path());
    // The node that runs holds `notes/n` exclusively once it has written to
    // it (the databases use exclusive locking). `kronik upgrade check` may run
    // beside it: it reads the held applied LSN without waiting or writing.
    let p = compacting(dir.path());
    p.send("notes/n", "add", "while the check runs");
    let started = std::time::Instant::now();
    let plan = kronik_sched::snapshots::plan_state(dir.path(), "main", true).unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    // The node holds `notes/n`, but that database is not behind: the start
    // already repaired it, and the turn above moved it forward. The plan
    // reads the held LSN without waiting, so it has nothing to install.
    assert!(plan.install.is_none(), "{plan:?}");
    assert_eq!(plan.unread, 0, "{plan:?}");
    drop(p);
    // A log that still starts at LSN 1 has nothing to ask of the actors.
    let young = tempdir();
    let p = compacting(young.path());
    p.deploy("notes");
    p.send("notes/n", "add", "hello");
    let plan = kronik_sched::snapshots::plan_state(young.path(), "main", true).unwrap();
    assert_eq!((plan.unread, plan.install.is_none()), (0, true));
}

/// A database the check cannot read is not treated as current, even when the
/// databases it could read are not behind the log.
#[test]
fn a_read_only_plan_does_not_pass_when_an_actor_database_cannot_be_read() {
    let dir = tempdir();
    let branch = dir.path().join("branches/main");
    std::fs::create_dir_all(branch.join("sql")).unwrap();
    std::fs::create_dir_all(branch.join("log")).unwrap();
    std::fs::write(branch.join("log/00000000000000000050.seg"), b"").unwrap();
    let store = Store::open(
        rusqlite::Connection::open(branch.join("state.db")).unwrap(),
        SqlPool::new(
            Arc::new(kronik_store::sql::FileOpener {
                root: branch.join("sql"),
            }),
            8,
        ),
    )
    .unwrap();
    store
        .db()
        .conn()
        .execute(
            "INSERT INTO actors (kind, key, schema_version, first_lsn, last_lsn, turns, sql) \
             VALUES ('notes', 'n', 0, 1, 80, 1, 1)",
            [],
        )
        .unwrap();
    store
        .db()
        .conn()
        .execute("UPDATE meta SET v = 100 WHERE k = 'applied_lsn'", [])
        .unwrap();
    store
        .sql
        .get("notes/n")
        .unwrap()
        .lock()
        .unwrap()
        .stamp_applied(80)
        .unwrap();
    drop(store);
    let file = kronik_store::sql::actor_file(&branch.join("sql"), "notes/n");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();

    let err = kronik_sched::snapshots::plan_state(dir.path(), "main", true).unwrap_err();
    assert!(err.contains("1 actor database could not be read"), "{err}");
    // The start opens the file itself and does not report a pass either.
    assert!(
        kronik_sched::snapshots::prepare_state(dir.path(), "main").is_err(),
        "the start must not accept a database it cannot open"
    );
}

/// #1946: a `state.db` without its applied LSN is not read as one at LSN 0.
/// That passed the check of a log from LSN 1, whose start then replayed the
/// log over the state, and installed a snapshot over a compacted one. The
/// check and the start stop with the same error instead, and change nothing.
#[test]
fn a_state_db_without_its_applied_lsn_stops_the_check_and_the_start() {
    let young = tempdir();
    let p = compacting(young.path());
    p.deploy("notes");
    p.send("notes/n", "add", "hello");
    drop(p);
    let compacted = tempdir();
    compacted_past_an_idle_actor(compacted.path());
    for dir in [young.path(), compacted.path()] {
        let state = dir.join("branches/main/state.db");
        rusqlite::Connection::open(&state)
            .unwrap()
            .execute("DELETE FROM meta WHERE k = 'applied_lsn'", [])
            .unwrap();
        let before = std::fs::read(&state).unwrap();
        let check = kronik_sched::snapshots::plan_state(dir, "main", true).unwrap_err();
        assert!(check.contains("state.db"), "{check}");
        let (_rt, node) = try_start_with(dir, 48, Some(Duration::ZERO), Some(4096), None);
        assert!(
            matches!(node, Err(kronik_sched::StartError::Corrupt(m)) if m == check),
            "the start must refuse with the check's words"
        );
        assert_eq!(std::fs::read(&state).unwrap(), before, "{}", dir.display());
    }
}

/// A pass that cannot make an actor database current does not delete: the
/// database is the idle actor's, and a turn of it is parked with its
/// savepoint open (the test hook, as in the snapshot test above), so a stamp
/// would be rolled back with the turn. The pass stops with an error and the
/// log is whole; with nothing open it deletes. The parked turn's begin pins
/// the log from its segment on (#35), so the traffic before it gives the pass
/// segments to delete, below that begin.
#[test]
fn a_compaction_waits_for_an_actor_database_a_turn_has_open() {
    let dir = tempdir();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let mut storage = StorageConfig::new(dir.path().to_path_buf());
        storage.history = Duration::ZERO;
        let config = NodeConfig {
            concurrency: 8,
            storage: Some(storage),
            segment_max_bytes: Some(4096),
            test_hold_after_call: true,
            ..NodeConfig::default()
        };
        start_local(env, dir.path(), config).await.unwrap()
    });
    let p = Proc { rt, node };
    for g in ["counter", "notes-sql-call"] {
        p.deploy(g);
    }
    p.send("notes/n", "add", "applied");
    // Segments after the note and before the parked turn's begin.
    for i in 0..40 {
        p.send(&format!("counter/j{}", i % 5), "increment", "");
        if i % 20 == 19 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let held = park_sql_call(&p);
    // Traffic of another actor rolls segments and moves time.
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
        if i % 20 == 19 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // A snapshot covers the segments, and a later turn makes it the base; a
    // pass then runs into the open turn.
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    p.age();
    let storage = p.node.storage_config().unwrap().clone();
    assert_eq!(
        p.node.log_first(&storage).unwrap(),
        1,
        "nothing may be deleted yet"
    );
    let refused = p.node.compact(&storage).unwrap_err();
    assert!(
        refused.message.contains("compaction waits") && refused.message.contains("notes/n"),
        "{}",
        refused.message
    );
    assert_eq!(p.node.log_first(&storage).unwrap(), 1);
    held.abort();
}
