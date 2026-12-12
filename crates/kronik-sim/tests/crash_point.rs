//! A crash point stops its node at once (#1610): no other task of that node
//! runs before the supervisor takes the disk, so a `sync_dir` of the same
//! directory that was ready cannot make the crashed rename or unlink durable
//! first. Only the crash's directory writeback can then keep it.
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_core::env::{BoxFuture, Clock, Fs as _};
use kronik_sim::SimRng;
use kronik_sim::exec::{Executor, NodeId, RunEnd, SUPERVISOR};
use kronik_sim::fs::{CrashModel, CrashOp, CrashPoint, Disk, DiskFaults, SimFs};

const NODE: NodeId = 1;

/// Every disk operation takes effect when it is first polled, so the order
/// of the polls is the order on the disk.
struct NoLatency;

impl Clock for NoLatency {
    fn wall_ms(&self) -> u64 {
        0
    }
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
    fn sleep(&self, _: Duration) -> BoxFuture<'static, ()> {
        Box::pin(std::future::ready(()))
    }
}

struct Outcome {
    /// The crash point was reached while the `sync_dir` task was ready and
    /// had not run yet.
    raced: bool,
    /// The blob's name was durable when the supervisor took the disk.
    durable_at_crash: bool,
    /// The blob's name after the crash.
    exists_after: bool,
}

fn run(seed: u64, op: CrashOp) -> Outcome {
    let shard = PathBuf::from("data/blobs/objects/ab");
    let blob = shard.join("a");
    let part = shard.join(".a.part");
    let executor = Executor::new(seed);
    let handle = executor.handle();
    let disk = Arc::new(Mutex::new(Disk::default()));
    {
        let mut d = disk.lock().unwrap();
        d.install(if op == CrashOp::Rename { &part } else { &blob }, b"blob");
        d.crash_at(CrashPoint {
            op,
            under: PathBuf::from("data/blobs/objects"),
            nth: 1,
        });
    }
    let synced = Arc::new(AtomicBool::new(false));
    let raced = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let fs = SimFs::new(
        disk.clone(),
        Arc::new(NoLatency),
        SimRng::new(seed, b"crash-point"),
        DiskFaults {
            crash_model: CrashModel::PrefixTorn,
            fsync_error: 0.0,
        },
    )
    .with_crash_hook(Arc::new({
        let handle = handle.clone();
        let (synced, raced) = (synced.clone(), raced.clone());
        move || {
            handle.halt_node(NODE);
            raced.store(!synced.load(Ordering::SeqCst), Ordering::SeqCst);
            let _ = tx.send(());
        }
    }));
    let crashing = fs.clone();
    let (from, to) = (part, blob.clone());
    handle.spawn(
        NODE,
        "crash point",
        Box::pin(async move {
            let _ = match op {
                CrashOp::Rename => crashing.rename(from, to).await,
                _ => crashing.remove_file(to).await,
            };
            unreachable!("an operation that reached a crash point returned");
        }),
    );
    handle.spawn(
        NODE,
        "sync the shard",
        Box::pin(async move {
            synced.store(true, Ordering::SeqCst);
            fs.sync_dir(shard).await.unwrap();
        }),
    );
    let seen = Arc::new(Mutex::new(None));
    handle.spawn(SUPERVISOR, "supervisor", {
        let (handle, disk, seen) = (handle.clone(), disk.clone(), seen.clone());
        Box::pin(async move {
            rx.recv().await.unwrap();
            let durable = disk.lock().unwrap().is_durably_named(&blob);
            handle.kill_node(NODE);
            let mut d = disk.lock().unwrap();
            d.crash(CrashModel::PrefixTorn, &SimRng::new(seed, b"power failure"));
            *seen.lock().unwrap() = Some((durable, d.exists(&blob)));
        })
    });
    assert_eq!(executor.run(100, || false), RunEnd::Quiescent);
    assert!(handle.live_tasks(NODE).is_empty());
    let (durable_at_crash, exists_after) = seen.lock().unwrap().take().unwrap();
    Outcome {
        raced: raced.load(Ordering::SeqCst),
        durable_at_crash,
        exists_after,
    }
}

#[test]
fn a_crash_point_stops_its_node_before_another_task_syncs_the_directory() {
    for op in [CrashOp::Rename, CrashOp::RemoveFile] {
        let runs: Vec<Outcome> = (0..64).map(|seed| run(seed, op)).collect();
        // The rename's name is not durable yet, and the unlinked name still
        // is: a `sync_dir` that was ready when the crash point was reached
        // did not run.
        for (seed, r) in runs.iter().enumerate() {
            assert_eq!(
                r.durable_at_crash,
                op == CrashOp::RemoveFile,
                "{op:?} seed {seed}: the directory was synced after the crash point"
            );
        }
        let raced: Vec<&Outcome> = runs.iter().filter(|r| r.raced).collect();
        assert!(
            !raced.is_empty(),
            "{op:?}: no seed reached the crash point with the sync ready"
        );
        // The crash can still lose the directory update, or keep it.
        let lost = |r: &&Outcome| r.exists_after == (op == CrashOp::RemoveFile);
        assert!(raced.iter().any(lost), "{op:?}: the update always survived");
        assert!(!raced.iter().all(lost), "{op:?}: the update never survived");
    }
}
