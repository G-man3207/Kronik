//! `kronik watch` against a real node (docs/design/m11-watch.md): the
//! default guards after a promote roll back on errors, and alert instead
//! when the deployment raised a schema version; a watch never undoes a later
//! deployment, records a rollback it made before a crash, waits for turns,
//! and can be stopped.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod shards;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_fork::proposal::Proposals;
use kronik_fork::watch::{EVAL_ERROR, MAX_FOR_MS, Triggered, Watch, Watches};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::NodeConfig;
use kronik_sched::snapshots::StorageConfig;

/// Promotes `wasm` after `before` increments; returns the new epoch.
fn promote(p: &Proc, props: &Arc<Proposals>, wasm: &str, before: usize) -> u64 {
    promote_all(p, props, &[wasm], before)
}

/// Promotes these modules together after `before` increments.
fn promote_all(p: &Proc, props: &Arc<Proposals>, wasm: &[&str], before: usize) -> u64 {
    for _ in 0..before {
        p.http("a", "increment", "");
    }
    let wasm = wasm
        .iter()
        .map(|w| std::fs::read(guest(w)).unwrap())
        .collect();
    p.settle();
    let (prop, _) =
        p.rt.block_on(props.propose(propose_request(wasm), p.owner()))
            .unwrap();
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
        .unwrap()
        .epoch
}

fn watches(p: &Proc, props: &Arc<Proposals>, dir: &std::path::Path) -> Arc<Watches> {
    let _guard = p.rt.enter();
    Watches::open(p.node.clone(), props.clone(), dir.to_path_buf())
        .unwrap()
        .with_interval(Duration::from_millis(50))
        .start()
}

fn guards_in_log(p: &Proc) -> Vec<pb::GuardTriggered> {
    let mut out = Vec::new();
    p.rt.block_on(p.node.reader().read(1, p.node.applied_lsn(), |c| {
        if let Record::GuardTriggered(g) = c.record {
            out.push(g);
        }
        Ok(())
    }))
    .unwrap();
    out
}

fn wait_for(watches: &Watches, id: &str, f: impl Fn(&Watch) -> bool) -> Watch {
    for _ in 0..400 {
        let w = watches.get(id).unwrap();
        if f(&w) {
            return w;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("watch {id} never got there: {:?}", watches.get(id).unwrap());
}

/// Sets a policy with these guards and no rules, so every proposal is
/// allowed.
/// The `error-rate-up` entries of a watch's triggered guards.
fn error_rate_up(t: &[Triggered]) -> Vec<&Triggered> {
    t.iter().filter(|t| t.guard == "error-rate-up").collect()
}

fn set_guards(p: &Proc, toml: &str) {
    p.rt.block_on(p.node.set_policy(toml, audit(), false, p.owner()))
        .unwrap();
}

fn rollbacks(p: &Proc) -> Vec<pb::Deployment> {
    p.node
        .store()
        .db()
        .deployments()
        .unwrap()
        .into_iter()
        .map(|(_, d)| d)
        .filter(|d| d.cause == pb::DeploymentCause::Rollback as i32)
        .collect()
}

fn get_n(p: &Proc, n: usize) {
    for _ in 0..n {
        p.http("a", "get", "");
    }
}

#[test]
fn startup_distinguishes_a_missing_watch_directory_from_a_listing_error() {
    let dir = tempdir();
    let p = Proc::reopen(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_owned()).unwrap());
    let open = || Watches::open(p.node.clone(), props.clone(), dir.path().to_owned());
    assert!(open().unwrap().list().is_empty());

    let watches = dir.path().join("watches");
    std::fs::write(&watches, "not a directory").unwrap();
    let err = open().err().unwrap();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(
        err.message.contains(&watches.display().to_string()),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_never_judges_a_cluster_by_shard_zero_alone() {
    for failures_on_zero in [false, true] {
        let dir = tempdir();
        let two = shards::Two::start(dir.path()).await;
        let zero = &two.zero;
        let owner = || zero.local_operator_authority().unwrap();
        for name in ["counter", "counter-fail-get"] {
            let wasm = std::fs::read(guest(name)).unwrap();
            zero.deploy(&wasm, audit(), false, owner()).await.unwrap();
        }
        two.copy().await;
        let epoch = zero.epoch();
        let props = Arc::new(Proposals::open(zero.clone(), dir.path().to_owned()).unwrap());
        let open = || Watches::open(zero.clone(), props.clone(), dir.path().to_owned()).unwrap();

        two.link.shards.store(1, Ordering::SeqCst);
        let single = open().with_interval(Duration::from_secs(3600)).start();
        let pending = single
            .watch(epoch, 60_000, audit(), false, false, owner())
            .await
            .unwrap();
        shards::until("the single-shard watch measured zero traffic", || {
            single
                .get(&pending.id)
                .unwrap()
                .metrics
                .is_some_and(|m| m["after"]["turns"] == 0)
        })
        .await;

        two.link.shards.store(2, Ordering::SeqCst);
        let traffic = if failures_on_zero {
            [("zero", 3, 17), ("one", 0, 60)]
        } else {
            [("zero", 0, 0), ("one", 20, 0)]
        };
        for (key, failures, successes) in traffic {
            let actor = ActorRef::new("counter", key).unwrap();
            for i in 0..failures + successes {
                let op = if i < failures { "get" } else { "increment" };
                let turn = zero
                    .send(actor.clone(), msg(op, ""), audit(), false, owner())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(turn.turn_id.shard, u32::from(key == "one"));
                assert_eq!(turn.committed(), i >= failures);
            }
        }

        two.link.shards.store(1, Ordering::SeqCst);
        let local = single
            .watch(epoch, 60_000, audit(), true, false, owner())
            .await
            .unwrap();
        assert_eq!(
            !error_rate_up(&local.triggered).is_empty(),
            failures_on_zero
        );
        drop(single);

        two.link.shards.store(2, Ordering::SeqCst);
        two.link.one_down.store(!failures_on_zero, Ordering::SeqCst);
        let head = zero.applied_lsn();
        let watches = open().start();
        let failed = watches.get(&pending.id).unwrap();
        assert_eq!(failed.status, "failed");
        assert!(failed.metrics.is_none());
        assert!(failed.triggered.is_empty());
        assert_eq!(open().get(&pending.id).unwrap(), failed);
        for dry_run in [true, false] {
            let error = watches
                .watch(epoch, 60_000, audit(), dry_run, false, owner())
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::NotImplemented);
            assert!(error.message.contains("shard 0"), "{error}");
            assert_eq!(failed.error.as_ref(), Some(&error));
        }
        assert_eq!(watches.list(), [failed]);
        assert_eq!(zero.applied_lsn(), head);
        assert_eq!(zero.epoch(), epoch);
    }
}

const HOUR_MS: u64 = 3_600_000;

fn watch_with_old_traffic(dir: &std::path::Path) -> (Proc, Arc<Proposals>, u64, u64) {
    let mut storage = StorageConfig::new(dir.to_owned());
    storage.history = Duration::from_millis(HOUR_MS);
    let offset = Arc::new(AtomicU64::new(0));
    let p = Proc::start_env(
        dir,
        NodeConfig {
            storage: Some(storage),
            segment_max_bytes: Some(1),
            ..NodeConfig::default()
        },
        |env| {
            env.clock = Arc::new(ShiftedClock {
                inner: env.clock.clone(),
                offset_ms: offset.clone(),
            });
        },
    );
    p.deploy("notes");
    for i in 0..20 {
        let op = if i < 4 { "fail" } else { "increment" };
        assert_eq!(p.http("a", op, "").committed(), i >= 4);
    }
    let baseline_end = p.node.applied_lsn();
    offset.store(60_000, Ordering::SeqCst);
    p.send("notes/a", "count", "");
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    offset.store(23 * HOUR_MS, Ordering::SeqCst);
    p.send("notes/a", "count", "");
    let props = Arc::new(Proposals::open(p.node.clone(), dir.to_owned()).unwrap());
    let mut request = propose_request(vec![std::fs::read(guest("counter-fail-get")).unwrap()]);
    request.at = Some(p.node.applied_lsn());
    let (prop, _) = p.rt.block_on(props.propose(request, p.owner())).unwrap();
    let epoch =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap()
            .epoch;
    (p, props, epoch, baseline_end)
}

#[test]
fn a_compacted_baseline_is_not_an_idle_baseline() {
    let dir = tempdir();
    let (p, props, epoch, baseline_end) = watch_with_old_traffic(dir.path());
    get_n(&p, 3);
    for _ in 0..16 {
        p.http("a", "increment", "");
    }
    let live = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(live.watch(epoch, MAX_FOR_MS, audit(), false, false, p.owner()))
            .unwrap();
    let measured = wait_for(&live, &w.id, |w| w.metrics.is_some());
    let metrics = measured.metrics.unwrap();
    assert_eq!(metrics["before"]["turns"], 20);
    assert_eq!(metrics["before"]["failed"], 4);
    let first = p.node.compact(p.node.storage_config().unwrap()).unwrap();
    assert!(baseline_end < first && first <= w.deployment_lsn);

    p.http("a", "increment", "");
    let measured = wait_for(&live, &w.id, |w| {
        w.metrics
            .as_ref()
            .is_some_and(|m| m["after"]["turns"] == 20)
    });
    let metrics = measured.metrics.unwrap();
    assert_eq!(metrics["before"]["error_rate"], 0.20);
    assert_eq!(metrics["after"]["error_rate"], 0.15);
    assert_eq!(measured.status, "watching");
    let head = p.node.applied_lsn();
    for dry_run in [true, false] {
        let err =
            p.rt.block_on(live.watch(epoch, MAX_FOR_MS, audit(), dry_run, false, p.owner()))
                .unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest);
        assert!(err.message.contains("retained history"), "{err}");
        assert!(err.hint.unwrap().contains("--for"));
    }
    assert_eq!(p.node.applied_lsn(), head);
    assert_eq!(live.list().len(), 1);
    drop((live, props, p));

    let p = Proc::reopen(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_owned()).unwrap());
    let resumed = watches(&p, &props, dir.path());
    let failed = wait_for(&resumed, &w.id, |w| w.status != "watching");
    assert_eq!(failed.status, "failed");
    assert!(failed.metrics.is_none());
    assert!(failed.error.unwrap().message.contains("retained history"));
    assert!(guards_in_log(&p).is_empty());
    assert!(rollbacks(&p).is_empty());

    let idle =
        p.rt.block_on(resumed.watch(epoch, HOUR_MS, audit(), true, false, p.owner()))
            .unwrap();
    assert_eq!(idle.metrics.unwrap()["before"]["turns"], 0);
    assert_eq!(error_rate_up(&idle.triggered)[0].outcome, "rolled_back");
    let rolled =
        p.rt.block_on(resumed.watch(epoch, HOUR_MS, audit(), false, false, p.owner()))
            .unwrap();
    let rolled = wait_for(&resumed, &rolled.id, |w| w.status != "watching");
    assert_eq!(rolled.status, "rolled_back");
    assert_eq!(rollbacks(&p).len(), 1);
}

#[test]
fn resume_recovers_a_rollback_without_reconstructing_missing_metrics() {
    let dir = tempdir();
    let (p, props, epoch, baseline_end) = watch_with_old_traffic(dir.path());
    let live = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(live.watch(epoch, MAX_FOR_MS, audit(), false, false, p.owner()))
            .unwrap();
    wait_for(&live, &w.id, |w| w.metrics.is_some());
    drop(live);
    let path = dir.path().join(format!("watches/{}.json", w.id));
    let pending = std::fs::read(&path).unwrap();
    get_n(&p, 25);
    let audit = pb::Audit {
        token_id: "kronik".into(),
        reason: format!("watch {}: guard `error-rate-up` fired", w.id),
        wall_time_ms: p.node.env().clock.wall_ms(),
    };
    let (rollback, _, _) = p.rt.block_on(props.rollback_watched(epoch, audit)).unwrap();
    assert!(p.node.compact(p.node.storage_config().unwrap()).unwrap() > baseline_end);
    for _ in 0..2 {
        std::fs::write(&path, &pending).unwrap();
        let resumed = watches(&p, &props, dir.path());
        let recovered = wait_for(&resumed, &w.id, |w| w.status != "watching");
        assert_eq!(recovered.status, "rolled_back");
        assert!(recovered.metrics.is_none());
        assert_eq!(recovered.triggered.len(), 1);
        assert_eq!(recovered.triggered[0].rollback_epoch, rollback);
        let [record] = guards_in_log(&p).try_into().unwrap();
        assert_eq!(record.rollback_epoch, rollback);
        assert!(record.before.is_none() && record.after.is_none());
        assert_eq!(rollbacks(&p).len(), 1);
    }
}

#[test]
fn watch_rolls_back_when_the_error_rate_after_promote_breaks_a_guard() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    // Traffic after the promote: every `get` fails in the new build.
    get_n(&p, 25);
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    let w = wait_for(&watches, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "rolled_back", "{w:?}");

    let (_, d) = p.node.store().db().deployments().unwrap().pop().unwrap();
    assert_eq!(d.cause, pb::DeploymentCause::Rollback as i32);
    assert_eq!(d.rollback_of_epoch, epoch);
    assert_eq!(d.audit.as_ref().unwrap().token_id, "kronik");
    assert!(d.audit.unwrap().reason.contains("error-rate-up"));
    assert_eq!(http_body(&p.http("a", "get", "")), "20");

    // GuardTriggered holds the metrics the decision was made on.
    let [g] = guards_in_log(&p).try_into().unwrap();
    assert_eq!(g.watch_id, w.id);
    assert_eq!(g.guard, "error-rate-up");
    assert_eq!(g.deployment_epoch, epoch);
    assert_eq!(g.rollback_epoch, d.epoch);
    assert_eq!(g.action, pb::GuardAction::Rollback as i32);
    assert_eq!(g.outcome, pb::GuardOutcome::RolledBack as i32);
    let after = g.after.unwrap();
    assert_eq!((after.turns, after.failed), (25, 25));
    assert_eq!(after.error_rate, 1.0);
    assert!(after.latency_p99_us > 0, "{after:?}");
    let before = g.before.unwrap();
    assert_eq!(before.failed, 0);
    assert_eq!(before.error_rate, 0.0);
    assert!(before.turns > 0 && before.turns <= 20, "{before:?}");
    assert!(g.observed_lsn >= after.to_lsn);
    assert_eq!(w.triggered.len(), 1);
    assert_eq!(w.metrics.as_ref().unwrap()["after"]["error_rate"], 1.0);

    // A resumed watch reads the record and does not act again.
    p.rt.block_on(async {
        p.node.env().clock.sleep(Duration::from_millis(200)).await;
    });
    assert_eq!(guards_in_log(&p).len(), 1);
    let again = Watches::open(p.node.clone(), props.clone(), dir.path().to_path_buf()).unwrap();
    assert_eq!(again.get(&w.id).unwrap().status, "rolled_back");
}

#[test]
fn watch_alerts_instead_of_rolling_back_a_schema_change() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-schema1", 5);
    for _ in 0..25 {
        p.http("a", "fail", "");
    }
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    let w = wait_for(&watches, &w.id, |w| !w.triggered.is_empty());
    assert_eq!(w.status, "watching", "{w:?}");
    assert_eq!(w.triggered[0].outcome, "rollback_refused_schema");
    assert_eq!(w.metrics.as_ref().unwrap()["schema_changed"], true);

    let [g] = guards_in_log(&p).try_into().unwrap();
    assert_eq!(g.guard, "error-rate-up");
    assert_eq!(g.outcome, pb::GuardOutcome::RollbackRefusedSchema as i32);
    assert_eq!(g.rollback_epoch, 0);
    assert!(g.reason.contains("schema version"), "{}", g.reason);
    let after = g.after.unwrap();
    assert_eq!((after.turns, after.failed), (26, 25));
    let (_, d) = p.node.store().db().deployments().unwrap().pop().unwrap();
    assert_eq!(
        (d.epoch, d.cause),
        (epoch, pb::DeploymentCause::Promote as i32)
    );
    // The guard fired once; the watch keeps watching.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(guards_in_log(&p).len(), 1);
}

/// Fires only once 60 turns ran after the watched deployment.
const LATE_ROLLBACK: &str = "[[guard]]\nname = \"late\"\n\
    when = \"guard.after.turns >= 60 && guard.after.failed >= 3\"\naction = \"rollback\"\n";

/// Review W-H1: a hotfix promoted while a failing build is watched ends
/// the watch's window; the guard never rolls the hotfix back to the code
/// from before the watched deployment.
#[test]
fn a_later_promote_ends_the_watch_and_is_never_rolled_back() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    set_guards(&p, LATE_ROLLBACK);
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    get_n(&p, 25);
    // 20 more turns under the failing build, then the hotfix, then 20
    // under the hotfix: 65 turns since the watched deployment.
    let hotfix = promote(&p, &props, "counter-body-v2", 20);
    get_n(&p, 20);
    p.settle();
    let w = wait_for(&watches, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "superseded", "{w:?}");
    // The window ended at the hotfix.
    assert_eq!(w.metrics.as_ref().unwrap()["after"]["turns"], 45, "{w:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(guards_in_log(&p).is_empty());
    assert!(rollbacks(&p).is_empty());
    let (_, d) = p.node.store().db().deployments().unwrap().pop().unwrap();
    assert_eq!(
        (d.epoch, d.cause),
        (hotfix, pb::DeploymentCause::Promote as i32)
    );
}

/// Review W-H1: the watch's rollback is pinned to the watched deployment's
/// code, so it refuses once a later deployment replaced it (the race
/// between the watch's read and its switch).
#[test]
fn a_watched_rollback_after_a_later_promote_is_stale() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 5);
    promote(&p, &props, "counter-body-v2", 5);
    // `rollback_watched` is the configured guard's path: its audit must be
    // the one a watch writes, or the fixed-origin producer refuses it.
    let watch_audit = pb::Audit {
        token_id: "kronik".into(),
        reason: "watch w-stale: guard `error-rate-up` fired".into(),
        wall_time_ms: 0,
    };
    let e =
        p.rt.block_on(props.rollback_watched(epoch, watch_audit))
            .unwrap_err();
    assert_eq!(e.code, ErrorCode::ProposalStale, "{e}");
    assert!(rollbacks(&p).is_empty());
}

/// #1934: a later deployment that put the watched code back (another build,
/// then the watched one again) replaced the watched deployment as well. The
/// code hashes match again, but the rollback would undo that later
/// deployment: it is stale too.
#[test]
fn a_watched_rollback_after_the_watched_code_came_back_is_stale() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 5);
    promote(&p, &props, "counter-body-v2", 5);
    let restored = promote(&p, &props, "counter-fail-get", 5);
    let running = p.node.deployed("counter").unwrap();
    assert_eq!(running.code_hash, hash("counter-fail-get"));
    let watch_audit = pb::Audit {
        token_id: "kronik".into(),
        reason: "watch w-stale: guard `error-rate-up` fired".into(),
        wall_time_ms: 0,
    };
    let e =
        p.rt.block_on(props.rollback_watched(epoch, watch_audit))
            .unwrap_err();
    assert_eq!(e.code, ErrorCode::ProposalStale, "{e}");
    assert!(e.message.contains(&format!("deployment {restored}")), "{e}");
    assert!(rollbacks(&p).is_empty());
    assert_eq!(p.node.deployed("counter").unwrap(), running);
}

/// #1934: a later deployment that names only other kinds neither ends the
/// watch nor makes its rollback stale; the rollback leaves those kinds alone.
#[test]
fn a_later_deployment_of_other_kinds_does_not_supersede_the_watch() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    p.deploy("notes");
    let notes = p.node.deployed("notes").unwrap();
    assert!(p.node.epoch() > epoch);
    get_n(&p, 25);
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    let w = wait_for(&watches, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "rolled_back", "{w:?}");
    let [rollback] = rollbacks(&p).try_into().unwrap();
    assert_eq!(rollback.rollback_of_epoch, epoch);
    assert_eq!(http_body(&p.http("a", "get", "")), "20");
    assert_eq!(p.node.deployed("notes").unwrap(), notes);
}

/// Review W-H1: after a manual rollback of the watched deployment, the
/// watch ends without rolling back a second time.
#[test]
fn a_manual_rollback_ends_the_watch_without_a_second_rollback() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    set_guards(&p, LATE_ROLLBACK);
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    get_n(&p, 50);
    p.settle();
    let (manual, _, _) =
        p.rt.block_on(props.rollback(epoch, audit(), false, p.owner()))
            .unwrap();
    // 15 healthy turns after it: 65 since the watched deployment.
    get_n(&p, 15);
    p.settle();
    let w = wait_for(&watches, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "superseded", "{w:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(guards_in_log(&p).is_empty());
    let rollbacks = rollbacks(&p);
    assert_eq!(rollbacks.len(), 1, "{rollbacks:?}");
    assert_eq!(rollbacks[0].epoch, manual);
}

/// Review W-H1: only the latest deployment of its kinds can be watched,
/// and W-M5: `--for` is at most 24 hours.
#[test]
fn watching_a_replaced_deployment_or_for_too_long_is_refused() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    set_guards(&p, "guard = []\n");
    let old = promote(&p, &props, "counter-fail-get", 5);
    let new = promote(&p, &props, "counter-body-v2", 5);
    let watches = watches(&p, &props, dir.path());
    let err =
        p.rt.block_on(watches.watch(old, 60_000, audit(), true, false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
    assert!(err.message.contains("no longer the latest"), "{err}");
    let err =
        p.rt.block_on(watches.watch(new, MAX_FOR_MS + 1, audit(), true, false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
    p.rt.block_on(watches.watch(new, MAX_FOR_MS, audit(), true, false, p.owner()))
        .unwrap();
}

/// Review W-M1: the daemon stopped between a watch's rollback and its
/// `GuardTriggered`. The resumed watch writes the record although healthy
/// traffic since would not fire the guard, and rolls back nothing more.
#[test]
fn a_rollback_without_its_record_is_recorded_at_resume() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    let mut w = {
        let watches = watches(&p, &props, dir.path());
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), true, false, p.owner()))
            .unwrap()
    };
    w.metrics = None;
    std::fs::create_dir_all(dir.path().join("watches")).unwrap();
    std::fs::write(
        dir.path().join(format!("watches/{}.json", w.id)),
        serde_json::to_vec_pretty(&w).unwrap(),
    )
    .unwrap();
    let crashed = pb::Audit {
        token_id: "kronik".into(),
        reason: format!("watch {}: guard `error-rate-up` fired", w.id),
        wall_time_ms: 0,
    };
    let (rollback, _, _) =
        p.rt.block_on(props.rollback(epoch, crashed, false, p.owner()))
            .unwrap();
    get_n(&p, 25);
    p.settle();

    let resumed = watches(&p, &props, dir.path());
    let w = wait_for(&resumed, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "rolled_back", "{w:?}");
    let [g] = guards_in_log(&p).try_into().unwrap();
    assert_eq!(g.guard, "error-rate-up");
    assert_eq!(g.action, pb::GuardAction::Rollback as i32);
    assert_eq!(g.outcome, pb::GuardOutcome::RolledBack as i32);
    assert_eq!(g.rollback_epoch, rollback);
    assert_eq!(rollbacks(&p).len(), 1);
}

/// Review W-M2: before the first turn after the deployment nothing is
/// evaluated, so a guard that divides by `after.turns` is not used up by
/// a division by zero, and rolls back once the failures come.
#[test]
fn guards_wait_for_a_turn_after_the_deployment() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    set_guards(
        &p,
        "[[guard]]\nname = \"ratio\"\n\
         when = \"guard.after.failed * 100 / guard.after.turns > 5\"\naction = \"rollback\"\n",
    );
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(guards_in_log(&p).is_empty());
    get_n(&p, 5);
    p.settle();
    let w = wait_for(&watches, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "rolled_back", "{w:?}");
    let [g] = guards_in_log(&p).try_into().unwrap();
    assert_eq!(g.outcome, pb::GuardOutcome::RolledBack as i32);
}

/// Review W-M2: a guard that cannot be evaluated alerts once and is not
/// used up: it rolls back once it can be evaluated and holds.
#[test]
fn a_guard_that_cannot_be_evaluated_alerts_once_and_can_still_roll_back() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    // Divides by zero while fewer than 5 turns ran after the deployment.
    set_guards(
        &p,
        "[[guard]]\nname = \"ratio\"\n\
         when = \"guard.after.failed * 100 / (guard.after.turns - guard.after.turns % 5) > 50\"\n\
         action = \"rollback\"\n",
    );
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    get_n(&p, 2);
    p.settle();
    wait_for(&watches, &w.id, |w| !w.triggered.is_empty());
    get_n(&p, 10);
    p.settle();
    let w = wait_for(&watches, &w.id, |w| w.status != "watching");
    assert_eq!(w.status, "rolled_back", "{w:?}");
    let [alert, rollback] = guards_in_log(&p).try_into().unwrap();
    assert_eq!(alert.outcome, pb::GuardOutcome::Alerted as i32);
    assert!(alert.reason.starts_with(EVAL_ERROR), "{}", alert.reason);
    assert_eq!(rollback.guard, "ratio");
    assert_eq!(rollback.outcome, pb::GuardOutcome::RolledBack as i32);
}

/// Review W-M4: client input errors (`REJECTED`) are not failures, so the
/// default guards do not roll back a build that rejects bad input.
#[test]
fn rejected_turns_do_not_roll_back() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    for _ in 0..25 {
        p.http("a", "reject", "");
    }
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    wait_for(&watches, &w.id, |w| {
        w.metrics
            .as_ref()
            .is_some_and(|m| m["after"]["turns"] == 25)
    });
    std::thread::sleep(Duration::from_millis(300));
    let w = watches.get(&w.id).unwrap();
    assert_eq!(w.status, "watching", "{w:?}");
    assert_eq!(w.metrics.as_ref().unwrap()["after"]["failed"], 0);
    // latency-p99-up depends on the host's load (turn durations are wall
    // time) and may alert; rejected turns must not fire error-rate-up.
    let guards = guards_in_log(&p);
    assert!(
        guards.iter().all(|g| g.guard != "error-rate-up"),
        "{guards:?}"
    );
    assert!(rollbacks(&p).is_empty());
}

/// Review W-M5: `guard = []` means no guards, not the default rollback.
#[test]
fn an_empty_guard_list_never_rolls_back() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    set_guards(&p, "guard = []\n");
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    get_n(&p, 25);
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    wait_for(&watches, &w.id, |w| {
        w.metrics
            .as_ref()
            .is_some_and(|m| m["after"]["failed"] == 25)
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(watches.get(&w.id).unwrap().status, "watching");
    assert!(guards_in_log(&p).is_empty());
    assert!(rollbacks(&p).is_empty());
}

/// Review W-M5: a stopped watch writes nothing and rolls nothing back; a
/// dry run changes nothing, and a watch that is over cannot be stopped.
#[test]
fn a_stopped_watch_acts_no_more() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    let before = p.node.applied_lsn();
    let dry =
        p.rt.block_on(watches.stop(&w.id, audit(), true, p.owner()))
            .unwrap();
    assert_eq!(dry.status, "watching");
    assert_eq!(p.node.applied_lsn(), before, "dry-run writes no intent");
    let stopped =
        p.rt.block_on(watches.stop(&w.id, audit(), false, p.owner()))
            .unwrap();
    assert_eq!(stopped.status, "stopped");
    assert_eq!(stopped.stopped.unwrap().reason, "test");
    let mut events = Vec::new();
    p.rt.block_on(p.node.reader().read(before + 1, p.node.applied_lsn(), |c| {
        if let Record::AuditEvent(event) = c.record
            && event.action == "watch.stop"
        {
            events.push(event);
        }
        Ok(())
    }))
    .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target, w.id);
    assert_eq!(events[0].audit.as_ref(), Some(&audit()));
    get_n(&p, 25);
    p.settle();
    std::thread::sleep(Duration::from_millis(300));
    assert!(guards_in_log(&p).is_empty());
    assert!(rollbacks(&p).is_empty());
    assert_eq!(watches.get(&w.id).unwrap().status, "stopped");
    let err =
        p.rt.block_on(watches.stop(&w.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
}

#[test]
fn failed_watch_stop_keeps_the_watch_live_and_audits_the_failure() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = p
        .node
        .store()
        .db()
        .deployments()
        .unwrap()
        .last()
        .unwrap()
        .1
        .epoch;
    let watches = Arc::new(
        Watches::open(p.node.clone(), props, dir.path().to_path_buf())
            .unwrap()
            .with_interval(Duration::from_secs(3600)),
    );
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    // A watch evaluates once as soon as it starts and saves what it saw, and
    // a failed save fails the watch for good. Let that evaluation finish
    // (the interval is an hour, so there is no other) before the directory is
    // made unusable below; only the stop is to meet the failure.
    wait_for(&watches, &w.id, |w| w.metrics.is_some());
    let path = dir.path().join("watches");
    std::fs::rename(&path, dir.path().join("held-watches")).unwrap();
    std::fs::write(&path, b"not a directory").unwrap();
    let audit = pb::Audit {
        token_id: "stop-operator".into(),
        reason: "stop persistence failure".into(),
        wall_time_ms: 456,
    };
    let before = p.node.applied_lsn();
    let e =
        p.rt.block_on(watches.stop(&w.id, audit.clone(), false, p.owner()))
            .unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal, "{e}");
    let live = watches.get(&w.id).unwrap();
    assert_eq!(live.status, "watching");
    assert!(live.stopped.is_none());
    let mut events = Vec::new();
    p.rt.block_on(p.node.reader().read(before + 1, p.node.applied_lsn(), |c| {
        if let Record::AuditEvent(event) = c.record {
            events.push(event);
        }
        Ok(())
    }))
    .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].action, "watch.stop");
    assert_eq!(events[1].action, "watch.stop.failed");
    for event in &events {
        assert_eq!(event.target, w.id);
        assert_eq!(event.audit.as_ref(), Some(&audit));
    }
    assert_eq!(events[1].details["code"], e.code.as_str());
}

/// Review W-L2: a dry run evaluates the guards on the current windows.
#[test]
fn a_dry_run_reports_the_guards_that_would_fire() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote(&p, &props, "counter-fail-get", 20);
    get_n(&p, 25);
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), true, false, p.owner()))
            .unwrap();
    assert_eq!(w.metrics.as_ref().unwrap()["after"]["failed"], 25);
    // Only error-rate-up is certain: latency-p99-up depends on the host's
    // load (turn durations are wall time) and may fire too.
    let fired = error_rate_up(&w.triggered);
    assert_eq!(fired.len(), 1, "{w:?}");
    assert_eq!(fired[0].lsn, 0);
    assert!(guards_in_log(&p).is_empty());
    assert!(rollbacks(&p).is_empty());
    assert!(watches.list().is_empty());
}

/// Review W-L2: the dry run plans the rollback as the real tick does: a
/// deployment that added a kind cannot be rolled back.
#[test]
fn a_dry_run_predicts_a_failing_rollback() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let epoch = promote_all(&p, &props, &["counter-fail-get", "notes"], 20);
    get_n(&p, 25);
    p.settle();
    let watches = watches(&p, &props, dir.path());
    let dry =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), true, false, p.owner()))
            .unwrap();
    let fired = error_rate_up(&dry.triggered);
    assert_eq!(fired.len(), 1, "{dry:?}");
    assert_eq!(fired[0].outcome, "rollback_failed");
    let w =
        p.rt.block_on(watches.watch(epoch, 60_000, audit(), false, false, p.owner()))
            .unwrap();
    let w = wait_for(&watches, &w.id, |w| !error_rate_up(&w.triggered).is_empty());
    assert_eq!(
        error_rate_up(&w.triggered)[0].outcome,
        fired[0].outcome,
        "{w:?}"
    );
    assert!(rollbacks(&p).is_empty());
}
