//! `kronik upgrade check` of one shard of several (#2001, ADR 0203): the
//! replay of a shard's own log, with the messages and calls that cross
//! shards, and the start of each shard's node on its own report.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod shards;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, shard_of};
use kronik_fork::index::ShardView;
use kronik_fork::upgrade::{Checked, Shard, check_shard};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::ENGINE_VERSION;
use kronik_sched::upgrade::UpgradeReport;
use kronik_sched::{Node, StartError};
use shards::{Two, until};

const WINDOW: Duration = Duration::from_secs(6 * 3600);
const OLD: &str = "kronik-0.0.1+wasmtime-1.0.0";

/// A counter of `shard` in a cluster of two, by the cluster's hash and by
/// the test link's rule (a key that starts with `one` is shard 1's).
fn counter(shard: u32, n: u32) -> ActorRef {
    let prefix = if shard == 1 { "one" } else { "zero" };
    (0..)
        .map(|i| ActorRef {
            kind: "counter".into(),
            key: format!("{prefix}-{n}-{i}"),
        })
        .find(|actor| shard_of(actor, 2) == shard)
        .unwrap()
}

fn data(dir: &Path, shard: u32) -> PathBuf {
    match shard {
        0 => dir.to_path_buf(),
        s => dir.join("shards").join(s.to_string()),
    }
}

async fn send(two: &Two, to: &ActorRef, name: &str, body: &str) {
    let owner = two.zero.local_operator_authority().unwrap();
    let sent = two
        .zero
        .send(to.clone(), msg(name, body), audit(), false, owner);
    let result = sent.await.unwrap().unwrap();
    assert!(result.committed(), "{to} {name}: {result:?}");
}

/// Two shards with the counter deployed and, on each: a turn of its own, a
/// message from the other shard's actor, and a call from the other shard's
/// actor. Returns once every message has run.
async fn traffic(dir: &Path) -> Two {
    let two = Two::start(dir).await;
    let wasm = std::fs::read(guest("counter")).unwrap();
    let owner = two.zero.local_operator_authority().unwrap();
    two.zero.deploy(&wasm, audit(), false, owner).await.unwrap();
    two.copy().await;
    for (here, there) in [(0, 1), (1, 0)] {
        send(&two, &counter(here, 0), "increment", "").await;
        send(&two, &counter(here, 1), "forward", &counter(there, 2).key).await;
        let callee = format!("{} increment", counter(there, 3));
        send(&two, &counter(here, 1), "call", &callee).await;
    }
    let idle = |node: &Node| {
        let db = node.store().db();
        db.mailbox().unwrap().is_empty() && db.open_turns().unwrap().is_empty()
    };
    until("the forwarded increments ran", || {
        let ran = |node: &Node, actor: ActorRef| {
            let db = node.store().db();
            db.actor(&actor.kind, &actor.key).unwrap().is_some()
        };
        ran(&two.zero, counter(0, 2)) && ran(&two.one, counter(1, 2))
    })
    .await;
    until("both shards are idle", || idle(&two.zero) && idle(&two.one)).await;
    two
}

async fn check(dir: &Path, shard: u32) -> Checked {
    let env = Env::real(tokio::runtime::Handle::current());
    let code = kronik_fork::upgrade::member_code(dir, 2).unwrap();
    let of = Shard {
        view: ShardView {
            shard,
            count: 2,
            pinned: Arc::default(),
        },
        code: &code,
    };
    check_shard(&env, &data(dir, shard), of, WINDOW, 2, None)
        .await
        .unwrap()
}

/// Each shard's log holds turns whose input another shard's actor sent, and
/// calls that another shard answered. Its check replays them from their
/// recording and finds no difference; without the shard's view the same log
/// reads as a behavior change, since those turns have no sender in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shards_check_replays_its_own_log_across_shards() {
    let dir = tempdir();
    let two = traffic(dir.path()).await;
    let heads = [two.zero.applied_lsn(), two.one.applied_lsn()];
    drop(two);
    for shard in [0, 1] {
        let checked = check(dir.path(), shard).await;
        let text = String::from_utf8_lossy(&checked.diff_bytes);
        let r = &checked.report;
        assert!(r.passed, "shard {shard}: {text}");
        assert_eq!(r.shard, shard);
        assert_eq!(r.checked_through_lsn, heads[shard as usize]);
        assert!(r.checked_through_hash.starts_with("b3:"), "{r:?}");
        assert_eq!(r.root_inputs, 5, "shard {shard}: {text}");
        assert_eq!(r.turns, 5, "shard {shard}: {text}");
        let s = &checked.diff.summary;
        assert_eq!((s.divergent_turns, s.unverifiable), (0, 0), "{text}");
    }
    let env = Env::real(tokio::runtime::Handle::current());
    let alone = kronik_fork::upgrade::check(&env, dir.path(), WINDOW, 2, None)
        .await
        .unwrap();
    assert!(!alone.report.passed, "{:?}", alone.report);
}

/// Makes shard `shard`'s state say that `OLD` wrote it last.
fn written_by_another_engine(dir: &Path, shard: u32) {
    let state = data(dir, shard).join("branches/main/state.db");
    let db = rusqlite::Connection::open(state).unwrap();
    db.execute("UPDATE meta SET v = ?1 WHERE k = 'engine_version'", [OLD])
        .unwrap();
}

/// The report of shard `shard`'s check, as the check of `OLD`'s data.
async fn report(dir: &Path, shard: u32) -> UpgradeReport {
    let mut report = check(dir, shard).await.report;
    assert!(report.passed, "{report:?}");
    report.from_engine = OLD.into();
    report
}

/// Runs `phase` on a runtime of its own and stops that runtime. A cluster's
/// nodes are held by their tasks, which a member stops with its process or
/// the shard's scope; here the runtime's end stops them, and the next phase
/// finds the data directory free.
fn run<T>(phase: impl Future<Output = T>) -> T {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(phase);
    rt.shutdown_timeout(Duration::from_secs(30));
    out
}

/// Why shard 1's node did not start, with shard 0's started.
fn refused(dir: &Path) -> String {
    let Err(error) = run(Two::try_start(dir)) else {
        panic!("shard 1's node started")
    };
    assert!(matches!(error, StartError::EngineMismatch(_)), "{error}");
    let text = error.to_string();
    let own = UpgradeReport::path(&data(dir, 1), ENGINE_VERSION);
    assert!(
        text.contains("shard 1 was last written") || text.contains(own.to_str().unwrap()),
        "not about shard 1: {text}"
    );
    text
}

async fn upgrades(node: &Node) -> Vec<(u64, pb::EngineUpgrade)> {
    let mut found = Vec::new();
    let read = node.reader().read(1, node.applied_lsn(), |c| {
        if let Record::EngineUpgrade(u) = c.record {
            found.push((c.lsn, u));
        }
        Ok(())
    });
    read.await.unwrap();
    found
}

/// Another engine wrote both shards. Shard 0's passing report starts shard
/// 0's node and nothing else: shard 1's node starts only on a passing
/// report of its own log, and then records the switch in that log before a
/// turn of this engine.
#[test]
fn each_shard_starts_on_its_own_report_and_records_its_switch() {
    let tmp = tempdir();
    let dir = tmp.path();
    let (heads, zero, one) = run(async {
        let two = traffic(dir).await;
        let heads = [two.zero.applied_lsn(), two.one.applied_lsn()];
        drop(two);
        (heads, report(dir, 0).await, report(dir, 1).await)
    });
    for shard in [0, 1] {
        written_by_another_engine(dir, shard);
    }
    let Err(error) = run(Two::try_start(dir)) else {
        panic!("shard 0's node started without a report")
    };
    assert!(matches!(error, StartError::EngineMismatch(_)), "{error}");

    zero.write(dir).unwrap();
    let text = refused(dir);
    let command = format!(
        "check the upgrade first with this binary: kronik upgrade check --window 6h \
         --data-dir {}",
        dir.display()
    );
    assert!(text.ends_with(&command), "{text}");
    zero.write(&data(dir, 1)).unwrap();
    let text = refused(dir);
    assert!(
        text.contains("is the check of shard 0, and this is shard 1"),
        "{text}"
    );
    let mut renamed = zero.clone();
    renamed.shard = 1;
    renamed.checked_through_lsn = one.checked_through_lsn;
    renamed.write(&data(dir, 1)).unwrap();
    let text = refused(dir);
    assert!(text.contains("checked another log than this one"), "{text}");
    let mut longer = one.clone();
    longer.checked_through_lsn += 1_000;
    longer.write(&data(dir, 1)).unwrap();
    let text = refused(dir);
    assert!(text.contains("which this log does not hold"), "{text}");
    let mut diverged = one.clone();
    diverged.passed = false;
    diverged.write(&data(dir, 1)).unwrap();
    let text = refused(dir);
    assert!(text.contains("the upgrade is not safe"), "{text}");
    let end = run(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let log = data(dir, 1).join("branches/main/log");
        let mut last = 0;
        let read = kronik_log::LogReader::new(env, log, "main");
        let read = read.read(1, u64::MAX, |c| {
            last = c.lsn;
            Ok(())
        });
        read.await.unwrap();
        last
    });
    assert_eq!(end, heads[1]);

    one.write(&data(dir, 1)).unwrap();
    run(async {
        let two = Two::try_start(dir).await.unwrap();
        send(&two, &counter(1, 0), "increment", "").await;
        for (shard, node) in [(0usize, &two.zero), (1, &two.one)] {
            let recorded = upgrades(node).await;
            assert_eq!(recorded.len(), 1, "shard {shard}: {recorded:?}");
            let (lsn, upgrade) = &recorded[0];
            assert_eq!(*lsn, heads[shard] + 1, "shard {shard}");
            assert_eq!(upgrade.from_engine_version, OLD);
            assert_eq!(upgrade.to_engine_version, ENGINE_VERSION);
            assert_eq!(upgrade.checked_through_lsn, heads[shard]);
            let path = UpgradeReport::path(&data(dir, shard as u32), ENGINE_VERSION);
            assert_eq!(
                upgrade.check_report_hash,
                blake3::hash(&std::fs::read(path).unwrap())
                    .as_bytes()
                    .to_vec()
            );
            let engine = node.store().db().engine_version().unwrap();
            assert_eq!(engine.as_deref(), Some(ENGINE_VERSION));
        }
        assert!(two.one.applied_lsn() > heads[1] + 1, "the increment ran");
    });
    run(async {
        let two = Two::try_start(dir).await.unwrap();
        assert_eq!(upgrades(&two.zero).await.len(), 1);
        assert_eq!(upgrades(&two.one).await.len(), 1);
    });
}
