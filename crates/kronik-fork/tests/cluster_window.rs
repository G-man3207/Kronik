#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod shards;

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use common::{audit, guest, hash, msg, tempdir};
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, shard_of};
use kronik_fork::cluster::{ClusterHistory, Point, Start};
use kronik_fork::privacy::ForkPrivacy;
use kronik_sched::Node;
use shards::{Two, until};

const DAY_MS: u64 = 86_400_000;

fn counter(shard: u32) -> ActorRef {
    let prefix = if shard == 1 { "one" } else { "zero" };
    (0..)
        .map(|i| ActorRef {
            kind: "counter".into(),
            key: format!("{prefix}-{i}"),
        })
        .find(|actor| shard_of(actor, 2) == shard)
        .unwrap()
}

async fn deploy(two: &Two, name: &str) {
    let wasm = std::fs::read(guest(name)).unwrap();
    let owner = two.zero.local_operator_authority().unwrap();
    two.zero.deploy(&wasm, audit(), false, owner).await.unwrap();
    two.copy().await;
}

async fn send(node: &Node, to: &ActorRef, name: &str, body: &str) -> u64 {
    let owner = node.local_operator_authority().unwrap();
    let sent = node.send(to.clone(), msg(name, body), audit(), false, owner);
    let result = sent.await.unwrap().unwrap();
    assert!(result.committed(), "{to} {name}: {result:?}");
    node.store().applied.wait(result.turn_id.lsn).await;
    result.turn_id.lsn
}

fn heads(two: &Two) -> [u64; 2] {
    [two.zero.applied_lsn(), two.one.applied_lsn()]
}

fn history<'a>(
    data: &'a Path,
    env: &'a Env,
    privacy: &'a ForkPrivacy,
    committed: &'a (dyn Fn(u32) -> Option<u64> + Sync),
) -> ClusterHistory<'a> {
    static PINNED: BTreeSet<ActorRef> = BTreeSet::new();
    ClusterHistory {
        env,
        data,
        cluster_id: "two",
        shards: 2,
        pinned: &PINNED,
        history: Duration::from_millis(DAY_MS),
        privacy,
        committed,
    }
}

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

#[test]
fn saved_positions_and_code_survive_restart_and_new_commits_on_both_shards() {
    let dir = tempdir();
    let data = dir.path();
    let saved = tempdir();
    let privacy = ForkPrivacy::plain();
    let (zero, one) = (counter(0), counter(1));
    let (start, end) = run(async {
        let two = Two::start(data).await;
        deploy(&two, "counter").await;
        let deployed = heads(&two);
        let committed = |s: u32| heads(&two).get(s as usize).copied();
        let source = history(data, two.zero.env(), &privacy, &committed);
        let first = send(&two.one, &one, "increment", "").await;
        let idle = source.capture(Start::Window(0), Point::Head).await.unwrap();
        assert_eq!(idle.start.positions, deployed);
        assert_eq!(idle.end.positions, [deployed[0], first]);
        assert!(idle.shards[0].roots.is_empty());
        assert_eq!(idle.shards[1].roots[0].lsn, first);

        send(&two.zero, &zero, "forward", &one.key).await;
        until("the forward was acknowledged", || {
            two.zero.store().db().mailbox().unwrap().is_empty()
        })
        .await;
        send(&two.zero, &zero, "call", &format!("{one} increment")).await;
        let window = source
            .capture(Start::Window(DAY_MS), Point::Head)
            .await
            .unwrap();
        assert_eq!(window.start.positions, deployed);
        assert_eq!(window.end.positions, heads(&two));
        assert_eq!(window.shards[0].roots.len(), 2);
        assert_eq!(window.shards[1].roots.len(), 1);
        for root in &window.shards[0].roots {
            let children = window.shards[1].tree_lsns(&root.causal_key.root).unwrap();
            assert_eq!(children.len(), 1);
        }
        window.save(saved.path()).unwrap();
        (window.start.positions, window.end.positions)
    });

    let advanced = run(async {
        let two = Two::start(data).await;
        deploy(&two, "notes").await;
        send(&two.zero, &zero, "increment", "").await;
        send(&two.one, &one, "increment", "").await;
        heads(&two)
    });
    run(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let committed = |s: u32| advanced.get(s as usize).copied();
        let source = history(data, &env, &privacy, &committed);
        let reopened = source.reopen(saved.path()).await.unwrap();
        assert_eq!(reopened.start.positions, start);
        assert_eq!(reopened.end.positions, end);
        let code = hash("counter");
        for (s, shard) in reopened.shards.iter().enumerate() {
            assert!(advanced[s] > end[s]);
            assert_eq!((shard.fork_lsn, shard.to_lsn), (start[s], end[s]));
            for at in [shard.fork_lsn, shard.to_lsn] {
                let kinds = shard.kinds_at(at);
                assert_eq!(kinds["counter"].code_hash, code);
                assert!(!kinds.contains_key("notes"));
            }
        }
        let bounded = |s: u32| end.get(s as usize).copied();
        let old = history(data, &env, &privacy, &bounded);
        let window = old
            .capture(Start::Window(DAY_MS), Point::Head)
            .await
            .unwrap();
        assert_eq!(window.end.positions, end);
        let behind = |s: u32| [advanced[0], start[1]].get(s as usize).copied();
        let lagging = history(data, &env, &privacy, &behind);
        assert!(lagging.reopen(saved.path()).await.is_err());

        std::fs::rename(data.join("shards/1"), data.join("absent")).unwrap();
        assert!(source.reopen(saved.path()).await.is_err());
        assert!(source.capture(Start::Window(0), Point::Head).await.is_err());
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_call_uses_the_fork_reply_and_leaves_both_live_shards_untouched() {
    use kronik_fork::ForkKind;
    use kronik_proto::log::v1 as pb;
    use kronik_runtime::{CodeStore, PoolSize, build_engine};

    let dir = tempdir();
    let two = Two::start(dir.path()).await;
    deploy(&two, "counter").await;
    let (a, b) = (counter(0), counter(1));
    *two.link.next_run_fault.lock().unwrap() = Some(shards::RunFault::LoseAnswer);
    send(&two.zero, &a, "call", &format!("{b} increment")).await;
    let end = heads(&two);
    let committed = |s: u32| end.get(s as usize).copied();
    let privacy = ForkPrivacy::plain();
    let source = history(dir.path(), two.zero.env(), &privacy, &committed);
    let saved = tempdir();
    source
        .capture(Start::Window(DAY_MS), Point::Head)
        .await
        .unwrap()
        .save(saved.path())
        .unwrap();
    let code = CodeStore::new(build_engine(PoolSize::instances(8)).unwrap(), None).unwrap();
    for (name, expected) in [("counter", b"reply 1"), ("counter-step2", b"reply 2")] {
        let (hash, program) = code.add(&std::fs::read(guest(name)).unwrap()).unwrap();
        let kind = ForkKind {
            hash,
            program,
            schema_version: 0,
        };
        let fork = source
            .reopen(saved.path())
            .await
            .unwrap()
            .into_replay("trial", &code, &[("counter".into(), kind)], None, |_| None)
            .unwrap();
        let shards = fork.continuous().await.unwrap();
        let trees = fork.isolated().await.unwrap();
        assert_eq!(trees.len(), 1);
        for (caller, callee) in [
            (&shards[0].turns, &shards[1].turns),
            (&trees[0].shards[0], &trees[0].shards[1]),
        ] {
            assert_eq!((caller.len(), callee.len()), (1, 1));
            let out = caller[0].record.outcome.as_ref().unwrap();
            let Some(pb::outcome::Output::Reply(msg)) = &out.output else {
                panic!("{out:?}")
            };
            assert_eq!(msg.body.as_ref().unwrap().plain().unwrap(), expected);
            let source = caller[0].record.effects[0].callee_source.as_ref().unwrap();
            assert_eq!((source.shard, source.lsn), (Some(1), callee[0].lsn));
        }
        let result = fork
            .diff(Default::default(), &kronik_policy::RuleSet::defaults())
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&result.bytes).unwrap();
        common::check_schema("whole-cluster call", &value);
        assert!(value["base"].get("shards").is_none());
        let windows = value["base"]["cluster"]["windows"].as_array().unwrap();
        assert_eq!(windows.len(), end.len());
        for (i, w) in windows.iter().enumerate() {
            assert_eq!(w["shard"], i);
            assert_eq!(w["verified_through_lsn"], end[i]);
        }
        assert_eq!(result.diff.summary.changed, name != "counter");
    }
    assert_eq!(heads(&two), end);
    assert_eq!(
        two.one
            .store()
            .db()
            .kv_get("counter", &b.key, "n")
            .unwrap()
            .unwrap(),
        b"1"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compacted_shard_continues_its_snapshot_but_cannot_supply_an_earlier_cut() {
    let dir = tempdir();
    let two = Two::start_with(dir.path(), Some(1)).await;
    deploy(&two, "counter").await;
    let zero = counter(0);
    let early = send(&two.zero, &zero, "increment", "").await;
    send(&two.zero, &zero, "increment", "").await;
    let owner = two.zero.local_operator_authority().unwrap();
    let base = two.zero.snapshot("manual", owner).await.unwrap().lsn;
    let last = send(&two.zero, &zero, "increment", "").await;
    let log = two.zero.reader().dir();
    for start in kronik_log::segment_starts(log).unwrap() {
        if start <= early {
            kronik_log::delete_segment(log, start).unwrap();
        }
    }
    let privacy = ForkPrivacy::plain();
    let committed = |s: u32| heads(&two).get(s as usize).copied();
    let source = history(dir.path(), two.zero.env(), &privacy, &committed);
    let window = source
        .capture(Start::At(Point::Lsn(base)), Point::Head)
        .await
        .unwrap();
    let shard = &window.shards[0];
    assert_eq!(shard.base.as_ref().unwrap().lsn, base);
    assert_eq!(shard.kinds_at(base)["counter"].code_hash, hash("counter"));
    assert_eq!(shard.roots[0].lsn, last);
    assert!(
        source
            .capture(Start::At(Point::Lsn(early)), Point::Head)
            .await
            .is_err()
    );
}
