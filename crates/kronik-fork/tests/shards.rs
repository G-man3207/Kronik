//! Proposals on a cluster of several shards (#1076): a replay covers shard
//! 0's history only, and whatever shows its result says so.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod shards;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::*;
use kronik_core::authority::AuthLease;
use kronik_core::ids::ActorRef;
use kronik_fork::proposal::{Proposals, ProposeRequest};
use serde_json::{Value, json};
use shards::Two;

const COVERED: &str = "only shard 0 of the cluster's 2 shards was replayed";

fn owner(two: &Two) -> AuthLease {
    two.zero.local_operator_authority().unwrap()
}

fn open(two: &Two, dir: &Path) -> Arc<Proposals> {
    Arc::new(Proposals::open(two.zero.clone(), dir.to_path_buf()).unwrap())
}

/// Two shards with the counter deployed and a turn on each.
async fn start(dir: &Path) -> Two {
    let two = Two::start(dir).await;
    let wasm = std::fs::read(guest("counter")).unwrap();
    let deployed = two.zero.deploy(&wasm, audit(), false, owner(&two));
    deployed.await.unwrap();
    two.copy().await;
    for key in ["a", "one"] {
        let to = ActorRef {
            kind: "counter".into(),
            key: key.into(),
        };
        let increment = msg("increment", "");
        let sent = two.zero.send(to, increment, audit(), false, owner(&two));
        assert!(sent.await.unwrap().unwrap().committed());
    }
    two
}

fn request() -> ProposeRequest {
    propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()])
}

async fn diff(props: &Proposals, id: &str) -> Value {
    serde_json::from_slice(&props.diff(id, false, false).await.unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_says_that_it_covers_shard_0_only() {
    let dir = tempdir();
    let two = start(dir.path()).await;
    let props = open(&two, dir.path());
    let said = |warnings: &[String]| {
        assert!(
            warnings.len() == 1 && warnings[0].starts_with(COVERED),
            "{warnings:?}"
        );
    };

    // Known before a turn is replayed, and in a dry run.
    let job = props.propose_job(request(), false, owner(&two)).await;
    let running = job.unwrap().0;
    assert_eq!(running.status, "running");
    said(&props.warnings(&running));
    let dry_run = ProposeRequest {
        dry_run: true,
        ..request()
    };
    let (dry, _) = props.propose(dry_run, owner(&two)).await.unwrap();
    said(&props.warnings(&dry));

    let prop = props.wait(&running.id).await.unwrap();
    assert_eq!(prop.summary["root_inputs"], 1, "{}", prop.summary);
    said(&props.warnings(&prop));
    let d = diff(&props, &prop.id).await;
    let coverage = json!({"count": 2, "replayed": [0]});
    assert_eq!(d["base"]["shards"], coverage, "{}", d["base"]);
    check_schema("a diff on a cluster of two shards", &d);
    let md = props.diff(&prop.id, true, false).await.unwrap();
    let summary = props.diff_summary(&prop.id).await.unwrap();
    for shown in [md, summary] {
        let shown = String::from_utf8(shown).unwrap();
        assert!(shown.contains(COVERED), "{shown}");
    }

    // A fork's replay too.
    let fork = props.create_fork(Some("f".into()), 2, false, audit(), false, owner(&two));
    fork.await.unwrap();
    let replayed = props.fork_replay("f", None, Default::default(), Some(2), owner(&two));
    replayed.await.unwrap();
    assert_eq!(diff(&props, "f").await["base"]["shards"], coverage);

    // After a restart of the daemon, and at the switch.
    drop(props);
    let props = open(&two, dir.path());
    let prop = props.get(&prop.id).await.unwrap();
    said(&props.warnings(&prop));
    let promoted = props.promote(&prop.id, audit(), false, owner(&two)).await;
    said(&promoted.unwrap().warnings);
}

/// A rule can hold back what was only verified in part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_rule_reads_the_coverage() {
    let dir = tempdir();
    let two = start(dir.path()).await;
    let rules = r#"
        [[rule]]
        name = "whole-cluster"
        when = "has(diff.base.shards)"
        action = "require_approval"
    "#;
    let set = two.zero.set_policy(rules, audit(), false, owner(&two));
    set.await.unwrap();
    two.copy().await;
    let props = open(&two, dir.path());
    let (prop, _) = props.propose(request(), owner(&two)).await.unwrap();
    assert_eq!(prop.policy["outcome"], "require_approval");
    assert_eq!(prop.policy["errors"], json!([]), "{}", prop.policy);
}

/// A `--shards 1` cluster's replay covers all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cluster_of_one_shard_has_nothing_to_say() {
    let dir = tempdir();
    let two = start(dir.path()).await;
    two.link.shards.store(1, Ordering::SeqCst);
    let props = open(&two, dir.path());
    let (prop, _) = props.propose(request(), owner(&two)).await.unwrap();
    assert_eq!(props.warnings(&prop), Vec::<String>::new());
    let base = &diff(&props, &prop.id).await["base"];
    assert!(base.get("shards").is_none(), "{base}");
}
