//! Saved partial proposals and full-cluster promotion.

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
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_fork::diff::{DiffOptions, Mode};
use kronik_fork::proposal::{Proposals, ProposeRequest, RebaseRequest};
use serde_json::{Value, json};
use shards::Two;

const COVERED: &str = "the replay covers only shard 0 of the cluster's 2 shards";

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
    assert!(d["base"].get("cluster").is_none());
    check_schema("a diff on a cluster of two shards", &d);
    let md = props.diff(&prop.id, true, false).await.unwrap();
    let summary = props.diff_summary(&prop.id).await.unwrap();
    for shown in [md, summary] {
        let shown = String::from_utf8(shown).unwrap();
        assert!(shown.contains(COVERED), "{shown}");
    }

    let fork = props.create_fork(Some("f".into()), 2, false, audit(), false, owner(&two));
    fork.await.unwrap();
    let replayed = props.fork_replay("f", None, Default::default(), Some(2), owner(&two));
    replayed.await.unwrap();
    assert_eq!(diff(&props, "f").await["base"]["shards"], coverage);

    drop(props);
    let props = open(&two, dir.path());
    let prop = props.get(&prop.id).await.unwrap();
    said(&props.warnings(&prop));
    let epoch = two.zero.epoch();
    props
        .approve(
            &prop.id,
            audit(),
            false,
            Some(&prop.diff_hash),
            None,
            owner(&two),
        )
        .await
        .unwrap();
    for dry in [true, false] {
        let err = props
            .promote(&prop.id, audit(), dry, owner(&two))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProposalStale);
        assert_eq!(two.zero.epoch(), epoch);
        said(&props.warnings(&props.get(&prop.id).await.unwrap()));
    }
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
    assert!(base.get("cluster").is_none(), "{base}");
}

/// What is said of a proposal is what its replay covered, not what the node
/// is now: a single node's stays whole once the node is made into a cluster.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_keeps_the_coverage_of_its_replay() {
    let dir = tempdir();
    let two = start(dir.path()).await;
    let props = open(&two, dir.path());
    two.link.shards.store(1, Ordering::SeqCst);
    let (whole, _) = props.propose(request(), owner(&two)).await.unwrap();
    two.link.shards.store(2, Ordering::SeqCst);
    let (part, _) = props.propose(request(), owner(&two)).await.unwrap();
    drop(props);
    let props = open(&two, dir.path());
    let whole = props.get(&whole.id).await.unwrap();
    assert_eq!(props.warnings(&whole), Vec::<String>::new());
    let mut part = props.get(&part.id).await.unwrap();
    two.link.shards.store(1, Ordering::SeqCst);
    assert_eq!(props.warnings(&part).len(), 1);
    let saved = diff(&props, &part.id).await;
    assert_eq!(
        saved["base"]["shards"],
        json!({"count": 2, "replayed": [0]})
    );
    assert!(saved["base"].get("cluster").is_none());

    // Saved before the coverage was: the node's is all there is to go by.
    part.shards = None;
    assert_eq!(props.warnings(&part), Vec::<String>::new());
    two.link.shards.store(2, Ordering::SeqCst);
    assert_eq!(props.warnings(&part).len(), 1);
}

/// A rollback via replay is refused before it replays, and one made on a
/// single node before its promote does, also in a dry run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rollback_via_replay_is_refused_up_front() {
    let dir = tempdir();
    let two = start(dir.path()).await;
    let props = open(&two, dir.path());
    two.link.shards.store(1, Ordering::SeqCst);
    let (prop, _) = props.propose(request(), owner(&two)).await.unwrap();
    let promoted = props.promote(&prop.id, audit(), false, owner(&two)).await;
    promoted.unwrap();
    two.link.shards.store(2, Ordering::SeqCst);
    two.copy().await;
    let rebase = |dry_run| {
        let req = RebaseRequest {
            epoch: two.zero.epoch(),
            options: DiffOptions {
                mode: Mode::Continuous,
                ..DiffOptions::default()
            },
            workers: Some(2),
            audit: audit(),
            dry_run,
        };
        props.rebase(req, owner(&two))
    };
    for dry_run in [true, false] {
        let refused = rebase(dry_run).await.unwrap_err();
        assert_eq!(refused.code, ErrorCode::NotImplemented, "{refused}");
    }

    two.link.shards.store(1, Ordering::SeqCst);
    let (made, _) = rebase(false).await.unwrap();
    two.link.shards.store(2, Ordering::SeqCst);
    for dry_run in [true, false] {
        let promoted = props.promote(&made.id, audit(), dry_run, owner(&two)).await;
        let refused = promoted.err().unwrap();
        assert_eq!(refused.code, ErrorCode::NotImplemented, "{refused}");
    }
}
