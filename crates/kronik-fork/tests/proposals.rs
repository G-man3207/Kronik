//! Proposals end to end against a real node (docs/design/m3-fork.md §8,
//! §10): propose, catch-up, policy, approval, promote, rollback.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/revocable.rs"]
mod revocable;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_core::error::ErrorCode;
use kronik_fork::diff::{DiffOptions, Mode};
use kronik_fork::proposal::{Proposal, Proposals, ProposeRequest};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::NodeConfig;

fn propose(
    p: &Proc,
    props: &Arc<Proposals>,
    wasm: &str,
    options: DiffOptions,
) -> kronik_fork::proposal::Proposal {
    let bytes = std::fs::read(guest(wasm)).unwrap();
    p.settle();
    let (prop, dry) =
        p.rt.block_on(props.propose(
            ProposeRequest {
                options,
                ..propose_request(vec![bytes])
            },
            p.owner(),
        ))
        .unwrap();
    assert!(!dry);
    prop
}

fn last_deployment(p: &Proc) -> (u64, pb::Deployment) {
    p.node.store().db().deployments().unwrap().pop().unwrap()
}

/// Asserts that the index of the fork log in `log` holds its `turns` turns,
/// up to `next_lsn`, and the length of its newest segment, so that a fork
/// turn or trace reads through it (#1950).
fn assert_indexed(log: &std::path::Path, next_lsn: u64, turns: i64) {
    let index = rusqlite::Connection::open_with_flags(
        log.join("turns.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let (next, segment, len): (i64, i64, i64) = index
        .query_row("SELECT next_lsn, segment, len FROM log_end", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(next as u64, next_lsn);
    let count: i64 = index
        .query_row("SELECT COUNT(*) FROM turns", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, turns);
    let newest = log.join(kronik_log::segment_name(segment as u64));
    assert_eq!(std::fs::metadata(newest).unwrap().len(), len as u64);
}

/// Issue #90: the default window is one hour of logical time back from the
/// newest root input, not from HEAD. Two quiet hours (a deployment advances
/// HEAD but is not a root input) must not make the default proposal empty.
#[test]
fn a_default_window_still_covers_the_newest_root_after_an_idle_stretch() {
    let dir = tempdir();
    let (p, offset) = start_shifted(dir.path());
    p.http("a", "increment", "");
    let root_head = p.settle();

    offset.store(2 * 3_600_000, Ordering::SeqCst);
    p.deploy("notes");
    let head = p.settle();
    assert!(head > root_head, "the deployment did not advance HEAD");

    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    assert_eq!(
        prop.summary["root_inputs"].as_u64(),
        Some(1),
        "the default window did not reach the newest root: {}",
        prop.summary
    );
    assert!(
        prop.fork_lsn < head,
        "the default window starts at HEAD ({}) instead of before the newest root ({root_head})",
        prop.fork_lsn
    );
}

fn held_node(dir: &std::path::Path, guest: &str) -> (Proc, Arc<kronik_sched::SwitchHold>) {
    let hold = Arc::new(kronik_sched::SwitchHold::default());
    hold.release.add_permits(2);
    let p = Proc::open(
        dir,
        NodeConfig {
            concurrency: 8,
            test_hold_switch: Some(hold.clone()),
            ..NodeConfig::default()
        },
    );
    p.deploy(guest);
    (p, hold)
}

fn check_in_flight(p: &Proc, dir: &std::path::Path, turns: u64) -> (Arc<Proposals>, Proposal) {
    let check =
        p.rt.block_on(kronik_fork::upgrade::check(
            p.node.env(),
            dir,
            Duration::from_secs(3600),
            2,
            None,
        ))
        .unwrap();
    assert!(check.report.passed, "{:?}", check.diff);
    assert_eq!(check.report.turns, turns);
    let props = Arc::new(Proposals::open(p.node.clone(), dir.to_path_buf()).unwrap());
    let prop = propose(p, &props, "notes", DiffOptions::default());
    assert_eq!(prop.summary["changed"], false, "{}", prop.summary);
    assert_eq!(prop.summary["turns_prod"], turns);
    assert_eq!(prop.summary["turns_fork"], turns);
    assert_eq!(check.report.checked_through_lsn, prop.verified_through_lsn);
    let hash =
        p.rt.block_on(kronik_sched::upgrade::hash_at(
            p.node.reader(),
            prop.verified_through_lsn,
        ))
        .unwrap();
    assert_eq!(hash.as_ref(), Some(&check.report.checked_through_hash));
    (props, prop)
}

fn promote_completed(p: &Proc, props: &Arc<Proposals>, prop: &Proposal, turns: u64) {
    let head = p.settle();
    p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
        .unwrap();
    let diff = diff_json(p, props, &prop.id);
    let summary = &diff["summary"];
    assert_eq!(summary["verified_through_lsn"], head);
    assert_eq!(summary["turns_prod"], turns);
    assert_eq!(summary["turns_fork"], turns);
    assert_eq!(summary["changed"], false, "{diff}");
}

#[test]
fn a_send_in_flight_waits_for_its_recording_at_promote() {
    let dir = tempdir();
    let (p, hold) = held_node(dir.path(), "counter-relay");
    let (addr, hits) = server();
    p.grant("http:127.0.0.1");
    hold.park_turn_commit.store(true, Ordering::SeqCst);
    p.http_detached("busy", "get", "");
    wait_until("the receiver to park", || {
        hold.turn_commit_parked.load(Ordering::SeqCst) == 1
    });
    hold.park_turn_commit.store(false, Ordering::SeqCst);
    let sent = p.send(
        "counter/src",
        "relay",
        &format!("counter/busy fetch GET http://{addr}/queued"),
    );
    assert!(sent.committed());
    let (props, prop) = check_in_flight(&p, dir.path(), 1);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    hold.turn_commit_release.add_permits(1);
    wait_until("the queued fetch to finish", || {
        p.node.store().db().mailbox().unwrap().is_empty()
    });
    promote_completed(&p, &props, &prop, 3);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn a_call_in_flight_keeps_the_callee_and_later_reads_for_promote() {
    let dir = tempdir();
    let (p, hold) = held_node(dir.path(), "counter");
    hold.park_turn_commit.store(true, Ordering::SeqCst);
    p.http_detached("a", "call", "counter/b increment");
    wait_until("the callee to park", || {
        hold.turn_commit_parked.load(Ordering::SeqCst) == 1
    });
    hold.turn_commit_release.add_permits(1);
    wait_until("the caller to park after the callee committed", || {
        hold.turn_commit_parked.load(Ordering::SeqCst) == 2
    });
    hold.park_turn_commit.store(false, Ordering::SeqCst);
    assert_eq!(reply(&p.send("counter/b", "get", "").outcome), "1");
    let (props, prop) = check_in_flight(&p, dir.path(), 0);
    assert!(prop.verified_through_lsn < p.node.applied_lsn());
    hold.turn_commit_release.add_permits(1);
    wait_until("the caller to finish", || {
        p.node.store().db().open_turns().unwrap().is_empty()
    });
    promote_completed(&p, &props, &prop, 3);
}

#[test]
fn a_send_only_in_the_proposal_is_not_in_flight() {
    let dir = tempdir();
    let p = Proc::open(dir.path(), NodeConfig::default());
    p.deploy("counter-relay");
    assert!(p.send("counter/src", "fanout", "1").committed());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter", DiffOptions::default());
    assert_eq!(prop.summary["turns_prod"], 1);
    assert_eq!(prop.summary["turns_fork"], 2);
    assert_eq!(prop.summary["changed"], true);
}

/// Issue #75: a replay asking for more workers than the node's one instance
/// pool has room for is clamped to that room rather than run at 64 and answer
/// `UNAVAILABLE` when a chain of calls finds no instance.
#[test]
fn a_replay_asking_for_more_workers_than_the_pool_holds_is_clamped() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for i in 0..64 {
        let out = p.send(
            &format!("counter/c{i}"),
            "call",
            &format!("counter/b{i} call"),
        );
        assert!(out.committed(), "counter/c{i}: {:?}", out.outcome);
    }
    p.settle();
    let limit = kronik_sched::pool::replay_workers_in(p.node.instance_pool());
    assert!(
        limit < 64,
        "the test needs a pool with less than 64 workers' room, it has {limit}"
    );
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    assert_eq!(props.replay_workers(Some(64)), limit);
    assert_eq!(props.replay_workers(Some(usize::MAX)), limit);
    assert_eq!(props.replay_workers(Some(0)), 1);
    assert_eq!(props.replay_workers(Some(1)), 1);
    assert_eq!(
        props.replay_workers(None),
        kronik_sched::pool::replay_workers_for(kronik_sched::pool::available_cpus()).min(limit)
    );
    let (prop, dry) =
        p.rt.block_on(props.propose(
            ProposeRequest {
                workers: Some(64),
                ..propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()])
            },
            p.owner(),
        ))
        .unwrap();
    assert!(!dry);
    assert_eq!(prop.status, "evaluated", "{:?}", prop.error);
    assert_eq!(
        prop.summary["root_inputs"].as_u64(),
        Some(64),
        "{}",
        prop.summary
    );
    assert!(prop.error.is_none(), "{:?}", prop.error);
}

#[test]
fn promote_runs_catch_up_switches_code_and_rollback_restores_it() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..10 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    assert_eq!(prop.status, "evaluated");
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    assert_eq!(prop.summary["root_inputs"], 10);

    // Traffic after the proposal runs through the new code before the
    // switch (catch-up).
    for _ in 0..5 {
        p.http("a", "increment", "");
    }
    let before_switch = p.settle();
    let r =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap();
    assert!(
        r.verified_through_lsn >= before_switch,
        "{} < {before_switch}",
        r.verified_through_lsn
    );
    let (lsn, d) = last_deployment(&p);
    assert_eq!(lsn, r.lsn);
    assert_eq!(d.cause, pb::DeploymentCause::Promote as i32);
    assert_eq!(d.epoch, r.epoch);
    assert_eq!(d.proposal_id, prop.id);
    assert_eq!(d.verified_through_lsn, r.verified_through_lsn);
    assert_eq!(d.unverified_inputs, 0);
    let after = props_get(&p, &props, &prop.id);
    assert_eq!(after.status, "promoted");
    assert_eq!(after.summary["root_inputs"], 15);

    // The fork's log holds BranchCreated, the Deployment and all 15 turns
    // (catch-up included), at LSNs after the fork point.
    let first = prop.fork_lsn + 3;
    let t =
        p.rt.block_on(props.fork_turn(&prop.id, first))
            .unwrap()
            .unwrap();
    assert_eq!(t.actor.unwrap().key, "a");
    assert!(
        p.rt.block_on(props.fork_turn(&prop.id, first + 14))
            .unwrap()
            .is_some()
    );
    assert!(
        p.rt.block_on(props.fork_turn(&prop.id, first + 15))
            .unwrap()
            .is_none()
    );
    assert_indexed(
        &dir.path().join("branches").join(&prop.id).join("log"),
        first + 15,
        15,
    );
    // Every fork turn ran the proposed code — the five catch-up turns at
    // first+10..=first+14 included: each carries the new component's code
    // hash, not the deployment the traffic first ran under.
    let old = p
        .node
        .store()
        .db()
        .deployments()
        .unwrap()
        .into_iter()
        .find(|(_, d)| d.cause == pb::DeploymentCause::Deploy as i32)
        .map(|(_, d)| d.kinds[0].code_hash.clone())
        .unwrap();
    let new = r.kinds[0].code_hash.clone();
    assert_ne!(new, old);
    for lsn in first..=first + 14 {
        let t =
            p.rt.block_on(props.fork_turn(&prop.id, lsn))
                .unwrap()
                .unwrap_or_else(|| panic!("no fork turn at {lsn}"));
        assert_eq!(t.code_hash, new, "fork turn at lsn {lsn}");
    }

    // The new code serves from the switch on: 15 + 2.
    assert_eq!(http_body(&p.http("a", "increment", "")), "17");

    // Rollback restores the old behaviour: 17 + 1.
    let (epoch, _, kinds) =
        p.rt.block_on(props.rollback(r.epoch, audit(), false, p.owner()))
            .unwrap();
    assert_eq!(kinds.len(), 1);
    let (_, d) = last_deployment(&p);
    assert_eq!(
        (d.epoch, d.cause, d.rollback_of_epoch),
        (epoch, pb::DeploymentCause::Rollback as i32, r.epoch)
    );
    assert_eq!(http_body(&p.http("a", "increment", "")), "18");

    let again = Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap();
    assert_eq!(props_get(&p, &again, &prop.id).status, "promoted");
    let md = String::from_utf8(p.rt.block_on(again.diff(&prop.id, true, false)).unwrap()).unwrap();
    assert!(md.contains("# Behavior diff"), "{md}");
    assert!(
        p.rt.block_on(again.promote(&prop.id, audit(), false, p.owner()))
            .is_err()
    );
}

#[test]
fn rollback_refuses_when_the_schema_version_was_raised() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-schema1", DiffOptions::default());
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    let r =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap();
    // The promote raised the schema version 0 -> 1: rolling it back would
    // move the schema version over already-migrated state.
    let err =
        p.rt.block_on(props.rollback(r.epoch, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::RollbackSchemaChanged,
        "{}",
        err.message
    );
    assert!(
        err.message.contains("from schema version 1 back to 0"),
        "{}",
        err.message
    );
    let (_, d) = last_deployment(&p);
    assert_eq!(
        (d.epoch, d.cause),
        (r.epoch, pb::DeploymentCause::Promote as i32)
    );
    assert_eq!(http_body(&p.http("a", "increment", "")), "4");
}

fn props_get(p: &Proc, props: &Proposals, id: &str) -> kronik_fork::proposal::Proposal {
    p.rt.block_on(props.get(id)).unwrap()
}

/// #611: a continuous-only replay rebuilds production's store next to it,
/// for the window it replays. A promote after a restart replays the
/// proposal's window, then catches up over the traffic since: its diff
/// compares with production after the catch-up, not with that store.
#[test]
fn a_continuous_promote_that_catches_up_compares_with_production_after_it() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    // The new build changes only the body of a fetch, which no turn makes.
    let prop = propose(&p, &props, "counter-body-v2", continuous);
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    for _ in 0..2 {
        p.http("a", "increment", "");
        p.http("b", "increment", "");
    }
    p.settle();
    let _ =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()));
    let after = props_get(&p, &props, &prop.id);
    assert!(
        after.verified_through_lsn > prop.verified_through_lsn,
        "{after:?}"
    );
    let d = diff_json(&p, &props, &prop.id);
    assert_eq!(
        d["state"]["continuous"],
        serde_json::json!([]),
        "{}",
        d["state"]
    );
}

#[test]
fn dropping_promote_during_the_fork_append_keeps_the_log_in_step() {
    let dir = tempdir();
    let pause = Arc::new(std::sync::Mutex::new(None));
    let blocked = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let p = Proc::start_env(dir.path(), NodeConfig::default(), |env| {
        let pause = pause.clone();
        let blocked = blocked.clone();
        let resume = resume.clone();
        env.fs = hooked(env.fs.clone(), move |call| {
            if let FsCall::SyncData(path) = call
                && pause
                    .lock()
                    .unwrap()
                    .take_if(|(segment, len)| {
                        segment == path && std::fs::metadata(path).unwrap().len() > *len
                    })
                    .is_some()
            {
                let resume = resume.clone();
                blocked.notify_one();
                return Then::Wait(Box::pin(async move {
                    resume.notified().await;
                    Ok(())
                }));
            }
            Then::Forward
        });
    });
    p.http("a", "increment", "");
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_owned()).unwrap());
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    let log = dir.path().join("branches").join(&prop.id).join("log");
    let segment = log.join(kronik_log::segment_name(prop.fork_lsn + 1));
    let len = std::fs::metadata(&segment).unwrap().len();
    p.http("a", "increment", "");
    *pause.lock().unwrap() = Some((segment, len));
    let promote = || props.promote(&prop.id, audit(), false, p.owner());
    p.rt.block_on(async {
        tokio::select! {
            biased;
            _ = blocked.notified() => {}
            result = promote() => panic!("finished before the append: {result:?}"),
        }
    });
    resume.notify_one();
    p.http("a", "increment", "");
    let head = p.node.applied_lsn();
    let result = p.rt.block_on(promote()).unwrap();
    assert_eq!(result.verified_through_lsn, head);
    assert_indexed(&log, prop.fork_lsn + 6, 3);
    assert_eq!(http_body(&p.http("a", "increment", "")), "5");
}

#[test]
fn a_catch_up_that_finds_a_new_error_stops_promote() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..5 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    // The new build breaks `get`, which the window does not contain.
    let prop = propose(&p, &props, "counter-fail-get", DiffOptions::default());
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    p.send("counter/a", "get", "");
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied, "{}", err.message);
    assert!(err.message.contains("no-new-errors"), "{}", err.message);
    let after = props_get(&p, &props, &prop.id);
    assert_eq!(after.status, "rejected");
    assert_eq!(after.policy["outcome"], "deny");
    assert_eq!(http_body(&p.http("a", "increment", "")), "6");
    assert_eq!(
        last_deployment(&p).1.cause,
        pb::DeploymentCause::Deploy as i32
    );
}

fn require_approval_for_every_proposal(p: &Proc) {
    let review = "[[rule]]\nname = 'review'\nwhen = 'true'\naction = 'require_approval'\n";
    p.rt.block_on(p.node.set_policy(review, audit(), false, p.owner()))
        .unwrap();
}

fn fire_reminder(p: &Proc, offset: &AtomicU64) {
    let pending = || {
        p.node
            .store()
            .db()
            .timers(Some(("counter", "reminder")))
            .unwrap()
    };
    assert_eq!(pending().len(), 1);
    offset.store(600_000, Ordering::SeqCst);
    p.send("counter/wake", "schedule", "600000 get");
    wait_until("the reminder committed", || pending().is_empty());
}

#[test]
fn a_timer_fired_after_approval_only_needs_review_if_its_effect_was_removed() {
    let (addr, hits) = server();
    let dir = tempdir();
    let (p, offset) = start_shifted(dir.path());
    p.grant("http:127.0.0.1");
    require_approval_for_every_proposal(&p);
    let body = format!("600000 fetch\nGET http://{addr}/reminder");
    p.http("reminder", "schedule", &body);
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let same = propose(&p, &props, "counter-step2", DiffOptions::default());
    let removed = propose(&p, &props, "counter-fail-line", DiffOptions::default());
    for prop in [&same, &removed] {
        assert_eq!(prop.policy["outcome"], "require_approval");
        p.rt.block_on(props.approve(
            &prop.id,
            audit(),
            false,
            Some(&prop.diff_hash),
            None,
            p.owner(),
        ))
        .unwrap();
    }

    fire_reminder(&p, &offset);
    let err =
        p.rt.block_on(props.promote(&removed.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired);
    let diff = diff_json(&p, &props, &removed.id);
    assert_eq!(diff["effects"]["removed"], 1);
    assert_eq!(diff["effects"]["items"][0]["route"], "/reminder");

    p.rt.block_on(props.promote(&same.id, audit(), false, p.owner()))
        .unwrap();
    let diff = diff_json(&p, &props, &same.id);
    assert_eq!(diff["summary"]["divergent_turns"], 0);
    assert_eq!(diff["summary"]["exact"], 1);
    assert_eq!(diff["effects"]["removed"], 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn a_caught_up_timer_matches_a_fresh_replay_after_restart() {
    let dir = tempdir();
    let (p, offset) = start_shifted(dir.path());
    p.rt.block_on(
        p.node
            .set_policy(REVIEW_EVERY_CHANGE, audit(), false, p.owner()),
    )
    .unwrap();
    p.http("reminder", "schedule", "600000 increment");
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let id = propose(&p, &props, "counter-step2", DiffOptions::default()).id;
    fire_reminder(&p, &offset);
    let review = |p: &Proc, props: &Proposals| {
        let err =
            p.rt.block_on(props.promote(&id, audit(), false, p.owner()))
                .unwrap_err();
        assert_eq!(err.code, ErrorCode::ApprovalRequired);
        p.rt.block_on(props.diff(&id, false, false)).unwrap()
    };
    let warm = review(&p, &props);
    let diff: serde_json::Value = serde_json::from_slice(&warm).unwrap();
    assert_eq!(diff["summary"]["turns_prod"], 3);
    assert_eq!(diff["summary"]["turns_fork"], 3);
    assert_eq!(diff["summary"]["divergent_turns"], 1);
    drop(props);
    drop(p);
    let p = Proc::reopen(dir.path());
    let props = Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap();
    assert_eq!(review(&p, &props), warm);
}

#[test]
fn timer_catch_up_does_not_repeat_a_live_get_in_an_unrelated_tree() {
    let (addr, hits) = server();
    let dir = tempdir();
    let (p, offset) = start_shifted(dir.path());
    p.grant("http:127.0.0.1");
    require_approval_for_every_proposal(&p);
    p.http("other", "fetch-ok", &format!("GET http://{addr}/status"));
    p.http("reminder", "schedule", "600000 get");
    let props = Arc::new(
        Proposals::open(p.node.clone(), dir.path().to_path_buf())
            .unwrap()
            .with_live_allowlist(vec!["127.0.0.1".into()]),
    );
    let prop = propose(&p, &props, "counter-fetch-extra", opts(Mode::Isolated));
    assert_eq!(prop.summary["live"], 1);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
        .unwrap();
    fire_reminder(&p, &offset);
    p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
        .unwrap();
    let diff = diff_json(&p, &props, &prop.id);
    assert_eq!(diff["summary"]["turns_fork"], 4);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

/// Issue #191: a dry-run promote the policy denies still validates. It does
/// not write `rejected` or retire the fork.
#[test]
fn a_dry_run_promote_the_policy_denies_does_not_reject_or_retire_the_fork() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..5 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-fail-get", DiffOptions::default());
    assert_eq!(prop.status, "evaluated");
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    p.send("counter/a", "get", "");
    let branch = dir.path().join("branches").join(&prop.id);
    let before = std::fs::read(branch.join("proposal.json")).unwrap();
    let files_before = branch_files(&branch);

    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), true, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied, "{}", err.message);
    assert!(err.message.contains("no-new-errors"), "{}", err.message);

    let after = props_get(&p, &props, &prop.id);
    assert_eq!(after.status, "evaluated");
    assert_eq!(after.policy["outcome"], "allow", "{}", after.policy);
    assert_eq!(after, prop);
    assert_eq!(std::fs::read(branch.join("proposal.json")).unwrap(), before);
    assert_eq!(branch_files(&branch), files_before);
    assert!(branch.is_dir(), "the fork directory was removed");
    assert_eq!(http_body(&p.http("a", "increment", "")), "6");
    assert_eq!(
        last_deployment(&p).1.cause,
        pb::DeploymentCause::Deploy as i32
    );
}

fn branch_files(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    walk(dir, dir, &mut out);
    out.sort();
    out
}

#[test]
fn approximate_effects_need_an_approval_for_promote() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    for i in 0..3 {
        let spec = format!("POST http://{addr}/v1/charges/{i}\n\namount=10");
        p.http("pay", "fetch-ok", &spec);
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-body-v2", DiffOptions::default());
    assert_eq!(
        prop.policy["outcome"], "require_approval",
        "{}",
        prop.policy
    );
    assert_eq!(
        prop.policy["fired"][0]["name"],
        "low-grounding-needs-approval"
    );
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired, "{}", err.message);
    let (approved, _) =
        p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
            .unwrap();
    assert!(approved.lsn > 0);
    let approvals = p.node.store().db().approvals(&prop.id).unwrap();
    assert_eq!(approvals.len(), 1);
    let r =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap();
    assert!(r.epoch > 0);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

/// Issue #81: sampling is a property of the whole window (M3 §6), so a
/// promote that catches up and a promote after a restart must take the same
/// trees. Catch-up used to sample each round's fresh roots separately, and
/// the restart then re-sampled the window once, dropping the round's trees.
#[test]
fn a_promote_after_a_restart_replays_the_same_sample() {
    let (addr, _) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fetch = |i: usize| {
        p.http(
            "pay",
            "fetch-ok",
            &format!("POST http://{addr}/v1/charges/{i}\n\namount=10"),
        );
    };
    for i in 0..3 {
        fetch(i);
    }
    let sampled = DiffOptions {
        sample: 0.1,
        ..DiffOptions::default()
    };
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-body-v2", sampled);
    assert_eq!(
        prop.policy["outcome"], "require_approval",
        "{}",
        prop.policy
    );
    assert_eq!(
        prop.summary["replayed"].as_u64(),
        Some(1),
        "{}",
        prop.summary
    );
    assert_eq!(prop.sampled.as_ref().map(|s| s.len()), Some(1), "{prop:?}");

    // Traffic after the proposal: catch-up must land on the one tree the
    // whole (fork_lsn, head] window samples, not add a second round's tree.
    for i in 3..6 {
        fetch(i);
    }
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired, "{}", err.message);
    let before = props_get(&p, &props, &prop.id);
    assert_eq!(
        before.summary["replayed"].as_u64(),
        Some(1),
        "{}",
        before.summary
    );
    let before_diff = p.rt.block_on(props.diff(&prop.id, false, false)).unwrap();

    // The daemon restarts; its catch-up state is gone and no root input
    // arrived since. Replaying the window must give the same diff.
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired, "{}", err.message);
    let after = props_get(&p, &props, &prop.id);
    assert_eq!(after.verified_through_lsn, before.verified_through_lsn);
    assert_eq!(after.summary["replayed"], before.summary["replayed"]);
    assert_eq!(after.sampled, before.sampled);
    assert_eq!(after.diff_hash, before.diff_hash);
    assert_eq!(
        p.rt.block_on(props.diff(&prop.id, false, false)).unwrap(),
        before_diff
    );
    // The approval remembers the roots its diff replayed, so a later diff
    // can only use it if it covers them too.
    let (approved, _) =
        p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
            .unwrap();
    assert_eq!(approved.sampled, after.sampled);
}

#[test]
fn payments_full_coverage_stops_promote_under_a_sample() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:payments.internal");
    for i in 0..20 {
        // The name does not resolve: the recorded effect fails (network),
        // which is still a recorded effect against payments.internal.
        p.http(
            &format!("k{i}"),
            "fetch-ok",
            "POST http://payments.internal/v1/charges\n\namount=10",
        );
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let sampled = DiffOptions {
        sample: 0.1,
        ..DiffOptions::default()
    };
    let prop = propose(&p, &props, "counter-step2", sampled.clone());
    assert_eq!(prop.policy["outcome"], "deny", "{}", prop.policy);
    assert!(
        prop.policy["fired"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["name"] == "payments-full-coverage"),
        "{}",
        prop.policy
    );
    assert_eq!(prop.status, "rejected");
    assert!(prop.summary["sample"].as_f64().unwrap() < 1.0);
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied);
    // The same proposal samples the same inputs: its diff is stable.
    let d1 = p.rt.block_on(props.diff(&prop.id, false, false)).unwrap();
    let again = propose(&p, &props, "counter-step2", sampled);
    assert_ne!(again.id, prop.id);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&d1).unwrap()["summary"]["replayed"],
        2
    );
    let full = propose(&p, &props, "counter-step2", DiffOptions::default());
    assert_eq!(full.policy["outcome"], "allow", "{}", full.policy);
}

/// Issue #1351: a sample is not a prefix of the window, so an isolated
/// replay of one verifies no root input of it, and its proposal is not
/// promoted: the roots it skipped never ran through the new code. Continuous
/// replay runs every root, so `both` with the same sample verifies the
/// window and promotes.
#[test]
fn an_isolated_sample_verifies_no_root_and_is_not_promoted() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..10 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let sampled = |mode| DiffOptions {
        mode,
        sample: 0.1,
        ..DiffOptions::default()
    };
    let prop = propose(&p, &props, "counter-step2", sampled(Mode::Isolated));
    assert_eq!(prop.status, "evaluated", "{:?}", prop.error);
    assert_eq!(prop.summary["root_inputs"], 10, "{}", prop.summary);
    assert_eq!(prop.summary["replayed"], 1, "{}", prop.summary);
    assert_eq!(prop.summary["verified_through_lsn"], prop.fork_lsn);
    assert_eq!(prop.verified_through_lsn, prop.fork_lsn);
    let deployments = p.node.store().db().deployments().unwrap().len();
    for dry_run in [true, false] {
        let err =
            p.rt.block_on(props.promote(&prop.id, audit(), dry_run, p.owner()))
                .unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest, "{}", err.message);
        assert!(err.message.contains("a 10% sample"), "{}", err.message);
    }
    assert_eq!(
        p.node.store().db().deployments().unwrap().len(),
        deployments
    );
    assert_eq!(props_get(&p, &props, &prop.id).status, "evaluated");

    let both = propose(&p, &props, "counter-step2", sampled(Mode::Both));
    assert_eq!(both.summary["replayed"], 1, "{}", both.summary);
    let window_end = both.summary["verified_through_lsn"].as_u64().unwrap();
    assert!(window_end > both.fork_lsn, "{}", both.summary);
    assert_eq!(both.verified_through_lsn, window_end);
    let r =
        p.rt.block_on(props.promote(&both.id, audit(), false, p.owner()))
            .unwrap();
    assert!(r.verified_through_lsn >= window_end);
    let (_, d) = last_deployment(&p);
    assert_eq!(d.verified_through_lsn, r.verified_through_lsn);
    assert_eq!(d.unverified_inputs, 0);
}

#[test]
fn messages_into_a_fork_reach_the_network_only_as_allowlisted_gets() {
    let (addr, hits) = server();
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.grant("http:127.0.0.1");
    let fork_lsn = p.settle();
    let props = Arc::new(
        Proposals::open(p.node.clone(), dir.path().to_path_buf())
            .unwrap()
            .with_live_allowlist(vec!["127.0.0.1".into()]),
    );
    let (f, _) =
        p.rt.block_on(props.create_fork(
            Some("probe".into()),
            fork_lsn,
            true,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap();
    assert!(f.options.no_pii);
    let send = |body: String| {
        let m = msg("fetch-ok", &body);
        let actor = kronik_core::ids::ActorRef::parse("counter/x").unwrap();
        p.rt.block_on(props.fork_send("probe", actor, m, p.owner()))
            .unwrap()
    };
    // A POST to an allowlisted host stays FailClosed.
    let t = send(format!("POST http://{addr}/charge\n\nx"));
    assert!(
        fork_reply(&t).contains("replay: no recording"),
        "{}",
        fork_reply(&t)
    );
    assert_eq!(
        t.record.effects[0].grounding,
        pb::Grounding::Synthetic as i32
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // A GET to it goes out live.
    let t = send(format!("GET http://{addr}/status"));
    assert_eq!(fork_reply(&t), "200 charged 1");
    assert_eq!(t.record.effects[0].grounding, pb::Grounding::Live as i32);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let a = kronik_core::ids::ActorRef::parse("counter/x").unwrap();
    assert!(
        p.node
            .store()
            .db()
            .actor(&a.kind, &a.key)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_schema_change_migrates_in_catch_up_and_in_production_after_promote() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.http("a", "increment", "");
    p.http("a", "increment", "");
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-schema1", DiffOptions::default());
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    // A new actor after the proposal: catch-up migrates it in the fork.
    p.http("c", "increment", "");
    p.settle();
    p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
        .unwrap();
    let mut migrations = Vec::new();
    let mut lsn = prop.fork_lsn + 3;
    while let Some(t) = p.rt.block_on(props.fork_turn(&prop.id, lsn)).unwrap() {
        if matches!(
            t.input.as_ref().and_then(|i| i.kind.as_ref()),
            Some(pb::input::Kind::Migrate(_))
        ) {
            migrations.push(t.actor.unwrap().key);
        }
        lsn += 1;
    }
    assert_eq!(migrations, vec!["a".to_string(), "c".to_string()]);
    // Production migrates each actor on its first turn under the new code.
    p.http("c", "increment", "");
    p.settle();
    let kv = |key: &str| {
        p.node
            .store()
            .db()
            .kv_get("counter", key, "schema")
            .unwrap()
    };
    assert_eq!(kv("c").as_deref(), Some(&b"1"[..]));
    assert_eq!(kv("a"), None);
    p.http("a", "increment", "");
    p.settle();
    assert_eq!(kv("a").as_deref(), Some(&b"1"[..]));
}

/// Traffic inside `[promote] max_gap` is switched over unverified: while
/// promote replays a 300-input backlog, sends keep arriving from eight
/// actors, land inside the hour-wide gap and are counted by
/// `Deployment.unverified_inputs`.
#[test]
fn inputs_inside_the_promote_gap_stay_unverified() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..5 {
        p.http("a", "increment", "");
    }
    // An hour-wide gap: catch-up converges with the newest root input at
    // most an hour ahead of the verified head, so traffic that arrives
    // while promote runs is switched over without a re-run.
    let props = Arc::new(
        Proposals::open(p.node.clone(), dir.path().to_path_buf())
            .unwrap()
            .with_promote(Duration::from_secs(3600), Duration::from_secs(120)),
    );
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    // A backlog the catch-up has to replay, keeping promote busy, while
    // eight actors keep sending: every send that is applied after
    // promote's head is a root input inside the gap.
    for _ in 0..300 {
        p.http("a", "increment", "");
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let authority = p.node.local_operator_authority().unwrap();
    let mut senders = Vec::new();
    for i in 0..8 {
        let (node, actor, stop) = (
            p.node.clone(),
            kronik_core::ids::ActorRef::parse(&format!("counter/s{i}")).unwrap(),
            stop.clone(),
        );
        let authority = authority.clone();
        senders.push(p.rt.spawn(async move {
            let m = msg("increment", "");
            while !stop.load(Ordering::Relaxed) {
                let _ = node
                    .send(actor.clone(), m.clone(), audit(), false, authority.clone())
                    .await;
            }
        }));
    }
    let r =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap();
    stop.store(true, Ordering::Relaxed);
    for s in senders {
        let _ = p.rt.block_on(s);
    }
    assert!(
        r.unverified_inputs > 0,
        "the sends inside the gap were all verified: {r:?}"
    );
    let (_, d) = last_deployment(&p);
    assert_eq!(d.unverified_inputs, r.unverified_inputs);
    assert_eq!(d.verified_through_lsn, r.verified_through_lsn);
    // The count is the log's: every main root input applied between the
    // verified head and the switch, including a turn that was still running
    // when the switch took its gate (#126).
    let mut roots = 0;
    p.rt.block_on(
        p.node
            .reader()
            .read(r.verified_through_lsn + 1, r.lsn, |c| {
                if let Record::TurnRecord(t) = &c.record
                    && kronik_core::causal::is_root_input(t)
                {
                    roots += 1;
                }
                Ok(())
            }),
    )
    .unwrap();
    assert_eq!(
        r.unverified_inputs, roots,
        "unverified {} but {roots} root inputs in the gap",
        r.unverified_inputs
    );
    assert_eq!(d.cause, pb::DeploymentCause::Promote as i32);
}

/// Re-review #7 (v0.1): a promote or an approval whose caller went away
/// after its record was committed (the switch and the approval finish on
/// their own) leaves no proposal to promote twice: its metadata follows
/// main's deployments and approvals.
#[test]
fn a_promote_or_approval_cut_short_is_recorded_on_the_proposal() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.http("a", "increment", "");
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());

    // The approval record is committed, the proposal's metadata is not.
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    let diff = std::fs::read(dir.path().join("branches").join(&prop.id).join("diff.json")).unwrap();
    p.rt.block_on(p.node.record_approval(
        pb::Approval {
            proposal_id: prop.id.clone(),
            diff_hash: blake3::hash(&diff).as_bytes().to_vec(),
            verified_through_lsn: prop.verified_through_lsn,
            audit: Some(audit()),
            request: false,
            command: String::new(),
            verified_identity: None,
        },
        p.owner(),
    ))
    .unwrap();
    let got = p.rt.block_on(props.get(&prop.id)).unwrap();
    assert!(got.approved.is_some(), "{got:?}");

    // The switch is committed, the proposal's metadata is not.
    let kinds = prop.kind_versions().unwrap();
    let (epoch, lsn, _) =
        p.rt.block_on(p.node.switch_code(
            kronik_sched::CodeSwitch {
                kinds,
                pinned: vec![],
                cause: pb::DeploymentCause::Promote,
                verified_through_lsn: prop.verified_through_lsn,
                proposal_id: prop.id.clone(),
                rollback_of_epoch: 0,
            },
            audit(),
            false,
            p.owner(),
        ))
        .unwrap();
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert!(err.message.contains("already promoted"), "{err}");
    let got = p.rt.block_on(props.get(&prop.id)).unwrap();
    assert_eq!(got.status, "promoted");
    let promoted = got.promoted.unwrap();
    assert_eq!((promoted.epoch, promoted.lsn), (epoch, lsn));
    assert_eq!(last_deployment(&p).0, lsn, "promoted once");
}

/// A proposal job held at its first isolated root input by the test gate.
fn held_job(
    p: &Proc,
    dir: &std::path::Path,
) -> (Arc<Proposals>, Arc<tokio::sync::Semaphore>, String) {
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    p.settle();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let props = Arc::new(
        Proposals::open(p.node.clone(), dir.to_path_buf())
            .unwrap()
            .with_test_gate(gate.clone()),
    );
    let (running, dry) =
        p.rt.block_on(props.propose_job(
            propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()]),
            false,
            p.owner(),
        ))
        .unwrap();
    assert!(!dry);
    assert_eq!(running.status, "running");
    let mut events = Vec::new();
    p.rt.block_on(p.node.reader().read(1, p.node.applied_lsn(), |c| {
        if let Record::AuditEvent(event) = c.record
            && event.action == "proposal.create"
            && event.target == running.id
        {
            events.push(event);
        }
        Ok(())
    }))
    .unwrap();
    assert_eq!(
        events.len(),
        1,
        "the held job must already have its durable intent"
    );
    assert_eq!(events[0].audit.as_ref(), Some(&audit()));
    (props, gate, running.id)
}

/// Lets the held job run and waits until it is done.
fn finish(props: &Proposals, gate: &tokio::sync::Semaphore, id: &str) {
    gate.add_permits(1000);
    for _ in 0..6000 {
        if props.progress(id).is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the job of {id} did not finish");
}

/// Review M4 and L7: what needs a finished proposal answers
/// PROPOSAL_RUNNING while its job runs, `send` into its fork included.
#[test]
fn a_running_proposal_refuses_send_approve_request_approval_and_diff() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let (props, gate, id) = held_job(&p, dir.path());
    let increment = || msg("increment", "");
    let actor = || kronik_core::ids::ActorRef::parse("counter/a").unwrap();
    let running = ErrorCode::ProposalRunning;
    let r =
        p.rt.block_on(props.fork_send(&id, actor(), increment(), p.owner()));
    assert_eq!(r.unwrap_err().code, running);
    let r =
        p.rt.block_on(props.approve(&id, audit(), false, None, None, p.owner()));
    assert_eq!(r.unwrap_err().code, running);
    let r =
        p.rt.block_on(props.request_approval(&id, audit(), false, p.owner()));
    assert_eq!(r.unwrap_err().code, running);
    let r = p.rt.block_on(props.diff(&id, false, false));
    assert_eq!(r.unwrap_err().code, running);
    let r = p.rt.block_on(props.promote(&id, audit(), false, p.owner()));
    assert_eq!(r.unwrap_err().code, running);
    assert!(props.progress(&id).is_some());

    finish(&props, &gate, &id);
    assert_eq!(p.rt.block_on(props.get(&id)).unwrap().status, "evaluated");
    p.rt.block_on(props.diff(&id, false, false)).unwrap();
    p.rt.block_on(props.fork_send(&id, actor(), increment(), p.owner()))
        .unwrap();
}

/// Review L7: a job does not survive the daemon. A proposal still
/// `running` on disk is `failed` when the proposals load again, and what
/// needs a finished proposal refuses it.
#[test]
fn a_proposal_running_at_a_restart_is_failed_and_refused() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let (props, gate, id) = held_job(&p, dir.path());
    let again = Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap();
    let failed = p.rt.block_on(again.get(&id)).unwrap();
    assert_eq!(failed.status, "failed");
    let e = failed.error.expect("the failure is recorded");
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(e.message.contains("the daemon restarted"), "{e}");
    for err in [
        p.rt.block_on(again.approve(&id, audit(), false, None, None, p.owner()))
            .unwrap_err(),
        p.rt.block_on(again.promote(&id, audit(), false, p.owner()))
            .unwrap_err(),
    ] {
        assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
        assert!(err.message.contains("the daemon restarted"), "{err}");
    }
    let file = dir.path().join("branches").join(&id).join("proposal.json");
    let on_disk = std::fs::read_to_string(file).unwrap();
    assert!(on_disk.contains("\"failed\""), "{on_disk}");
    finish(&props, &gate, &id);
}

/// Review L7: a job whose replay fails (here the proposal's directory is a
/// file by the time the replay writes its log) leaves the proposal
/// `failed` with the error, ends the job, and what needs a finished
/// proposal refuses it.
#[test]
fn a_job_that_fails_leaves_the_proposal_failed() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let (props, gate, id) = held_job(&p, dir.path());
    let branch = dir.path().join("branches").join(&id);
    std::fs::remove_dir_all(&branch).unwrap();
    std::fs::write(&branch, "not a directory").unwrap();
    finish(&props, &gate, &id);
    let failed = p.rt.block_on(props.get(&id)).unwrap();
    assert_eq!(failed.status, "failed");
    assert!(failed.error.is_some(), "{failed:?}");
    let mut events = Vec::new();
    p.rt.block_on(p.node.reader().read(1, p.node.applied_lsn(), |c| {
        if let Record::AuditEvent(event) = c.record
            && event.target == id
        {
            events.push(event);
        }
        Ok(())
    }))
    .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].action, "proposal.create");
    assert_eq!(events[1].action, "proposal.create.failed");
    assert_eq!(
        events[1].details["code"],
        failed.error.as_ref().unwrap().code.as_str()
    );
    assert_eq!(events[1].audit.as_ref(), Some(&audit()));
    let e =
        p.rt.block_on(props.promote(&id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(e.code, ErrorCode::BadRequest, "{e}");
}

#[test]
fn proposal_save_failure_never_publishes_or_starts_a_job() {
    let dir = tempdir();
    let mut fault = None;
    let p = Proc::start_env(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            ..Default::default()
        },
        |env| fault = Some(ProposalSaveFault::install(env)),
    );
    let fault = fault.unwrap();
    let data = dir.path().join("proposal-manager");
    std::fs::create_dir_all(&data).unwrap();
    let props = Arc::new(Proposals::open(p.node.clone(), data.clone()).unwrap());
    fault.arm(&data, "p-");
    let audit = pb::Audit {
        token_id: "proposal-operator".into(),
        reason: "proposal persistence fault".into(),
        wall_time_ms: 1234,
    };
    let before = p.node.applied_lsn();
    let e =
        p.rt.block_on(props.propose_job(
            ProposeRequest {
                audit: audit.clone(),
                ..propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()])
            },
            false,
            p.owner(),
        ))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal, "{e}");
    assert!(p.rt.block_on(props.list()).is_empty());
    let mut events = Vec::new();
    p.rt.block_on(p.node.reader().read(before + 1, p.node.applied_lsn(), |c| {
        if let Record::AuditEvent(event) = c.record {
            events.push(event);
        }
        Ok(())
    }))
    .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].action, "proposal.create");
    assert_eq!(events[1].action, "proposal.create.failed");
    assert_eq!(events[0].target, events[1].target);
    for event in &events {
        assert_eq!(event.audit.as_ref(), Some(&audit));
    }
    assert!(props.progress(&events[0].target).is_none());
    assert_eq!(events[1].details["code"], e.code.as_str());
    let branch = data.join("branches").join(&events[0].target);
    assert!(branch.join("proposal.json").is_dir());
    let pending: Proposal =
        serde_json::from_slice(&std::fs::read(branch.join("proposal.tmp")).unwrap()).unwrap();
    assert_eq!(pending.id, events[0].target);
    assert_eq!(pending.status, "running");
    assert_eq!(pending.reason, audit.reason);
    let mut details = events[0].details.clone();
    details.insert("code".into(), e.code.as_str().into());
    assert_eq!(events[1].details, details);
}

/// M24 §2.6: promoting code that does not handle connections over a kind
/// that holds open ones warns, with their number; code that handles them,
/// or a kind without open connections, does not.
#[test]
fn promoting_code_without_the_connection_export_over_open_connections_warns() {
    let dir = tempfile::tempdir().unwrap();
    let p = Proc::start(dir.path());
    p.deploy("room");
    let room_code = |name: &str| {
        let (hash, _) = p
            .node
            .code()
            .add(&std::fs::read(guest(name)).unwrap())
            .unwrap();
        pb::KindVersion {
            kind: "room".into(),
            code_hash: hash.0.to_vec(),
            ..Default::default()
        }
    };
    let bare = room_code("counter");
    let handles = room_code("room-fmt2");
    assert!(
        kronik_fork::proposal::connection_warnings(&p.node, std::slice::from_ref(&bare)).is_empty()
    );
    let request = pb::HttpInput {
        method: "GET".into(),
        path: "/room/lobby/ws".into(),
        query: "user=ada".into(),
        params: vec![pb::Param {
            name: "key".into(),
            value: "lobby".into(),
            sealed_value: None,
        }],
        route: "/room/{key}/ws".into(),
        ..Default::default()
    };
    let (_id, waiter) = p
        .node
        .connection_open(
            kronik_core::ids::ActorRef::parse("room/lobby").unwrap(),
            request,
            pb::ConnectionProtocol::Websocket,
            None,
            None,
            false,
        )
        .unwrap();
    assert!(p.rt.block_on(waiter.wait()).unwrap().committed());
    let warnings = kronik_fork::proposal::connection_warnings(&p.node, &[bare, handles]);
    assert_eq!(
        warnings,
        [
            "kind room has 1 open connection; the new code does not handle connections, so \
          their frames will fail"
        ]
    );
}

const REVIEW_EVERY_CHANGE: &str = "[[rule]]\nname = \"any-change\"\nwhen = \"diff.summary.changed\"\naction = \"require_approval\"\n";

/// The quickstart's step 7: a proposal evaluated under the default policy
/// (allow), then a policy that requires an approval for any change, then
/// `approve` and `promote`. The approval answers the policy in force when
/// it was given, so it covers the promote. The other order keeps its
/// guard: an approval given under the lenient policy does not cover a
/// stricter one set after it.
#[test]
fn an_approval_answers_the_policy_in_force_when_it_was_given() {
    for approve_first in [false, true] {
        let dir = tempdir();
        let p = Proc::start(dir.path());
        for _ in 0..3 {
            p.http("a", "increment", "");
        }
        let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
        let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
        assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
        let set_policy = || {
            p.rt.block_on(
                p.node
                    .set_policy(REVIEW_EVERY_CHANGE, audit(), false, p.owner()),
            )
            .unwrap();
        };
        let approve = || {
            p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
                .unwrap()
                .0
        };
        if approve_first {
            assert_eq!(approve().outcome, "allow");
            set_policy();
            let err =
                p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
                    .unwrap_err();
            assert_eq!(err.code, ErrorCode::ApprovalRequired, "{}", err.message);
        } else {
            set_policy();
            let approved = approve();
            assert_eq!(approved.outcome, "require_approval");
            assert_eq!(
                props_get(&p, &props, &prop.id).policy["outcome"],
                "require_approval"
            );
            let r =
                p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
                    .unwrap();
            assert!(r.epoch > 0);
        }
    }
}

/// Issue #1187: an approval is for the diff the reviewer read. A real
/// promote that catch-up refuses replaces the diff before it answers
/// `APPROVAL_REQUIRED`; an approve that then names the diff read before is
/// refused with nothing recorded, as a dry run is. The diff it names is the
/// hash of what `diff` serves, which is what a page or a client shows.
#[test]
fn an_approve_that_names_a_diff_the_proposal_no_longer_holds_is_refused() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    p.rt.block_on(
        p.node
            .set_policy(REVIEW_EVERY_CHANGE, audit(), false, p.owner()),
    )
    .unwrap();
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    p.settle();
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    let read = props_get(&p, &props, &prop.id).diff_hash;
    assert_eq!(read, prop.diff_hash);
    let shown = p.rt.block_on(props.diff(&prop.id, false, false)).unwrap();
    assert_eq!(kronik_fork::diff::diff_hash(&shown), read);

    // Traffic arrives, and a real promote catches up and is refused: the
    // diff it built is now the proposal's.
    p.http("a", "increment", "");
    p.settle();
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired, "{}", err.message);
    let current = props_get(&p, &props, &prop.id).diff_hash;
    assert_ne!(current, read, "catch-up did not change the diff");

    let approve = |dry_run: bool, diff_hash: Option<&str>| {
        p.rt.block_on(props.approve(&prop.id, audit(), dry_run, diff_hash, None, p.owner()))
    };
    // From the stale read, real and dry run alike: refused, and it says
    // the diff changed and which one it now is.
    for dry_run in [false, true] {
        let err = approve(dry_run, Some(read.as_str())).unwrap_err();
        assert_eq!(err.code, ErrorCode::ApprovalDiffMismatch, "{}", err.message);
        assert!(err.message.contains("changed"), "{}", err.message);
        for hash in [&read, &current] {
            assert!(err.message.contains(hash.as_str()), "{}", err.message);
        }
    }
    assert_eq!(
        approve(false, Some("b3:0000")).unwrap_err().code,
        ErrorCode::ApprovalDiffMismatch
    );
    assert!(
        p.node.store().db().approvals(&prop.id).unwrap().is_empty(),
        "a refused approve recorded an approval"
    );
    let after = props_get(&p, &props, &prop.id);
    assert_eq!(
        (after.status.as_str(), after.approved.as_ref()),
        ("evaluated", None)
    );

    // The current diff: a dry run validates and records nothing, and the
    // real one is recorded for it.
    let (approved, _) = approve(true, Some(current.as_str())).unwrap();
    assert_eq!(approved.diff_hash, current);
    assert!(
        p.node.store().db().approvals(&prop.id).unwrap().is_empty(),
        "a dry run recorded an approval"
    );
    let (approved, lsn) = approve(false, Some(current.as_str())).unwrap();
    assert_eq!(
        (approved.diff_hash.as_str(), lsn > 0),
        (current.as_str(), true)
    );
    let approvals = p.node.store().db().approvals(&prop.id).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(
        format!("b3:{}", kronik_core::ids::hex(&approvals[0].1.diff_hash)),
        current
    );
    assert_eq!(
        props_get(&p, &props, &prop.id).status,
        "approved",
        "the approval is for the current diff, so it holds"
    );
    let r =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap();
    assert!(r.epoch > 0);
}

/// A request that names no diff, as a released client sends, approves the
/// proposal's current diff.
#[test]
fn an_approve_that_names_no_diff_approves_the_current_one() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-body-v2", DiffOptions::default());
    let (approved, _) =
        p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
            .unwrap();
    assert_eq!(approved.diff_hash, prop.diff_hash);
    assert_eq!(p.node.store().db().approvals(&prop.id).unwrap().len(), 1);
}

/// Issue #1607: a promote whose switch gives up after catch-up (here its
/// request is revoked while it waits for the deploy lock) leaves the
/// proposal describing the diff file it saved. An approve that names no
/// diff then records that file, its hash and its verified LSN, in the log
/// and on the proposal, and a promote that needs an approval uses it.
#[test]
fn a_promote_whose_switch_gives_up_leaves_the_proposal_on_the_saved_diff() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    assert_eq!(prop.policy["outcome"], "allow", "{}", prop.policy);
    let file = dir.path().join("branches").join(&prop.id).join("diff.json");
    let before = std::fs::read(&file).unwrap();
    // Main moves on, so catch-up builds another diff.
    p.http("a", "increment", "");
    p.settle();
    // A rebase pause holds the deploy lock: the switch waits for it.
    let lock =
        p.rt.block_on(p.node.rebase_pause(Duration::from_secs(10), p.owner()))
            .unwrap();
    let request = revocable::Revocable::new();
    let promote = p.rt.spawn({
        let (props, id, lease) = (props.clone(), prop.id.clone(), request.lease());
        async move { props.promote(&id, audit(), false, lease).await }
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::fs::read(&file).unwrap() == before
        && !promote.is_finished()
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    request.revoke();
    let err = p.rt.block_on(promote).unwrap().unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthenticated, "{err}");
    drop(lock);

    let after = props_get(&p, &props, &prop.id);
    let bytes = std::fs::read(&file).unwrap();
    let d: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(after.diff_hash, kronik_fork::diff::diff_hash(&bytes));
    assert_eq!(after.summary, d["summary"]);
    assert_eq!(
        after.verified_through_lsn,
        d["summary"]["verified_through_lsn"]
    );
    assert!(
        after.verified_through_lsn > prop.verified_through_lsn,
        "catch-up did not move the verified LSN: {after:?}"
    );

    // The policy now wants an approval, and the approve names no diff.
    p.rt.block_on(
        p.node
            .set_policy(REVIEW_EVERY_CHANGE, audit(), false, p.owner()),
    )
    .unwrap();
    let (approved, verified) =
        p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
            .unwrap();
    assert_eq!(
        (approved.diff_hash.as_str(), verified),
        (after.diff_hash.as_str(), after.verified_through_lsn)
    );
    let approvals = p.node.store().db().approvals(&prop.id).unwrap();
    assert_eq!(approvals.len(), 1);
    let logged = &approvals[0].1;
    assert_eq!(
        format!("b3:{}", kronik_core::ids::hex(&logged.diff_hash)),
        after.diff_hash
    );
    assert_eq!(logged.verified_through_lsn, after.verified_through_lsn);
    assert_eq!(
        props_get(&p, &props, &prop.id).approved.unwrap().diff_hash,
        after.diff_hash
    );

    let r =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap();
    assert!(r.epoch > 0);
}

/// Issue #1608: a promote whose process stops once its Deployment is
/// applied, before the promote returns, comes back promoted on the diff it
/// switched on, with the deployment's verified LSN. On the older order the
/// diff was saved after the switch, so a process stopped there left the
/// diff promote started from: the proposal then takes the deployment's
/// verified LSN and says the diff file is older.
#[test]
fn a_promote_stopped_after_its_switch_is_checked_against_the_deployment() {
    let dir = tempdir();
    let hold = Arc::new(kronik_sched::SwitchHold::default());
    let p = Proc::start_with(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            test_hold_switch: Some(hold.clone()),
            ..NodeConfig::default()
        },
    );
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose(&p, &props, "counter-step2", DiffOptions::default());
    let branch = dir.path().join("branches").join(&prop.id);
    let started = |name: &str| std::fs::read(branch.join(name)).unwrap();
    let (meta_before, diff_before) = (started("proposal.json"), started("diff.json"));
    // Main moves on, so catch-up builds another diff.
    p.http("a", "increment", "");
    p.settle();
    // The process stops while the applied switch is parked.
    p.rt.block_on(async {
        let parked = async {
            while hold.parked.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            biased;
            _ = parked => {}
            r = props.promote(&prop.id, audit(), false, p.owner()) => panic!("finished: {r:?}"),
        }
    });
    drop(props);
    drop(p);

    let restart = || {
        let p = Proc::reopen(dir.path());
        let props = Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap();
        let (lsn, d) = last_deployment(&p);
        assert_eq!(
            (d.proposal_id.as_str(), d.cause),
            (prop.id.as_str(), pb::DeploymentCause::Promote as i32)
        );
        let got = props_get(&p, &props, &prop.id);
        assert_eq!(got.status, "promoted", "{got:?}");
        let promoted = got.promoted.clone().unwrap();
        assert_eq!((promoted.epoch, promoted.lsn), (d.epoch, lsn));
        assert_eq!(got.verified_through_lsn, d.verified_through_lsn);
        let bytes = std::fs::read(branch.join("diff.json")).unwrap();
        let file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(got.diff_hash, kronik_fork::diff::diff_hash(&bytes));
        assert_eq!(got.summary, file["summary"]);
        let warnings = props.warnings(&got);
        (got, d, warnings)
    };
    // The diff saved before the switch is the one the deployment names.
    let (got, d, warnings) = restart();
    assert!(
        d.verified_through_lsn > prop.verified_through_lsn,
        "catch-up did not move the verified LSN: {d:?}"
    );
    assert_eq!(got.summary["verified_through_lsn"], d.verified_through_lsn);
    assert!(
        !warnings.iter().any(|w| w.contains("saved diff")),
        "{warnings:?}"
    );

    // The older order: the files promote started from.
    std::fs::write(branch.join("proposal.json"), meta_before).unwrap();
    std::fs::write(branch.join("diff.json"), diff_before).unwrap();
    let (got, d, warnings) = restart();
    assert_eq!(got.diff_hash, prop.diff_hash);
    assert_eq!(
        got.summary["verified_through_lsn"],
        prop.verified_through_lsn
    );
    assert!(
        warnings.iter().any(|w| w.contains(&format!(
            "covers main through lsn {} only: the switch verified through lsn {}",
            prop.verified_through_lsn, d.verified_through_lsn
        ))),
        "{warnings:?}"
    );
}

fn propose_small_window(p: &Proc, props: &Arc<Proposals>) -> Proposal {
    let rules = r#"
        [[rule]]
        name = "review-larger-window"
        when = "diff.summary.root_inputs > 3"
        action = "require_approval"
    "#;
    p.rt.block_on(p.node.set_policy(rules, audit(), false, p.owner()))
        .unwrap();
    for _ in 0..3 {
        p.http("a", "increment", "");
    }
    let prop = propose(p, props, "counter-step2", DiffOptions::default());
    assert_eq!(prop.policy["outcome"], "allow");
    prop
}

/// Issues #1708 and #1798: a proposal and a real promote's catch-up over
/// it. The policy allows the first three inputs and requires approval
/// once catch-up includes the fourth. The refused promote saves that diff.
/// Returns the proposal as made, its original `diff.json` and
/// `proposal.json`, and the catch-up's `diff.json`.
fn caught_up(
    p: &Proc,
    props: &Arc<Proposals>,
    dir: &std::path::Path,
) -> (Proposal, Vec<u8>, Vec<u8>, Vec<u8>) {
    let prop = propose_small_window(p, props);
    let branch = dir.join("branches").join(&prop.id);
    let made = std::fs::read(branch.join("diff.json")).unwrap();
    let before = std::fs::read(branch.join("proposal.json")).unwrap();
    p.http("a", "increment", "");
    p.settle();
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired, "{err}");
    let diff = std::fs::read(branch.join("diff.json")).unwrap();
    assert_ne!(diff, made, "catch-up did not change the diff");
    (prop, made, before, diff)
}

/// Issue #1708: a proposal describes the `diff.json` on disk. A process
/// that stops after a promote replaced `diff.json` and before it replaced
/// `proposal.json` leaves the catch-up's diff beside the previous proposal.
/// The proposal takes that file's hash, summary, policy and verified LSN,
/// and no sample, since its sample was the other diff's: as loaded, so a list
/// shows it, and on a read in a running process whose record went ahead of
/// its file. `diff show` then prints the hash of the body it shows, and an
/// approval and an approval request name that file.
#[test]
fn a_proposal_takes_the_diff_file_saved_without_it() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let (prop, made, before, diff) = caught_up(&p, &props, dir.path());
    let branch = dir.path().join("branches").join(&prop.id);
    let policy = props_get(&p, &props, &prop.id).policy;
    assert_eq!(policy["outcome"], "require_approval");

    // In the running process, a record ahead of its file (a diff.json
    // write that failed after promote moved the record on): a read brings
    // the record back to the file, here the one the proposal was made with.
    std::fs::write(branch.join("diff.json"), &made).unwrap();
    // A direct Markdown read can come before the proposal is reconciled.
    let md = p.rt.block_on(props.diff(&prop.id, true, false)).unwrap();
    assert!(
        String::from_utf8(md)
            .unwrap()
            .contains("- Policy: **allow**")
    );
    let got = props_get(&p, &props, &prop.id);
    assert_eq!(got.policy, prop.policy);
    assert_eq!(
        (
            got.diff_hash.as_str(),
            got.verified_through_lsn,
            &got.summary,
            got.sampled.as_ref()
        ),
        (
            prop.diff_hash.as_str(),
            prop.verified_through_lsn,
            &prop.summary,
            None
        )
    );

    // The crash: the catch-up's diff.json beside the proposal.json from
    // before the promote.
    std::fs::write(branch.join("diff.json"), &diff).unwrap();
    std::fs::write(branch.join("proposal.json"), &before).unwrap();
    drop(props);
    drop(p);
    let p = Proc::reopen(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let hash = kronik_fork::diff::diff_hash(&diff);
    let file: serde_json::Value = serde_json::from_slice(&diff).unwrap();
    let verified = file["summary"]["verified_through_lsn"].as_u64().unwrap();
    assert!(verified > prop.verified_through_lsn, "{}", file["summary"]);
    let on_the_file = |got: &Proposal| {
        assert_eq!(got.policy, policy);
        assert_eq!(
            (
                got.diff_hash.as_str(),
                got.verified_through_lsn,
                got.sampled.as_ref()
            ),
            (hash.as_str(), verified, None),
            "{got:?}"
        );
    };
    // As loaded, before any read reconciles it, and as written back.
    let listed = p.rt.block_on(props.list());
    let listed = listed.iter().find(|l| l.id == prop.id).unwrap();
    on_the_file(listed);
    assert_eq!(listed.summary, file["summary"]);
    on_the_file(
        &serde_json::from_slice(&std::fs::read(branch.join("proposal.json")).unwrap()).unwrap(),
    );
    for rendered in [
        p.rt.block_on(props.diff(&prop.id, true, false)).unwrap(),
        p.rt.block_on(props.diff_summary(&prop.id)).unwrap(),
    ] {
        let markdown = String::from_utf8(rendered).unwrap();
        let line = markdown
            .lines()
            .find(|l| l.starts_with("- Policy:"))
            .unwrap();
        assert!(
            line.contains("require_approval") && line.contains("review-larger-window"),
            "{line}"
        );
    }
    let got = props_get(&p, &props, &prop.id);
    on_the_file(&got);
    assert_eq!(got.status, "evaluated");
    assert_eq!(
        p.rt.block_on(props.diff(&prop.id, false, false)).unwrap(),
        diff
    );

    let logged = |lsn: u64| {
        let (_, a) = p
            .node
            .store()
            .db()
            .approvals(&prop.id)
            .unwrap()
            .into_iter()
            .find(|(l, _)| *l == lsn)
            .unwrap();
        (
            format!("b3:{}", kronik_core::ids::hex(&a.diff_hash)),
            a.verified_through_lsn,
        )
    };
    let (lsn, _, _) =
        p.rt.block_on(props.request_approval(&prop.id, audit(), false, p.owner()))
            .unwrap();
    assert_eq!(logged(lsn), (hash.clone(), verified));
    // `approve --diff-hash` of the hash shown is accepted, and an approve
    // that names no diff records that hash in the log and on the proposal,
    // with no sample.
    p.rt.block_on(props.approve(&prop.id, audit(), true, Some(&hash), None, p.owner()))
        .unwrap();
    let (approved, approved_through) =
        p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
            .unwrap();
    assert_eq!(
        (
            approved.diff_hash.as_str(),
            approved.sampled.as_ref(),
            approved_through
        ),
        (hash.as_str(), None, verified)
    );
    assert_eq!(logged(approved.lsn), (hash.clone(), verified));
    let got = props_get(&p, &props, &prop.id);
    on_the_file(&got);
    assert_eq!(got.approved, Some(approved));
}

#[test]
fn a_committed_reapproval_survives_a_restart_with_the_previous_approval_cached() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let prop = propose_small_window(&p, &props);
    let id = &prop.id;
    let (first, _) =
        p.rt.block_on(props.approve(id, audit(), false, None, None, p.owner()))
            .unwrap();
    p.http("a", "increment", "");
    p.settle();
    let promote = |dry| p.rt.block_on(props.promote(id, audit(), dry, p.owner()));
    assert_eq!(
        promote(false).unwrap_err().code,
        ErrorCode::ApprovalRequired
    );

    let (_, old_diff) = props.approvals(id).unwrap().pop().unwrap();
    p.rt.block_on(p.node.record_approval(old_diff, p.owner()))
        .unwrap();
    p.rt.block_on(props.request_approval(id, audit(), false, p.owner()))
        .unwrap();
    let caught = props_get(&p, &props, id);
    assert_ne!(caught.diff_hash, first.diff_hash);
    assert_eq!(caught.approved, Some(first));
    assert_eq!(promote(true).unwrap_err().code, ErrorCode::ApprovalRequired);

    let file = dir.path().join("branches").join(id).join("proposal.json");
    let before = std::fs::read(&file).unwrap();
    let (second, _) =
        p.rt.block_on(props.approve(id, audit(), false, Some(&caught.diff_hash), None, p.owner()))
            .unwrap();
    drop(props);
    drop(p);
    std::fs::write(&file, before).unwrap();

    let p = Proc::reopen(dir.path());
    let props = Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap();
    let recovered = props_get(&p, &props, id);
    assert_eq!(recovered.approved, Some(second));
    let saved: Proposal = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(saved.approved, recovered.approved);
    let result =
        p.rt.block_on(props.promote(id, audit(), false, p.owner()))
            .unwrap();
    assert_eq!(last_deployment(&p).0, result.lsn);
}

/// Issue #1708: an approve appended its `Approval` of the catch-up's
/// `diff.json`, and the process stopped before `proposal.json` recorded it,
/// with the proposal from before the promote still beside that file. The
/// approval the proposal recovers from the log names that file and has no
/// sample: a later catch-up diff is not promoted on the previous diff's
/// sample, and needs an approval of its own.
#[test]
fn an_approval_recovered_for_a_diff_saved_without_its_proposal_holds_for_that_diff_alone() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let (prop, _, before, diff) = caught_up(&p, &props, dir.path());
    let file: serde_json::Value = serde_json::from_slice(&diff).unwrap();
    let lsn =
        p.rt.block_on(p.node.record_approval(
            pb::Approval {
                proposal_id: prop.id.clone(),
                diff_hash: blake3::hash(&diff).as_bytes().to_vec(),
                verified_through_lsn: file["summary"]["verified_through_lsn"].as_u64().unwrap(),
                audit: Some(audit()),
                request: false,
                command: String::new(),
                verified_identity: None,
            },
            p.owner(),
        ))
        .unwrap();
    let branch = dir.path().join("branches").join(&prop.id);
    std::fs::write(branch.join("proposal.json"), &before).unwrap();
    drop(props);
    drop(p);
    let p = Proc::reopen(dir.path());
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());

    let got = props_get(&p, &props, &prop.id);
    let approved = got.approved.clone().unwrap();
    let hash = kronik_fork::diff::diff_hash(&diff);
    assert_eq!(
        (
            approved.lsn,
            approved.diff_hash.as_str(),
            approved.sampled.as_ref()
        ),
        (lsn, hash.as_str(), None)
    );
    assert_eq!(
        (got.status.as_str(), got.diff_hash.as_str()),
        ("approved", hash.as_str())
    );

    // Main moves on, and the policy still wants an approval:
    // the catch-up diff is not the approved file, and the approval has no
    // sample to cover it with.
    p.http("a", "increment", "");
    p.settle();
    let promote = || {
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
    };
    let err = promote().unwrap_err();
    assert_eq!(err.code, ErrorCode::ApprovalRequired, "{err}");
    p.rt.block_on(props.approve(&prop.id, audit(), false, None, None, p.owner()))
        .unwrap();
    assert!(promote().unwrap().epoch > 0);
}

/// Issue #1708: a running proposal's files are its job's. The job writes
/// its diff, then its record, and publishes the record after that, so a
/// read in between finds a diff file the running record does not describe.
/// The read leaves the record and the files to the job.
#[test]
fn a_read_of_a_running_proposal_leaves_its_files_to_the_job() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    // Opened before the job starts: a later open fails a running proposal.
    let other = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let (props, gate, id) = held_job(&p, dir.path());
    let branches = dir.path().join("branches");
    let made = propose(&p, &other, "counter-step2", DiffOptions::default());
    std::fs::copy(
        branches.join(&made.id).join("diff.json"),
        branches.join(&id).join("diff.json"),
    )
    .unwrap();
    let record = std::fs::read(branches.join(&id).join("proposal.json")).unwrap();
    let got = p.rt.block_on(props.get(&id)).unwrap();
    assert_eq!(
        (got.status.as_str(), got.diff_hash.as_str()),
        ("running", "")
    );
    assert_eq!(
        std::fs::read(branches.join(&id).join("proposal.json")).unwrap(),
        record
    );

    finish(&props, &gate, &id);
    let got = p.rt.block_on(props.get(&id)).unwrap();
    assert_eq!(got.status, "evaluated");
    let diff = std::fs::read(branches.join(&id).join("diff.json")).unwrap();
    assert_eq!(got.diff_hash, kronik_fork::diff::diff_hash(&diff));
}
