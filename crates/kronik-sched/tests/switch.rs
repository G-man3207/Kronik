//! Code switches and the rebase switch (ADR 0013, 0018) against the cases
//! the happy path does not show: a caller that goes away mid-switch, a
//! deployment that lands before the rebase switch, a pause past its bound,
//! a resend held by the pause, a connection resend queued across the switch.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "common/shards.rs"]
mod shards;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{Proc, audit, guest, open_request, start_proc, text_frame};
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, CodeHash, Lsn};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::{Born, CodeSwitch, Node, NodeConfig, SwitchHold, start_local};

/// A fresh live operator lease for the fixture's own operations.
fn owner(node: &Node) -> kronik_core::authority::AuthLease {
    node.local_operator_authority().unwrap()
}

/// A node whose code switches park on `hold` (deploys do not), with `name`
/// deployed (epoch 1).
async fn node(dir: &std::path::Path, name: &str) -> (Arc<Node>, Arc<SwitchHold>) {
    let hold = Arc::new(SwitchHold::default());
    let env = Env::real(tokio::runtime::Handle::current());
    let config = NodeConfig {
        concurrency: 8,
        test_hold_switch: Some(hold.clone()),
        ..NodeConfig::default()
    };
    let node = start_local(env, dir, config).await.unwrap();
    node.deploy(&guest(name), audit(), false, owner(&node))
        .await
        .unwrap();
    (node, hold)
}

async fn version(node: &Node, name: &str) -> pb::KindVersion {
    let bytes = guest(name);
    let (hash, _, manifest) = node.prepare_code(&bytes, true, owner(node)).await.unwrap();
    pb::KindVersion {
        kind: manifest.kind.clone(),
        code_hash: hash.0.to_vec(),
        schema_version: manifest.schema_version,
        manifest: Some(manifest),
        code_size: bytes.len() as u64,
    }
}

fn promote(node: &Node, v: pb::KindVersion) -> CodeSwitch {
    CodeSwitch {
        kinds: vec![v],
        pinned: vec![],
        cause: pb::DeploymentCause::Promote,
        verified_through_lsn: node.applied_lsn(),
        proposal_id: "p-test".into(),
        rollback_of_epoch: 0,
    }
}

/// Promotes `name` with its hold released at once; the new epoch.
async fn promote_now(node: &Node, hold: &SwitchHold, name: &str) -> u64 {
    let v = version(node, name).await;
    hold.release.add_permits(1);
    node.switch_code(promote(node, v), audit(), false, owner(node))
        .await
        .unwrap()
        .0
}

/// Waits for `f`. The condition ends the wait; the attempts only bound a
/// condition that never comes true, and are far more than a loaded machine
/// needs (the commits behind these conditions take a group-commit window each).
async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..6_000 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what} never happened");
}

fn deployed_hash(node: &Node) -> Vec<u8> {
    node.deployed("counter").unwrap().code_hash
}

/// The rebase of the newest deployment, `epoch`: (switch, kinds, not_after).
async fn prepare_rebase(
    node: &Node,
    id: &str,
    epoch: u64,
) -> (pb::RebaseSwitch, Vec<pb::KindVersion>, Lsn) {
    let deployments = node.store().db().deployments().unwrap();
    let (dlsn, _) = deployments.iter().find(|(_, d)| d.epoch == epoch).unwrap();
    let before = deployments
        .iter()
        .rfind(|(_, d)| d.epoch < epoch)
        .map(|(_, d)| d.kinds.clone())
        .unwrap();
    let base = dlsn - 1;
    node.rebase_prepare(id, base, owner(node)).await.unwrap();
    let sw = pb::RebaseSwitch {
        base_lsn: base,
        rolled_back_epoch: epoch,
        verified_through_lsn: node.applied_lsn(),
        ..Default::default()
    };
    (sw, before, node.applied_lsn())
}

/// The same participant log and no coordinator reply. Only the durable
/// decision, not a local timeout or a change of leaders, separates the cases.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prepared_leader_recovers_commit_or_abort_from_the_log() {
    use kronik_sched::{RebaseCommand, RebaseOp};
    for commit in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let two = shards::Two::start(dir.path()).await;
        for name in ["counter", "counter-step2"] {
            two.zero
                .deploy(&guest(name), audit(), false, owner(&two.zero))
                .await
                .unwrap();
            two.copy().await;
        }
        let heads = [two.zero.applied_lsn(), two.one.applied_lsn()];
        let attempt = "attempt";
        let command = |shard: u32, op: RebaseOp| {
            let through = heads[shard as usize];
            let mut sw = pb::RebaseSwitch {
                rolled_back_epoch: 2,
                base_lsn: through - 1,
                verified_through_lsn: through,
                diff_hash: "b3:reviewed".into(),
                audit: Some(audit()),
                ..Default::default()
            };
            sw.deployment = Some(pb::Deployment {
                epoch: 3,
                verified_shards: heads.to_vec(),
                verified_through_lsn: through,
                kinds: two.zero.store().db().deployments().unwrap()[0]
                    .1
                    .kinds
                    .clone(),
                proposal_id: "r-test".into(),
                rollback_of_epoch: 2,
                cause: pb::DeploymentCause::Rollback as i32,
                audit: Some(audit()),
                ..Default::default()
            });
            RebaseCommand {
                shard,
                op: op as i32,
                attempt: attempt.into(),
                proposal: "r-test".into(),
                epoch: 2,
                remaining_ms: 1000,
                switch: Some(sw),
                ..Default::default()
            }
        };
        let pause = two
            .zero
            .begin_cluster_rebase(attempt.into(), Duration::from_secs(5), owner(&two.zero))
            .await
            .unwrap();
        for op in [RebaseOp::Freeze, RebaseOp::Prepare] {
            two.zero
                .send_rebase(command(1, op), owner(&two.zero))
                .await
                .unwrap();
        }
        let request = |one: Arc<Node>| async move {
            one.send(
                ActorRef::new("counter", "one").unwrap(),
                common::msg("increment", ""),
                audit(),
                false,
                owner(&one),
            )
            .await
        };
        let err = tokio::time::timeout(Duration::from_secs(5), request(two.one.clone()))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        if commit {
            pause
                .decide(command(0, RebaseOp::Prepare), owner(&two.zero))
                .await
                .unwrap();
        } else {
            drop(pause);
        }
        let expected = two.zero.deployed("counter").unwrap().code_hash;
        let weak = [Arc::downgrade(&two.zero), Arc::downgrade(&two.one)];
        two.zero.halt("leadership lost".into());
        two.one.halt("leadership lost".into());
        drop(two);
        wait_until("both leaders stopped", || {
            weak.iter().all(|w| w.upgrade().is_none())
        })
        .await;
        kronik_sched::snapshots::discard_state(&dir.path().join("shards/1"), "main").unwrap();
        let two = shards::Two::start(dir.path()).await;
        assert_eq!(
            request(two.one.clone()).await.unwrap_err().code,
            ErrorCode::Unavailable
        );
        two.one.resolve_prepared().await.unwrap();
        assert_eq!(
            two.one.store().db().prepared_rebase().unwrap().is_some(),
            commit
        );
        two.copy().await;
        assert_eq!(deployed_hash(&two.one), expected);
        assert_eq!(two.one.epoch(), if commit { 3 } else { 2 });
        assert!(two.one.store().db().prepared_rebase().unwrap().is_none());
    }
}

/// Prepares and pauses the rebase `id` of `epoch`, starts a resend of
/// `dead` that parks after its dead-letter check, and runs the whole
/// rebase switch while it is parked. Returns the parked resend, which
/// goes on at `hold.resend_release`, and `hold.arrived` as it was before
/// the resend started.
async fn resend_parked_across_rebase(
    node: &Arc<Node>,
    hold: &SwitchHold,
    id: &str,
    epoch: u64,
    dead: Lsn,
) -> (
    tokio::task::JoinHandle<Result<Option<kronik_sched::TurnResult>, ApiError>>,
    usize,
) {
    let (sw, kinds, not_after) = prepare_rebase(node, id, epoch).await;
    let pause = node
        .rebase_pause(Duration::from_secs(5), owner(node))
        .await
        .unwrap();
    let started = hold.arrived.load(Ordering::SeqCst);
    hold.park_resend.store(true, Ordering::SeqCst);
    let resend = {
        let node = node.clone();
        tokio::spawn(async move { node.resend(dead, audit(), false, owner(&node)).await })
    };
    wait_until("the resend parks after its check", || {
        hold.resend_parked.load(Ordering::SeqCst) == 1
    })
    .await;
    // The whole switch happens while it is parked: when it goes on, the
    // pause is over and the state is the rebased one.
    hold.release.add_permits(1);
    node.rebase_switch(pause, id, sw, kinds, not_after, audit(), owner(node))
        .await
        .unwrap();
    (resend, started)
}

/// A set switch whose caller goes away after its record is committed
/// still installs its code: the switch runs on a task of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_set_switch_still_installs_its_code() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let v = version(&node, "counter-step2").await;
    let switch = {
        let node = node.clone();
        let v = v.clone();
        tokio::spawn(async move {
            node.switch_code(promote(&node, v), audit(), false, owner(&node))
                .await
        })
    };
    wait_until("the switch parks", || {
        hold.parked.load(Ordering::SeqCst) == 1
    })
    .await;
    switch.abort();
    let _ = switch.await;
    hold.release.add_permits(1);
    // A switch publishes its epoch after its code: wait for the epoch.
    wait_until("the switch is done", || node.epoch() == 2).await;
    assert_eq!(deployed_hash(&node), v.code_hash);
    // The deploy lock is free again.
    promote_now(&node, &hold, "counter").await;
}

/// The same for the rebase switch: the code, the reload and the end of the
/// pause all happen though the caller went away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_rebase_switch_still_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let old = deployed_hash(&node);
    let epoch = promote_now(&node, &hold, "counter-step2").await;
    let (sw, kinds, not_after) = prepare_rebase(&node, "r-cancel", epoch).await;
    let pause = node
        .rebase_pause(Duration::from_secs(5), owner(&node))
        .await
        .unwrap();
    let switch = {
        let node = node.clone();
        tokio::spawn(async move {
            node.rebase_switch(
                pause,
                "r-cancel",
                sw,
                kinds,
                not_after,
                audit(),
                owner(&node),
            )
            .await
        })
    };
    wait_until("the switch parks", || {
        hold.parked.load(Ordering::SeqCst) == 2
    })
    .await;
    switch.abort();
    let _ = switch.await;
    hold.release.add_permits(1);
    wait_until("the switch is done", || node.epoch() == epoch + 1).await;
    assert_eq!(deployed_hash(&node), old);
    assert_eq!(
        node.rebase_staged_to("r-cancel"),
        None,
        "the shadow is gone"
    );
    assert!(node.last_rebase().unwrap().is_some());
    // The pause ended.
    drop(node.drain(Duration::from_secs(5)).await.unwrap());
}

/// A deployment after the rolled-back one, before the switch: the switch
/// refuses instead of silently reverting it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebase_switch_refuses_after_a_later_deployment() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let epoch = promote_now(&node, &hold, "counter-step2").await;
    let (sw, kinds, not_after) = prepare_rebase(&node, "r-late", epoch).await;
    promote_now(&node, &hold, "counter-body-v2").await;
    let pause = node
        .rebase_pause(Duration::from_secs(5), owner(&node))
        .await
        .unwrap();
    // Without the re-check the switch would commit and park on the hold:
    // a permit lets it finish, so the test fails instead of hanging.
    hold.release.add_permits(1);
    let err = node
        .rebase_switch(pause, "r-late", sw, kinds, not_after, audit(), owner(&node))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProposalStale, "{err}");
    assert_eq!(node.last_rebase().unwrap(), None, "nothing was switched");
}

/// Nothing is staged once the pause's bound has passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_staged_after_the_pause_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let epoch = promote_now(&node, &hold, "counter-step2").await;
    let (_, _, not_after) = prepare_rebase(&node, "r-late", epoch).await;
    let pause = node
        .rebase_pause(Duration::from_millis(20), owner(&node))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(pause.remaining().is_zero());
    let turn = pb::TurnRecord {
        execution_id: "x".into(),
        actor: Some(pb::ActorRef {
            kind: "counter".into(),
            key: "z".into(),
        }),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    };
    let head = node.applied_lsn();
    let err = node
        .rebase_stage(
            "r-late",
            vec![(head, turn, Born::Lsn(head))],
            not_after,
            Some(&pause),
            owner(&node),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProposalStale, "{err}");
    assert_eq!(node.applied_lsn(), head, "nothing was written");
}

/// A resend that checked its dead letter before the rebase switch and is
/// queued after it (stopped in between by the hold) does not run on the
/// rebased state, which no longer has the dead letter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resend_queued_after_the_switch_for_a_dead_letter_it_removed_does_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let epoch = promote_now(&node, &hold, "counter-step2").await;
    let failed = node
        .send(
            ActorRef::parse("counter/a").unwrap(),
            pb::Message {
                name: "fail".into(),
                content_type: "text/plain".into(),
                ..Default::default()
            },
            audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap()
        .unwrap();
    let dead = failed.turn_id.lsn;
    let (resend, started) = resend_parked_across_rebase(&node, &hold, "r-late", epoch, dead).await;
    assert!(node.store().db().dead_letter(dead).unwrap().is_none());
    hold.resend_release.add_permits(1);
    let r: Result<_, ApiError> = resend.await.unwrap();
    assert_eq!(r.unwrap_err().code, ErrorCode::DeadLetterNotFound);
    assert_eq!(
        hold.arrived.load(Ordering::SeqCst),
        started,
        "the resend ran"
    );
    assert!(node.store().db().dead_letters(0, 100).unwrap().is_empty());
}

/// A resend held by the pause whose dead letter the rebased state no
/// longer has is dropped at the switch, not run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_resend_of_a_dead_letter_gone_by_the_switch_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let epoch = promote_now(&node, &hold, "counter-step2").await;
    // A dead letter after the fork point: the rebase (no turns) drops it.
    let failed = node
        .send(
            ActorRef::parse("counter/a").unwrap(),
            pb::Message {
                name: "fail".into(),
                content_type: "text/plain".into(),
                ..Default::default()
            },
            audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap()
        .unwrap();
    let dead = failed.turn_id.lsn;
    assert!(node.store().db().dead_letter(dead).unwrap().is_some());
    let (sw, kinds, not_after) = prepare_rebase(&node, "r-dead", epoch).await;
    let pause = node
        .rebase_pause(Duration::from_secs(5), owner(&node))
        .await
        .unwrap();
    let started = hold.arrived.load(Ordering::SeqCst);
    let held = hold.drain_held.load(Ordering::SeqCst);
    // The resend is polled once, here: it checks its dead letter and queues
    // behind the pause before the poll returns, so the switch finds it held
    // whatever the scheduler does. A spawned task, even after a sleep, can
    // be started late enough to check the dead letter before the switch and
    // queue after it, when the pause is over and the state is the rebased one.
    let mut resend = Box::pin(node.resend(dead, audit(), false, owner(&node)));
    let polled = std::future::poll_fn(|cx| std::task::Poll::Ready(resend.as_mut().poll(cx))).await;
    assert!(polled.is_pending(), "held by the pause: {polled:?}");
    wait_until(
        "the worker leaving the resend to the pause, or its turn",
        || {
            hold.drain_held.load(Ordering::SeqCst) > held
                || hold.arrived.load(Ordering::SeqCst) != started
        },
    )
    .await;
    assert_eq!(hold.arrived.load(Ordering::SeqCst), started, "a turn ran");
    hold.release.add_permits(1);
    node.rebase_switch(pause, "r-dead", sw, kinds, not_after, audit(), owner(&node))
        .await
        .unwrap();
    assert!(
        node.store().db().dead_letter(dead).unwrap().is_none(),
        "the rebased state has no such dead letter"
    );
    let r: Result<_, ApiError> = resend.await;
    assert_eq!(r.unwrap_err().code, ErrorCode::DeadLetterNotFound);
    assert_eq!(
        hold.arrived.load(Ordering::SeqCst),
        started,
        "the resend ran"
    );
    assert!(node.store().db().dead_letters(0, 100).unwrap().is_empty());
}

/// Opens a room connection and fails one frame; that dead letter's LSN.
async fn fail_frame(node: &Node) -> Lsn {
    let (id, waiter) = node
        .connection_open(
            ActorRef::parse("room/lobby").unwrap(),
            open_request("lobby", "user=ada"),
            pb::ConnectionProtocol::Websocket,
            None,
            None,
            false,
        )
        .unwrap();
    let opened = waiter.wait().await.unwrap();
    assert!(opened.committed(), "{opened:?}");
    kronik_sched::connections::RecordingTransport::attach(node.hub(), &id).unwrap();
    node.hub().incoming(&id, text_frame("fail")).await;
    wait_until("the frame's dead letter", || {
        !node.store().db().dead_letters(0, 10).unwrap().is_empty()
    })
    .await;
    let letters = node.store().db().dead_letters(0, 10).unwrap();
    assert_eq!(letters.len(), 1, "{letters:?}");
    letters[0].lsn
}

/// Turns of `room/lobby` whose connection input resends `of`.
async fn connection_resends(node: &Node, of: &str) -> usize {
    let refs = node
        .store()
        .db()
        .history("room", "lobby", None, 100)
        .unwrap();
    let mut n = 0;
    for t in refs {
        let committed = node.read_record(t.lsn).await.unwrap().unwrap();
        let Record::TurnRecord(turn) = committed.record else {
            continue;
        };
        if let Some(pb::input::Kind::Connection(c)) = turn.input.and_then(|i| i.kind)
            && c.resend_of == of
        {
            n += 1;
        }
    }
    n
}

/// A connection resend that checked its dead letter before the rebase
/// switch and is queued after it does not run: the rebased state no longer
/// has the letter (m13-rebase §3), same as a message resend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_resend_queued_after_the_switch_does_not_run_when_the_letter_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "room").await;
    let epoch = promote_now(&node, &hold, "room-fmt2").await;
    let dead = fail_frame(&node).await;
    let (resend, started) = resend_parked_across_rebase(&node, &hold, "r-conn", epoch, dead).await;
    assert!(node.store().db().dead_letter(dead).unwrap().is_none());
    hold.resend_release.add_permits(1);
    let r: Result<_, ApiError> = resend.await.unwrap();
    let err = r.unwrap_err();
    assert_eq!(err.code, ErrorCode::DeadLetterNotFound, "{err}");
    assert!(err.message.contains("gone"), "{err}");
    assert_eq!(
        hold.arrived.load(Ordering::SeqCst),
        started,
        "the resend ran"
    );
    assert!(node.store().db().dead_letters(0, 100).unwrap().is_empty());
}

/// The same window, when the rebased state still has the letter: the
/// resend runs once and is not applied again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_resend_queued_after_the_switch_runs_once_when_the_letter_remains() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "room").await;
    let dead = fail_frame(&node).await;
    let epoch = promote_now(&node, &hold, "room-fmt2").await;
    let (resend, _started) = resend_parked_across_rebase(&node, &hold, "r-kept", epoch, dead).await;
    assert!(
        node.store().db().dead_letter(dead).unwrap().is_some(),
        "the rebased state still has the letter"
    );
    hold.resend_release.add_permits(1);
    let r: Result<_, ApiError> = resend.await.unwrap();
    let turn = r.expect("the letter remained").expect("not a dry run");
    assert_eq!(
        node.store()
            .db()
            .dead_letter(dead)
            .unwrap()
            .unwrap()
            .resent_as,
        Some(turn.turn_id.lsn)
    );
    assert_eq!(
        connection_resends(&node, &format!("main:{dead}")).await,
        1,
        "the resend ran once"
    );
}

/// Re-review #3 (v0.1): a configuration change whose caller goes away while
/// its record is being committed is still applied in memory (configuration,
/// epoch, privacy mode), on a task that holds the deploy lock; the next
/// change gets the next epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_configuration_change_is_still_applied() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let config = NodeConfig {
        concurrency: 8,
        group_commit_window: Some(Duration::from_millis(1000)),
        ..NodeConfig::default()
    };
    let node = start_local(env, dir.path(), config).await.unwrap();
    node.deploy(&guest("counter"), audit(), false, owner(&node))
        .await
        .unwrap();
    let before = node.applied_lsn();
    let task = {
        let node = node.clone();
        tokio::spawn(async move {
            node.grant(
                "counter",
                "http:example.com",
                None,
                None,
                kronik_effects::InForks::Recorded,
                audit(),
                false,
                owner(&node),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    task.abort();
    let _ = task.await;
    wait_until("the grant is applied", || node.applied_lsn() > before).await;
    wait_until("the grant is in memory", || {
        node.config_now()
            .grant("counter", "http:example.com")
            .is_some()
    })
    .await;
    assert_eq!(node.epoch(), 2);
    // The first change's task goes on after it has applied the change: it
    // recertifies the secret inventory and gives the deploy lock back when
    // that is done. A second change that begins before waits for the lock,
    // and cancelling it there cancels a change that has not begun, which is
    // never made. A dry run takes the lock and gives it back: wait for it.
    node.set_privacy_mode(pb::PrivacyState::Off, audit(), true, owner(&node))
        .await
        .unwrap();

    let before = node.applied_lsn();
    let task = {
        let node = node.clone();
        tokio::spawn(async move {
            node.set_privacy_mode(pb::PrivacyState::On, audit(), false, owner(&node))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    task.abort();
    let _ = task.await;
    wait_until("the mode is applied", || node.applied_lsn() > before).await;
    wait_until("the mode is in memory", || {
        node.privacy_mode().0 == pb::PrivacyState::On
    })
    .await;
    assert_eq!(node.epoch(), 3);
    // The deploy lock is free, and the next change gets epoch 4.
    let (epoch, _) = node
        .grant(
            "counter",
            "http:example.org",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            owner(&node),
        )
        .await
        .unwrap();
    assert_eq!(epoch, 4);
}

/// One "process": its own runtime; dropping it cancels every task like a
/// crash.
fn process(dir: &std::path::Path) -> (tokio::runtime::Runtime, Arc<Node>, Arc<SwitchHold>) {
    let hold = Arc::new(SwitchHold::default());
    let Proc { rt, node } = start_proc(
        dir,
        NodeConfig {
            concurrency: 8,
            test_hold_switch: Some(hold.clone()),
            ..NodeConfig::default()
        },
    );
    (rt, node, hold)
}

async fn send(node: &Node, key: &str) {
    let r = node
        .send(
            ActorRef::parse(&format!("counter/{key}")).unwrap(),
            pb::Message {
                name: "increment".into(),
                content_type: "text/plain".into(),
                ..Default::default()
            },
            audit(),
            false,
            owner(node),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(r.committed(), "{r:?}");
}

/// `state.db` and the actor databases of the branch (not the log).
fn state_files(branch: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(branch)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("state.db") || name == "sql"
        })
        .collect()
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    if from.is_dir() {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap().flatten() {
            copy_tree(&e.path(), &to.join(e.file_name()));
        }
    } else {
        std::fs::copy(from, to).unwrap();
    }
}

/// A crash after the switch record is durable and before `state.db` has
/// it (m13-rebase §6): the restart applies the switch from the log, with a
/// shadow rebuilt from the log, to the same state.
#[test]
fn a_crash_between_the_switch_record_and_state_db_repeats_the_switch() {
    let dir = tempfile::tempdir().unwrap();
    let branch = dir.path().join("branches/main");
    let saved = tempfile::tempdir().unwrap();
    let epoch = {
        let (rt, node, hold) = process(dir.path());
        rt.block_on(async {
            node.deploy(&guest("counter"), audit(), false, owner(&node))
                .await
                .unwrap();
            let epoch = promote_now(&node, &hold, "counter-step2").await;
            send(&node, "a").await;
            send(&node, "b").await;
            epoch
        })
    };
    // The state before the switch, as a crash would leave it.
    for p in state_files(&branch) {
        copy_tree(&p, &saved.path().join(p.file_name().unwrap()));
    }
    let (switched, hash) = {
        let (rt, node, hold) = process(dir.path());
        let r = rt.block_on(async {
            let (sw, kinds, not_after) = prepare_rebase(&node, "r-crash", epoch).await;
            let pause = node
                .rebase_pause(Duration::from_secs(5), owner(&node))
                .await
                .unwrap();
            hold.release.add_permits(1);
            node.rebase_switch(
                pause,
                "r-crash",
                sw,
                kinds,
                not_after,
                audit(),
                owner(&node),
            )
            .await
            .unwrap()
        });
        assert_eq!(node.store().db().kv_get("counter", "a", "n").unwrap(), None);
        (r, node.store().state_hash().unwrap())
    };
    // The switch record is in the log; state.db and the actor databases
    // lose it.
    for p in state_files(&branch) {
        if p.is_dir() {
            std::fs::remove_dir_all(&p).unwrap();
        } else {
            std::fs::remove_file(&p).unwrap();
        }
    }
    copy_tree(saved.path(), &branch);
    let (_rt, node, _hold) = process(dir.path());
    assert_eq!(
        node.last_rebase().unwrap().map(|(l, _)| l),
        Some(switched.1)
    );
    assert_eq!(node.epoch(), switched.0);
    assert_eq!(node.store().state_hash().unwrap(), hash);
}

/// A switch sweeps the node's code cache (issue #274): the code it
/// replaced is no longer resident, and the hash a rerun of an old turn
/// asks for reloads from the code directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_sweeps_the_code_cache_and_old_code_reloads_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let (node, hold) = node(dir.path(), "counter").await;
    let old = CodeHash::from_slice(&deployed_hash(&node)).unwrap();
    promote_now(&node, &hold, "counter-step2").await;

    assert_ne!(CodeHash::from_slice(&deployed_hash(&node)).unwrap(), old);
    // `get` is what a rerun of an old turn does; the old code now comes
    // from disk instead of the cache.
    node.code().get(&old).unwrap();
}
