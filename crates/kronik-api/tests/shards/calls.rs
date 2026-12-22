//! #2260: the caller owns the orphan; the callee owns the only proof of delivery.

use super::*;
use kronik_core::ids::shard_of;
use kronik_fork::cluster::{ClusterHistory, Cut, Point, Start};
use kronik_fork::privacy::ForkPrivacy;
use kronik_proto::Record;
use pb::call_receipt::State;
use std::path::Path;
use std::time::Duration;
use two::{RunFault, Two, until};

fn api(two: &Two) -> Api {
    Api::new(two.zero.clone()).with_shards(Arc::new(Shards {
        nodes: vec![two.zero.clone(), two.one.clone()],
        records: AtomicUsize::new(0),
    }))
}

fn one() -> ActorRef {
    (0..)
        .map(|i| ActorRef::new("counter", format!("one-{i}")).unwrap())
        .find(|a| shard_of(a, 2) == 1)
        .unwrap()
}

async fn start(dir: &Path) -> Two {
    let two = Two::start(dir).await;
    let wasm = std::fs::read(format!("{}/counter.wasm", common::GUESTS)).unwrap();
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        ..Default::default()
    };
    let owner = || two.zero.local_operator_authority().unwrap();
    two.zero
        .deploy(&wasm, audit.clone(), false, owner())
        .await
        .unwrap();
    two.zero
        .set_limits(
            pb::Limits {
                kind: "counter".into(),
                effect_timeout_ms: Some(300),
                ..Default::default()
            },
            audit,
            false,
            owner(),
        )
        .await
        .unwrap();
    two.copy().await;
    two
}

async fn restart(dir: &Path, two: Two) -> Two {
    let nodes = [Arc::downgrade(&two.zero), Arc::downgrade(&two.one)];
    drop(two);
    reopen(dir, nodes).await
}

async fn reopen(dir: &Path, nodes: [std::sync::Weak<Node>; 2]) -> Two {
    until("both leaders to release the data directory", || {
        nodes.iter().all(|n| n.upgrade().is_none())
            && kronik_privacy::key_source::lock_data(dir).is_ok()
    })
    .await;
    Two::start(dir).await
}

async fn fail(two: &Two, caller: &str, callee: &str, action: &str) -> Value {
    let path = format!("/v1/actors/{caller}/messages");
    let (s, v) = call(
        &api(two),
        "POST",
        &path,
        json!({
            "name": "call-fail", "text": format!("{callee} {action}"), "reason": "test"
        }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["outcome"]["kind"], "failed", "{v}");
    v
}

async fn cut(dir: &Path, two: &Two, heads: [u64; 2]) -> Cut {
    let history = ClusterHistory {
        env: two.zero.env(),
        data: dir,
        cluster_id: "two",
        shards: 2,
        pinned: &[ActorRef::parse("counter/zero").unwrap()].into(),
        history: Duration::from_secs(60),
        privacy: &ForkPrivacy::plain(),
        committed: &|s| heads.get(s as usize).copied(),
    };
    history
        .capture(Start::Window(60_000), Point::Head)
        .await
        .unwrap()
        .end
}

async fn window(dir: &Path, two: &Two) {
    let heads = [two.zero.applied_lsn(), two.one.applied_lsn()];
    let end = cut(dir, two, heads).await;
    assert_eq!(end.positions, heads);
    assert!(!end.shortened);
}

async fn receipts(node: &Node) -> Vec<pb::CallReceipt> {
    let mut results = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            if let Record::CallReceipt(r) = c.record {
                results.push(r);
            }
            Ok(())
        })
        .await
        .unwrap();
    results
}

async fn report(two: &Two, all: bool) -> Value {
    let path = if all {
        "/v1/orphans?all=true"
    } else {
        "/v1/orphans"
    };
    let (s, v) = call(&api(two), "GET", path, Value::Null).await;
    assert_eq!(s, 200, "{v}");
    v["orphans"].clone()
}

async fn resolved(node: &Node) {
    until("the caller's resolution and transport receipt", || {
        let db = node.store().db();
        db.orphans(true)
            .unwrap()
            .first()
            .is_some_and(|o| o.resolved_lsn.is_some())
            && db.mailbox().unwrap().is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_reply_recovers_the_actual_callee_turn_and_compensates_once() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    two.link.probes_down.store(true, Ordering::SeqCst);
    *two.link.next_run_fault.lock().unwrap() = Some(RunFault::HoldAnswer);
    let callee = one();
    let result = fail(
        &two,
        "counter/zero",
        &callee.to_string(),
        "increment increment",
    )
    .await;
    assert!(result.to_string().contains("Timeout"), "{result}");
    let id = two
        .zero
        .store()
        .db()
        .waiting_timed_out_calls()
        .unwrap()
        .remove(0)
        .call_message_id;
    let turn = two.one.store().db().delivery(&id).unwrap().unwrap();
    let before_release = two.zero.applied_lsn();
    assert!(two.zero.store().db().orphans(true).unwrap().is_empty());
    let two = restart(dir.path(), two).await;
    resolved(&two.zero).await;
    let two = restart(dir.path(), two).await;
    let all = report(&two, true).await;
    assert_eq!(all.as_array().unwrap().len(), 1);
    assert_eq!(all[0]["call_message_id"], id);
    assert_eq!(all[0]["turn_id"], two.one.turn_id(turn).to_string());
    assert_eq!(all[0]["compensation"]["state"], "done");
    let comp = all[0]["compensation"]["message_id"].as_str().unwrap();
    let lsn = two.one.store().db().delivery(comp).unwrap().unwrap();
    let early = cut(dir.path(), &two, [before_release, lsn]).await;
    assert!(early.shortened);
    assert_eq!(early.positions, [before_release, turn]);
    assert!(early.pending.is_empty());
    assert!(early.unacknowledged.is_empty());
    assert_eq!(all[0]["resolved_turn_id"], two.one.turn_id(lsn).to_string());
    assert_eq!(report(&two, false).await, json!([]));
    assert_eq!(
        two.one
            .store()
            .db()
            .kv_get("counter", &callee.key, "n")
            .unwrap()
            .unwrap(),
        b"2"
    );
    let proof = receipts(&two.zero).await;
    assert_eq!(
        proof.iter().map(|r| (r.state(), r.lsn)).collect::<Vec<_>>(),
        [(State::Committed, turn), (State::Compensated, lsn)]
    );
    window(dir.path(), &two).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_arriving_after_the_not_run_receipt_stays_unrun() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    two.link.probes_down.store(true, Ordering::SeqCst);
    let (tx, rx) = tokio::sync::oneshot::channel();
    *two.link.next_run_fault.lock().unwrap() = Some(RunFault::DelayCall(tx));
    let callee = one();
    fail(
        &two,
        "counter/zero",
        &callee.to_string(),
        "increment increment",
    )
    .await;
    let delayed = rx.await.unwrap();
    assert_eq!(
        two.zero
            .store()
            .db()
            .waiting_timed_out_calls()
            .unwrap()
            .len(),
        1
    );
    let two = restart(dir.path(), two).await;
    until("not run", || {
        two.zero
            .store()
            .db()
            .waiting_timed_out_calls()
            .unwrap()
            .is_empty()
    })
    .await;
    let two = restart(dir.path(), two).await;
    assert!(two.one.run_remote(delayed).await[0].error().is_some());
    assert!(
        two.one
            .store()
            .db()
            .actor("counter", &callee.key)
            .unwrap()
            .is_none()
    );
    assert_eq!(report(&two, true).await, json!([]));
    let held: i64 = two
        .zero
        .store()
        .db()
        .conn()
        .query_row("SELECT count(*) FROM mailbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(held, 0);
    let proof = receipts(&two.zero).await;
    assert_eq!(proof[0].state(), State::NotRun);
    let fences = receipts(&two.one).await;
    assert_eq!(fences.len(), 1);
    assert_eq!(fences[0].state(), State::Fence);
    assert_eq!(fences[0].call_message_id, proof[0].call_message_id);
    assert_eq!(
        two.one
            .store()
            .db()
            .probe_call(&proof[0].call_message_id, "")
            .unwrap(),
        Some((proof[0].lsn, State::NotRun))
    );
    window(dir.path(), &two).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_success_is_recovered_after_the_mailbox_acknowledgement() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    two.link.probes_down.store(true, Ordering::SeqCst);
    let callee = one();
    fail(
        &two,
        "counter/zero",
        &callee.to_string(),
        "increment increment",
    )
    .await;
    until("the acknowledged compensation", || {
        two.zero.store().db().mailbox().unwrap().is_empty()
            && two
                .one
                .store()
                .db()
                .kv_get("counter", &callee.key, "n")
                .unwrap()
                .as_deref()
                == Some(b"2")
    })
    .await;
    assert_eq!(
        report(&two, false).await[0]["compensation"]["state"],
        "pending"
    );
    let two = restart(dir.path(), two).await;
    resolved(&two.zero).await;
    let all = report(&two, true).await;
    assert_eq!(all[0]["compensation"]["state"], "done");
    assert_eq!(report(&two, false).await, json!([]));
    assert_eq!(
        two.one
            .store()
            .db()
            .actor("counter", &callee.key)
            .unwrap()
            .unwrap()
            .turns,
        2
    );
    window(dir.path(), &two).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_compensation_ack_is_not_success_and_a_resend_resolves_the_caller() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let caller = one().to_string();
    two.link.probes_down.store(true, Ordering::SeqCst);
    fail(&two, &caller, "counter/zero", "increment flaky").await;
    until("transport acknowledgement", || {
        two.one.store().db().mailbox().unwrap().is_empty()
    })
    .await;
    assert_eq!(
        report(&two, false).await[0]["compensation"]["state"],
        "pending"
    );
    let two = restart(dir.path(), two).await;
    until("dead letter on the caller", || {
        two.one.store().db().orphans(false).unwrap()[0]
            .remote_attempt
            .is_some()
    })
    .await;
    let before = report(&two, false).await;
    assert_eq!(before[0]["caller"], caller);
    assert_eq!(before[0]["compensation"]["state"], "dead_letter");
    assert_eq!(before[0]["resolved_turn_id"], Value::Null);
    window(dir.path(), &two).await;
    let failed = two
        .zero
        .store()
        .db()
        .dead_letters(0, 10)
        .unwrap()
        .remove(0)
        .lsn;
    let api = api(&two);
    send(&api, "counter/zero", "allow").await;
    let path = format!("/v1/dead-letters/{}/resend", two.zero.turn_id(failed));
    let (s, resent) = call(&api, "POST", &path, json!({"reason": "retry"})).await;
    assert_eq!(s, 200, "{resent}");
    resolved(&two.one).await;
    assert_eq!(report(&two, false).await, json!([]));
    let after = report(&two, true).await;
    assert_eq!(after[0]["resolved_turn_id"], resent["turn_id"]);
    assert_eq!(after[0]["compensation"]["state"], "done");
    assert_eq!(
        two.zero
            .store()
            .db()
            .kv_get("counter", "zero", "n")
            .unwrap()
            .unwrap(),
        b"2"
    );
    window(dir.path(), &two).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resend_while_the_caller_is_offline_is_found_at_restart() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    fail(&two, &one().to_string(), "counter/zero", "increment flaky").await;
    until("the caller recorded the failed compensation", || {
        two.one.store().db().orphans(false).unwrap()[0]
            .remote_attempt
            .is_some()
    })
    .await;
    let nodes = [Arc::downgrade(&two.zero), Arc::downgrade(&two.one)];
    let api = Api::new(two.zero.clone());
    let failed = two.zero.store().db().dead_letters(0, 10).unwrap()[0].lsn;
    let path = format!("/v1/dead-letters/{}/resend", two.zero.turn_id(failed));
    drop(two);
    until("the caller to stop", || nodes[1].upgrade().is_none()).await;
    send(&api, "counter/zero", "allow").await;
    let (s, resent) = call(&api, "POST", &path, json!({"reason": "retry"})).await;
    assert_eq!(s, 200, "{resent}");
    drop(api);
    let two = reopen(dir.path(), nodes).await;
    resolved(&two.one).await;
    assert_eq!(report(&two, false).await, json!([]));
    let all = report(&two, true).await;
    assert_eq!(all[0]["resolved_turn_id"], resent["turn_id"]);
    assert_eq!(all[0]["compensation"]["state"], "done");
    let proof = receipts(&two.one).await;
    assert_eq!(
        proof.iter().map(|r| r.state()).collect::<Vec<_>>(),
        [State::DeadLetter, State::Compensated]
    );
}
