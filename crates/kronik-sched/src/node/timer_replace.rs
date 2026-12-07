//! #228: a fire already taken must not run, or delete, a later schedule of
//! the same timer id. Cancel still suppresses the taken fire.

use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;

use super::Node;
use crate::test_support::{COUNTER, audit};
use crate::{NodeConfig, start_local};

fn plain(bytes: &[u8]) -> Option<pb::Sealable> {
    Some(pb::Sealable::new_plain(None, bytes))
}

fn turn(exec: &str, key: &str, logical: u64, timers: Vec<pb::TimerOp>) -> Record {
    Record::TurnRecord(pb::TurnRecord {
        execution_id: exec.into(),
        actor: Some(pb::ActorRef {
            kind: "counter".into(),
            key: key.into(),
        }),
        causal_key: Some(pb::CausalKey {
            root: exec.into(),
            path: vec![],
        }),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::Operator as i32,
                msg: Some(pb::Message {
                    name: "op".into(),
                    body: plain(b""),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }),
        timers,
        logical_time_ms: logical,
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    })
}

fn schedule(id: u64, due: u64, name: &str, body: &str) -> pb::TimerOp {
    pb::TimerOp {
        kind: pb::TimerOpKind::Schedule as i32,
        timer_id: id,
        due_ms: due,
        msg: Some(pb::Message {
            name: name.into(),
            body: plain(body.as_bytes()),
            ..Default::default()
        }),
        ordinal: 0,
    }
}

fn cancel(id: u64) -> pb::TimerOp {
    pb::TimerOp {
        kind: pb::TimerOpKind::Cancel as i32,
        timer_id: id,
        ..Default::default()
    }
}

fn arm(node: &Node, actor: &ActorRef, id: u64, due: u64) {
    let now = node.timer_now();
    super::lock(&node.wheel).add(actor.clone(), id, due, now);
    node.wheel_notify.notify_one();
}

async fn until_queued(node: &Node, actor: &ActorRef) {
    let start = node.env().clock.monotonic();
    loop {
        if node.queued_jobs(actor) >= 1 {
            return;
        }
        let waited = node.env().clock.monotonic().saturating_sub(start);
        assert!(
            waited < Duration::from_secs(5),
            "timer {actor} was not queued; rows {:?}",
            node.store().db().timers(Some((&actor.kind, &actor.key)))
        );
        node.env().clock.sleep(Duration::from_millis(10)).await;
    }
}

async fn until(node: &Node, what: &str, ready: impl Fn() -> bool) {
    let start = node.env().clock.monotonic();
    while !ready() {
        let waited = node.env().clock.monotonic().saturating_sub(start);
        assert!(
            waited < Duration::from_secs(5),
            "{what}: stored={:?} n_a={:?} n_b={:?} timers={:?}",
            kv(node, "a", "stored"),
            kv(node, "a", "n"),
            kv(node, "b", "n"),
            node.store().db().timers(None)
        );
        node.env().clock.sleep(Duration::from_millis(10)).await;
    }
}

fn kv(node: &Node, key: &str, k: &str) -> Option<Vec<u8>> {
    node.store().db().kv_get("counter", key, k).unwrap()
}

async fn taken(node: &Node, actor: &ActorRef, exec: &str, due: u64, name: &str, body: &str) {
    node.commit(turn(
        exec,
        &actor.key,
        due,
        vec![schedule(7, due, name, body)],
    ))
    .await
    .unwrap();
    arm(node, actor, 7, due);
    until_queued(node, actor).await;
}

async fn timer_fires(node: &Node) -> Vec<(String, String, u64)> {
    let mut fired = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            if let Record::TurnRecord(t) = &c.record
                && let Some(pb::input::Kind::Timer(tm)) =
                    t.input.as_ref().and_then(|i| i.kind.as_ref())
            {
                fired.push((
                    t.actor.as_ref().map(|a| a.key.clone()).unwrap_or_default(),
                    tm.msg.as_ref().map(|m| m.name.clone()).unwrap_or_default(),
                    tm.due_ms,
                ));
            }
            Ok(())
        })
        .await
        .unwrap();
    fired
}

/// Rescheduling timer 7 after it has been taken, but before its turn runs,
/// leaves the new row and fires it at the new time with the new message.
/// The stale turn does not run. Cancelling still suppresses a taken fire.
#[tokio::test(flavor = "current_thread")]
async fn a_queued_fire_does_not_delete_a_later_schedule() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(
        Env::real(tokio::runtime::Handle::current()),
        dir.path(),
        NodeConfig::default(),
    )
    .await
    .unwrap();
    node.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let drain = node.drain(Duration::from_secs(5)).await.unwrap();
    let a = ActorRef::parse("counter/a").unwrap();
    let b = ActorRef::parse("counter/b").unwrap();

    let stale = node.timer_now().logical_ms;
    taken(&node, &a, "a-old", stale, "increment", "").await;
    let later = node.timer_now().logical_ms.saturating_add(400);
    node.commit(turn(
        "a-new",
        "a",
        node.timer_now().logical_ms,
        vec![schedule(7, later, "store", "fresh")],
    ))
    .await
    .unwrap();
    arm(&node, &a, 7, later);
    let replaced = node.store().db().timers(Some(("counter", "a"))).unwrap();
    assert_eq!(replaced.len(), 1);
    assert_eq!(
        (replaced[0].due_ms, replaced[0].msg.name.as_str()),
        (later, "store")
    );

    let b_due = node.timer_now().logical_ms;
    taken(&node, &b, "b-old", b_due, "increment", "").await;
    node.commit(turn(
        "b-cancel",
        "b",
        b_due,
        vec![pb::TimerOp {
            kind: pb::TimerOpKind::Cancel as i32,
            timer_id: 7,
            ..Default::default()
        }],
    ))
    .await
    .unwrap();
    super::lock(&node.wheel).remove(&b, 7);

    drop(drain);
    until(&node, "the replacement", || {
        kv(&node, "a", "stored").as_deref() == Some(b"fresh".as_slice()) && node.actors_idle()
    })
    .await;
    assert!(kv(&node, "a", "n").is_none(), "the stale increment ran");
    assert!(kv(&node, "b", "n").is_none(), "the cancelled fire ran");
    assert!(node.store().db().timers(None).unwrap().is_empty());
    assert_eq!(
        timer_fires(&node).await,
        vec![("a".into(), "store".into(), later)]
    );
}

/// #1243: a turn that commits while start is still before the timer wheel
/// (the window of `open_connections` and the restart closes) reschedules
/// timer 7 and cancels timer 8, the way a recovered turn does. The wheel
/// must keep the new due. Filling it from the rows read at the top of start
/// puts 7 back at the old due, and `fire_timer` drops the mismatch.
#[test]
fn a_recovered_reschedule_is_not_replaced_by_the_startup_snapshot() {
    const FAR: u64 = 1 << 62;
    let dir = tempfile::tempdir().unwrap();
    crate::test_support::run(async {
        let node = start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        node.deploy(
            &std::fs::read(COUNTER).unwrap(),
            audit(),
            false,
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
        node.commit(turn(
            "seed-a",
            "a",
            1,
            vec![schedule(7, FAR, "increment", "")],
        ))
        .await
        .unwrap();
        node.commit(turn(
            "seed-b",
            "b",
            1,
            vec![schedule(8, 1, "increment", "")],
        ))
        .await
        .unwrap();
    });

    crate::test_support::run(async {
        let (park, rx) = crate::StartupPark::new();
        let hold = park.clone();
        let env = Env::real(tokio::runtime::Handle::current());
        let mut start = Box::pin(start_local(
            env.clone(),
            dir.path(),
            NodeConfig {
                test_hold_open_connections: Some(park),
                ..NodeConfig::default()
            },
        ));
        let parked = env
            .timeout(Duration::from_secs(10), async {
                tokio::select! {
                    biased;
                    result = &mut start => Err(result),
                    weak = rx => Ok(weak),
                }
            })
            .await
            .expect("start did not reach the timer park");
        let node = match parked {
            Ok(weak) => weak
                .expect("the park dropped the node")
                .upgrade()
                .expect("the node was dropped"),
            Err(Ok(_)) => panic!("start ended before the timer park"),
            Err(Err(error)) => panic!("start ended before the timer park: {error}"),
        };
        let due_new = node.timer_now().logical_ms.saturating_add(1_500);
        let a = ActorRef::parse("counter/a").unwrap();
        let b = ActorRef::parse("counter/b").unwrap();
        node.commit(turn(
            "re-a",
            "a",
            node.timer_now().logical_ms,
            vec![schedule(7, due_new, "store", "fresh")],
        ))
        .await
        .unwrap();
        arm(&node, &a, 7, due_new);
        node.commit(turn(
            "re-b",
            "b",
            node.timer_now().logical_ms,
            vec![cancel(8)],
        ))
        .await
        .unwrap();
        super::lock(&node.wheel).remove(&b, 8);
        assert_eq!(super::lock(&node.wheel).due(&a, 7), Some(due_new));
        assert_eq!(
            node.store().db().timers(Some(("counter", "a"))).unwrap()[0].due_ms,
            due_new
        );
        assert!(
            node.store()
                .db()
                .timers(Some(("counter", "b")))
                .unwrap()
                .is_empty()
        );
        hold.go();
        let node = env
            .timeout(Duration::from_secs(10), start)
            .await
            .expect("start did not finish")
            .unwrap();
        assert_eq!(
            super::lock(&node.wheel).due(&a, 7),
            Some(due_new),
            "the startup snapshot put timer 7 back at its old due"
        );
        assert!(
            super::lock(&node.wheel).due(&b, 8).is_none(),
            "the cancelled timer was installed"
        );
        until(&node, "the rescheduled timer", || {
            kv(&node, "a", "stored").as_deref() == Some(b"fresh".as_slice()) && node.actors_idle()
        })
        .await;
        assert!(
            kv(&node, "a", "n").is_none(),
            "the snapshot's increment ran"
        );
        assert!(kv(&node, "b", "n").is_none(), "the cancelled timer fired");
        assert_eq!(
            timer_fires(&node).await,
            vec![("a".into(), "store".into(), due_new)]
        );
    });
}
