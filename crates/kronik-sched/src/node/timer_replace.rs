//! #228: a fire already taken must not run, or delete, a later schedule of
//! the same timer id. Cancel still suppresses the taken fire. Also what a
//! start and a rebase reload do with the timers `state.db` holds (#1243,
//! #1653, #1654, #1745, #1746, #1749).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kronik_core::causal;
use kronik_core::env::Env;
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

use super::{Node, Queued};
use crate::secrets::recovery::compensation;
use crate::test_support::{COUNTER, audit, env, run};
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

fn count_reads(node: &Node) -> Arc<AtomicUsize> {
    use rusqlite::functions::FunctionFlags;

    let reads = Arc::new(AtomicUsize::new(0));
    let seen = reads.clone();
    node.store()
        .db()
        .conn()
        .create_scalar_function(
            "count_read",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS,
            move |ctx| {
                seen.fetch_add(1, Ordering::Relaxed);
                ctx.get::<Vec<u8>>(0)
            },
        )
        .unwrap();
    reads
}

#[test]
fn restart_and_rebase_load_future_deadlines_without_reading_messages_or_causal_keys() {
    const FAR: u64 = 1 << 62;
    const COUNT: u32 = 128;
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let node = start_local(env(), dir.path(), NodeConfig::default())
            .await
            .unwrap();
        let body = "x".repeat(64 << 10);
        let timers = (0..COUNT)
            .map(|ordinal| {
                let i = u64::from(ordinal);
                pb::TimerOp {
                    ordinal,
                    ..schedule(u64::MAX - i, FAR + i, "store", &body)
                }
            })
            .collect();
        node.commit(turn("future", "a", 1, timers)).await.unwrap();
    });
    run(async {
        let (park, rx) = crate::StartupPark::new();
        let config = NodeConfig {
            test_hold_open_connections: Some(park.clone()),
            ..NodeConfig::default()
        };
        let watch = async {
            let node = rx.await.unwrap().upgrade().unwrap();
            let reads = count_reads(&node);
            node.store()
                .db()
                .conn()
                .execute_batch(
                    "CREATE TEMP VIEW timers AS SELECT kind, key, timer_id, due_ms, \
                     count_read(msg) AS msg, count_read(causal) AS causal, lsn FROM main.timers",
                )
                .unwrap();
            park.go();
            reads
        };
        let (node, reads) = tokio::join!(start_local(env(), dir.path(), config), watch);
        let node = node.unwrap();
        let actor = ActorRef::parse("counter/a").unwrap();
        {
            let wheel = super::lock(&node.wheel);
            for i in 0..u64::from(COUNT) {
                assert_eq!(wheel.due(&actor, u64::MAX - i), Some(FAR + i));
            }
        }
        assert_eq!(reads.load(Ordering::Relaxed), 0);
        node.reload_after_rebase().unwrap();
        assert_eq!(reads.load(Ordering::Relaxed), 0);
        assert_eq!(super::lock(&node.wheel).due(&actor, u64::MAX), Some(FAR));
        let db = node.store().db();
        assert!(
            db.timer_at("counter", "a", u64::MAX, FAR)
                .unwrap()
                .is_some()
        );
        assert_eq!(reads.load(Ordering::Relaxed), 2);
    });
}

#[tokio::test(flavor = "current_thread")]
async fn firing_one_timer_reads_only_its_message() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(env(), dir.path(), NodeConfig::default())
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
    let actor = ActorRef::parse("counter/a").unwrap();
    let reads = count_reads(&node);

    for future in [0, 1_000] {
        let mut timers = Vec::new();
        for ordinal in 0..future {
            let mut op = schedule(u64::from(ordinal), 1 << 62, "increment", "");
            op.ordinal = ordinal;
            timers.push(op);
        }
        let mut due = schedule(u64::MAX, 10, "store", "ready");
        due.ordinal = future;
        timers.push(due.clone());
        let root = format!("schedule-{future}");
        let lsn = node.commit(turn(&root, "a", 1, timers)).await.unwrap();
        node.store()
            .db()
            .conn()
            .execute_batch(
                "CREATE TEMP VIEW timers AS SELECT kind, key, timer_id, due_ms, \
                 count_read(msg) AS msg, causal, lsn FROM main.timers",
            )
            .unwrap();
        let listed = node.store().db().timers(Some(("counter", "a"))).unwrap();
        assert_eq!(listed.len(), future as usize + 1);
        assert_eq!(listed[0].timer_id, due.timer_id);
        assert_eq!(reads.swap(0, Ordering::Relaxed), listed.len());

        let switch = node.gate.switch().await;
        node.push_local(actor.clone(), Queued::Timer(due.timer_id, due.due_ms + 1));
        node.push_local(actor.clone(), Queued::Timer(due.timer_id, due.due_ms));
        until(&node, "the timer read", || {
            reads.load(Ordering::Relaxed) != 0
        })
        .await;
        assert_eq!(
            reads.swap(0, Ordering::Relaxed),
            1,
            "{future} future timers"
        );
        node.store()
            .db()
            .conn()
            .execute_batch("DROP VIEW temp.timers")
            .unwrap();
        drop(switch);

        until(&node, "the timer turn", || node.actors_idle()).await;
        let record = node.read_record(node.applied_lsn()).await.unwrap().unwrap();
        let fired = record.record.turn().unwrap();
        let Some(pb::input::Kind::Timer(input)) = &fired.input.as_ref().unwrap().kind else {
            panic!("expected a timer turn");
        };
        assert_eq!(input.msg, due.msg);
        assert_eq!(input.timer_id, due.timer_id);
        assert_eq!(input.due_ms, due.due_ms);
        assert_eq!(input.scheduled_by, node.turn_id(lsn).to_string());
        assert_eq!(
            fired.causal_key,
            Some(causal::child(&causal::root(root), &actor, due.ordinal))
        );
        assert_eq!(kv(&node, "a", "stored").as_deref(), Some(&b"ready"[..]));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_stalled_actor_queues_no_timer_payload_bytes_across_batches_and_rebase() {
    let dir = tempfile::tempdir().unwrap();
    let config = NodeConfig {
        concurrency: 1,
        ..NodeConfig::default()
    };
    let node = start_local(env(), dir.path(), config).await.unwrap();
    node.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let a = ActorRef::parse("counter/a").unwrap();
    let count = 2 * crate::timers::TIMER_BATCH + 1;
    let body = "x".repeat(64 << 10);
    let timers = (1..=count as u64)
        .rev()
        .map(|id| pb::TimerOp {
            ordinal: id as u32,
            ..schedule(id, id, "increment", &body)
        })
        .collect();
    node.commit(turn("burst", "a", 1, timers)).await.unwrap();
    let drain = node.drain(Duration::from_secs(5)).await.unwrap();
    let reads = count_reads(&node);
    node.store()
        .db()
        .conn()
        .execute_batch(
            "CREATE TEMP VIEW timers AS SELECT kind, key, timer_id, due_ms, \
             count_read(msg) AS msg, count_read(causal) AS causal, lsn FROM main.timers",
        )
        .unwrap();
    for id in (1..=count as u64).rev() {
        arm(&node, &a, id, id);
    }
    until(&node, "the timer burst", || node.queued_jobs(&a) == count).await;
    let check_queue = || {
        let actors = super::lock(&node.actors);
        let queue = &actors[&a].queue;
        assert_eq!(queue.len(), count);
        let bytes: usize = queue
            .iter()
            .filter_map(Queued::ready)
            .map(|job| job.input.encoded_len())
            .sum();
        assert_eq!(bytes, 0, "queued timer payload bytes");
        assert_eq!(reads.load(Ordering::Relaxed), 0);
    };
    check_queue();
    node.reload_after_rebase().unwrap();
    check_queue();
    let permit = node.permits.acquire().await.unwrap();
    drop(drain);
    until(&node, "the worker waiting for a permit", || {
        node.queued_jobs(&a) == count - 1
    })
    .await;
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    node.store()
        .db()
        .conn()
        .execute_batch("DROP VIEW temp.timers")
        .unwrap();
    drop(permit);
    until(&node, "all timer turns", || node.actors_idle()).await;
    assert_eq!(kv(&node, "a", "n").unwrap(), count.to_string().as_bytes());
    let fired = timer_fires(&node).await;
    assert!(fired.iter().map(|(_, _, due)| *due).eq(1..=count as u64));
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
/// (the window after recovered turns are queued) reschedules
/// timer 7 and cancels timer 8, the way a recovered turn does. The wheel
/// must keep the new due. Filling it from the rows read at the top of start
/// puts 7 back at the old due, and the worker drops the mismatch.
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

/// A turn of `counter/<key>` that started at logical time `sent` and sends
/// its actor an `increment`, released at logical time `released` (0: a
/// record from before the release time).
fn sending(exec: &str, key: &str, sent: u64, released: u64) -> Record {
    let Record::TurnRecord(mut t) = turn(exec, key, sent, Vec::new()) else {
        unreachable!("turn builds a TurnRecord");
    };
    let parent = t.causal_key.clone().unwrap_or_default();
    t.messages.push(pb::OutboundMessage {
        to: t.actor.clone(),
        msg: Some(pb::Message {
            name: "increment".into(),
            body: plain(b""),
            ..Default::default()
        }),
        ordinal: 1,
        message_id: kronik_core::causal::message_id(&parent, 1),
    });
    t.released_logical_time_ms = released;
    Record::TurnRecord(t)
}

/// What `counter/<key>` ran, in log order: "timer" for a timer turn,
/// "message" for one of a message another turn sent.
async fn ran(node: &Node, key: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            if let Record::TurnRecord(t) = &c.record
                && t.actor.as_ref().is_some_and(|a| a.key == key)
            {
                match t.input.as_ref().and_then(|i| i.kind.as_ref()) {
                    Some(pb::input::Kind::Timer(_)) => out.push("timer"),
                    Some(pb::input::Kind::Message(m))
                        if m.source == pb::MessageSource::Actor as i32 =>
                    {
                        out.push("message")
                    }
                    _ => {}
                }
            }
            Ok(())
        })
        .await
        .unwrap();
    out
}

/// #1653: a start queues an actor's overdue timer ahead of a message that
/// was released at or after the timer's due time, and behind one released
/// before it, whenever the sending turn started. A message of a record
/// without a release time is ordered by its sent time, as before. The
/// release time is in the log, so a `state.db` rebuilt from it orders them
/// the same way.
#[test]
fn a_start_orders_an_overdue_timer_by_when_a_message_was_released() {
    let cases = [
        ("y", 300, 300, 0, "timer"),
        ("x", 200, 100, 0, "message"),
        // The timer came due while the sending turn ran, after the turn
        // started and before it released its message: the timer was ahead.
        ("a", 3_000, 2_800, 3_100, "timer"),
        // Released before the timer was due: the message stays ahead.
        ("b", 1_000, 800, 900, "message"),
        ("d", 2_000, 1_900, 0, "message"),
        ("c", 4_000, 4_100, 0, "timer"),
    ];
    for rebuild in [false, true] {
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
            for (key, due, ..) in cases {
                let timer = vec![schedule(7, due, "increment", "")];
                node.commit(turn(&format!("{key}-timer"), key, 1, timer))
                    .await
                    .unwrap();
            }
            for (key, _, sent, released, _) in cases {
                node.commit(sending(&format!("{key}-send"), key, sent, released))
                    .await
                    .unwrap();
            }
            // Neither ran: the process stops with both queued.
            assert_eq!(node.store().db().mailbox().unwrap().len(), cases.len());
            assert_eq!(node.store().db().timers(None).unwrap().len(), cases.len());
        });
        if rebuild {
            std::fs::remove_file(dir.path().join("branches/main/state.db")).unwrap();
            let _ = std::fs::remove_file(dir.path().join("branches/main/state.db-wal"));
        }
        crate::test_support::run(async {
            let node = start_local(
                Env::real(tokio::runtime::Handle::current()),
                dir.path(),
                NodeConfig::default(),
            )
            .await
            .unwrap();
            until(&node, "the timers and messages", || {
                node.store().db().mailbox().unwrap().is_empty()
                    && node.store().db().timers(None).unwrap().is_empty()
                    && node.actors_idle()
            })
            .await;
            for (key, .., first) in cases {
                let then = if first == "timer" { "message" } else { "timer" };
                assert_eq!(
                    ran(&node, key).await,
                    [first, then],
                    "counter/{key} (state.db rebuilt: {rebuild})"
                );
            }
        });
    }
}

/// A job's input as a queue or the log shows it: a timer by its due time,
/// a message another turn sent by its sent time, a compensation by its
/// source, else by its causal root.
fn label(input: Option<&pb::Input>, key: Option<&pb::CausalKey>) -> String {
    match input.and_then(|i| i.kind.as_ref()) {
        Some(pb::input::Kind::Timer(t)) => format!("timer@{}", t.due_ms),
        Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Actor as i32 => {
            format!("message@{}", m.sent_logical_time_ms)
        }
        Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Compensation as i32 => {
            "compensation".into()
        }
        _ => key.map(|k| k.root.clone()).unwrap_or_default(),
    }
}

fn queued(node: &Node, actor: &ActorRef) -> Vec<String> {
    super::lock(&node.actors)
        .get(actor)
        .map_or_else(Vec::new, |slot| {
            slot.queue
                .iter()
                .map(|queued| {
                    let loaded;
                    let job = match queued {
                        Queued::Ready(job) => job.as_ref(),
                        Queued::Timer(_, due) => return format!("timer@{due}"),
                        Queued::Mailbox(id) => {
                            loaded = node.load_mailbox(id).unwrap();
                            &loaded
                        }
                    };
                    label(Some(&job.input), Some(&job.causal_key))
                })
                .collect()
        })
}

/// What `counter/<key>` ran from `from` on, as [`label`] names its inputs.
async fn ran_since(node: &Node, from: u64, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    node.reader()
        .read(from, node.applied_lsn(), |c| {
            if let Record::TurnRecord(t) = &c.record
                && t.actor.as_ref().is_some_and(|a| a.key == key)
            {
                out.push(label(t.input.as_ref(), t.causal_key.as_ref()));
            }
            Ok(())
        })
        .await
        .unwrap();
    out
}

/// Hold the worker until both durable inputs are behind the call. The
/// message's release time puts it before the timer on recovery too.
async fn call_with_queued_inputs(node: &Node, actor: &ActorRef) -> ErrorCode {
    let drain = node.drain(Duration::from_secs(5)).await.unwrap();
    node.commit(sending("sender", &actor.key, 100, 120))
        .await
        .unwrap();
    let timer = schedule(7, 200, "increment", "");
    node.commit(turn("schedule", &actor.key, 130, vec![timer]))
        .await
        .unwrap();
    let input = pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(pb::Message {
                name: "call".into(),
                body: plain(b"counter/callee increment"),
                ..Default::default()
            }),
            message_id: "caller".into(),
            audit: Some(audit()),
            ..Default::default()
        })),
    };
    let reply = node.start_root(
        actor.clone(),
        "caller".into(),
        input,
        None,
        super::OperationOrigin::Internal,
    );
    let row = node
        .store()
        .db()
        .mailbox_entries(|_| true)
        .unwrap()
        .remove(0);
    node.enqueue_mailbox(row.to, row.message_id);
    arm(node, actor, 7, 200);
    until(node, "all three inputs queued", || {
        node.queued_jobs(actor) == 3
    })
    .await;
    assert_eq!(queued(node, actor), ["caller", "message@100", "timer@200"]);
    drop(drain);

    node.env()
        .timeout(Duration::from_secs(5), reply)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
        .code
}

/// #1746: validating a protected call writes TurnBegin before opening the
/// body. A seal that cannot be opened stops the turn with UNAVAILABLE.
/// A missing body stops it with a host error at the same point.
#[test]
fn a_first_attempt_left_open_blocks_a_message_and_a_timer_until_restart() {
    let sealed = pb::Sealable {
        subject: Some("missing-subject".into()),
        value: Some(pb::sealable::Value::Sealed(pb::Sealed {
            key_version: 1,
            nonce: vec![1; 24],
            ciphertext: vec![1; 32],
        })),
    };
    for (body, code) in [
        (Some(sealed), ErrorCode::Unavailable),
        (None, ErrorCode::Internal),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (from, execution_id) = run(async {
            let config = NodeConfig {
                test_call_message: Some(pb::Message {
                    name: "increment".into(),
                    body,
                    ..Default::default()
                }),
                ..NodeConfig::default()
            };
            let node = start_local(env(), dir.path(), config).await.unwrap();
            node.deploy(
                &std::fs::read(COUNTER).unwrap(),
                audit(),
                false,
                node.local_operator_authority().unwrap(),
            )
            .await
            .unwrap();
            let actor = ActorRef::parse("counter/a").unwrap();
            assert_eq!(call_with_queued_inputs(&node, &actor).await, code);
            node.wait_applied_or_fatal(node.committed_head())
                .await
                .unwrap();
            let open = node.store().db().open_turns().unwrap();
            assert_eq!(open.len(), 1);
            let begin = &open[0];
            assert_eq!(begin.actor, actor);
            assert_eq!(
                node.store()
                    .db()
                    .rerun_unavailable_starts("main", &begin.execution_id)
                    .unwrap(),
                0
            );
            assert_eq!(queued(&node, &actor), ["message@100", "timer@200"]);
            assert!(super::lock(&node.actors)[&actor].held.is_some());
            assert!(ran_since(&node, begin.lsn, "a").await.is_empty());
            (begin.lsn, begin.execution_id.clone())
        });

        run(async {
            let node = start_local(env(), dir.path(), NodeConfig::default())
                .await
                .unwrap();
            until(&node, "the re-run, message and timer", || {
                kv(&node, "a", "n").as_deref() == Some(b"2") && node.actors_idle()
            })
            .await;
            assert!(node.store().db().open_turns().unwrap().is_empty());
            assert_eq!(
                ran_since(&node, from, "a").await,
                ["caller", "message@100", "timer@200"]
            );
            let history = node.store().db().history("counter", "a", None, 3).unwrap();
            let first = node.reader().read_at(history[2].pos).await.unwrap();
            let Record::TurnRecord(first) = first.record else {
                panic!("expected the caller's turn record");
            };
            assert_eq!(first.execution_id, execution_id);
            assert_eq!(kv(&node, "callee", "n").as_deref(), Some(b"1".as_slice()));
        });
    }
}

/// #1745: while counter/a is busy, counter/c times out calling it and
/// fails. The busy turn releases a message before the timer is due. The
/// callee commits after it is due, sending its own message and releasing
/// the compensation. A later turn releases a message in that same
/// millisecond. Leave all inputs pending and return the caller's LSN.
async fn pending_compensation(node: &Node) -> u64 {
    node.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let timer = schedule(7, 2_000, "increment", "");
    node.commit(turn("schedule", "a", 1, vec![timer]))
        .await
        .unwrap();

    let a = ActorRef::parse("counter/a").unwrap();
    let c = ActorRef::parse("counter/c").unwrap();
    let Record::TurnRecord(mut caller) = turn("caller", "c", 900, vec![]) else {
        unreachable!()
    };
    let key = caller.causal_key.clone().unwrap();
    let increment = pb::Message {
        name: "increment".into(),
        body: plain(b""),
        ..Default::default()
    };
    caller.effects.push(pb::EffectRecord {
        ordinal: 0,
        kind: "actor.call".into(),
        target: "actor:counter/a".into(),
        status: pb::EffectStatus::Timeout as i32,
        grounding: pb::Grounding::Live as i32,
        error: "CALL_TIMEOUT".into(),
        ..Default::default()
    });
    caller
        .compensations
        .push(compensation(&c, &key, 0, &a, increment.clone()));
    caller.outcome.as_mut().unwrap().kind = pb::OutcomeKind::Failed as i32;
    caller.released_logical_time_ms = 1_000;
    let lsn = node.commit(Record::TurnRecord(caller)).await.unwrap();
    assert!(node.store().db().mailbox().unwrap().is_empty());
    node.commit(sending("busy", "a", 500, 1_500)).await.unwrap();

    let Record::TurnRecord(mut callee) = sending("callee", "a", 3_000, 5_000) else {
        unreachable!()
    };
    let child = causal::child(&key, &c, 0);
    callee.messages[0].message_id = causal::message_id(&child, 1);
    callee.causal_key = Some(child);
    callee.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Call as i32,
            sender: Some(c.to_pb()),
            message_id: causal::message_id(&key, 0),
            sent_logical_time_ms: 900,
            msg: Some(increment),
            ..Default::default()
        })),
    });
    node.commit(Record::TurnRecord(callee)).await.unwrap();
    node.commit(sending("later", "a", 5_000, 5_000))
        .await
        .unwrap();
    lsn
}

// The compensation's ordinal is lower than the callee's message ordinal,
// but it follows that message in the live queue.
const RELEASE_ORDER: [&str; 5] = [
    "message@500",
    "timer@2000",
    "message@3000",
    "compensation",
    "message@5000",
];

#[test]
fn a_start_restores_a_held_compensation_after_the_callees_messages() {
    for rebuild in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let from = run(async {
            let node = start_local(env(), dir.path(), NodeConfig::default())
                .await
                .unwrap();
            pending_compensation(&node).await;
            node.applied_lsn() + 1
        });
        if rebuild {
            std::fs::remove_file(dir.path().join("branches/main/state.db")).unwrap();
            let _ = std::fs::remove_file(dir.path().join("branches/main/state.db-wal"));
        }
        run(async {
            let node = start_local(env(), dir.path(), NodeConfig::default())
                .await
                .unwrap();
            until(&node, "the released compensation", || {
                node.store().db().mailbox().unwrap().is_empty()
                    && node.store().db().timers(None).unwrap().is_empty()
                    && node.actors_idle()
            })
            .await;
            assert_eq!(
                ran_since(&node, from, "a").await,
                RELEASE_ORDER,
                "state.db rebuilt: {rebuild}"
            );
            assert!(node.store().db().orphans(false).unwrap().is_empty());
        });
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_rebase_reload_restores_a_held_compensation_with_its_original_lsn() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(env(), dir.path(), NodeConfig::default())
        .await
        .unwrap();
    let caller_lsn = pending_compensation(&node).await;
    let _drain = node.drain(Duration::from_secs(5)).await.unwrap();
    node.reload_after_rebase().unwrap();
    let a = ActorRef::parse("counter/a").unwrap();
    assert_eq!(queued(&node, &a), RELEASE_ORDER);
    let actors = super::lock(&node.actors);
    let Queued::Mailbox(id) = &actors[&a].queue[3] else {
        panic!("the compensation should still be in the mailbox");
    };
    assert_eq!(
        node.load_mailbox(id).unwrap().born,
        super::Born::Lsn(caller_lsn)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn entropy_failure_keeps_a_durable_input_ahead_of_the_next_one() {
    for due in [110, 150] {
        let dir = tempfile::tempdir().unwrap();
        let (env, fault) = crate::test_support::entropy_fault();
        let node = start_local(env, dir.path(), NodeConfig::default())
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
        node.commit(sending("sender", "a", 100, 120)).await.unwrap();
        let timer = schedule(7, due, "increment", "");
        node.commit(turn("schedule", "a", 101, vec![timer]))
            .await
            .unwrap();
        node.reload_after_rebase().unwrap();
        fault.size.store(32, Ordering::SeqCst);
        drop(drain);
        until(&node, "both inputs processed", || node.actors_idle()).await;
        assert_eq!(fault.size.load(Ordering::SeqCst), 0);
        let expected = if due < 120 {
            ["timer", "message"]
        } else {
            ["message", "timer"]
        };
        assert_eq!(ran(&node, "a").await, expected);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn mailbox_workers_wait_for_a_turn_permit_before_reading_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let config = NodeConfig {
        concurrency: 1,
        ..NodeConfig::default()
    };
    let node = start_local(env(), dir.path(), config).await.unwrap();
    let schema1 = std::path::Path::new(COUNTER).with_file_name("counter-schema1.wasm");
    node.deploy(
        &std::fs::read(schema1).unwrap(),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let actors: Vec<_> = (0..16)
        .map(|i| ActorRef::parse(&format!("counter/{i}")).unwrap())
        .collect();
    for actor in &actors {
        for sent in [100, 200] {
            let id = format!("{}-{sent}", actor.key);
            node.commit(sending(&id, &actor.key, sent, sent))
                .await
                .unwrap();
        }
    }
    let from = node.applied_lsn() + 1;
    let drain = node.drain(Duration::from_secs(5)).await.unwrap();
    let reads = count_reads(&node);
    node.store()
        .db()
        .conn()
        .execute_batch(
            "CREATE TEMP VIEW mailbox AS SELECT message_id, to_kind, to_key, lsn, ordinal, \
             count_read(input) AS input, causal, subject, released_ms FROM main.mailbox",
        )
        .unwrap();
    node.reload_after_rebase().unwrap();
    let permit = node.permits.acquire().await.unwrap();
    drop(drain);
    until(&node, "all workers waiting for a permit", || {
        actors.iter().all(|actor| node.queued_jobs(actor) == 1)
    })
    .await;
    assert_eq!(reads.load(Ordering::Relaxed), 0);

    let commits = node.gate.switch_commits().await;
    drop(permit);
    until(&node, "the first migration waiting to commit", || {
        node.probe.turns_run.load(Ordering::Relaxed) != 0
    })
    .await;
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    node.store()
        .db()
        .conn()
        .execute_batch("DROP VIEW temp.mailbox")
        .unwrap();
    drop(commits);
    until(&node, "all mailbox turns", || node.actors_idle()).await;
    for actor in actors {
        let migration = format!("{}-100", actor.key);
        assert_eq!(kv(&node, &actor.key, "n").unwrap(), b"2");
        assert_eq!(
            ran_since(&node, from, &actor.key).await,
            [migration.as_str(), "message@100", "message@200"]
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn an_admitted_mailbox_message_still_checks_for_prior_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(env(), dir.path(), NodeConfig::default())
        .await
        .unwrap();
    let lsn = node.commit(sending("sender", "a", 100, 120)).await.unwrap();
    let drain = node.drain(Duration::from_secs(5)).await.unwrap();
    node.store()
        .db()
        .conn()
        .execute_batch(
            "INSERT INTO deliveries (message_id, lsn) SELECT message_id, lsn FROM mailbox",
        )
        .unwrap();
    node.reload_after_rebase().unwrap();
    drop(drain);
    until(&node, "the duplicate delivery check", || node.actors_idle()).await;
    assert!(node.fatal().is_none());
    assert_eq!(node.applied_lsn(), lsn);
}

#[tokio::test(flavor = "current_thread")]
async fn an_unreadable_mailbox_head_stops_delivery_before_the_next_message() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(env(), dir.path(), NodeConfig::default())
        .await
        .unwrap();
    let drain = node.drain(Duration::from_secs(5)).await.unwrap();
    let first = node.commit(sending("first", "a", 100, 120)).await.unwrap();
    node.commit(sending("second", "a", 150, 170)).await.unwrap();
    node.store()
        .db()
        .conn()
        .execute(
            "UPDATE mailbox SET input = x'ff' WHERE lsn = ?1",
            [first as i64],
        )
        .unwrap();
    node.reload_after_rebase().unwrap();
    drop(drain);
    until(&node, "mailbox failure", || node.fatal().is_some()).await;
    assert!(node.fatal().unwrap().contains("mailbox input"));
    assert_eq!(
        node.store().db().mailbox_entries(|_| true).unwrap().len(),
        2
    );
}

/// #1749: each HTTP read must see exactly the increments that were queued
/// ahead of it when the switch replaced the mailbox.
#[tokio::test(flavor = "current_thread")]
async fn a_rebase_reload_keeps_roots_in_order_with_mailbox_messages() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_local(env(), dir.path(), NodeConfig::default())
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
    let actor = ActorRef::parse("counter/a").unwrap();
    node.commit(sending("first", "a", 100, 120)).await.unwrap();
    node.commit(sending("second", "a", 150, 170)).await.unwrap();
    let mut messages = node
        .store()
        .db()
        .mailbox_entries(|_| true)
        .unwrap()
        .into_iter();
    let get = |id: &str| {
        let input = pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                method: "GET".into(),
                path: "/counter/a".into(),
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(None, b""))),
                }),
                ..Default::default()
            })),
        };
        let origin = super::OperationOrigin::Internal;
        node.start_root(actor.clone(), id.into(), input, None, origin)
    };
    let ahead = get("ahead");
    let row = messages.next().unwrap();
    node.enqueue_mailbox(row.to, row.message_id);
    let between = get("between");
    let row = messages.next().unwrap();
    node.enqueue_mailbox(row.to, row.message_id);
    let behind = get("behind");
    let order = ["ahead", "message@100", "between", "message@150", "behind"];
    assert_eq!(queued(&node, &actor), order);
    node.reload_after_rebase().unwrap();
    assert_eq!(queued(&node, &actor), order);

    drop(drain);
    for (reply, expected) in [(ahead, b"0"), (between, b"1"), (behind, b"2")] {
        let result = reply.await.unwrap().unwrap();
        let Some(pb::outcome::Output::Http(response)) = result.outcome.output else {
            panic!("expected an HTTP response: {result:?}");
        };
        assert_eq!(
            response.body.unwrap().value,
            Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                None, expected
            )))
        );
    }
}

/// #1654: a rebase reload queues the rebased mailbox and the timers already
/// due as a start does (#1653), among the root inputs that wait in the
/// queues. `counter/a`'s timers run behind a message released before their
/// due times and ahead of one released after them, whose sender started
/// before them; `counter/b`'s is due after every message was released;
/// `counter/c`'s queued fire is stale, as the rebased state has that timer
/// at another due time. A root input that waited behind a timer stays
/// behind it, one that waited ahead of it stays ahead, and the timer loop
/// does not queue the timers again.
#[tokio::test(flavor = "current_thread")]
async fn a_rebase_reload_queues_an_overdue_timer_where_it_was_due() {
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
    let c = ActorRef::parse("counter/c").unwrap();
    for (key, id, due) in [("a", 7, 200), ("a", 8, 230), ("b", 7, 300), ("c", 7, 200)] {
        let timer = vec![schedule(id, due, "increment", "")];
        node.commit(turn(&format!("{key}-timer-{id}"), key, 1, timer))
            .await
            .unwrap();
    }
    node.commit(sending("b-send", "b", 260, 0)).await.unwrap();
    node.commit(sending("a-early", "a", 100, 120))
        .await
        .unwrap();
    node.commit(sending("a-late", "a", 150, 250)).await.unwrap();
    // The queues: root inputs ahead of, between and behind the timers.
    let root = |actor: &ActorRef, id: &str| {
        let get = pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(pb::Message {
                name: "get".into(),
                body: plain(b""),
                ..Default::default()
            }),
            message_id: id.into(),
            audit: Some(audit()),
            ..Default::default()
        };
        let input = pb::Input {
            kind: Some(pb::input::Kind::Message(get)),
        };
        let origin = super::OperationOrigin::Internal;
        node.start_root(actor.clone(), id.into(), input, None, origin)
    };
    let mut replies = vec![root(&a, "ahead")];
    arm(&node, &a, 7, 200);
    arm(&node, &b, 7, 300);
    arm(&node, &c, 7, 200);
    until(&node, "the timers queued", || {
        node.queued_jobs(&a) == 2 && node.queued_jobs(&b) == 1 && node.queued_jobs(&c) == 1
    })
    .await;
    replies.extend([
        root(&a, "behind"),
        root(&b, "b-behind"),
        root(&c, "c-behind"),
    ]);
    arm(&node, &a, 8, 230);
    until(&node, "the second timer queued", || {
        node.queued_jobs(&a) == 4
    })
    .await;
    replies.push(root(&a, "behind2"));
    let later = vec![schedule(7, 260, "increment", "")];
    node.commit(turn("c-reschedule", "c", 2, later))
        .await
        .unwrap();
    assert_eq!(
        queued(&node, &a),
        ["ahead", "timer@200", "behind", "timer@230", "behind2"]
    );
    assert_eq!(queued(&node, &b), ["timer@300", "b-behind"]);
    assert_eq!(queued(&node, &c), ["timer@200", "c-behind"]);

    node.reload_after_rebase().unwrap();
    let expected: [(&ActorRef, &[&str]); 3] = [
        (
            &a,
            &[
                "ahead",
                "message@100",
                "timer@200",
                "behind",
                "timer@230",
                "behind2",
                "message@150",
            ],
        ),
        (&b, &["message@260", "timer@300", "b-behind"]),
        (&c, &["c-behind", "timer@260"]),
    ];
    for (actor, order) in expected {
        assert_eq!(queued(&node, actor), order, "{actor}");
    }
    // The timer loop runs, and queues none of the timers again.
    node.env().clock.sleep(Duration::from_millis(50)).await;
    for (actor, order) in expected {
        assert_eq!(queued(&node, actor), order, "{actor}");
    }

    let from = node.applied_lsn() + 1;
    drop(drain);
    for reply in replies {
        reply.await.unwrap().unwrap();
    }
    until(&node, "the restored queues", || {
        node.store().db().mailbox().unwrap().is_empty()
            && node.store().db().timers(None).unwrap().is_empty()
            && node.actors_idle()
    })
    .await;
    for (actor, order) in expected {
        assert_eq!(ran_since(&node, from, &actor.key).await, order, "{actor}");
    }
}
