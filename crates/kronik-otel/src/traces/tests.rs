//! A failed trace preparation must leave the cursor's open turns intact (#1817).

// Test helpers outside #[test] functions may unwrap.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::otlp::collector::trace::v1::ExportTraceServiceRequest;
use kronik_core::{causal, env::Env, ids::ActorRef};
use kronik_log::Position;

fn message(source: pb::MessageSource) -> pb::Input {
    pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: source as i32,
            ..Default::default()
        })),
    }
}

fn assert_same_state(actual: &OpenTurns, expected: &OpenTurns) {
    assert_eq!(actual.kept, expected.kept);
    assert_eq!(actual.traces, expected.traces);
    assert_eq!(actual.order, expected.order);
    assert_eq!(actual.next, expected.next);
    assert_eq!(actual.dirty, expected.dirty);
    assert_eq!(actual.tracking, expected.tracking);
}

fn turn(lsn: Lsn, record: pb::TurnRecord) -> (pb::ActorSource, Committed) {
    (
        pb::ActorSource {
            branch: "main".into(),
            lsn,
            shard: None,
        },
        Committed {
            lsn,
            pos: Position {
                segment: 1,
                offset: 0,
            },
            record: Record::TurnRecord(record),
        },
    )
}

// Give the resend a position inside the reader's range, then retire
// that reader so the resend's page read fails with UNAVAILABLE.
async fn stale_reader(node: &Arc<Node>, original: &AuthLease) -> (kronik_sched::ShardReader, Lsn) {
    let audit = pb::Audit {
        token_id: "token:ops".into(),
        reason: "move the reader's epoch".into(),
        wall_time_ms: 1,
    };
    let (_, target) = node
        .grant(
            "counter",
            "http:example.com",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit.clone(),
            false,
            original.clone(),
        )
        .await
        .unwrap();
    let stale = node.capture_system_export_reader().await.unwrap();
    node.revoke(
        "counter",
        "http:example.com",
        audit,
        false,
        original.clone(),
    )
    .await
    .unwrap();
    (stale, target)
}

#[tokio::test]
async fn failed_prepare_does_not_repeat_a_compensation_on_retry() {
    let dir = tempfile::tempdir().unwrap();
    let node = kronik_sched::start_local(
        Env::real(tokio::runtime::Handle::current()),
        dir.path(),
        Default::default(),
    )
    .await
    .unwrap();
    let original = node.local_operator_authority().unwrap();
    let (stale, target) = stale_reader(&node, &original).await;
    let reader = node.capture_system_export_reader().await.unwrap();
    let (snapshot, _) = node.native_secret_snapshot_with_publication().unwrap();
    let new_sink = || {
        TraceSink::open(
            node.clone(),
            Settings {
                endpoint: String::new(),
                headers: Vec::new(),
                service_name: "kronik".into(),
                keys: KeyMode::Omit,
            },
            KeyHasher::Local([7; 32]),
            dir.path(),
            &serde_json::Value::Null,
            0,
        )
    };
    let mut sink = new_sink().await.unwrap();
    let mut clean = new_sink().await.unwrap();

    // A called B. B committed in the previous batch and waits for A.
    let a = ActorRef::parse("counter/a").unwrap();
    let b = ActorRef::parse("counter/b").unwrap();
    let root = causal::root("caller".into());
    let callee = causal::child(&root, &a, 3);
    let key = causal::encode(&callee);
    sink.open.begin(&root, None);
    sink.open.commit(&pb::TurnRecord {
        causal_key: Some(callee),
        actor: Some(b.to_pb()),
        input: Some(message(pb::MessageSource::Call)),
        ..Default::default()
    });
    assert!(sink.open.kept[&key].caller);
    sink.open.dirty.clear();
    clean.open = sink.open.clone();

    let caller = pb::TurnRecord {
        causal_key: Some(root.clone()),
        actor: Some(a.to_pb()),
        effects: vec![pb::EffectRecord {
            kind: "actor.call".into(),
            ordinal: 3,
            ..Default::default()
        }],
        compensations: vec![pb::OutboundMessage {
            ordinal: 3,
            ..Default::default()
        }],
        ..Default::default()
    };
    // A timeout creates a new kept entry (advancing next). Its late
    // callee must see that entry when mapped in the same batch.
    let other = causal::root("timeout".into());
    let timeout = pb::TurnRecord {
        causal_key: Some(other.clone()),
        actor: Some(a.to_pb()),
        effects: vec![pb::EffectRecord {
            kind: "actor.call".into(),
            ordinal: 4,
            status: pb::EffectStatus::Timeout as i32,
            ..Default::default()
        }],
        ..Default::default()
    };
    let late_key = causal::child(&other, &a, 4);
    let late_id = spans::turn_span_id(sink.open.ids(), &late_key);
    let late = pb::TurnRecord {
        causal_key: Some(late_key),
        actor: Some(b.to_pb()),
        input: Some(message(pb::MessageSource::Call)),
        ..Default::default()
    };
    let resend = pb::TurnRecord {
        causal_key: Some(causal::root("resend".into())),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::DeadLetterResend as i32,
                resend_of: node.turn_id(target).to_string(),
                ..Default::default()
            })),
        }),
        ..Default::default()
    };
    let batch = [
        turn(3, caller),
        turn(4, timeout),
        turn(5, late),
        turn(6, resend),
    ];
    // A batch without a resend can still have a bad source after A.
    let mut invalid = batch[..3].to_vec();
    invalid[2].0.branch.clear();
    let error = sink
        .prepare(&invalid, [0; 16], &reader, &snapshot, original.clone())
        .await
        .unwrap_err();
    assert_eq!(error, "STORAGE_CORRUPT");
    assert_same_state(&sink.open, &clean.open);

    for _ in 0..2 {
        let error = sink
            .prepare(&batch, [0; 16], &stale, &snapshot, original.clone())
            .await
            .unwrap_err();
        assert_eq!(error, "UNAVAILABLE");
        assert_same_state(&sink.open, &clean.open);
    }
    let bytes = sink
        .prepare(&batch, [0; 16], &reader, &snapshot, original.clone())
        .await
        .unwrap();
    let expected = clean
        .prepare(&batch, [0; 16], &reader, &snapshot, original.clone())
        .await
        .unwrap();
    assert_eq!(bytes, expected);
    assert_same_state(&sink.open, &clean.open);
    assert_eq!(
        sink.open.kept[&key].children,
        [(causal::COMPENSATION_ORDINAL, false)]
    );
    let request = ExportTraceServiceRequest::decode(bytes.unwrap()).unwrap();
    let spans = &request.resource_spans[0].scope_spans[0].spans;
    let late = spans.iter().find(|span| span.span_id == late_id).unwrap();
    assert_eq!(late.trace_id, spans::trace_id("timeout"));
    assert_eq!(
        late.parent_span_id,
        spans::effect_span_id(sink.open.ids(), &other, 4)
    );

    let undo = pb::TurnRecord {
        causal_key: Some(causal::compensation(&root, &a, 3, &b)),
        input: Some(message(pb::MessageSource::Compensation)),
        ..Default::default()
    };
    sink.prepare(&[turn(7, undo)], [0; 16], &reader, &snapshot, original)
        .await
        .unwrap();
    assert!(!sink.open.kept.contains_key(&key));
}
