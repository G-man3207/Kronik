//! Privacy mode and erasure on the nodes of two shards (ADR 0181): the key
//! grants, the copies of an erasure and what crosses the shards around one.
//! `kronik-sim`'s `shards.rs` runs them under crashes and losses.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "common/shards.rs"]
mod shards;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::ActorRef;
use kronik_privacy::sealer::is_erased;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::{Node, RemoteJob, TurnResult};
use shards::{Two, until};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);

fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    }
}

fn counter(key: &str) -> ActorRef {
    ActorRef {
        kind: "counter".into(),
        key: key.into(),
    }
}

/// A message whose body is `subject`'s.
fn message(name: &str, body: &str, subject: Option<&str>) -> pb::Message {
    pb::Message {
        name: name.into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(
            subject.map(str::to_owned),
            body.as_bytes().to_vec(),
        )),
        ..Default::default()
    }
}

async fn send(node: &Node, key: &str, m: pb::Message) -> Result<TurnResult, ApiError> {
    let owner = node.local_operator_authority().unwrap();
    let sent = node.send(counter(key), m, audit(), false, owner).await?;
    Ok(sent.unwrap())
}

async fn start(dir: &std::path::Path, mode: pb::PrivacyState) -> Two {
    let two = Two::start_with(dir, Some(1024)).await;
    let wasm = std::fs::read(COUNTER).unwrap();
    let owner = || two.zero.local_operator_authority().unwrap();
    let deployed = two.zero.deploy(&wasm, audit(), false, owner());
    deployed.await.unwrap();
    set_mode(&two, mode).await;
    two
}

async fn set_mode(two: &Two, mode: pb::PrivacyState) {
    let owner = two.zero.local_operator_authority().unwrap();
    let set = two.zero.set_privacy_mode(mode, audit(), false, owner);
    set.await.unwrap();
    two.copy().await;
    let on = mode == pb::PrivacyState::On;
    assert_eq!(
        (two.zero.sealer().is_on(), two.one.sealer().is_on()),
        (on, on)
    );
}

async fn erase(two: &Two, subject: &str) -> Result<kronik_sched::ErasureDone, ApiError> {
    let owner = two.zero.local_operator_authority().unwrap();
    two.zero.erase_subject(subject, audit(), false, owner).await
}

/// `counter/<key>`'s turn records on `node`.
async fn turns(node: &Node, key: &str) -> Vec<pb::TurnRecord> {
    let mut out = Vec::new();
    let read = node.reader().read(1, node.applied_lsn(), |c| {
        if let Record::TurnRecord(t) = c.record
            && t.actor.as_ref().is_some_and(|a| a.key == key)
        {
            out.push(t);
        }
        Ok(())
    });
    read.await.unwrap();
    out
}

/// What `turn`'s record has of `subject`: the key versions its values are
/// sealed with, 0 for a plain value and `None` for a tombstone.
fn values_of(turn: &pb::TurnRecord, subject: &str) -> Vec<Option<u32>> {
    let mut out = Vec::new();
    kronik_proto::sealables::turn_mut(&mut turn.clone(), &mut |s| {
        if s.subject.as_deref() == Some(subject) {
            out.push(match &s.value {
                Some(pb::sealable::Value::Sealed(_)) if is_erased(s) => None,
                Some(pb::sealable::Value::Sealed(v)) => Some(v.key_version),
                _ => Some(0),
            });
        }
    });
    out
}

/// A state value of `counter/<key>` on `node`.
fn state(node: &Node, key: &str, name: &str) -> Option<Vec<u8>> {
    let db = node.store().db();
    let value = db.kv_get_for_guest("counter", key, name).unwrap()?;
    node.sealer().open(&value).bytes().map(<[u8]>::to_vec)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shard_zero_grants_the_credential_key_without_creating_a_subject() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path(), pb::PrivacyState::On).await;
    let http = pb::HttpInput {
        method: "POST".into(),
        path: "/counter/one/increment".into(),
        headers: vec![pb::Header {
            name: "Authorization".into(),
            value: Some(pb::Sealable::new_plain(None, b"Bearer test".to_vec())),
        }],
        ..Default::default()
    };
    let kronik_sched::Ingress::Started(waiter) =
        two.one.ingress(counter("one"), http, None).unwrap()
    else {
        panic!()
    };
    waiter.wait().await.unwrap();
    let record = Record::TurnRecord(turns(&two.one, "one").await.pop().unwrap());
    let h = record.http_input().unwrap();
    assert_eq!(h.subject(), None);
    let value = h.headers[0].value.as_ref().unwrap();
    assert!(value.plain().is_none());
    assert_eq!(
        two.zero.sealer().open(value).bytes(),
        Some(&b"Bearer test"[..])
    );
    assert!(
        erase(&two, kronik_proto::http::CREDENTIAL_OWNER)
            .await
            .is_err()
    );
    stop(two).await;
}

/// Shard 1 seals its values with keys of shard 0's keystore, and an erasure
/// takes them on both shards; a value written since has a new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_erasure_takes_the_subjects_values_on_every_shard() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path(), pb::PrivacyState::On).await;
    for (node, key) in [(&two.zero, "a"), (&two.one, "one")] {
        assert!(
            send(node, key, message("subject", "", None))
                .await
                .unwrap()
                .committed()
        );
        let turn = turns(node, key).await.pop().unwrap();
        assert_eq!(values_of(&turn, "user:1"), [Some(1)], "{turn:?}");
        assert_eq!(state(node, key, "s").unwrap(), b"personal");
    }
    let keystore = two.zero.keystore_stats().unwrap().unwrap();
    assert_eq!(keystore.keys, 2, "shard 1 made keys of its own");
    assert!(two.one.keystore_stats().unwrap().is_none());

    let done = erase(&two, "user:1").await.unwrap();
    assert_eq!(two.zero.pending_erasures().await.unwrap(), 1);
    assert_eq!(state(&two.one, "one", "s"), None, "the keys are gone");
    two.copy().await;
    until("the erasure on every shard", || {
        two.one.store().db().erasures().unwrap() == [("user:1".to_owned(), 1)]
    })
    .await;
    assert_eq!(two.zero.pending_erasures().await.unwrap(), 0);
    for (node, key) in [(&two.zero, "a"), (&two.one, "one")] {
        let kv = node.store().db().kv_get("counter", key, "s").unwrap();
        assert_eq!(kv, None, "the erased subject's row is left");
        assert_eq!(state(node, key, "t").unwrap(), b"also personal");
    }
    let epoch = two.one.store().db().erasure_records().unwrap()[0].3;
    assert_eq!(epoch, done.epoch);

    assert!(
        send(&two.one, "one", message("subject", "", None))
            .await
            .unwrap()
            .committed()
    );
    let turn = turns(&two.one, "one").await.pop().unwrap();
    assert_eq!(values_of(&turn, "user:1"), [Some(2)], "{turn:?}");
    assert!(
        values_of(&turn, "user:2").iter().all(|v| *v == Some(1)),
        "{turn:?}"
    );
}

/// What a shard's node leaves on its member's disk after an erasure it
/// copied: no snapshot from before it, and a state that its member, which
/// follows the shard from then on, deletes. A node starts without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_state_from_before_an_erasure_stays_with_a_member() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path(), pb::PrivacyState::On).await;
    let m = message("subject", "", None);
    assert!(send(&two.one, "one", m).await.unwrap().committed());
    let owner = two.one.local_operator_authority().unwrap();
    let before = two.one.snapshot("test", owner).await.unwrap();

    let data = dir.path().join("shards/1");
    let left = || kronik_sched::snapshots::discard_marked_state(&data, "main").unwrap();
    assert!(!left(), "marked without an erasure");
    let erasure = erase(&two, "user:1").await.unwrap();
    two.copy().await;
    until("the snapshot after the erasure", || {
        let all = two.one.snapshots().unwrap();
        !all.is_empty() && all.iter().all(|s| s.lsn > before.lsn)
    })
    .await;
    assert_eq!(two.one.epoch(), erasure.epoch);

    stop(two).await;
    let state_db = data.join("branches/main/state.db");
    assert!(state_db.exists());
    assert!(left(), "the node's state is marked");
    assert!(!state_db.exists() && !left());

    let two = Two::start_with(dir.path(), Some(1024)).await;
    assert_eq!(two.one.epoch(), erasure.epoch);
    let kv = two.one.store().db().kv_get("counter", "one", "s").unwrap();
    assert_eq!(kv, None, "the erased subject's row is back");
    assert_eq!(state(&two.one, "one", "t").unwrap(), b"also personal");
    stop(two).await;
    assert!(!left(), "built from the snapshot after the erasure");

    // The whole log again, with the subject's values and then the erasure.
    std::fs::remove_dir_all(data.join("snapshots/main")).unwrap();
    kronik_sched::snapshots::discard_state(&data, "main").unwrap();
    let two = Two::start_with(dir.path(), Some(1024)).await;
    assert_eq!(state(&two.one, "one", "t").unwrap(), b"also personal");
    stop(two).await;
    assert!(left(), "the replay of an erasure may not be durable");
}

/// Ends both nodes.
async fn stop(two: Two) {
    let nodes = [Arc::downgrade(&two.zero), Arc::downgrade(&two.one)];
    drop(two);
    until("the nodes' end", || {
        nodes.iter().all(|n| n.upgrade().is_none())
    })
    .await;
}

/// Between an erasure on shard 0 and its copy, shard 1 gets no new key of
/// the subject: what it writes of it waits for the copy, and is its
/// tombstone then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_written_across_an_erasure_waits_for_its_copy() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path(), pb::PrivacyState::On).await;
    send(&two.one, "one", message("subject", "", None))
        .await
        .unwrap();
    // Shard 1 has no key of this one yet.
    for (key, subject) in [("one-a", "user:1"), ("one-b", "user:9")] {
        erase(&two, subject).await.unwrap();
        let m = message("note", "said before", Some(subject));
        let refused = two.link.keys_refused.load(Ordering::SeqCst);
        let written = {
            let node = two.one.clone();
            tokio::spawn(async move { send(&node, key, m).await })
        };
        until(
            "shard 0's refusal of the subject's key, or the write's end",
            || written.is_finished() || two.link.keys_refused.load(Ordering::SeqCst) > refused,
        )
        .await;
        assert!(!written.is_finished(), "{subject}: {written:?}");
        assert!(turns(&two.one, key).await.is_empty());
        two.copy().await;
        assert!(written.await.unwrap().unwrap().committed());
        let turn = turns(&two.one, key).await.pop().unwrap();
        let values = values_of(&turn, subject);
        assert!(
            !values.is_empty() && values.iter().all(Option::is_none),
            "{turn:?}"
        );
    }
}

/// An input another shard sent is as old as the erasures its sender knew of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_input_from_before_an_erasure_arrives_as_the_tombstone() {
    for mode in [pb::PrivacyState::On, pb::PrivacyState::Off] {
        let dir = tempfile::tempdir().unwrap();
        let two = start(dir.path(), mode).await;
        let done = erase(&two, "user:1").await.unwrap();
        two.copy().await;
        let job = |key: &str, erasures| RemoteJob {
            to: Some(counter(key).to_pb()),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Message(pb::MessageInput {
                    msg: Some(message("note", "said", Some("user:1"))),
                    message_id: format!("m-{key}"),
                    source: pb::MessageSource::Operator as i32,
                    ..Default::default()
                })),
            }),
            causal_key: Some(kronik_core::causal::root("00".repeat(16))),
            erasures,
            ..Default::default()
        };
        let jobs = vec![job("one-old", done.epoch - 1), job("one-new", done.epoch)];
        for d in two.one.run_remote(jobs).await {
            assert_eq!(d.error_code, "", "{d:?}");
        }
        let old = turns(&two.one, "one-old").await.pop().unwrap();
        let values = values_of(&old, "user:1");
        assert!(
            !values.is_empty() && values.iter().all(Option::is_none),
            "{old:?}"
        );
        let new = turns(&two.one, "one-new").await.pop().unwrap();
        // The erased versions are through 0: the first key is the next one.
        let version = u32::from(mode == pb::PrivacyState::On);
        assert!(
            values_of(&new, "user:1")
                .iter()
                .all(|v| *v == Some(version)),
            "{mode:?}: {new:?}"
        );
    }
}

/// Nothing is erased unless every shard can erase the subject.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_erasure_needs_every_shard() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path(), pb::PrivacyState::On).await;
    send(&two.one, "one", message("subject", "", None))
        .await
        .unwrap();
    two.link.one_down.store(true, Ordering::SeqCst);
    let refused = erase(&two, "user:1").await.unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unavailable, "{refused}");
    assert!(refused.message.contains("shard 1"), "{refused}");
    assert_eq!(
        two.zero.pending_erasures().await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    assert!(two.zero.sealer().erasures().unwrap().is_empty());
    assert_eq!(state(&two.one, "one", "s").unwrap(), b"personal");
    two.link.one_down.store(false, Ordering::SeqCst);
    erase(&two, "user:1").await.unwrap();
    two.copy().await;
    assert_eq!(state(&two.one, "one", "s"), None);
}

/// What was written in the clear on shard 1 is counted by an erasure and
/// keeps it pending until a reseal, which takes the closed segments of both
/// shards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reseal_takes_every_shard() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path(), pb::PrivacyState::Off).await;
    for (node, key) in [(&two.zero, "a"), (&two.one, "one")] {
        send(node, key, message("subject", "", None)).await.unwrap();
        let turn = turns(node, key).await.pop().unwrap();
        assert_eq!(values_of(&turn, "user:1"), [Some(0)], "{turn:?}");
        // The segment it is in closes.
        for _ in 0..8 {
            let filler = message("note", &"x".repeat(300), None);
            send(node, &format!("{key}-filler"), filler).await.unwrap();
        }
    }
    set_mode(&two, pb::PrivacyState::On).await;
    let owner = || two.zero.local_operator_authority().unwrap();
    let dry = two
        .zero
        .erase_subject("user:1", audit(), true, owner())
        .await
        .unwrap();
    assert_eq!(dry.plain_values, 2);
    assert_eq!(two.zero.pending_erasures().await.unwrap(), 0);
    let done = erase(&two, "user:1").await.unwrap();
    assert_eq!(done.plain_values, 2, "one on each shard");
    two.copy().await;
    assert_eq!(two.zero.pending_erasures().await.unwrap(), 1);

    let dry = two.zero.reseal(audit(), true, owner()).await.unwrap();
    assert_eq!((dry.started, dry.segments >= 2), (false, true), "{dry:?}");
    // The reseal's own configuration is copied, as the members do.
    let (resealed, ()) = tokio::join!(two.zero.reseal(audit(), false, owner()), async {
        let before = two.zero.epoch();
        until("the reseal's record", || two.zero.epoch() > before).await;
        two.copy().await;
    });
    let resealed = resealed.unwrap();
    assert_eq!(
        (resealed.started, resealed.segments),
        (true, dry.segments),
        "{resealed:?}"
    );
    assert_eq!(resealed.tombstones, 2, "{resealed:?}");
    assert_eq!(two.zero.pending_erasures().await.unwrap(), 0);
    let dry = two
        .zero
        .erase_subject("user:1", audit(), true, owner())
        .await
        .unwrap();
    assert_eq!(dry.plain_values, 0);
    for (node, key) in [(&two.zero, "a"), (&two.one, "one")] {
        let turn = turns(node, key).await.pop().unwrap();
        assert_eq!(values_of(&turn, "user:1"), [None], "{turn:?}");
        assert!(
            values_of(&turn, "user:2").iter().all(|v| *v == Some(1)),
            "{turn:?}"
        );
    }
}
