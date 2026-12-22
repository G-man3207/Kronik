//! An erasure and the plaintext of its subject already in flight
//! (docs/design/m8-privacy.md §6.8, ADR 0123).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

use crate::test_support::{COUNTER, audit};
use crate::{Born, ForkSealHold, Node, NodeConfig};

fn message(name: &str, body: &str, subject: Option<&str>) -> pb::Message {
    pb::Message {
        name: name.into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(
            subject.map(str::to_owned),
            body.as_bytes().to_vec(),
        )),
        blobs: Vec::new(),
        retained_compensation_source: None,
    }
}

/// A value a fork copies from production predates the subject's erasure even
/// when the subject has since come back with a newer key: the copy is the
/// erasure's tombstone, while a value born after the erasure still seals
/// under the newer key and opens (ADR 0123 §3, §6).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copied_value_of_a_come_back_subject_is_the_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let node = counter_node(dir.path()).await;
    let authority = node.local_operator_authority().unwrap();
    // Mode off: the erasure is recorded with no key version.
    let erased = node
        .erase_subject("user:1", audit(), false, authority.clone())
        .await
        .unwrap();
    assert_eq!(erased.key_version, 0);
    let erased_lsn = erased.lsn.unwrap();
    node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority)
        .await
        .unwrap();
    let fill = |b: &mut [u8]| {
        b.fill(7);
        Ok(())
    };

    let copied = |needle: &[u8]| {
        Record::TurnRecord(pb::TurnRecord {
            writes: vec![pb::StateWrite {
                key: "n".into(),
                op: pb::StateOp::Set as i32,
                value: Some(pb::Sealable::new_plain(
                    Some("user:1".into()),
                    needle.to_vec(),
                )),
            }],
            ..Default::default()
        })
    };

    // A fork computes a new value before the subject has come back: it is
    // still the erasure's tombstone, and creates no key version.
    let mut computed = copied(b"FORK-COMPUTED");
    drop(
        node.seal_fork_record(&mut computed, node.born_now())
            .await
            .unwrap(),
    );
    let Record::TurnRecord(t) = &computed else {
        unreachable!()
    };
    let value = t.writes[0].value.as_ref().unwrap();
    assert_eq!(
        value.value,
        Some(pb::sealable::Value::Sealed(
            kronik_privacy::sealer::erased_value(0)
        ))
    );
    assert_eq!(
        node.sealer()
            .keystore()
            .unwrap()
            .newest_version("user:1")
            .unwrap(),
        None,
        "a fork created a key version for an erased subject"
    );

    // The subject comes back: a post-erasure value creates key version 1.
    let mut fresh = pb::Sealable::new_plain(Some("user:1".into()), b"NEW");
    node.sealer().seal_value(&mut fresh, &fill, 1).unwrap();
    let version = match fresh.value.as_ref() {
        Some(pb::sealable::Value::Sealed(s)) => s.key_version,
        other => panic!("not sealed: {other:?}"),
    };
    assert_eq!(version, 1);

    // Written before the erasure: it becomes the erasure's tombstone even
    // though version 1 exists now.
    let mut before = copied(b"NEEDLE");
    drop(
        node.seal_fork_record(&mut before, Born::Lsn(erased_lsn - 1))
            .await
            .unwrap(),
    );
    let Record::TurnRecord(t) = &before else {
        unreachable!()
    };
    let value = t.writes[0].value.as_ref().unwrap();
    assert_eq!(
        value.value,
        Some(pb::sealable::Value::Sealed(
            kronik_privacy::sealer::erased_value(0)
        ))
    );
    assert!(matches!(
        node.sealer().open(value),
        kronik_privacy::sealer::Opened::Erased { ref subject } if subject == "user:1"
    ));

    // The control: a genuinely new post-erasure value seals under version 1
    // and opens.
    let mut after = copied(b"NEEDLE-AFTER");
    drop(
        node.seal_fork_record(&mut after, Born::Lsn(erased_lsn + 1))
            .await
            .unwrap(),
    );
    let Record::TurnRecord(t) = &after else {
        unreachable!()
    };
    let value = t.writes[0].value.as_ref().unwrap();
    assert!(matches!(
        value.value.as_ref(),
        Some(pb::sealable::Value::Sealed(s)) if s.key_version == 1
    ));
    assert_eq!(
        node.sealer().open(value).into_owned().as_deref(),
        Some(&b"NEEDLE-AFTER"[..])
    );
}

/// Issue #1238: privacy mode off still tombstones a fork copy of a value
/// that predates its erasure, and a rebase does not append that plaintext
/// into main. A value born after the erasure is left as it is. Before,
/// `seal_fork_record_fenced` returned before the tombstone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mode_off_rebase_does_not_append_erased_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let node = counter_node(dir.path()).await;
    assert!(!node.sealer().is_on(), "the bug is the mode-off path");
    let authority = node.local_operator_authority().unwrap();
    let erased = node
        .erase_subject("user:1", audit(), false, authority.clone())
        .await
        .unwrap();
    assert_eq!(erased.key_version, 0);
    let erased_lsn = erased.lsn.unwrap();
    assert!(erased_lsn > 0);

    let copied = |needle: &[u8]| pb::TurnRecord {
        execution_id: "x".into(),
        actor: Some(pb::ActorRef {
            kind: "counter".into(),
            key: "a".into(),
        }),
        causal_key: Some(pb::CausalKey {
            root: "r1".into(),
            path: vec![],
        }),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                method: "POST".into(),
                path: "/n".into(),
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                        None,
                        Vec::new(),
                    ))),
                }),
                ..Default::default()
            })),
        }),
        writes: vec![pb::StateWrite {
            key: "n".into(),
            op: pb::StateOp::Set as i32,
            value: Some(pb::Sealable::new_plain(
                Some("user:1".into()),
                needle.to_vec(),
            )),
        }],
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    };
    let tombstone = pb::sealable::Value::Sealed(kronik_privacy::sealer::erased_value(0));

    let mut before = Record::TurnRecord(copied(b"NEEDLE"));
    drop(
        node.seal_fork_record(&mut before, Born::Lsn(erased_lsn - 1))
            .await
            .unwrap(),
    );
    let Record::TurnRecord(t) = &before else {
        unreachable!()
    };
    assert_eq!(
        t.writes[0].value.as_ref().unwrap().value,
        Some(tombstone.clone())
    );

    let mut after = Record::TurnRecord(copied(b"NEEDLE-AFTER"));
    drop(
        node.seal_fork_record(&mut after, Born::Lsn(erased_lsn + 1))
            .await
            .unwrap(),
    );
    let Record::TurnRecord(t) = &after else {
        unreachable!()
    };
    assert_eq!(
        t.writes[0].value.as_ref().unwrap().value,
        Some(pb::sealable::Value::Plain(b"NEEDLE-AFTER".to_vec()))
    );

    let base = node.applied_lsn();
    node.rebase_prepare("r-off", base, authority.clone())
        .await
        .unwrap();
    node.rebase_stage(
        "r-off",
        vec![(1, copied(b"NEEDLE"), Born::Lsn(erased_lsn - 1))],
        base,
        None,
        authority,
    )
    .await
    .unwrap();

    let mut staged = None;
    node.reader()
        .read(base + 1, node.applied_lsn(), |c| {
            if let Record::StateRebase(r) = &c.record
                && let Some(pb::state_rebase::Part::Turn(t)) = &r.part
            {
                staged = t.record.clone();
            }
            Ok(())
        })
        .await
        .unwrap();
    let staged = staged.expect("the rebased turn was appended");
    assert_eq!(
        staged.writes[0].value.as_ref().unwrap().value,
        Some(tombstone)
    );
    assert!(
        !staged.encode_to_vec().windows(6).any(|w| w == b"NEEDLE"),
        "the appended record still holds the plaintext"
    );

    let mut records = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            records.push(c);
            Ok(())
        })
        .await
        .unwrap();
    let mut shadow =
        kronik_store::rebase::Shadow::at_base("r-off", base, None, &records, node.sealer().clone())
            .unwrap();
    shadow.feed(&records).unwrap();
    let kv = shadow.store.db().kv_get("counter", "a", "n").unwrap();
    assert_eq!(
        kv.as_deref(),
        Some(
            kronik_privacy::sealer::erased_value(0)
                .encode_to_vec()
                .as_slice()
        )
    );
}

/// Issue #125: a fork's seal takes the erasure fence before its tombstone
/// check and key-version creation. An erasure that begins while the seal is
/// between them waits for the seal instead of deleting the keys first, so
/// the key the seal creates is one the erasure removes: the value is never
/// sealed under a version above the erasure's floor and left readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_seal_in_flight_is_not_outrun_by_an_erasure() {
    let dir = tempfile::tempdir().unwrap();
    let hold = Arc::new(ForkSealHold::default());
    let node = crate::start_local(
        Env::real(tokio::runtime::Handle::current()),
        dir.path(),
        NodeConfig {
            test_hold_fork_seal: Some(hold.clone()),
            ..NodeConfig::default()
        },
    )
    .await
    .unwrap();
    let authority = node.local_operator_authority().unwrap();
    node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority.clone())
        .await
        .unwrap();
    let born = node.born_now();
    let mut record = Record::TurnRecord(pb::TurnRecord {
        writes: vec![pb::StateWrite {
            key: "n".into(),
            op: pb::StateOp::Set as i32,
            value: Some(pb::Sealable::new_plain(
                Some("user:1".into()),
                b"FORK-NEEDLE",
            )),
        }],
        ..Default::default()
    });
    let sealing = {
        let node = node.clone();
        tokio::spawn(async move {
            let _fence = node.seal_fork_record(&mut record, born).await.unwrap();
            record
        })
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        while hold.arrived.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // The seal holds the read side of the fence at the hook. A write guard
    // here would mean the erasure could delete the keys first, and the seal
    // then create a key version above its floor.
    assert!(
        node.erase_lock.try_write().is_err(),
        "the fork seal does not hold the erasure fence between its check and its key"
    );
    // The seal has passed its erasure checks and holds the read side of the
    // fence. An erasure must wait, not delete the keys before the seal loads
    // them.
    let mut erasing = tokio::spawn({
        let node = node.clone();
        let authority = authority.clone();
        async move {
            node.erase_subject("user:1", audit(), false, authority)
                .await
        }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut erasing)
            .await
            .is_err(),
        "an erasure ran between the fork's check and its sealing key"
    );
    hold.release.add_permits(1);
    let record = sealing.await.unwrap();
    let erased = erasing.await.unwrap().unwrap();
    // The fork created key version 1 while it held the fence; the erasure
    // that followed deleted it through that version, so no version at or
    // above the floor is left readable.
    assert_eq!(
        erased.key_version, 1,
        "the erasure did not cover the fork's sealing key"
    );
    assert_eq!(
        node.sealer()
            .keystore()
            .unwrap()
            .newest_version("user:1")
            .unwrap(),
        None,
        "a key version of the erased subject survived"
    );
    let Record::TurnRecord(t) = &record else {
        unreachable!()
    };
    let value = t.writes[0].value.as_ref().unwrap();
    assert!(
        matches!(
            value.value.as_ref(),
            Some(pb::sealable::Value::Sealed(s)) if s.key_version == 1
        ),
        "the fork sealed under another key version: {value:?}"
    );
    assert!(
        matches!(
            node.sealer().open(value),
            kronik_privacy::sealer::Opened::Erased { ref subject } if subject == "user:1"
        ),
        "the fork's pre-erasure plaintext opened after the erasure"
    );
    assert_eq!(node.pending_erasures().await.unwrap(), 0);
}

/// An HTTP server on an ephemeral port that answers its first request only
/// once `release` is sent; `arrived` tells that the request came.
struct Held {
    addr: String,
    arrived: std::sync::mpsc::Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
}

fn held_server() -> Held {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (arrived_tx, arrived) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let _ = arrived_tx.send(());
            let _ = release_rx.recv();
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        }
    });
    Held {
        addr,
        arrived,
        release,
    }
}

async fn counter_node(dir: &std::path::Path) -> Arc<Node> {
    let node = crate::start_local(
        Env::real(tokio::runtime::Handle::current()),
        dir,
        NodeConfig::default(),
    )
    .await
    .unwrap();
    let authority = node.local_operator_authority().unwrap();
    node.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        authority.clone(),
    )
    .await
    .unwrap();
    node.grant(
        "counter",
        "http:127.0.0.1",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        authority,
    )
    .await
    .unwrap();
    node
}

fn queued(node: &Node, actor: &ActorRef) -> usize {
    node.queued_jobs(actor)
}

/// Every key version the keystore holds for `subject`, as the log names them:
/// the versions of the sealed values in records after `after`.
async fn sealed_versions(node: &Node, subject: &str, after: u64) -> Vec<u32> {
    let mut versions = Vec::new();
    node.reader()
        .read(after + 1, node.applied_lsn(), |mut c| {
            kronik_proto::sealables::record_mut(&mut c.record, &mut |s| {
                if s.subject.as_deref() == Some(subject)
                    && let Some(pb::sealable::Value::Sealed(x)) = &s.value
                {
                    versions.push(x.key_version);
                }
            });
            Ok(())
        })
        .await
        .unwrap();
    versions
}

/// Privacy mode on. counter/b runs a turn of user:1 that waits for an HTTP
/// answer, and a message of user:1 waits behind it in counter/b's queue.
/// `privacy erase user:1` returns while the turn still waits, and `privacy
/// status` counts the erasure as pending; then the HTTP server answers. The
/// running turn commits with the erasure's tombstones in place of its values
/// of user:1; the queued message never reaches the guest (a SUBJECT_ERASED
/// dead letter whose record holds the tombstone); no key version of user:1
/// is created after its erasure; and the erasure is complete. Before, the
/// running turn's record and the queued message's value were sealed under a
/// new key version of user:1, and the guest stored the value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plaintext_in_flight_at_an_erasure_reaches_no_guest_and_no_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let node = counter_node(dir.path()).await;
    let authority = node.local_operator_authority().unwrap();
    node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority.clone())
        .await
        .unwrap();
    let start = node.applied_lsn();
    let server = held_server();
    let b = ActorRef::parse("counter/b").unwrap();
    let running = {
        let (node, b, authority) = (node.clone(), b.clone(), authority.clone());
        let spec = format!("GET http://{}/hold", server.addr);
        tokio::spawn(async move {
            node.send(
                b,
                message("fetch-ok", &spec, Some("user:1")),
                audit(),
                false,
                authority,
            )
            .await
        })
    };
    let arrived = server.arrived;
    tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(30)).unwrap())
        .await
        .unwrap();
    let waiting = {
        let (node, b, authority) = (node.clone(), b.clone(), authority.clone());
        tokio::spawn(async move {
            node.send(
                b,
                message("store", "NEEDLE-IN-FLIGHT", Some("user:1")),
                audit(),
                false,
                authority,
            )
            .await
        })
    };
    node.env
        .timeout(Duration::from_secs(30), async {
            while queued(&node, &b) == 0 {
                node.env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    let erased = node
        .erase_subject("user:1", audit(), false, authority.clone())
        .await
        .unwrap();
    assert_eq!(erased.key_version, 1);
    assert_eq!(
        node.pending_erasures().await.unwrap(),
        1,
        "a turn that holds the subject's values still runs"
    );
    server.release.send(()).unwrap();
    let ran = running.await.unwrap().unwrap().unwrap();
    assert!(ran.committed(), "{ran:?}");
    assert!(
        ran.turn_id.lsn > erased.lsn.unwrap(),
        "the turn ran across the erasure"
    );
    // Its answer to the sender holds the tombstone too, as its record does:
    // the sender may be another party than the subject (ADR 0123).
    let Some(pb::outcome::Output::Reply(reply)) = &ran.outcome.output else {
        panic!("no reply: {ran:?}")
    };
    assert_eq!(
        reply.body.as_ref().and_then(|b| b.value.clone()),
        Some(pb::sealable::Value::Sealed(
            kronik_privacy::sealer::erased_value(1)
        )),
        "the reply to the sender"
    );
    let refused = waiting.await.unwrap().unwrap().unwrap();
    assert_eq!(refused.outcome.error_code, "SUBJECT_ERASED", "{refused:?}");
    assert!(
        node.store()
            .db()
            .kv_get("counter", "b", "stored")
            .unwrap()
            .is_none(),
        "the erased value reached the guest"
    );
    assert_eq!(
        node.sealer()
            .keystore()
            .unwrap()
            .newest_version("user:1")
            .unwrap(),
        None,
        "a key version of user:1 was created after its erasure"
    );
    assert!(
        sealed_versions(&node, "user:1", start)
            .await
            .iter()
            .all(|v| *v == 1),
        "a value of user:1 was sealed under a newer key"
    );
    for lsn in [ran.turn_id.lsn, refused.turn_id.lsn] {
        let mut record = None;
        node.reader()
            .read(lsn, lsn, |c| {
                record = Some(c.record);
                Ok(())
            })
            .await
            .unwrap();
        let Some(Record::TurnRecord(t)) = record else {
            panic!("no turn record at {lsn}")
        };
        let Some(pb::input::Kind::Message(m)) = t.input.and_then(|i| i.kind) else {
            panic!("not a message")
        };
        assert_eq!(
            m.msg.and_then(|m| m.body).and_then(|b| b.value),
            Some(pb::sealable::Value::Sealed(
                kronik_privacy::sealer::erased_value(1)
            )),
            "the record at {lsn}"
        );
    }
    assert_eq!(node.pending_erasures().await.unwrap(), 0);
}

/// Privacy mode off: an open turn's recorded effect holds a plain value of
/// user:1 (its open_effects row and the log). The erasure tombstones the row,
/// and the next start does not hand the value to the guest: the turn is
/// closed as SUBJECT_ERASED with the tombstone in its record. Before, the
/// re-run served the plain value to the guest.
#[test]
fn an_open_turns_recorded_value_of_an_erased_subject_is_not_served_again() {
    let dir = tempfile::tempdir().unwrap();
    let execution_id = "00112233445566778899aabbccddeeff".to_owned();
    {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = counter_node(dir.path()).await;
            let authority = node.local_operator_authority().unwrap();
            let code_hash = node.store().db().kinds().unwrap()[0]
                .version
                .code_hash
                .clone();
            let key = kronik_core::causal::root("open-root".into());
            let begin = pb::TurnBegin {
                execution_id: execution_id.clone(),
                actor: Some(ActorRef::parse("counter/b").unwrap().to_pb()),
                code_hash,
                engine_version: kronik_runtime::ENGINE_VERSION.into(),
                causal_key: Some(key),
                logical_time_ms: 1,
                random_seed: vec![1; 32],
                config_epoch: node.epoch(),
                input: Some(pb::Input {
                    kind: Some(pb::input::Kind::Message(pb::MessageInput {
                        source: pb::MessageSource::Operator as i32,
                        msg: Some(message("fetch-ok", "GET http://127.0.0.1:9/x", None)),
                        message_id: "open-root".into(),
                        ..Default::default()
                    })),
                }),
            };
            let response = pb::Sealable::new_plain(
                Some("user:1".into()),
                pb::HttpEffectResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: b"NEEDLE-RECORDED".to_vec(),
                    body_blob: None,
                }
                .encode_to_vec(),
            );
            node.commit(Record::TurnBegin(begin)).await.unwrap();
            node.commit(Record::EffectResult(pb::EffectResult {
                execution_id: execution_id.clone(),
                effect: Some(pb::EffectRecord {
                    ordinal: 1,
                    kind: "http.fetch".into(),
                    target: "http:127.0.0.1".into(),
                    status: pb::EffectStatus::Ok as i32,
                    grounding: pb::Grounding::Live as i32,
                    response: Some(response),
                    ..Default::default()
                }),
            }))
            .await
            .unwrap();
            node.erase_subject("user:1", audit(), false, authority)
                .await
                .unwrap();
            let rows = node.store().db().open_effects(&execution_id).unwrap();
            assert_eq!(
                rows[0].response.as_ref().and_then(|r| r.value.clone()),
                Some(pb::sealable::Value::Sealed(
                    kronik_privacy::sealer::erased_value(0)
                )),
                "the erasure left the open turn's recorded value plain"
            );
        });
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let node = crate::start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        node.env
            .timeout(Duration::from_secs(30), async {
                while !node.store().db().open_turns().unwrap().is_empty() {
                    node.env.clock.sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        let letters = node.store().db().dead_letters(0, 10).unwrap();
        assert_eq!(
            letters
                .iter()
                .map(|d| d.error_code.as_str())
                .collect::<Vec<_>>(),
            ["SUBJECT_ERASED"],
            "{letters:?}"
        );
        let mut plain = false;
        node.reader()
            .read(1, node.applied_lsn(), |c| {
                if let Record::TurnRecord(t) = &c.record {
                    plain |= t
                        .encode_to_vec()
                        .windows(15)
                        .any(|w| w == b"NEEDLE-RECORDED");
                }
                Ok(())
            })
            .await
            .unwrap();
        assert!(!plain, "the closing record holds the erased plaintext");
    });
}

/// A call of user:1 that timed out: its failed caller's record holds the
/// request (sealed under user:1's key in privacy mode `on`, plain and tagged
/// in `off`). user:1 is erased, and the daemon stops before the busy callee
/// runs the queued call. The next start closes the lost call (#30) with a
/// record built from the caller's, sealed with that record's provenance
/// (ADR 0123 §1): its input carries the erasure's tombstone, and no key
/// version of user:1 is created after the erasure.
#[test]
fn a_lost_call_of_an_erased_subject_closes_with_the_tombstone() {
    for (mode, erased_version) in [(pb::PrivacyState::On, 1), (pb::PrivacyState::Off, 0)] {
        let dir = tempfile::tempdir().unwrap();
        let erased_lsn = {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let erased_lsn = rt.block_on(async {
                let node = counter_node(dir.path()).await;
                let authority = node.local_operator_authority().unwrap();
                node.set_privacy_mode(mode, audit(), false, authority.clone())
                    .await
                    .unwrap();
                node.set_limits(
                    pb::Limits {
                        kind: "counter".into(),
                        effect_timeout_ms: Some(100),
                        fuel: Some(100_000_000_000),
                        ..Default::default()
                    },
                    audit(),
                    false,
                    authority.clone(),
                )
                .await
                .unwrap();
                // counter/e spins for seconds: the call waits behind it,
                // times out, and is still queued when the daemon stops.
                let started = node
                    .probe
                    .turns_run
                    .load(std::sync::atomic::Ordering::SeqCst);
                let (spinner, spin_authority) = (node.clone(), authority.clone());
                tokio::spawn(async move {
                    let _ = spinner
                        .send(
                            ActorRef::parse("counter/e").unwrap(),
                            message("spin", "1000000000", None),
                            audit(),
                            false,
                            spin_authority,
                        )
                        .await;
                });
                while node
                    .probe
                    .turns_run
                    .load(std::sync::atomic::Ordering::SeqCst)
                    == started
                {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let caller = node
                    .send(
                        ActorRef::parse("counter/c").unwrap(),
                        message("call-fail", "counter/e increment increment", Some("user:1")),
                        audit(),
                        false,
                        authority.clone(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                assert!(!caller.committed(), "{mode:?}: {caller:?}");
                assert_eq!(
                    node.store().db().waiting_timed_out_calls().unwrap().len(),
                    1,
                    "{mode:?}: the call waits for its callee"
                );
                let erased = node
                    .erase_subject("user:1", audit(), false, authority)
                    .await
                    .unwrap();
                erased.lsn.unwrap()
            });
            // The daemon stops: the queued call goes with it.
            drop(rt);
            erased_lsn
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let node = crate::start_local(
                Env::real(tokio::runtime::Handle::current()),
                dir.path(),
                NodeConfig::default(),
            )
            .await
            .unwrap();
            assert!(
                node.store()
                    .db()
                    .waiting_timed_out_calls()
                    .unwrap()
                    .is_empty(),
                "{mode:?}: the start closed the lost call"
            );
            let mut closing = Vec::new();
            node.reader()
                .read(erased_lsn + 1, node.applied_lsn(), |c| {
                    if let Record::TurnRecord(t) = c.record
                        && t.actor.as_ref().is_some_and(|a| a.key == "e")
                        && matches!(
                            t.input.as_ref().and_then(|i| i.kind.as_ref()),
                            Some(pb::input::Kind::Message(m))
                                if m.source == pb::MessageSource::Call as i32
                        )
                    {
                        closing.push(t);
                    }
                    Ok(())
                })
                .await
                .unwrap();
            assert_eq!(closing.len(), 1, "{mode:?}: {closing:?}");
            let t = closing.remove(0);
            assert_eq!(
                t.outcome.as_ref().map(|o| o.error_code.as_str()),
                Some("UNAVAILABLE"),
                "{mode:?}"
            );
            let Some(pb::input::Kind::Message(m)) = t.input.and_then(|i| i.kind) else {
                panic!("{mode:?}: not a message")
            };
            assert_eq!(
                m.msg.and_then(|m| m.body).and_then(|b| b.value),
                Some(pb::sealable::Value::Sealed(
                    kronik_privacy::sealer::erased_value(erased_version)
                )),
                "{mode:?}: the closing record holds the erasure's tombstone"
            );
            assert_eq!(
                node.sealer()
                    .keystore()
                    .unwrap()
                    .newest_version("user:1")
                    .unwrap(),
                None,
                "{mode:?}: a key version of user:1 was created after its erasure"
            );
            assert!(
                sealed_versions(&node, "user:1", erased_lsn)
                    .await
                    .iter()
                    .all(|v| *v == erased_version),
                "{mode:?}: a value of user:1 was sealed under a newer key"
            );
        });
    }
}

fn fk_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

type SubjectChanges = Vec<(Option<String>, Vec<u8>)>;

fn fk_changes(schema: &[&str], inserts: &[&str]) -> (Vec<String>, SubjectChanges) {
    use kronik_store::sql::{MemOpener, SqlActor, TurnOpts};
    let opts = |seed: u8, subject: Option<&str>, migrate: bool| TurnOpts {
        seed: [seed; 32],
        time_ms: i64::from(seed),
        default_subject: subject.map(str::to_owned),
        migrate,
        sql_budget: 50_000_000,
        max_bytes: 0,
    };
    let mut actor = SqlActor::open(&MemOpener, "notes/n").unwrap();
    actor.begin_turn(&opts(1, None, true)).unwrap();
    for statement in schema {
        actor.query(statement, &[]).unwrap();
    }
    let schema_turn = actor.end_turn(true).unwrap();
    actor
        .apply(&schema_turn, 1, &std::collections::BTreeSet::new())
        .unwrap();
    actor.begin_turn(&opts(2, Some("user:1"), false)).unwrap();
    for statement in inserts {
        actor.query(statement, &[]).unwrap();
    }
    let dml = actor.end_turn(true).unwrap();
    (schema_turn.ddl, dml.changesets)
}

fn sql_record(id: &str, ddl: Vec<String>, changes: SubjectChanges) -> Record {
    Record::TurnRecord(pb::TurnRecord {
        actor: Some(pb::ActorRef {
            kind: "notes".into(),
            key: "n".into(),
        }),
        causal_key: Some(kronik_core::causal::root(id.into())),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                method: "POST".into(),
                path: "/notes".into(),
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                        None,
                        Vec::new(),
                    ))),
                }),
                ..Default::default()
            })),
        }),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        sql_schema: ddl
            .into_iter()
            .map(|statement| pb::SqlSchemaChange { statement })
            .collect(),
        sql_changes: changes
            .into_iter()
            .map(|(subject, cs)| pb::SqlChangeset {
                changeset: Some(pb::Sealable::new_plain(subject, cs)),
            })
            .collect(),
        ..Default::default()
    })
}

fn fk_subjects(node: &Node, table: &str) -> Vec<String> {
    let db = node.store().sql.get("notes/n").unwrap();
    let actor = db.lock().unwrap();
    actor.set_host();
    let mut st = actor
        .conn
        .prepare(&format!("SELECT _subject FROM {table} ORDER BY id"))
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

async fn load_fk(node: &Node, schema: &[&str], inserts: &[&str]) {
    let (ddl, changes) = fk_changes(schema, inserts);
    node.commit(sql_record("fk-schema", ddl, Vec::new()))
        .await
        .unwrap();
    node.commit(sql_record("fk-rows", Vec::new(), changes))
        .await
        .unwrap();
}

/// #1759: a plain changeset filed under the old blob spelling counts for
/// the id, and a fork copying it after erasure gets a tombstone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_blob_subject_counts_for_erasure_and_fork_copies() {
    let dir = tempfile::tempdir().unwrap();
    let node = counter_node(dir.path()).await;
    // Capture with the column names swapped: SQLite records their positions.
    let (ddl, mut changes) = fk_changes(
        &["CREATE TABLE notes (id INTEGER PRIMARY KEY, _subject TEXT, body TEXT)"],
        &["INSERT INTO notes VALUES (1, 'private', CAST('user:1' AS BLOB))"],
    );
    changes[0].0 = Some("Blob([117, 115, 101, 114, 58, 49])".into());
    let schema = ddl[0].replace("_subject TEXT, body", "body TEXT, _subject");
    let mut record = sql_record("legacy", vec![schema], changes);
    node.commit(record.clone()).await.unwrap();
    assert_eq!(indexed_actors(&node, "user:1"), ["notes/n"]);
    let erased = node
        .erase_subject(
            "user:1",
            audit(),
            false,
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(erased.plain_values, 1);
    assert_eq!(node.pending_erasures().await.unwrap(), 1);
    assert!(fk_subjects(&node, "notes").is_empty());
    assert_eq!(
        node.tombstone_fork_record(&mut record, Born::Lsn(erased.lsn.unwrap() - 1)),
        1
    );
    let value = record.turn().unwrap().sql_changes[0]
        .changeset
        .as_ref()
        .unwrap();
    assert_eq!(value.subject.as_deref(), Some("user:1"));
    assert!(kronik_privacy::sealer::is_tombstone(value, 0));
}

const FK_SCHEMA: &[&str] = &[
    "CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)",
    "CREATE TABLE line (id INTEGER PRIMARY KEY, \
     account_id INTEGER NOT NULL REFERENCES account(id), _subject TEXT)",
];

/// Issue #241: erasing `user:1` deletes its account and the line that
/// references it, leaves `user:2`, and a restart applies that `Erasure`
/// and stays up.
#[test]
fn a_parent_child_erasure_survives_restart() {
    check_parent_child_erasure(
        FK_SCHEMA,
        &[
            "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
            "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:1')",
            "INSERT INTO account(id, _subject) VALUES (2, 'user:2')",
            "INSERT INTO line(id, account_id, _subject) VALUES (2, 2, 'user:2')",
        ],
    );
}

/// Issue #1859: there is no account for the default. Applying the durable
/// Erasure must delete the child, not leave a dangling reference and stop.
#[test]
fn a_missing_default_parent_does_not_stop_erasure_or_restart() {
    check_parent_child_erasure(
        &[
            "CREATE TABLE account (id TEXT PRIMARY KEY, _subject TEXT)",
            "CREATE TABLE line (id INTEGER PRIMARY KEY, _subject TEXT DEFAULT 'nobody' \
             REFERENCES account(id) ON DELETE SET DEFAULT)",
        ],
        &[
            "INSERT INTO account VALUES ('user:1', 'user:1'), ('user:2', 'user:2')",
            "INSERT INTO line VALUES (1, 'user:1'), (2, 'user:2')",
        ],
    );
}

fn check_parent_child_erasure(schema: &[&str], inserts: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    {
        let rt = fk_runtime();
        rt.block_on(async {
            let node = crate::start_local(
                Env::real(tokio::runtime::Handle::current()),
                dir.path(),
                NodeConfig::default(),
            )
            .await
            .unwrap();
            let authority = node.local_operator_authority().unwrap();
            load_fk(&node, schema, inserts).await;
            node.erase_subject("user:1", audit(), false, authority)
                .await
                .unwrap();
            assert_eq!(node.fatal(), None);
            assert_eq!(fk_subjects(&node, "account"), ["user:2".to_string()]);
            assert_eq!(fk_subjects(&node, "line"), ["user:2".to_string()]);
        });
    }
    let rt = fk_runtime();
    rt.block_on(async {
        let node = crate::start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(node.fatal(), None);
        assert_eq!(fk_subjects(&node, "account"), ["user:2".to_string()]);
        assert_eq!(fk_subjects(&node, "line"), ["user:2".to_string()]);
    });
}

/// A row of another subject that references the parent blocks the API
/// before the keys are destroyed. Restart stays up, and the rows remain.
#[test]
fn a_cross_subject_reference_does_not_append_an_erasure() {
    let dir = tempfile::tempdir().unwrap();
    {
        let rt = fk_runtime();
        rt.block_on(async {
            let node = crate::start_local(
                Env::real(tokio::runtime::Handle::current()),
                dir.path(),
                NodeConfig::default(),
            )
            .await
            .unwrap();
            let authority = node.local_operator_authority().unwrap();
            load_fk(
                &node,
                FK_SCHEMA,
                &[
                    "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
                    "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')",
                ],
            )
            .await;
            let err = node
                .erase_subject("user:1", audit(), false, authority)
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                kronik_core::error::ErrorCode::ErasureBlocked,
                "{err}"
            );
            assert!(!err.to_string().contains("STORAGE_CORRUPT"), "{err}");
            // As a shard answers shard 0's node, which asks it first (#1070).
            let ask = crate::privacy::shard::Ask::Erase("user:1".into());
            let query = crate::PrivacyQuery { ask: Some(ask) };
            let answer = node.answer_privacy(query).await.encode_to_vec();
            let answer = crate::PrivacyAnswer::decode(answer.as_slice()).unwrap();
            assert_eq!(answer.result().unwrap_err(), err);
            assert_eq!(node.fatal(), None);
            assert!(
                node.sealer().erasures().unwrap().is_empty(),
                "keys were destroyed before the call failed"
            );
            assert!(node.store().db().erasures().unwrap().is_empty());
            assert_eq!(fk_subjects(&node, "account"), ["user:1".to_string()]);
            assert_eq!(fk_subjects(&node, "line"), ["user:2".to_string()]);
        });
    }
    let rt = fk_runtime();
    rt.block_on(async {
        let node = crate::start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(node.fatal(), None);
        assert_eq!(fk_subjects(&node, "account"), ["user:1".to_string()]);
        assert_eq!(fk_subjects(&node, "line"), ["user:2".to_string()]);
        assert!(node.sealer().erasures().unwrap().is_empty());
    });
}

/// Issue #1005: an older release that served this data in between (going
/// back to v0.5.0 and upgrading again) writes neither subject index. The
/// start that records the engine upgrade fills both again, so an erasure
/// deletes the SQL row that release wrote in an actor that had none of the
/// subject's rows, and tombstones the timer body it queued in the clear.
#[test]
fn an_erasure_reaches_what_an_older_release_wrote_in_between() {
    const OLDER: &str = "kronik-0.5.0+wasmtime-50.0.1";
    const MARKER: &[u8] = b"PLAIN-older-timer";
    let dir = tempfile::tempdir().unwrap();
    let (state, notes, head, head_hash) = fk_runtime().block_on(async {
        let node = counter_node(dir.path()).await;
        let authority = node.local_operator_authority().unwrap();
        load_fk(
            &node,
            &["CREATE TABLE notes (id INTEGER PRIMARY KEY, _subject TEXT)"],
            &[],
        )
        .await;
        node.send(
            ActorRef::parse("counter/t").unwrap(),
            message(
                "schedule",
                "3600000 increment\nPLAIN-older-timer",
                Some("user:1"),
            ),
            audit(),
            false,
            authority,
        )
        .await
        .unwrap();
        let state = node.store().db().conn().path().unwrap().to_owned();
        let notes = {
            let db = node.store().sql.get("notes/n").unwrap();
            let actor = db.lock().unwrap();
            actor.conn.path().unwrap().to_owned()
        };
        let head = node.applied_lsn();
        let hash = crate::upgrade::hash_at(node.reader(), head).await;
        (state, notes, head, hash.unwrap().unwrap())
    });
    // What the older release left: a row of user:1 in notes/n, which had
    // none, so no `sql_subjects` row; the timer without `subject`, as its
    // INSERT OR REPLACE writes one; its engine as the last one.
    rusqlite::Connection::open(&notes)
        .unwrap()
        .execute("INSERT INTO notes (_subject) VALUES ('user:1')", [])
        .unwrap();
    let db = rusqlite::Connection::open(&state).unwrap();
    let timers = db
        .execute("UPDATE timers SET subject = NULL WHERE key = 't'", [])
        .unwrap();
    assert_eq!(timers, 1, "the timer was not queued");
    db.execute(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('engine_version', ?1)",
        [OLDER],
    )
    .unwrap();
    drop(db);
    crate::upgrade::UpgradeReport {
        schema: crate::upgrade::REPORT_SCHEMA.into(),
        from_engine: OLDER.into(),
        to_engine: kronik_runtime::ENGINE_VERSION.into(),
        window_ms: 3_600_000,
        fork_lsn: 0,
        checked_through_lsn: head,
        shard: 0,
        checked_through_hash: head_hash,
        root_inputs: 0,
        turns: 0,
        diff_hash: "b3:00".into(),
        unverifiable: 0,
        passed: true,
        checked_wall_ms: 1,
    }
    .write(dir.path())
    .unwrap();
    fk_runtime().block_on(async {
        let node = crate::start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        let authority = node.local_operator_authority().unwrap();
        node.erase_subject("user:1", audit(), false, authority)
            .await
            .unwrap();
        assert_eq!(node.fatal(), None);
        assert!(
            fk_subjects(&node, "notes").is_empty(),
            "the older release's SQL row survived the erasure"
        );
        let msg: Vec<u8> = node
            .store()
            .db()
            .conn()
            .query_row("SELECT msg FROM timers WHERE key = 't'", [], |r| r.get(0))
            .unwrap();
        assert!(
            !msg.windows(MARKER.len()).any(|w| w == MARKER),
            "the older release's timer body kept its plaintext"
        );
    });
}

/// The `notes` actor of the ADR 0159 window tests: user:1's account in
/// `notes/n`, `line` rows that reference one, and a note (what the guest
/// inserts) that changes `line` through a trigger.
async fn line_node(dir: &std::path::Path, guest: &str, trigger: &str, hold: bool) -> Arc<Node> {
    let config = NodeConfig {
        test_hold_after_call: hold,
        ..NodeConfig::default()
    };
    let env = Env::real(tokio::runtime::Handle::current());
    let node = crate::start_local(env, dir, config).await.unwrap();
    load_lines(&node, guest, trigger).await;
    node
}

/// What [`line_node`] loads, on a node already started.
async fn load_lines(node: &Arc<Node>, guest: &str, trigger: &str) {
    let authority = node.local_operator_authority().unwrap();
    for wasm in [COUNTER.to_owned(), COUNTER.replace("counter", guest)] {
        let component = std::fs::read(wasm).unwrap();
        node.deploy(&component, audit(), false, authority.clone())
            .await
            .unwrap();
    }
    assert!(note(node, "add", "first").await.unwrap().committed());
    let mut schema = FK_SCHEMA.to_vec();
    schema.push(trigger);
    let record = host_turn(node, "fk-schema", true, &schema);
    node.commit(record).await.unwrap();
    let record = host_turn(
        node,
        "fk-account",
        false,
        &["INSERT INTO account(id, _subject) VALUES (1, 'user:1')"],
    );
    node.commit(record).await.unwrap();
}

async fn note(node: &Arc<Node>, op: &str, body: &str) -> Option<crate::TurnResult> {
    let authority = node.local_operator_authority().unwrap();
    let to = ActorRef::parse("notes/n").unwrap();
    node.send(
        to,
        message(op, body, Some("user:2")),
        audit(),
        false,
        authority,
    )
    .await
    .unwrap()
}

/// The record of a turn of `notes/n` that ran `statements` on the node's own
/// database, not committed yet.
fn host_turn(node: &Node, id: &str, migrate: bool, statements: &[&str]) -> Record {
    let db = node.store().sql.get("notes/n").unwrap();
    let mut actor = db.lock().unwrap();
    let opts = kronik_store::sql::TurnOpts {
        seed: [9; 32],
        time_ms: 1,
        default_subject: None,
        migrate,
        sql_budget: 50_000_000,
        max_bytes: 0,
    };
    actor.begin_turn(&opts).unwrap();
    for statement in statements {
        actor.query(statement, &[]).unwrap();
    }
    let turn = actor.end_turn(true).unwrap();
    let mut record = sql_record(id, turn.ddl, turn.changesets);
    if let Record::TurnRecord(t) = &mut record {
        // As the guest's migration left it.
        t.schema_version = 1;
    }
    record
}

/// Waits until an erasure queues for the fence that the test holds: it has
/// passed every check it makes without the fence.
async fn erasure_waits_for_the_fence(node: &Node) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while node.erase_lock.try_read().is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the erasure never reached its fence");
}

fn erase(
    node: &Arc<Node>,
) -> tokio::task::JoinHandle<Result<crate::ErasureDone, kronik_core::error::ApiError>> {
    let node = node.clone();
    tokio::spawn(async move {
        let authority = node.local_operator_authority().unwrap();
        node.erase_subject("user:1", audit(), false, authority)
            .await
    })
}

fn not_erased(node: &Node) {
    assert_eq!(node.fatal(), None);
    assert!(
        node.sealer().erasures().unwrap().is_empty(),
        "the keys went before the erasure was refused"
    );
    assert!(node.store().db().erasures().unwrap().is_empty());
    assert_eq!(fk_subjects(node, "account"), ["user:1".to_string()]);
}

/// Starts the node of `dir` again and checks that it serves.
fn restarts(dir: &std::path::Path, check: impl FnOnce(&Node)) {
    fk_runtime().block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let node = crate::start_local(env, dir, NodeConfig::default())
            .await
            .unwrap();
        assert_eq!(node.fatal(), None);
        check(&node);
    });
}

const NO_TRIGGER: &str = "CREATE INDEX line_account ON line(account_id)";

/// Issue #1120, the window of ADR 0159: a turn commits a row of user:2 that
/// references a row of user:1 after the erasure's first check and before its
/// fence. The check is made again behind the fence, where no record can be
/// appended: the erasure is refused, with the keys and the rows in place.
/// Before, the `Erasure` record was appended, its apply failed, and every
/// start failed on it.
#[test]
fn a_reference_committed_after_the_check_blocks_the_erasure() {
    let dir = tempfile::tempdir().unwrap();
    fk_runtime().block_on(async {
        let node = line_node(dir.path(), "notes", NO_TRIGGER, false).await;
        let fence = node.erase_lock.clone().read_owned().await;
        let erasing = erase(&node);
        erasure_waits_for_the_fence(&node).await;
        let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')";
        let record = host_turn(&node, "fk-line", false, &[line]);
        node.commit(record).await.unwrap();
        drop(fence);
        let err = erasing.await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::ErasureBlocked, "{err}");
        assert!(err.message.contains("line references account"), "{err}");
        not_erased(&node);
        // The operator's way out: delete the row, erase again.
        let record = host_turn(&node, "fk-unline", false, &["DELETE FROM line"]);
        node.commit(record).await.unwrap();
        erase(&node).await.unwrap().unwrap();
        assert!(fk_subjects(&node, "account").is_empty());
    });
    restarts(dir.path(), |node| {
        assert!(fk_subjects(node, "account").is_empty());
    });
}

/// Issue #1120: a turn has ended its SQL, with a new row of user:2 that
/// references one of user:1's, committed or its own, and seals its record
/// after the erasure. The reference is in no database yet, so the erasure
/// goes on; the turn cannot commit, and fails with SUBJECT_ERASED. Before,
/// its record was appended, its apply failed, and every start failed on it.
#[test]
fn a_turn_that_references_an_erased_row_fails() {
    for account in [
        "",
        "INSERT INTO account(id, _subject) VALUES (2, 'user:1');",
    ] {
        let parent = if account.is_empty() { 1 } else { 2 };
        let trigger = format!(
            "CREATE TRIGGER line_of_note AFTER INSERT ON notes BEGIN {account} \
             INSERT INTO line(id, account_id, _subject) VALUES (NEW.id, {parent}, 'user:2'); END"
        );
        let dir = tempfile::tempdir().unwrap();
        fk_runtime().block_on(async {
            let node = line_node(dir.path(), "notes", &trigger, false).await;
            let fence = node.erase_lock.clone().read_owned().await;
            let erasing = erase(&node);
            erasure_waits_for_the_fence(&node).await;
            // The turn's record waits behind the erasure for the fence.
            let before = sql_changes_at_rest(&node).unwrap();
            let turn = {
                let node = node.clone();
                tokio::spawn(async move { note(&node, "add", "second").await })
            };
            tokio::time::timeout(Duration::from_secs(30), async {
                while sql_changes_at_rest(&node).is_none_or(|n| n == before) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("the turn never ended its SQL");
            drop(fence);
            erasing.await.unwrap().unwrap();
            let turn = turn.await.unwrap().unwrap();
            assert_eq!(turn.outcome.error_code, "SUBJECT_ERASED", "{turn:?}");
            assert_eq!(node.fatal(), None);
            assert!(fk_subjects(&node, "account").is_empty());
            assert!(fk_subjects(&node, "line").is_empty());
            assert_eq!(fk_subjects(&node, "notes"), ["user:2".to_string()]);
        });
        restarts(dir.path(), |node| {
            assert!(fk_subjects(node, "account").is_empty());
            assert!(fk_subjects(node, "line").is_empty());
        });
    }
}

/// How many rows the connection of `notes/n` has changed; `None` while a
/// turn has its savepoint open.
fn sql_changes_at_rest(node: &Node) -> Option<i64> {
    let db = node.store().sql.get("notes/n").unwrap();
    let actor = db.lock().unwrap();
    actor.set_host();
    let n = actor
        .conn
        .query_row("SELECT total_changes()", [], |r| r.get(0))
        .unwrap();
    actor.conn.is_autocommit().then_some(n)
}

/// Issue #1120: a turn that runs has deleted, in its savepoint, the row of
/// user:2 that references user:1's. Its deletion is not committed, so the
/// row is still there when the turn's end rolls the savepoint back, and the
/// erasure's deletes would fail on it. Before, the erasure was recorded, the
/// rows stayed, and every start failed on the record.
#[test]
fn a_reference_an_open_turn_deletes_still_blocks_the_erasure() {
    let dir = tempfile::tempdir().unwrap();
    let trigger = "CREATE TRIGGER unline AFTER INSERT ON notes BEGIN DELETE FROM line; END";
    fk_runtime().block_on(async {
        let node = line_node(dir.path(), "notes-sql-call", trigger, true).await;
        let line = "INSERT INTO line(id, account_id, _subject) VALUES (1, 1, 'user:2')";
        let record = host_turn(&node, "fk-line", false, &[line]);
        node.commit(record).await.unwrap();
        // The turn's savepoint stays open after its call was answered.
        let before = node.applied_lsn();
        let parked = {
            let node = node.clone();
            tokio::spawn(async move { note(&node, "add-call", "second").await })
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            while node.applied_lsn() <= before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let err = erase(&node).await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::ErasureBlocked, "{err}");
        not_erased(&node);
        parked.abort();
    });
    restarts(dir.path(), |node| {
        assert_eq!(fk_subjects(node, "account"), ["user:1".to_string()]);
    });
}

async fn erasure_count(node: &Node) -> usize {
    let mut n = 0usize;
    node.reader()
        .read(1, u64::MAX, |c| {
            if matches!(c.record, Record::Erasure(_)) {
                n += 1;
            }
            Ok(())
        })
        .await
        .unwrap();
    n
}

fn tombstone_of(record: &Record) -> Option<pb::sealable::Value> {
    let Record::TurnRecord(t) = record else {
        return None;
    };
    t.writes.first()?.value.as_ref()?.value.clone()
}

fn plain_of_user(text: &str) -> Record {
    Record::TurnRecord(pb::TurnRecord {
        writes: vec![pb::StateWrite {
            key: "n".into(),
            op: pb::StateOp::Set as i32,
            value: Some(pb::Sealable::new_plain(
                Some("user:1".into()),
                text.as_bytes().to_vec(),
            )),
        }],
        ..Default::default()
    })
}

/// Issue #1244: a commit that fails after the keys are deleted leaves the
/// subject pending and its SQL rows unreadable, does not undo the mark, and
/// the next start writes one `Erasure` record.
#[test]
fn a_failed_erasure_commit_leaves_the_subject_pending_and_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    {
        let rt = fk_runtime();
        rt.block_on(async {
            let config = NodeConfig {
                test_fail_erasure_commit: true,
                ..NodeConfig::default()
            };
            let node = crate::start_local(
                Env::real(tokio::runtime::Handle::current()),
                dir.path(),
                config,
            )
            .await
            .unwrap();
            let authority = node.local_operator_authority().unwrap();
            load_fk(
                &node,
                &["CREATE TABLE account (id INTEGER PRIMARY KEY, _subject TEXT)"],
                &[
                    "INSERT INTO account(id, _subject) VALUES (1, 'user:1')",
                    "INSERT INTO account(id, _subject) VALUES (2, 'user:2')",
                ],
            )
            .await;
            assert_eq!(
                fk_subjects(&node, "account"),
                ["user:1".to_string(), "user:2".to_string()]
            );
            let err = node
                .erase_subject("user:1", audit(), false, authority.clone())
                .await
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::Internal, "{err}");
            assert!(
                err.hint.as_deref().is_some_and(|h| h.contains("Restart")),
                "{err:?}"
            );
            assert!(
                node.sealer()
                    .erasures()
                    .unwrap()
                    .iter()
                    .any(|e| e.subject == "user:1"),
                "the keys were restored"
            );
            assert!(node.store().db().erasures().unwrap().is_empty());
            assert_eq!(erasure_count(&node).await, 0);
            assert_eq!(node.pending_erasures().await.unwrap(), 1);
            // The same delete an applied erasure runs: a turn's SELECT finds
            // nothing of the subject, and another subject's row stays.
            assert_eq!(fk_subjects(&node, "account"), ["user:2".to_string()]);
            let refused = node
                .send(
                    ActorRef::parse("notes/n").unwrap(),
                    message("list", "user:1", None),
                    audit(),
                    false,
                    authority,
                )
                .await
                .unwrap_err();
            assert_eq!(refused.code, ErrorCode::Unavailable, "{refused}");
            let version = node
                .sealer()
                .erasures()
                .unwrap()
                .iter()
                .find(|e| e.subject == "user:1")
                .unwrap()
                .last_version;
            let mut stuck = plain_of_user("still-here");
            drop(node.seal_born(&mut stuck, node.born_now()).await.unwrap());
            assert_eq!(
                tombstone_of(&stuck),
                Some(pb::sealable::Value::Sealed(
                    kronik_privacy::sealer::erased_value(version)
                )),
                "the mark was undone"
            );
            assert!(node.fatal().is_some());
        });
    }
    fk_runtime().block_on(async {
        let node = crate::start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(node.fatal(), None);
        assert_eq!(erasure_count(&node).await, 1);
        assert_eq!(node.store().db().erasure_records().unwrap().len(), 1);
        assert_eq!(fk_subjects(&node, "account"), ["user:2".to_string()]);
        let mut later = plain_of_user("after");
        drop(node.seal_born(&mut later, node.born_now()).await.unwrap());
        assert!(
            matches!(tombstone_of(&later), Some(pb::sealable::Value::Plain(_))),
            "a value born after the recorded erasure was still a tombstone"
        );
    });
}

/// The actors `sql_subjects` names for `subject`.
fn indexed_actors(node: &Node, subject: &str) -> Vec<String> {
    let db = node.store().db();
    let mut st = db
        .conn()
        .prepare("SELECT kind || '/' || key FROM sql_subjects WHERE subject = ?1")
        .unwrap();
    st.query_map([subject], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Issue #1425: a commit that fails while a turn of the actor has its SQL
/// savepoint open leaves the actor's delete waiting for that turn. The
/// subject index keeps the actor until the delete commits, so a stop before
/// the turn ends still finds it, and the next start's `Erasure` record
/// deletes the rows.
#[test]
fn a_failed_erasure_commit_during_an_open_turn_keeps_the_actor_indexed() {
    let dir = tempfile::tempdir().unwrap();
    fk_runtime().block_on(async {
        let config = NodeConfig {
            test_hold_after_call: true,
            test_fail_erasure_commit: true,
            ..NodeConfig::default()
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let node = crate::start_local(env, dir.path(), config).await.unwrap();
        // Sealed records: the log keeps no plaintext of user:1, so `privacy
        // status` counts only what the erasure has not removed.
        let authority = node.local_operator_authority().unwrap();
        node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority)
            .await
            .unwrap();
        load_lines(&node, "notes-sql-call", NO_TRIGGER).await;
        assert_eq!(indexed_actors(&node, "user:1"), ["notes/n".to_string()]);
        // The turn's savepoint stays open after its call was answered.
        let before = node.applied_lsn();
        let _parked = {
            let node = node.clone();
            tokio::spawn(async move { note(&node, "add-call", "second").await })
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            while node.applied_lsn() <= before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let err = erase(&node).await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal, "{err}");
        assert!(node.fatal().is_some());
        // The delete waits for the turn: the row is still there, and so is
        // the index entry that leads the next start's record to it.
        assert_eq!(fk_subjects(&node, "account"), ["user:1".to_string()]);
        assert_eq!(indexed_actors(&node, "user:1"), ["notes/n".to_string()]);
        assert_eq!(node.pending_erasures().await.unwrap(), 1);
        // The runtime goes with the turn still open: no `end_turn` or
        // `abort_turn` runs the deferred delete.
    });
    fk_runtime().block_on(async {
        let node = crate::start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(node.fatal(), None);
        assert_eq!(erasure_count(&node).await, 1);
        assert_eq!(node.store().db().erasure_records().unwrap().len(), 1);
        assert!(fk_subjects(&node, "account").is_empty());
        assert_eq!(node.pending_erasures().await.unwrap(), 0);
    });
}

/// #1670: what a catch-up from the log sends the gateway's hub of a record's
/// frames, with privacy mode on. While an erasure holds its keystore delete,
/// its mark already set, a frame of its subject goes as the erasure's
/// tombstone although the key still opens it, as the live delivery sends
/// it, and a frame of another subject as its plaintext. A value that does
/// not open for a reason other than the erasure still fails the catch-up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catch_up_after_an_erasure_began_sends_its_tombstones() {
    use crate::connections::remote::catch_up_ops;
    let dir = tempfile::tempdir().unwrap();
    let node = counter_node(dir.path()).await;
    let authority = node.local_operator_authority().unwrap();
    node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority)
        .await
        .unwrap();
    let fill = |b: &mut [u8]| {
        b.fill(7);
        Ok(())
    };
    let send = |subject: &str, text: &[u8]| {
        let mut data = pb::Sealable::new_plain(Some(subject.into()), text.to_vec());
        node.sealer().seal_value(&mut data, &fill, 1).unwrap();
        pb::ConnectionOp {
            connections: vec!["c-1".into()],
            seqs: vec![0],
            op: Some(pb::connection_op::Op::Send(pb::Frame {
                kind: pb::frame::Kind::Text as i32,
                data: Some(data),
                ..Default::default()
            })),
            dropped: vec![],
        }
    };
    let recorded = vec![send("user:1", b"NEEDLE"), send("user:2", b"OTHER")];
    // A record from before the erasure.
    let lsn = node.applied_lsn();
    let sent = |ops: &[pb::ConnectionOp]| -> Vec<pb::Sealable> {
        ops.iter()
            .map(|op| match &op.op {
                Some(pb::connection_op::Op::Send(f)) => f.data.clone().unwrap(),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let plain = |b: &[u8]| Some(pb::sealable::Value::Plain(b.to_vec()));

    let mut ops = recorded.clone();
    catch_up_ops(&node, lsn, &mut ops).unwrap();
    let ops = sent(&ops);
    assert_eq!(ops[0].value, plain(b"NEEDLE"));
    assert_eq!(ops[1].value, plain(b"OTHER"));

    let mut during = recorded.clone();
    let (version, fence) = node
        .erase_keys("user:1", || {
            catch_up_ops(&node, lsn, &mut during)?;
            node.sealer()
                .erase("user:1", 0)
                .map_err(|e| kronik_core::error::ApiError::new(ErrorCode::Internal, e.to_string()))
        })
        .await
        .unwrap();
    drop(fence);
    assert_eq!(version, 1);
    let during = sent(&during);
    assert!(kronik_privacy::sealer::is_erased(&during[0]), "{during:?}");
    assert_eq!(during[1].value, plain(b"OTHER"));

    // A value sealed under a key version the keystore does not have.
    let mut missing = recorded.clone();
    if let Some(pb::connection_op::Op::Send(f)) = &mut missing[1].op
        && let Some(pb::sealable::Value::Sealed(x)) = &mut f.data.as_mut().unwrap().value
    {
        x.key_version = 9;
    }
    let e = catch_up_ops(&node, lsn, &mut missing).unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal, "{e}");
}
