use super::*;
use crate::committed as at;
use crate::db::StateDb;
use rusqlite::Connection;

fn db() -> StateDb {
    StateDb::open(Connection::open_in_memory().unwrap()).unwrap()
}

fn blob(n: u8, size: u64) -> pb::BlobRef {
    pb::BlobRef {
        hash: format!("b3:{}", format!("{n:02x}").repeat(32)),
        size,
        subject: None,
        key_version: 0,
    }
}

fn actor() -> Option<pb::ActorRef> {
    Some(pb::ActorRef {
        kind: "media".into(),
        key: "a".into(),
    })
}

/// An HTTP input with `body` as a blob, under `idempotency_key`.
fn http(body: Option<&pb::BlobRef>, idempotency_key: &str) -> Option<pb::Input> {
    Some(pb::Input {
        kind: Some(pb::input::Kind::Http(pb::HttpInput {
            method: "POST".into(),
            path: "/media/a/upload".into(),
            body: body.map(|r| pb::Body {
                value: Some(pb::body::Value::Blob(r.clone())),
            }),
            idempotency_key: idempotency_key.into(),
            request_hash: vec![1; 32],
            ..Default::default()
        })),
    })
}

/// A committed turn answering an HTTP response whose body is `answer`.
fn record(execution_id: &str, input: Option<pb::Input>, answer: Option<&pb::BlobRef>) -> Record {
    Record::TurnRecord(pb::TurnRecord {
        execution_id: execution_id.into(),
        actor: actor(),
        causal_key: Some(pb::CausalKey {
            root: execution_id.into(),
            path: vec![],
        }),
        input,
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                status: 200,
                body: answer.map(|r| pb::Body {
                    value: Some(pb::body::Value::Blob(r.clone())),
                }),
                ..Default::default()
            })),
            ..Default::default()
        }),
        ..Default::default()
    })
}

fn begin(execution_id: &str, input: Option<pb::Input>) -> Record {
    Record::TurnBegin(pb::TurnBegin {
        execution_id: execution_id.into(),
        actor: actor(),
        causal_key: Some(pb::CausalKey {
            root: execution_id.into(),
            path: vec![],
        }),
        input,
        ..Default::default()
    })
}

fn effect(execution_id: &str, ordinal: u32, blobs: Vec<pb::BlobRef>) -> Record {
    Record::EffectResult(pb::EffectResult {
        execution_id: execution_id.into(),
        effect: Some(pb::EffectRecord {
            ordinal,
            kind: "http.fetch".into(),
            blobs,
            ..Default::default()
        }),
    })
}

fn sources(db: &StateDb, hash: &str) -> Vec<(i64, String)> {
    db.blob_pins(hash)
        .unwrap()
        .into_iter()
        .map(|p| (p.source, p.owner))
        .collect()
}

/// Every reference of a committed record enters the index with its first
/// and last LSN; an open turn pins its input and its recorded effects until
/// its record; a saved idempotent response pins its body until its row is
/// gone; compaction then deletes the rows that nothing keeps below the
/// floor.
#[test]
fn the_index_follows_references_pins_and_the_floor() {
    let mut db = db();
    let (upload, fetched, answer) = (blob(1, 10 << 20), blob(2, 3 << 20), blob(3, 2 << 20));
    db.apply(&[
        at(1, begin("e1", http(Some(&upload), "k1"))),
        at(2, effect("e1", 0, vec![fetched.clone()])),
    ])
    .unwrap();
    assert_eq!(
        sources(&db, &upload.hash),
        [(source::OPEN_TURN, "e1".into())]
    );
    assert_eq!(
        sources(&db, &fetched.hash),
        [(source::OPEN_EFFECT, "e1/0".into())]
    );
    let row = db.blob(&upload.hash).unwrap().unwrap();
    assert_eq!(
        (row.first_lsn, row.last_ref_lsn, row.size),
        (1, 1, 10 << 20)
    );

    let mut done = record("e1", http(Some(&upload), "k1"), Some(&answer));
    if let Record::TurnRecord(t) = &mut done {
        t.effects.push(pb::EffectRecord {
            ordinal: 0,
            kind: "http.fetch".into(),
            blobs: vec![fetched.clone()],
            ..Default::default()
        });
    }
    db.apply(&[at(3, done)]).unwrap();
    assert!(sources(&db, &upload.hash).is_empty());
    assert!(sources(&db, &fetched.hash).is_empty());
    assert_eq!(
        sources(&db, &answer.hash),
        [(source::INGRESS_KEY, "media\u{1f}a\u{1f}k1".into())]
    );
    assert_eq!(db.blob(&upload.hash).unwrap().unwrap().last_ref_lsn, 3);
    assert_eq!(db.blob_totals().unwrap(), (3, 15 << 20));

    // The floor keeps every row the log still references.
    assert!(db.unrooted_blobs(3).unwrap().is_empty());
    let shard_of = |r: &pb::BlobRef| r.hash[3..5].to_owned();
    assert_eq!(
        db.rooted_blobs_in_shard(&shard_of(&upload), 3, None)
            .unwrap(),
        std::slice::from_ref(&upload.hash)
    );
    // Past the floor only the saved response keeps its blob.
    assert!(
        db.rooted_blobs_in_shard(&shard_of(&upload), 4, None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        db.rooted_blobs_in_shard(&shard_of(&answer), 4, None)
            .unwrap(),
        std::slice::from_ref(&answer.hash)
    );
    assert_eq!(
        db.state_blob_roots().unwrap(),
        std::slice::from_ref(&answer.hash)
    );
    let unrooted = db.unrooted_blobs(4).unwrap();
    let mut expected = vec![upload.hash.clone(), fetched.hash.clone()];
    expected.sort();
    assert_eq!(unrooted, expected);
    assert_eq!(db.forget_blobs(&unrooted, 4).unwrap(), 2);
    assert!(db.blob(&upload.hash).unwrap().is_none());
    assert!(db.blob(&answer.hash).unwrap().is_some());
    assert_eq!(
        db.forget_blobs(std::slice::from_ref(&answer.hash), 4)
            .unwrap(),
        0
    );

    // The saved response expires: its pin goes, then its row.
    db.compact(4, 1).unwrap();
    assert_eq!(db.prune_blob_pins(4).unwrap(), 1);
    assert_eq!(
        db.unrooted_blobs(4).unwrap(),
        std::slice::from_ref(&answer.hash)
    );
    assert_eq!(
        db.forget_blobs(std::slice::from_ref(&answer.hash), 4)
            .unwrap(),
        1
    );
    assert_eq!(db.blob_totals().unwrap(), (0, 0));
}

/// One identity has one content: a reference whose size differs from the
/// row's is a damaged log, and nothing of its batch is applied.
#[test]
fn a_reference_with_other_metadata_is_storage_corrupt() {
    let mut db = db();
    let one = blob(7, 100);
    db.apply(&[at(1, record("e1", http(Some(&one), ""), None))])
        .unwrap();
    let other = pb::BlobRef { size: 101, ..one };
    let err = db
        .apply(&[at(2, record("e2", http(Some(&other), ""), None))])
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
    assert_eq!(db.applied_lsn().unwrap(), 1);
}

/// A blob of a subject erased through its key version before its first
/// reference is erased in the index: no root keeps it, and compaction
/// deletes the row.
#[test]
fn a_blob_of_an_erased_subject_is_marked_and_kept_by_nothing() {
    let mut db = db();
    db.apply(&[at(
        1,
        Record::Erasure(pb::Erasure {
            subject: "user:1".into(),
            key_version: 2,
            ..Default::default()
        }),
    )])
    .unwrap();
    let theirs = pb::BlobRef {
        hash: format!("b3s:{}", "ab".repeat(32)),
        size: 5,
        subject: Some("user:1".into()),
        key_version: 2,
    };
    db.apply(&[at(2, begin("e1", http(Some(&theirs), "")))])
        .unwrap();
    assert!(db.blob(&theirs.hash).unwrap().unwrap().erased);
    assert!(db.rooted_blobs_in_shard("ab", 1, None).unwrap().is_empty());
    assert!(db.state_blob_roots().unwrap().is_empty());
}

/// The bulk catch-up path keeps no index: a simple turn with a blob body
/// goes to the applier, so a rebuild indexes it as the live node did.
#[test]
fn the_bulk_catch_up_leaves_records_with_blobs_to_the_applier() {
    let body = blob(9, 42);
    let mut rows = crate::db::CatchupRows::new(0);
    assert!(
        !rows
            .push(&at(1, record("e1", http(Some(&body), ""), None)))
            .unwrap()
    );
    let mut rows = crate::db::CatchupRows::new(0);
    assert!(
        rows.push(&at(1, record("e1", http(None, ""), None)))
            .unwrap()
    );
}

#[test]
fn catch_up_unpins_only_the_execution_it_closes() {
    let (upload, fetched, other) = (blob(1, 10), blob(2, 20), blob(3, 30));
    let open = [
        at(1, begin("e1", http(Some(&upload), ""))),
        at(2, effect("e1", 0, vec![fetched.clone()])),
        at(3, begin("e10", http(Some(&other), ""))),
        at(4, effect("e10", 0, vec![other.clone()])),
    ];
    let close = [at(5, record("e1", http(None, ""), None))];
    let mut normal = db();
    let mut bulk = db();
    bulk.begin_bulk_replay().unwrap();
    normal.apply(&open).unwrap();
    bulk.apply(&open).unwrap();
    assert!(bulk.unrooted_blobs(5).unwrap().is_empty());

    normal.apply(&close).unwrap();
    let rows = crate::CatchupRows::of(&close, 4).unwrap().unwrap();
    bulk.apply_rows(rows).unwrap();
    bulk.end_bulk_replay().unwrap();

    assert_eq!(bulk.open_turns().unwrap(), normal.open_turns().unwrap());
    for id in ["e1", "e10"] {
        assert_eq!(
            bulk.open_effects(id).unwrap(),
            normal.open_effects(id).unwrap()
        );
    }
    for hash in [&upload.hash, &fetched.hash, &other.hash] {
        assert_eq!(
            bulk.blob_pins(hash).unwrap(),
            normal.blob_pins(hash).unwrap()
        );
    }
    let unrooted = bulk.unrooted_blobs(5).unwrap();
    assert_eq!(unrooted, normal.unrooted_blobs(5).unwrap());
    assert_eq!(unrooted, [upload.hash, fetched.hash]);
}

fn msg_with(blobs: Vec<pb::BlobRef>) -> pb::Message {
    pb::Message {
        name: "m".into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(None, b"x")),
        blobs,
        retained_compensation_source: None,
    }
}

/// A committed turn of `media/a` with `input`, holding operations, outbound
/// messages and timer operations.
fn turn(
    execution_id: &str,
    input: pb::input::Kind,
    committed: bool,
    blob_refs: Vec<pb::BlobRefOp>,
    messages: Vec<pb::OutboundMessage>,
    timers: Vec<pb::TimerOp>,
) -> Record {
    Record::TurnRecord(pb::TurnRecord {
        execution_id: execution_id.into(),
        actor: actor(),
        causal_key: Some(pb::CausalKey {
            root: execution_id.into(),
            path: vec![],
        }),
        input: Some(pb::Input { kind: Some(input) }),
        outcome: Some(pb::Outcome {
            kind: if committed {
                pb::OutcomeKind::Committed as i32
            } else {
                pb::OutcomeKind::Failed as i32
            },
            error_code: if committed { String::new() } else { "X".into() },
            ..Default::default()
        }),
        blob_refs,
        messages,
        timers,
        ..Default::default()
    })
}

fn op(kind: pb::blob_ref_op::Kind, blob: &pb::BlobRef) -> pb::BlobRefOp {
    pb::BlobRefOp {
        kind: kind as i32,
        blob: Some(blob.clone()),
    }
}

fn operator() -> pb::input::Kind {
    pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Operator as i32,
        msg: Some(msg_with(vec![])),
        message_id: "op".into(),
        ..Default::default()
    })
}

/// Holds follow the `RETAIN` and `RELEASE` of committed turns, keep a blob
/// below the floor, count against the actor's held bytes, and are in the
/// state hash only while there are any; a failed turn or an operation of
/// no kind is a damaged log.
#[test]
fn holds_follow_retain_and_release() {
    use pb::blob_ref_op::Kind;
    let mut db = db();
    let (a, b) = (blob(0x11, 1000), blob(0x12, 500));
    // Without holds `blob_refs` adds nothing to the state hash.
    let none = blake3::Hasher::new().finalize().to_hex().to_string();
    assert_eq!(crate::snapshot::hash_for_test(&db, &["blob_refs"]), none);
    db.apply(&[at(
        1,
        turn(
            "e1",
            operator(),
            true,
            vec![op(Kind::Retain, &a), op(Kind::Retain, &b)],
            vec![],
            vec![],
        ),
    )])
    .unwrap();
    assert_eq!(db.held("media", "a", &a.hash).unwrap(), Some(a.clone()));
    assert_eq!(db.held("media", "b", &a.hash).unwrap(), None);
    assert_eq!(db.held_bytes("media", "a").unwrap(), 1500);
    assert_ne!(crate::snapshot::hash_for_test(&db, &["blob_refs"]), none);
    // Held, so kept far below the floor.
    assert_eq!(
        db.rooted_blobs_in_shard("11", 1000, None).unwrap(),
        std::slice::from_ref(&a.hash)
    );
    assert_eq!(db.state_blob_roots().unwrap().len(), 2);
    db.apply(&[at(
        2,
        turn(
            "e2",
            operator(),
            true,
            vec![op(Kind::Release, &a), op(Kind::Release, &b)],
            vec![],
            vec![],
        ),
    )])
    .unwrap();
    assert_eq!(db.held_bytes("media", "a").unwrap(), 0);
    assert_eq!(
        db.released_by(&a.hash).unwrap(),
        Some(("media".into(), "a".into(), 2))
    );
    assert!(
        db.rooted_blobs_in_shard("11", 1000, None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(crate::snapshot::hash_for_test(&db, &["blob_refs"]), none);

    let err = db
        .apply(&[at(
            3,
            turn(
                "e3",
                operator(),
                false,
                vec![op(Kind::Retain, &a)],
                vec![],
                vec![],
            ),
        )])
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
    let none = pb::BlobRefOp {
        kind: 0,
        blob: Some(a.clone()),
    };
    let err = db
        .apply(&[at(
            3,
            turn("e3", operator(), true, vec![none], vec![], vec![]),
        )])
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "{err:?}");
}

/// Below the floor, a blob that only a pending timer keeps is rooted; the
/// simulator's mutation "a sweep that ignores timers" leaves exactly the
/// timers' pins out (a queued message's blob stays rooted).
#[test]
fn a_timer_keeps_its_blob_unless_the_roots_leave_timers_out() {
    let mut db = db();
    let in_31 = |n: u8, size| pb::BlobRef {
        hash: format!("b3:31{}", format!("{n:02x}").repeat(31)),
        size,
        subject: None,
        key_version: 0,
    };
    let (m, t) = (in_31(0x01, 10), in_31(0x02, 20));
    let out = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(msg_with(vec![m.clone()])),
        ordinal: 1,
        message_id: "m1".into(),
    };
    let schedule = pb::TimerOp {
        kind: pb::TimerOpKind::Schedule as i32,
        timer_id: 7,
        due_ms: 99,
        msg: Some(msg_with(vec![t.clone()])),
        ordinal: 2,
    };
    db.apply(&[at(
        1,
        turn("e1", operator(), true, vec![], vec![out], vec![schedule]),
    )])
    .unwrap();
    let mut both = vec![m.hash.clone(), t.hash.clone()];
    both.sort();
    assert_eq!(db.rooted_blobs_in_shard("31", 1000, None).unwrap(), both);
    assert_eq!(
        db.rooted_blobs_in_shard("31", 1000, Some(source::TIMER))
            .unwrap(),
        std::slice::from_ref(&m.hash)
    );
}

/// A queued message, a scheduled timer, a dead letter and a saved call
/// outcome pin their blobs while their rows exist; a saved call outcome
/// below the floor goes unless an open turn began before it.
#[test]
fn pins_follow_their_rows() {
    let mut db = db();
    let (m, t, r) = (blob(0x21, 10), blob(0x22, 20), blob(0x23, 30));
    let out = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(msg_with(vec![m.clone()])),
        ordinal: 1,
        message_id: "m1".into(),
    };
    let schedule = pb::TimerOp {
        kind: pb::TimerOpKind::Schedule as i32,
        timer_id: 7,
        due_ms: 99,
        msg: Some(msg_with(vec![t.clone()])),
        ordinal: 2,
    };
    db.apply(&[at(
        1,
        turn("e1", operator(), true, vec![], vec![out], vec![schedule]),
    )])
    .unwrap();
    assert_eq!(sources(&db, &m.hash), [(source::MAILBOX, "m1".into())]);
    assert_eq!(
        sources(&db, &t.hash),
        [(source::TIMER, "media\u{1f}a\u{1f}7".into())]
    );

    // The message fails at its receiver: no longer queued, a dead letter.
    let delivered = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Actor as i32,
        msg: Some(msg_with(vec![m.clone()])),
        message_id: "m1".into(),
        ..Default::default()
    });
    db.apply(&[at(2, turn("e2", delivered, false, vec![], vec![], vec![]))])
        .unwrap();
    assert_eq!(sources(&db, &m.hash), [(source::DEAD_LETTER, "2".into())]);
    // Its resend no longer pins: the resend's record references the blob.
    let resend = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::DeadLetterResend as i32,
        msg: Some(msg_with(vec![m.clone()])),
        message_id: "r1".into(),
        resend_of: "main:2".into(),
        ..Default::default()
    });
    db.apply(&[at(3, turn("e3", resend, true, vec![], vec![], vec![]))])
        .unwrap();
    assert!(sources(&db, &m.hash).is_empty());

    let fired = pb::input::Kind::Timer(pb::TimerInput {
        timer_id: 7,
        msg: Some(msg_with(vec![t.clone()])),
        due_ms: 99,
        ..Default::default()
    });
    db.apply(&[at(4, turn("e4", fired, true, vec![], vec![], vec![]))])
        .unwrap();
    assert!(sources(&db, &t.hash).is_empty());

    // A turn open from before the call, and the call's saved outcome with
    // a blob in its reply.
    db.apply(&[at(5, begin("e0", http(None, "")))]).unwrap();
    let call = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Call as i32,
        msg: Some(msg_with(vec![])),
        message_id: "c1".into(),
        ..Default::default()
    });
    let mut answered = turn("e6", call, true, vec![], vec![], vec![]);
    if let Record::TurnRecord(rec) = &mut answered {
        rec.outcome.as_mut().unwrap().output =
            Some(pb::outcome::Output::Reply(msg_with(vec![r.clone()])));
    }
    db.apply(&[at(6, answered)]).unwrap();
    assert_eq!(sources(&db, &r.hash), [(source::DELIVERY, "c1".into())]);
    // The open turn that began before it keeps it past the floor (a re-run
    // may repeat the call); once that turn is closed, it goes.
    db.prune_blob_pins(10).unwrap();
    assert_eq!(sources(&db, &r.hash).len(), 1);
    db.apply(&[at(7, record("e0", http(None, ""), None))])
        .unwrap();
    assert_eq!(db.prune_blob_pins(10).unwrap(), 1);
    assert!(sources(&db, &r.hash).is_empty());
}

/// A rebase switch takes the shadow's holds of the rebased actors, its
/// mailbox and dead-letter pins, its timers' pins of the rebased actors and
/// its delivery pins after the base, and the blobs only it knows; other
/// actors' holds stay.
#[test]
fn a_rebase_switch_takes_the_shadows_holds_and_pins() {
    use pb::blob_ref_op::Kind;
    let mut main = db();
    let mut shadow = db();
    // A shadow applies main's records with gaps (ADR 0017).
    shadow.begin_rebase_shadow();
    let (old, new, other) = (blob(0x31, 1), blob(0x32, 2), blob(0x33, 3));
    main.apply(&[at(
        1,
        turn(
            "e1",
            operator(),
            true,
            vec![op(Kind::Retain, &old)],
            vec![],
            vec![],
        ),
    )])
    .unwrap();
    let mut b = turn(
        "e2",
        operator(),
        true,
        vec![op(Kind::Retain, &other)],
        vec![],
        vec![],
    );
    if let Record::TurnRecord(rec) = &mut b {
        rec.actor = Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        });
    }
    main.apply(&[at(2, b)]).unwrap();
    let queued = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(msg_with(vec![new.clone()])),
        ordinal: 1,
        message_id: "s1".into(),
    };
    shadow
        .apply(&[at(
            5,
            turn(
                "r1",
                operator(),
                true,
                vec![op(Kind::Retain, &new)],
                vec![queued],
                vec![],
            ),
        )])
        .unwrap();
    let actors = [("media".to_owned(), "a".to_owned())];
    let tx = main.conn.savepoint().unwrap();
    super::apply_switch(&shadow.conn, &tx, &actors, 3).unwrap();
    tx.commit().unwrap();
    assert_eq!(main.held("media", "a", &old.hash).unwrap(), None);
    assert_eq!(
        main.held("media", "a", &new.hash).unwrap(),
        Some(new.clone())
    );
    assert_eq!(
        main.held("media", "b", &other.hash).unwrap(),
        Some(other.clone())
    );
    assert_eq!(sources(&main, &new.hash), [(source::MAILBOX, "s1".into())]);
    assert_eq!(main.blob(&new.hash).unwrap().unwrap().last_ref_lsn, 5);
}

/// An erased blob's row stays while a pin, a hold or a record at or above
/// the floor names it, so that the hold still resolves and a read answers
/// `erased` (M26 §9.3); once nothing keeps it, the collector's forget step
/// deletes it.
#[test]
fn an_erased_row_stays_while_a_pin_a_hold_or_a_record_keeps_it() {
    use pb::blob_ref_op::Kind;
    let mut db = db();
    let theirs = pb::BlobRef {
        hash: format!("b3s:{}", "cd".repeat(32)),
        size: 5,
        subject: Some("user:1".into()),
        key_version: 2,
    };
    db.apply(&[at(
        1,
        turn(
            "e0",
            operator(),
            true,
            vec![op(Kind::Retain, &theirs)],
            vec![],
            vec![],
        ),
    )])
    .unwrap();
    db.apply(&[at(2, begin("e1", http(Some(&theirs), "")))])
        .unwrap();
    db.apply(&[at(
        3,
        Record::Erasure(pb::Erasure {
            subject: "user:1".into(),
            key_version: 2,
            ..Default::default()
        }),
    )])
    .unwrap();
    db.conn
        .execute(
            "UPDATE blobs SET erased = 1 WHERE hash = ?1",
            [&theirs.hash],
        )
        .unwrap();
    let forget_below = |db: &mut StateDb, floor| {
        let unrooted = db.unrooted_blobs(floor).unwrap();
        db.forget_blobs(&unrooted, floor).unwrap()
    };
    let forget = |db: &mut StateDb| forget_below(db, 100);
    assert_eq!(forget(&mut db), 0);
    assert!(db.held("media", "a", &theirs.hash).unwrap().is_some());
    // The open turn ends: the hold still keeps the row.
    db.apply(&[at(4, record("e1", http(Some(&theirs), ""), None))])
        .unwrap();
    assert_eq!(forget(&mut db), 0);
    // Released: the records that reference it keep it, the last one the
    // release itself, until they are below the floor.
    db.apply(&[at(
        5,
        turn(
            "e2",
            operator(),
            true,
            vec![op(Kind::Release, &theirs)],
            vec![],
            vec![],
        ),
    )])
    .unwrap();
    assert_eq!(forget_below(&mut db, 5), 0);
    assert!(db.blob(&theirs.hash).unwrap().unwrap().erased);
    assert_eq!(forget_below(&mut db, 6), 1);
    assert!(db.blob(&theirs.hash).unwrap().is_none());
}

/// What counts against an actor's quota (ADR 0119 as amended 2026-11-14):
/// its holds, its timers, the messages it sent while they wait, and the
/// dead letters of its messages; each blob once. A row that goes takes
/// its charge with it.
#[test]
fn an_actors_charge_is_its_holds_timers_messages_and_dead_letters() {
    use pb::blob_ref_op::Kind;
    let mut db = db();
    let (held, timed, sent) = (blob(0x41, 100), blob(0x42, 20), blob(0x43, 3));
    let out = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        // The held blob again: it counts once.
        msg: Some(msg_with(vec![sent.clone(), held.clone()])),
        ordinal: 1,
        message_id: "m1".into(),
    };
    let schedule = pb::TimerOp {
        kind: pb::TimerOpKind::Schedule as i32,
        timer_id: 9,
        due_ms: 99,
        msg: Some(msg_with(vec![timed.clone()])),
        ordinal: 2,
    };
    db.apply(&[at(
        1,
        turn(
            "e1",
            operator(),
            true,
            vec![op(Kind::Retain, &held)],
            vec![out],
            vec![schedule],
        ),
    )])
    .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 123);
    assert!(db.charged_by_pin("media", "a", &timed.hash).unwrap());
    assert!(db.charged_by_pin("media", "a", &sent.hash).unwrap());
    assert_eq!(db.charged_bytes("media", "b").unwrap(), 0);
    // The message fails at its receiver: a dead letter, still the sender's.
    let delivered = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Actor as i32,
        sender: Some(pb::ActorRef {
            kind: "media".into(),
            key: "a".into(),
        }),
        msg: Some(msg_with(vec![sent.clone(), held.clone()])),
        message_id: "m1".into(),
        ..Default::default()
    });
    let mut failed = turn("e2", delivered, false, vec![], vec![], vec![]);
    if let Record::TurnRecord(rec) = &mut failed {
        rec.actor = Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        });
    }
    db.apply(&[at(2, failed)]).unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 123);
    assert_eq!(db.charged_bytes("media", "b").unwrap(), 0);
    // The timer fires; the hold is released: only the dead letter's blobs.
    let fired = pb::input::Kind::Timer(pb::TimerInput {
        timer_id: 9,
        msg: Some(msg_with(vec![timed.clone()])),
        due_ms: 99,
        ..Default::default()
    });
    db.apply(&[at(
        3,
        turn(
            "e3",
            fired,
            true,
            vec![op(Kind::Release, &held)],
            vec![],
            vec![],
        ),
    )])
    .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 103);
    assert!(!db.charged_by_pin("media", "a", &timed.hash).unwrap());
    // Another message, which its receiver takes: another actor's record
    // ends it, at a time media/a's turns do not order, so media/a sees it
    // gone only from its next turn on, as a replay at that turn's place
    // would.
    let other = blob(0x44, 7);
    let out = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(msg_with(vec![other.clone()])),
        ordinal: 1,
        message_id: "m2".into(),
    };
    db.apply(&[at(
        4,
        turn("e4", operator(), true, vec![], vec![out], vec![]),
    )])
    .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 110);
    let taken = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Actor as i32,
        sender: Some(pb::ActorRef {
            kind: "media".into(),
            key: "a".into(),
        }),
        msg: Some(msg_with(vec![other.clone()])),
        message_id: "m2".into(),
        ..Default::default()
    });
    let mut consumed = turn("e5", taken, true, vec![], vec![], vec![]);
    if let Record::TurnRecord(rec) = &mut consumed {
        rec.actor = Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        });
    }
    db.apply(&[at(5, consumed)]).unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 110);
    assert!(db.charged_by_pin("media", "a", &other.hash).unwrap());
    db.apply(&[at(6, turn("e6", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 103);
    assert!(!db.charged_by_pin("media", "a", &other.hash).unwrap());
    let pending: i64 = db
        .conn
        .query_row("SELECT count(*) FROM blob_charge_releases", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pending, 0, "settled at media/a's turn");
}

#[test]
fn catchup_settles_the_senders_charge_like_full_apply() {
    let sent = blob(0x46, 11);
    let out = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(msg_with(vec![sent.clone()])),
        ordinal: 1,
        message_id: "m1".into(),
    };
    let delivery = [
        at(1, turn("e1", operator(), true, vec![], vec![out], vec![])),
        at(2, taken_from_a(&sent, "e2", "m1")),
    ];
    let mut full = db();
    let mut catchup = db();
    for db in [&mut full, &mut catchup] {
        db.apply(&delivery).unwrap();
        assert_held(db, &sent, 2);
    }

    let next = [at(3, record("e3", http(None, ""), None))];
    full.apply(&next).unwrap();
    let rows = crate::db::CatchupRows::of(&next, 2).unwrap().unwrap();
    catchup.apply_rows(rows).unwrap();

    let charges = |db: &StateDb| (release_count(db), db.charged_bytes("media", "a").unwrap());
    assert_eq!(charges(&full), (0, 0));
    assert_eq!(charges(&catchup), charges(&full));
}

/// A leader of another shard took the messages (`OutboxDelivered`): the
/// mailbox pin goes with the row, and the sender's charge lasts until its
/// next turn. A retention pass that probes orphan pins with no LSN does not
/// drop that charge (ADR 0119, #1287).
#[test]
fn an_outbox_delivery_keeps_the_senders_charge_until_its_next_turn() {
    let sent = blob(0x45, 11);
    let mut db = db();
    let to = Some(pb::ActorRef {
        kind: "media".into(),
        key: "b".into(),
    });
    db.apply(&[at(
        1,
        turn(
            "e1",
            operator(),
            true,
            vec![],
            vec![
                pb::OutboundMessage {
                    to: to.clone(),
                    msg: Some(msg_with(vec![sent.clone()])),
                    ordinal: 1,
                    message_id: "m1".into(),
                },
                // No blob: the same record must still delete the row, and
                // must not write a release for a pin that was never there.
                pb::OutboundMessage {
                    to,
                    msg: Some(msg_with(vec![])),
                    ordinal: 2,
                    message_id: "m2".into(),
                },
            ],
            vec![],
        ),
    )])
    .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), sent.size);
    assert_eq!(sources(&db, &sent.hash), [(source::MAILBOX, "m1".into())]);
    assert_eq!(db.mailbox().unwrap().len(), 2);

    db.apply(&[at(
        2,
        Record::OutboxDelivered(pb::OutboxDelivered {
            message_ids: vec!["m1".into(), "m2".into()],
            ..Default::default()
        }),
    )])
    .unwrap();
    assert!(db.mailbox().unwrap().is_empty());
    assert!(sources(&db, &sent.hash).is_empty(), "the pin is gone");
    assert_eq!(
        release_row(&db),
        ("media/a".into(), sent.hash.clone(), sent.size as i64, 2)
    );
    assert_eq!(db.charged_bytes("media", "a").unwrap(), sent.size);
    assert!(db.charged_by_pin("media", "a", &sent.hash).unwrap());

    let tx = db.conn.transaction().unwrap();
    assert_eq!(prune_orphan_pins(&tx, source::MAILBOX, None).unwrap(), 0);
    tx.commit().unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), sent.size);
    assert!(db.charged_by_pin("media", "a", &sent.hash).unwrap());
    assert_eq!(release_count(&db), 1);

    db.apply(&[at(3, turn("e3", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 0);
    assert!(!db.charged_by_pin("media", "a", &sent.hash).unwrap());
    assert_eq!(release_count(&db), 0, "settled at media/a's turn");
}

/// The retention pass probes each pin's row through the owner index of its
/// source: 500 pins against 200 000 saved responses stay bounded by the pins,
/// not by the pins times the table.
#[test]
#[allow(clippy::disallowed_methods)] // the bound is wall time, not logical time
fn orphan_pin_pruning_probes_each_source_by_its_owner() {
    use std::time::{Duration, Instant};

    let mut db = db();
    db.conn
        .execute_batch(
            "INSERT INTO mailbox (message_id, to_kind, to_key, lsn, ordinal, input, causal) \
             VALUES ('m1', 'counter', 'a', 1, 0, x'', x'');
             INSERT INTO timers (kind, key, timer_id, due_ms, msg, causal, lsn) \
             VALUES ('counter', 'a', 7, 0, x'', x'', 1);
             INSERT INTO dead_letters \
               (lsn, kind, key, input, error_code, message, resent_as, subject) \
             VALUES (2, 'counter', 'a', x'', 'X', '', NULL, NULL);
             INSERT INTO ingress_keys \
               (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome, subject) \
             VALUES ('counter', 'a', 'idem', x'', 1, 0, x'', NULL);
             INSERT INTO deliveries (message_id, lsn, outcome, subject) \
             VALUES ('d1', 1, x'', NULL);",
        )
        .unwrap();
    for (hash, source, owner) in [
        ("h1", source::MAILBOX, "m1".to_owned()),
        ("h2", source::TIMER, timer_owner("counter", "a", 7)),
        ("h3", source::DEAD_LETTER, 2i64.to_string()),
        (
            "h4",
            source::INGRESS_KEY,
            ingress_owner("counter", "a", "idem"),
        ),
        ("h5", source::DELIVERY, "d1".to_owned()),
    ] {
        db.conn
            .execute(
                "INSERT INTO blob_pins (hash, source, owner, lsn, charged) \
                 VALUES (?1, ?2, ?3, 1, NULL)",
                rusqlite::params![hash, source, owner],
            )
            .unwrap();
    }
    let tx = db.conn.transaction().unwrap();
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO ingress_keys \
                 (kind, key, idem_key, request_hash, lsn, logical_time_ms, outcome) \
                 VALUES ('counter', 'a', ?1, x'', ?2, 0, x'')",
            )
            .unwrap();
        for n in 0..200_000i64 {
            insert
                .execute(rusqlite::params![format!("saved-{n}"), n])
                .unwrap();
        }
    }
    tx.commit().unwrap();
    let tx = db.conn.transaction().unwrap();
    {
        let mut insert = tx
            .prepare("INSERT INTO blob_pins (hash, source, owner, lsn) VALUES (?1, ?2, ?3, ?4)")
            .unwrap();
        for n in 0..500i64 {
            insert
                .execute(rusqlite::params![
                    format!("b3:{n:064x}"),
                    source::INGRESS_KEY,
                    format!("counter\u{1f}a\u{1f}missing-{n}"),
                    n + 2
                ])
                .unwrap();
        }
    }
    tx.commit().unwrap();

    for source in [
        source::MAILBOX,
        source::TIMER,
        source::DEAD_LETTER,
        source::INGRESS_KEY,
        source::DELIVERY,
    ] {
        let exists = pin_source_exists(source).unwrap();
        let mut statement = db
            .conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN DELETE FROM blob_pins WHERE source = ?1 AND NOT {exists}"
            ))
            .unwrap();
        let plan: Vec<String> = statement
            .query_map([source], |r| r.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(
            plan.iter().any(|detail| detail.starts_with("SEARCH ")),
            "source {source} has no indexed lookup: {plan:?}"
        );
        assert!(
            plan.iter()
                .all(|detail| !detail.starts_with("SCAN ") || detail.contains("blob_pins")),
            "source {source} scans its table once per pin: {plan:?}"
        );
    }

    let started = Instant::now();
    let deleted = db.prune_blob_pins(0).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(deleted, 500, "the orphan pins, and only they");
    assert!(
        elapsed < Duration::from_secs(2),
        "500 pins over 200 000 saved responses took {elapsed:?}"
    );
    assert_eq!(db.blob_pins("h4").unwrap().len(), 1, "the live pin went");
}

/// A saved response past the TTL at the time mark goes with the pin of its
/// body, as after a rebuild from the log that inserted both again (#1563).
/// One inside the TTL keeps both, and a second pass changes nothing.
#[test]
fn expiring_ingress_keys_drops_their_pins() {
    let mut db = db();
    let (old, new) = (blob(1, 10), blob(2, 10));
    let at_time = |execution_id: &str, key: &str, answer: &pb::BlobRef, ms: u64| {
        let mut r = record(execution_id, http(None, key), Some(answer));
        if let Record::TurnRecord(t) = &mut r {
            t.logical_time_ms = ms;
        }
        r
    };
    db.apply(&[
        at(1, at_time("e1", "old", &old, 1_000)),
        at(2, at_time("e2", "new", &new, 5_000)),
    ])
    .unwrap();
    assert_eq!(sources(&db, &old.hash).len(), 1);
    let keys = |db: &StateDb| {
        let mut st = db
            .conn
            .prepare("SELECT idem_key FROM ingress_keys ORDER BY idem_key")
            .unwrap();
        st.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    // The mark is 5 000: 1 000 is past a TTL of 3 000, 5 000 is not.
    for _ in 0..2 {
        db.expire_ingress(3_000).unwrap();
        assert_eq!(keys(&db), ["new"]);
        assert!(sources(&db, &old.hash).is_empty());
        assert_eq!(
            sources(&db, &new.hash),
            [(source::INGRESS_KEY, "media\u{1f}a\u{1f}new".into())]
        );
    }
}

/// The owner columns of the source tables are added to databases of an
/// earlier development build, filled from their rows, and indexed.
#[test]
fn source_owner_columns_migrate_old_databases() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE deliveries (
           message_id TEXT PRIMARY KEY, lsn INTEGER NOT NULL, outcome BLOB) WITHOUT ROWID;
         CREATE TABLE ingress_keys (
           kind TEXT NOT NULL, key TEXT NOT NULL, idem_key TEXT NOT NULL,
           request_hash BLOB NOT NULL, lsn INTEGER NOT NULL, logical_time_ms INTEGER NOT NULL,
           outcome BLOB NOT NULL,
           PRIMARY KEY (kind, key, idem_key)) WITHOUT ROWID;
         CREATE TABLE dead_letters (
           lsn INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, input BLOB NOT NULL,
           error_code TEXT NOT NULL, message TEXT NOT NULL, resent_as INTEGER);
         CREATE TABLE timers (
           kind TEXT NOT NULL, key TEXT NOT NULL, timer_id INTEGER NOT NULL,
           due_ms INTEGER NOT NULL, msg BLOB NOT NULL, causal BLOB NOT NULL, lsn INTEGER NOT NULL,
           PRIMARY KEY (kind, key, timer_id)) WITHOUT ROWID;
         INSERT INTO timers VALUES ('counter', 'a', 7, 0, x'', x'', 1);
         INSERT INTO ingress_keys VALUES ('counter', 'a', 'idem', x'', 1, 0, x'');
         INSERT INTO dead_letters VALUES (3, 'counter', 'a', x'', 'X', '', NULL);",
    )
    .unwrap();
    let db = StateDb::open(conn).unwrap();
    for (table, owner) in [
        ("timers", "counter\u{1f}a\u{1f}7"),
        ("ingress_keys", "counter\u{1f}a\u{1f}idem"),
        ("dead_letters", "3"),
    ] {
        let stored: String = db
            .conn
            .query_row(&format!("SELECT owner FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, owner, "{table}");
        let indexed: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                [format!("{table}_owner")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(indexed, 1, "{table}_owner");
    }
}

const SUBJECT: &str = "user:1";

fn subject_blob(n: u8, size: u64) -> pb::BlobRef {
    pb::BlobRef {
        subject: Some(SUBJECT.into()),
        key_version: 1,
        ..blob(n, size)
    }
}

fn body_of(blob: &pb::BlobRef) -> pb::Message {
    pb::Message {
        name: "m".into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(Some(SUBJECT.into()), b"x")),
        blobs: vec![blob.clone()],
        retained_compensation_source: None,
    }
}

fn failed_from_a(blob: &pb::BlobRef, execution_id: &str, message_id: &str) -> Record {
    let delivered = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Actor as i32,
        sender: Some(pb::ActorRef {
            kind: "media".into(),
            key: "a".into(),
        }),
        msg: Some(body_of(blob)),
        message_id: message_id.into(),
        ..Default::default()
    });
    let mut failed = turn(execution_id, delivered, false, vec![], vec![], vec![]);
    if let Record::TurnRecord(rec) = &mut failed {
        rec.actor = Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        });
    }
    failed
}

fn taken_from_a(blob: &pb::BlobRef, execution_id: &str, message_id: &str) -> Record {
    let taken = pb::input::Kind::Message(pb::MessageInput {
        source: pb::MessageSource::Actor as i32,
        sender: Some(pb::ActorRef {
            kind: "media".into(),
            key: "a".into(),
        }),
        msg: Some(msg_with(vec![blob.clone()])),
        message_id: message_id.into(),
        ..Default::default()
    });
    let mut consumed = turn(execution_id, taken, true, vec![], vec![], vec![]);
    if let Record::TurnRecord(rec) = &mut consumed {
        rec.actor = Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        });
    }
    consumed
}

fn release_count(db: &StateDb) -> i64 {
    db.conn
        .query_row("SELECT count(*) FROM blob_charge_releases", [], |r| {
            r.get(0)
        })
        .unwrap()
}

fn release_row(db: &StateDb) -> (String, String, i64, i64) {
    db.conn
        .query_row(
            "SELECT actor, hash, size, lsn FROM blob_charge_releases",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
}

/// Send, fail at the receiver, then a turn of the sender that settles the
/// mailbox release. The dead-letter pin is the only charge. Applied LSN is
/// 3; `media/a`'s `last_lsn` is 3.
fn dead_letter_only_charge(blob: &pb::BlobRef) -> StateDb {
    let mut db = db();
    let out = pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(body_of(blob)),
        ordinal: 1,
        message_id: "m1".into(),
    };
    db.apply(&[at(
        1,
        turn("e1", operator(), true, vec![], vec![out], vec![]),
    )])
    .unwrap();
    db.apply(&[at(2, failed_from_a(blob, "e2", "m1"))]).unwrap();
    db.apply(&[at(3, turn("e3", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), blob.size);
    assert_eq!(release_count(&db), 0, "the mailbox release settled");
    db
}

fn assert_held(db: &StateDb, blob: &pb::BlobRef, lsn: i64) {
    assert_eq!(db.charged_bytes("media", "a").unwrap(), blob.size);
    assert!(db.charged_by_pin("media", "a", &blob.hash).unwrap());
    assert_eq!(
        release_row(db),
        ("media/a".into(), blob.hash.clone(), blob.size as i64, lsn)
    );
    assert!(sources(db, &blob.hash).is_empty(), "the pin is gone");
    assert!(db.dead_letters(0, 10).unwrap().is_empty());
}

fn assert_settled(db: &StateDb, blob: &pb::BlobRef) {
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 0);
    assert!(!db.charged_by_pin("media", "a", &blob.hash).unwrap());
}

/// An erasure outside a record keeps a dead-letter blob charged until the
/// sender's next turn, matching an `Erasure` record (ADR 0119, #1288). The
/// turn gate's `BLOB_QUOTA_EXCEEDED` reads `charged_bytes` and
/// `charged_by_pin`, so the fork and production agree on it.
#[test]
fn a_fork_erasure_keeps_a_dead_letter_charge_until_the_senders_next_turn() {
    let blob = subject_blob(0x51, 40);

    let mut fork = dead_letter_only_charge(&blob);
    fork.erase_subject_rows(SUBJECT, 1, 4, &[]).unwrap();
    assert_held(&fork, &blob, 4);
    fork.apply(&[at(4, turn("e4", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    assert_settled(&fork, &blob);

    let mut prod = dead_letter_only_charge(&blob);
    prod.apply(&[at(
        4,
        Record::Erasure(pb::Erasure {
            subject: SUBJECT.into(),
            key_version: 1,
            ..Default::default()
        }),
    )])
    .unwrap();
    assert_held(&prod, &blob, 4);
    prod.apply(&[at(5, turn("e5", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    assert_settled(&prod, &blob);
}

/// A staged turn after the `Erasure` can dead-letter the subject again.
/// `erase_again` passes `applied + 1` here; that must not drop the new
/// pin's charge before the sender's next turn (#1288).
#[test]
fn erase_again_after_a_staged_dead_letter_keeps_the_charge() {
    let blob = subject_blob(0x52, 40);
    let mut db = db();
    db.apply(&[at(1, turn("e1", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    db.apply(&[at(
        2,
        Record::Erasure(pb::Erasure {
            subject: SUBJECT.into(),
            key_version: 1,
            ..Default::default()
        }),
    )])
    .unwrap();
    db.apply(&[at(3, failed_from_a(&blob, "e2", "m-staged"))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), blob.size);
    assert_eq!(release_count(&db), 0, "the pin is the only charge");

    let place = db.applied_lsn().unwrap() + 1;
    db.erase_subject_rows(SUBJECT, 1, place, &[]).unwrap();
    assert_held(&db, &blob, place as i64);

    db.apply(&[at(
        place,
        turn("e3", operator(), true, vec![], vec![], vec![]),
    )])
    .unwrap();
    assert_settled(&db, &blob);
}

/// Ending a pin after the sender's quota has already dropped the blob,
/// because the subject was erased at or before the sender's last turn, must
/// not put those bytes back. A blob erased after that turn, and a blob that
/// was not erased, still count until the sender's next turn (ADR 0119).
#[test]
fn a_release_of_a_blob_already_dropped_by_erasure_adds_nothing() {
    let stayed = subject_blob(0x61, 40);
    let early = subject_blob(0x62, 15);
    let orphan = subject_blob(0x63, 7);
    let plain = blob(0x64, 9);
    let mut db = db();
    let send = |blob: &pb::BlobRef, id: &str, ordinal: u32| pb::OutboundMessage {
        to: Some(pb::ActorRef {
            kind: "media".into(),
            key: "b".into(),
        }),
        msg: Some(msg_with(vec![blob.clone()])),
        ordinal,
        message_id: id.into(),
    };
    db.apply(&[at(
        1,
        turn(
            "e1",
            operator(),
            true,
            vec![],
            vec![
                send(&stayed, "m-stay", 1),
                send(&early, "m-early", 2),
                send(&orphan, "m-orphan", 3),
                send(&plain, "m-plain", 4),
            ],
            vec![],
        ),
    )])
    .unwrap();
    let all = stayed.size + early.size + orphan.size + plain.size;
    assert_eq!(db.charged_bytes("media", "a").unwrap(), all);

    db.apply(&[at(
        2,
        Record::Erasure(pb::Erasure {
            subject: SUBJECT.into(),
            key_version: 1,
            ..Default::default()
        }),
    )])
    .unwrap();
    // Erased after the sender's last turn: the mailbox pins remain and
    // still count.
    assert_eq!(db.charged_bytes("media", "a").unwrap(), all);
    assert_eq!(
        sources(&db, &stayed.hash),
        [(source::MAILBOX, "m-stay".into())]
    );
    assert!(db.charged_by_pin("media", "a", &early.hash).unwrap());

    db.apply(&[at(3, taken_from_a(&early, "e-early", "m-early"))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), all);
    assert!(db.charged_by_pin("media", "a", &early.hash).unwrap());
    assert_eq!(
        release_row(&db),
        ("media/a".into(), early.hash.clone(), early.size as i64, 3)
    );

    db.apply(&[at(4, turn("e4", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    // The early release settled. Pins of the erased blobs remain and count
    // for nothing. The plain blob is still pinned.
    assert_eq!(db.charged_bytes("media", "a").unwrap(), plain.size);
    assert!(!db.charged_by_pin("media", "a", &stayed.hash).unwrap());
    assert!(!db.charged_by_pin("media", "a", &early.hash).unwrap());
    assert!(db.charged_by_pin("media", "a", &plain.hash).unwrap());
    assert_eq!(release_count(&db), 0);
    assert_eq!(
        sources(&db, &stayed.hash),
        [(source::MAILBOX, "m-stay".into())]
    );

    // A release row already there, after last_lsn, must not count.
    db.conn
        .execute(
            "INSERT INTO blob_charge_releases (actor, hash, size, lsn) \
             VALUES ('media/a', ?1, ?2, 5)",
            rusqlite::params![stayed.hash, stayed.size as i64],
        )
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), plain.size);
    assert!(!db.charged_by_pin("media", "a", &stayed.hash).unwrap());
    db.conn
        .execute("DELETE FROM blob_charge_releases", [])
        .unwrap();

    db.apply(&[at(5, taken_from_a(&stayed, "e-stay", "m-stay"))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), plain.size);
    assert!(!db.charged_by_pin("media", "a", &stayed.hash).unwrap());
    assert_eq!(
        release_count(&db),
        0,
        "unpin does not release a dropped blob"
    );
    assert!(sources(&db, &stayed.hash).is_empty());

    db.conn
        .execute("DELETE FROM mailbox WHERE message_id = 'm-orphan'", [])
        .unwrap();
    let tx = db.conn.transaction().unwrap();
    assert_eq!(prune_orphan_pins(&tx, source::MAILBOX, Some(8)).unwrap(), 1);
    tx.commit().unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), plain.size);
    assert!(!db.charged_by_pin("media", "a", &orphan.hash).unwrap());
    assert_eq!(
        release_count(&db),
        0,
        "prune does not release a dropped blob"
    );
    assert!(sources(&db, &orphan.hash).is_empty());

    db.apply(&[at(6, taken_from_a(&plain, "e-plain", "m-plain"))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), plain.size);
    assert!(db.charged_by_pin("media", "a", &plain.hash).unwrap());
    assert_eq!(
        release_row(&db),
        ("media/a".into(), plain.hash.clone(), plain.size as i64, 6)
    );

    db.apply(&[at(7, turn("e7", operator(), true, vec![], vec![], vec![]))])
        .unwrap();
    assert_eq!(db.charged_bytes("media", "a").unwrap(), 0);
    assert!(!db.charged_by_pin("media", "a", &plain.hash).unwrap());
    assert_eq!(release_count(&db), 0, "the plain release settled");
}
