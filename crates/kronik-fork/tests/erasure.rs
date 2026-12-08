//! A fork's copy of plaintext predating its subject's erasure is the
//! erasure's tombstone (ADR 0123 §6, docs/design/m8-privacy.md §6.8).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use kronik_core::error::ErrorCode;
use kronik_core::ids::{ActorRef, Lsn};
use kronik_fork::diff::Mode;
use kronik_fork::privacy::ForkPrivacy;
use kronik_fork::proposal::{Proposals, ProposeRequest};
use kronik_fork::replay::ForkTurn;
use kronik_fork::{ProductionIndex, ReplaySetup, config_at, fork_kinds};
use kronik_privacy::sealer::Opened;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use prost::Message as _;

fn send_subject(p: &Proc, name: &str, body: &str, subject: &str) -> kronik_sched::TurnResult {
    send_to(p, "counter/a", name, body, subject)
}

fn send_to(
    p: &Proc,
    actor: &str,
    name: &str,
    body: &str,
    subject: &str,
) -> kronik_sched::TurnResult {
    p.rt.block_on(p.node.send(
        ActorRef::parse(actor).unwrap(),
        subject_msg(name, body, subject),
        audit(),
        false,
        p.owner(),
    ))
    .unwrap()
    .unwrap()
}

/// Mode `off`: a turn writes plaintext of `user:1`. Erase it. Mode `on`: a
/// new turn of the subject creates key version 1. A fork over the first turn
/// then seals its log from the subject's erasure, not under version 1.
#[test]
fn a_fork_log_tombstones_plaintext_from_before_a_come_back_subjects_erasure() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    let fork_lsn = p.node.applied_lsn();

    let before = send_subject(&p, "note", "NEEDLE-BEFORE", "user:1");
    assert!(before.committed(), "{before:?}");
    let erased =
        p.rt.block_on(p.node.erase_subject("user:1", audit(), false, p.owner()))
            .unwrap();
    assert_eq!(erased.key_version, 0, "the subject had no key");
    let erasure_lsn = erased.lsn.unwrap();
    assert!(
        before.turn_id.lsn < erasure_lsn,
        "the copied turn predates the erasure"
    );
    p.rt.block_on(
        p.node
            .set_privacy_mode(pb::PrivacyState::On, audit(), false, p.owner()),
    )
    .unwrap();
    let after = send_subject(&p, "note", "NEW-AFTER", "user:1");
    assert!(after.committed(), "{after:?}");
    p.settle();
    assert_eq!(
        p.node
            .sealer()
            .keystore()
            .unwrap()
            .newest_version("user:1")
            .unwrap(),
        Some(1),
        "the subject came back with key version 1"
    );

    let props =
        std::sync::Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let (prop, dry) =
        p.rt.block_on(props.propose(
            ProposeRequest {
                at: Some(fork_lsn),
                ..propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()])
            },
            p.owner(),
        ))
        .unwrap();
    assert!(!dry);
    assert_eq!(prop.fork_lsn, fork_lsn);

    // The fork's log holds both turns (the migrate and the first note may
    // precede them); take the subject-tagged turns in log order.
    let mut turns = Vec::new();
    for lsn in prop.fork_lsn + 1..=prop.created_lsn {
        if let Some(t) = p.rt.block_on(props.fork_turn(&prop.id, lsn)).unwrap() {
            let tagged = t.writes.iter().any(|w| {
                w.value
                    .as_ref()
                    .and_then(|v| v.subject.as_deref())
                    .is_some_and(|s| s == "user:1")
            });
            if tagged {
                turns.push((lsn, t));
            }
        }
    }
    assert_eq!(turns.len(), 2, "one turn before the erasure, one after");

    // The pre-erasure copy is the erasure's tombstone, not a value sealed
    // under key version 1 that the fork's sealer opens again.
    let (pre_lsn, pre) = &turns[0];
    assert!(*pre_lsn > fork_lsn);
    assert!(
        !pre.encode_to_vec()
            .windows(b"NEEDLE-BEFORE".len())
            .any(|w| w == b"NEEDLE-BEFORE"),
        "the pre-erasure turn at {pre_lsn} kept its plaintext"
    );
    for write in &pre.writes {
        assert!(matches!(
            p.node.sealer().open(write.value.as_ref().unwrap()),
            Opened::Erased { ref subject } if subject == "user:1"
        ));
    }

    // The turn after the erasure was new data and still opens under the
    // new key.
    let (after_lsn, after) = &turns[1];
    assert!(*after_lsn > *pre_lsn);
    let opened: Vec<_> = after
        .writes
        .iter()
        .filter_map(|w| w.value.as_ref())
        .map(|v| p.node.sealer().open(v).into_owned())
        .collect();
    assert!(
        opened.iter().any(|v| v.as_deref() == Some(b"NEW-AFTER")),
        "the post-erasure value did not open: {opened:?}"
    );

    // Main's own record at the pre-erasure LSN is still the off-mode plain
    // value; only a reseal rewrites history, and the fork never needed one.
    let mut main = None;
    p.rt.block_on(
        p.node
            .reader()
            .read(before.turn_id.lsn, before.turn_id.lsn, |c| {
                if let Record::TurnRecord(t) = c.record {
                    main = Some(t);
                }
                Ok(())
            }),
    )
    .unwrap();
    let main = main.unwrap();
    assert!(main.writes.iter().any(|w| {
        w.value
            .as_ref()
            .and_then(|v| v.subject.as_deref())
            .is_some_and(|s| s == "user:1")
            && matches!(
                w.value.as_ref().and_then(|v| v.value.as_ref()),
                Some(pb::sealable::Value::Plain(_))
            )
    }));
}

/// The turns an identity replay from `fork_lsn` runs in `mode`, isolated
/// trees' and continuous replay's, over the index revealed as a
/// proposal's is.
fn replayed(p: &Proc, fork_lsn: Lsn, mode: Mode) -> Vec<ForkTurn> {
    let to = p.settle();
    let node = p.node.clone();
    p.rt.block_on(async move {
        let mut index = ProductionIndex::load_from(node.reader(), None, fork_lsn, to)
            .await
            .unwrap();
        let privacy = ForkPrivacy {
            sealer: node.sealer().clone(),
            no_pii: false,
        };
        index.reveal(&privacy);
        let index = Arc::new(index);
        let code = node.code().clone();
        let fc = fork_kinds(
            &index,
            fork_lsn,
            |h| code.get(h).map_err(|e| e.to_string()),
            &[],
        )
        .unwrap();
        let mut setup = ReplaySetup::recorded(
            "f-test".into(),
            index.clone(),
            fc.kinds,
            config_at(&index, fork_lsn),
            node.secrets().cloned(),
        );
        setup.privacy = privacy;
        setup.record_limit = node.turn_record_limit();
        let (trees, continuous) =
            kronik_fork::replay::both(node.env(), Arc::new(setup), &opts(mode), 2, None, &[])
                .await
                .unwrap();
        let mut turns: Vec<ForkTurn> = trees.into_iter().flatten().flat_map(|t| t.turns).collect();
        turns.extend(continuous.map(|c| c.turns()).unwrap_or_default());
        turns
    })
}

/// Whether `t` is the timer that `store`s the body on counter/t, or the
/// message counter/a forwarded to counter/b.
fn crosses_the_erasure(t: &pb::TurnRecord) -> bool {
    let key = t.actor.as_ref().map(|a| a.key.as_str());
    match t.input.as_ref().and_then(|i| i.kind.as_ref()) {
        Some(pb::input::Kind::Timer(_)) => key == Some("t"),
        Some(pb::input::Kind::Message(m)) => {
            key == Some("b") && m.msg.as_ref().is_some_and(|m| m.name == "increment")
        }
        _ => false,
    }
}

/// Issue #1348, mode `off`: a timer of user:1 with a plain body, and a
/// message of user:1 waiting behind a busy actor, are queued before the
/// subject's erasure and run after it. Production fails both with
/// SUBJECT_ERASED before the guest runs. A replay whose window holds the
/// erasure copied the bodies into its queue before it and handed them to
/// the fork's guest: the timer's `store` wrote `NEEDLE` again. Now the
/// fork fails them as production did, with the tombstone as their input:
/// isolated and continuous replay of bodies an earlier fork turn produced
/// (fork point before the sends), and continuous replay of bodies the
/// store held at the fork point (between the sends and the erasure).
#[test]
fn a_timer_or_message_queued_before_an_erasure_is_not_handed_to_the_fork_guest() {
    let dir = tempdir();
    let p = Proc::start(dir.path());
    // Before the window, so the spin and its replay share one fuel limit.
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            fuel: Some(5_000_000_000),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    let fork_lsn = p.settle();

    // `store` the body in 3 s, for user:1.
    let timer = send_to(&p, "counter/t", "schedule", "3000 store\nNEEDLE", "user:1");
    assert!(timer.committed(), "{timer:?}");
    // counter/b spins, so the message counter/a sends it waits in its queue.
    let started = p.node.probe.turns_run.load(Ordering::SeqCst);
    p.http_detached("b", "spin", "250000000");
    while p.node.probe.turns_run.load(Ordering::SeqCst) == started {
        std::thread::sleep(Duration::from_millis(5));
    }
    let forward = send_to(&p, "counter/a", "forward", "b", "user:1");
    assert!(forward.committed(), "{forward:?}");
    let before_erasure = p.node.applied_lsn();
    let erased =
        p.rt.block_on(p.node.erase_subject("user:1", audit(), false, p.owner()))
            .unwrap();
    let erasure_lsn = erased.lsn.unwrap();

    // Production: both ran after the erasure and failed before the guest.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let prod: Vec<(Lsn, pb::TurnRecord)> = loop {
        let prod: Vec<_> = turns_after(&p, fork_lsn)
            .into_iter()
            .filter(|(_, t)| crosses_the_erasure(t))
            .collect();
        if prod.len() == 2 || std::time::Instant::now() > deadline {
            break prod;
        }
    };
    assert_eq!(prod.len(), 2, "{prod:?}");
    for (lsn, t) in &prod {
        assert!(*lsn > erasure_lsn, "it ran after the erasure: {t:?}");
        assert_eq!(
            t.outcome.as_ref().unwrap().error_code,
            ErrorCode::SubjectErased.as_str(),
            "{t:?}"
        );
    }

    for (from, mode, runs) in [
        (fork_lsn, Mode::Both, 4),
        (before_erasure, Mode::Continuous, 2),
    ] {
        let turns = replayed(&p, from, mode);
        let crossed: Vec<&ForkTurn> = turns
            .iter()
            .filter(|t| crosses_the_erasure(&t.record))
            .collect();
        assert_eq!(crossed.len(), runs, "{mode:?} from {from}: {crossed:?}");
        for t in crossed {
            let r = &t.record;
            let outcome = r.outcome.as_ref().unwrap();
            assert_eq!(
                (outcome.kind, outcome.error_code.as_str()),
                (
                    pb::OutcomeKind::Failed as i32,
                    ErrorCode::SubjectErased.as_str()
                ),
                "{mode:?} from {from}: {} ran its guest: {r:?}",
                t.id
            );
            assert!(r.writes.is_empty(), "{}: {r:?}", t.id);
            assert!(
                !r.encode_to_vec()
                    .windows(b"NEEDLE".len())
                    .any(|w| w == b"NEEDLE"),
                "{} kept the plaintext: {r:?}",
                t.id
            );
            let mut input = r.input.clone();
            let mut values = 0;
            kronik_proto::sealables::input_mut(input.as_mut(), &mut |s| {
                if s.subject.as_deref() == Some("user:1") {
                    values += 1;
                    assert!(kronik_privacy::sealer::is_erased(s), "{}: {s:?}", t.id);
                }
            });
            assert!(values > 0, "{}: {r:?}", t.id);
            assert!(t.erased, "{} is unverifiable", t.id);
        }
    }
}
