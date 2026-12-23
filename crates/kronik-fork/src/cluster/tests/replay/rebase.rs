use super::*;
use pb::rebase_delivery::Action as Delivery;
use pb::state_rebase::Part;

fn staged_turn(part: &Part) -> &pb::TurnRecord {
    let Part::Turn(t) = part else {
        panic!("{part:?}")
    };
    t.record.as_ref().unwrap()
}

fn ack(part: &Part) -> &pb::OutboxDelivered {
    let Part::Delivery(d) = part else {
        panic!("{part:?}")
    };
    let Some(Delivery::Ack(a)) = &d.action else {
        panic!("{d:?}")
    };
    a
}

#[tokio::test]
async fn rebase_stages_matched_receivers_in_production_order_with_the_forks_payloads() {
    let code = code();
    let h = reversed(&code).await;
    for (kind, expected) in [
        ("counter", &["2", "2", "1"][..]),
        ("counter-step2", &["4", "4", "2"][..]),
        ("counter-relay", &["2"][..]),
    ] {
        let fork = replay(&h, &code, kind, Point::Lsn(0)).await.for_rebase();
        let (trees, shards, parts) = fork.rebase(&DiffOptions::default()).await.unwrap();
        let values: Vec<_> = parts[0]
            .iter()
            .map(|p| {
                let value = staged_turn(p).writes[0].value.as_ref().unwrap();
                std::str::from_utf8(value.plain().unwrap()).unwrap()
            })
            .collect();
        assert_eq!(values, expected);
        assert_eq!(
            trees.iter().map(|t| t.shards[0].len()).sum::<usize>(),
            expected.len()
        );
        assert_eq!(
            shards[0]
                .store
                .db()
                .kv_get("counter", "f0", "last")
                .unwrap()
                .unwrap(),
            expected.last().unwrap().as_bytes()
        );
        assert!(
            shards
                .iter()
                .all(|s| s.store.db().mailbox().unwrap().is_empty())
        );
    }
}

#[tokio::test]
async fn rebase_stages_lost_and_new_acknowledgements_between_sender_turns() {
    let code = code();
    let a = actor(1);
    let h = history(
        vec![
            input(&a, 1, "fanout", "1"),
            input(&a, 12, "fanout", "1"),
            input(&a, 30, "get", ""),
        ],
        &[ActorRef::new("counter", "f0").unwrap()],
        &code,
    )
    .await;
    let fork = replay(&h, &code, "counter", Point::Time(11))
        .await
        .for_rebase();
    let lost = &fork.start.unacknowledged[0].1;
    let (_, shards, parts) = fork.rebase(&DiffOptions::default()).await.unwrap();
    let [first, sent, second, last] = parts[1].as_slice() else {
        panic!("{:?}", parts[1])
    };
    assert_eq!(ack(first).message_ids, std::slice::from_ref(lost));
    assert_eq!(
        ack(second).message_ids,
        std::slice::from_ref(&staged_turn(sent).messages[0].message_id)
    );
    assert_eq!((ack(first).shard, ack(second).shard), (0, 0));
    assert!(matches!(sent, Part::Turn(t) if t.fork_lsn == 3));
    assert!(matches!(last, Part::Turn(t) if t.fork_lsn == 5));
    assert!(shards[1].store.db().mailbox().unwrap().is_empty());
    assert_eq!(shards[0].turns[0].prod_lsn, Some(2));
    assert_eq!(shards[0].turns.len(), 1);
}

#[tokio::test]
async fn rebase_keeps_unmatched_work_for_live_execution_but_runs_synchronous_calls() {
    let code = code();
    let (a, b) = (actor(1), actor(2));
    let old = ActorRef::new("counter", "old").unwrap();
    let moved = ActorRef::new("counter", "old-moved").unwrap();
    let mut redirect = input(&a, 1, "forward", "old");
    let received = child(&mut redirect, &old, 7, false);
    let mut h = History::new([1, 5, 0]);
    h.pins.extend([old, moved.clone()]);
    log(h.data.path(), 0, &[Record::TurnRecord(received)]);
    log(
        h.data.path(),
        1,
        &[
            Record::TurnRecord(redirect),
            Record::TurnRecord(input(&a, 2, "schedule", "1 store\ntimer")),
            Record::TurnRecord(input(
                &a,
                4,
                "relay",
                &format!("{a} store local\n{b} store remote"),
            )),
            Record::TurnRecord(input(
                &a,
                5,
                "call-fail",
                &format!("{b} increment increment"),
            )),
            Record::TurnRecord(input(&a, 6, "get", "")),
        ],
    );
    log(h.data.path(), 2, &[]);
    let fork = replay(&h, &code, "counter-relay", Point::Lsn(0))
        .await
        .for_rebase();
    let (trees, shards, parts) = fork.rebase(&DiffOptions::default()).await.unwrap();
    assert!(parts[0].is_empty());
    assert_eq!(parts[1].len(), 5);
    assert_eq!(parts[2].len(), 1);
    let call = staged_turn(&parts[2][0]);
    assert!(matches!(&call.input.as_ref().unwrap().kind,
        Some(pb::input::Kind::Message(m)) if m.remote_call && m.source() == pb::MessageSource::Call));
    assert_eq!(response(&shards[2].turns[0]), "1");
    assert_eq!(
        trees.iter().flat_map(|t| t.shards.iter().flatten()).count(),
        6
    );
    let db = shards[1].store.db();
    assert_eq!(db.timers(None).unwrap()[0].due_ms, 3);
    assert!(db.kv_get("counter", &a.key, "stored").unwrap().is_none());
    let mailbox = db.mailbox().unwrap();
    assert_eq!(mailbox.len(), 4);
    assert!(mailbox.iter().any(|m| m.to == moved));
    assert!(mailbox.iter().any(|m| m.to == a));
    assert_eq!(mailbox.iter().filter(|m| m.to == b).count(), 2);
    assert!(mailbox.iter().any(|m| matches!(&m.input.kind,
        Some(pb::input::Kind::Message(msg)) if msg.source() == pb::MessageSource::Compensation)));
}

#[tokio::test]
async fn rebase_policy_sees_irreversible_effects_by_shard_and_never_uses_main_simulators() {
    let code = code();
    let h = History::new([2, 3, 4]);
    let config = [
        Record::Grant(pb::Grant {
            epoch: 1,
            kind: "counter".into(),
            op: pb::GrantOp::Grant as i32,
            capability: "http:example.invalid".into(),
            ..Default::default()
        }),
        Record::SimulatorConfig(pb::SimulatorConfig {
            epoch: 2,
            target: "http:example.invalid".into(),
            stubs: vec![pb::StubRuleSpec {
                url_prefix: "https://example.invalid/".into(),
                status: 200,
                ..Default::default()
            }],
            ..Default::default()
        }),
    ];
    let fetch = |time| {
        input(
            &actor(2),
            time,
            "fetch",
            "GET https://example.invalid/charge",
        )
    };
    let write = |shard, turns: Vec<pb::TurnRecord>| {
        let mut records = config.to_vec();
        records.extend(turns.into_iter().map(Record::TurnRecord));
        log(h.data.path(), shard, &records);
    };
    write(0, vec![]);
    write(1, vec![input(&actor(1), 5, "get", "")]);
    write(2, vec![fetch(5), fetch(6)]);
    let ordinary = replay(&h, &code, "counter", Point::Lsn(2)).await;
    let mut exact = ordinary.continuous().await.unwrap()[2].turns[0]
        .record
        .clone();
    assert_eq!(exact.effects[0].status(), pb::EffectStatus::Ok);
    exact.effects[0].grounding = pb::Grounding::Live as i32;
    let mut removed = input(&actor(1), 5, "get", "");
    removed.effects.clone_from(&exact.effects);
    write(1, vec![removed]);
    write(2, vec![exact, fetch(6)]);
    let fork = h
        .capture(Start::At(Point::Lsn(2)), Point::Head)
        .await
        .into_replay("r-review", &code, &[guest(&code, "counter")], None, |_| {
            None
        })
        .unwrap()
        .for_rebase();
    let options = DiffOptions {
        mode: Mode::Continuous,
        ..Default::default()
    };
    let (trees, shards, parts) = fork.rebase(&options).await.unwrap();
    assert_eq!(
        staged_turn(&parts[2][0]).effects[0].grounding(),
        pb::Grounding::Exact
    );
    assert_eq!(
        staged_turn(&parts[2][1]).effects[0].status(),
        pb::EffectStatus::Denied
    );
    let rules = RuleSet::parse_toml(
        r#"
        [[rule]]
        name = "irreversible"
        when = "diff.irreversible.count == 1 && diff.proposal_id == 'r-review'"
        action = "deny"
    "#,
    )
    .unwrap();
    let report = fork.compare(options, &rules, trees, shards).unwrap();
    let irreversible = report.diff.irreversible.as_ref().unwrap();
    assert_eq!(irreversible.count, 1);
    assert_eq!(irreversible.items[0].turn_prod, "main:1:3");
    assert_eq!(report.policy.outcome, Action::Deny);
    assert!(report.policy.errors.is_empty());
    assert!(report.diff.options.simulators.is_empty());
    assert_eq!(report.hash, crate::diff::diff_hash(&report.diff.to_bytes()));
}
