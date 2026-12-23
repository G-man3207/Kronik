use super::*;
use kronik_core::ids::TurnId;
use prost::Message;

fn caller() -> ActorRef {
    ActorRef::new("caller", "origin").unwrap()
}

fn kinds(code: &CodeStore, callee: &str) -> [(String, ForkKind); 2] {
    [
        ("caller".into(), guest(code, "counter").1),
        guest(code, callee),
    ]
}

async fn recording(code: &CodeStore, inputs: Vec<pb::TurnRecord>) -> [Vec<pb::TurnRecord>; 3] {
    let mut logs = [Vec::new(), Vec::new(), Vec::new()];
    let mut sources = std::collections::BTreeMap::new();
    for turn in reference(inputs, kinds(code, "counter").into()).await {
        let mut t = turn.record;
        let actor = ActorRef::from_pb(t.actor.as_ref().unwrap());
        let shard = if actor == caller() || actor.key == "x" {
            0
        } else {
            shard_of(&actor, 3)
        };
        let log = &mut logs[shard as usize];
        let lsn = log.len() as Lsn + 1;
        sources.insert(turn.lsn, TurnId::on("main", shard, lsn));
        for effect in &mut t.effects {
            if let Some(source) = &mut effect.callee_source {
                let id = &sources[&source.lsn];
                set_source(effect, id);
            }
        }
        log.push(t);
    }
    logs
}

fn set_source(effect: &mut pb::EffectRecord, id: &TurnId) {
    let source = effect.callee_source.as_mut().unwrap();
    source.shard = Some(id.shard);
    source.lsn = id.lsn;
    source.branch = id.branch.clone();
    let mut answer = answer(effect);
    answer.turn_id = id.to_string();
    effect.response = Some(pb::Sealable::new_plain(None, answer.encode_to_vec()));
}

fn history_of(logs: [Vec<pb::TurnRecord>; 3]) -> History {
    let mut h = History::new(logs.each_ref().map(|l| l.len() as u64));
    h.pins
        .extend([caller(), ActorRef::new("counter", "x").unwrap()]);
    for (i, records) in logs.into_iter().enumerate() {
        let records: Vec<_> = records.into_iter().map(Record::TurnRecord).collect();
        log(h.data.path(), i as u32, &records);
    }
    h
}

fn answer(e: &pb::EffectRecord) -> pb::CallEffectResponse {
    pb::CallEffectResponse::decode(e.response.as_ref().unwrap().plain().unwrap()).unwrap()
}

fn check_source(caller: &ForkTurn, callee: &ForkTurn, shard: u32) {
    let effect = &caller.record.effects[0];
    let source = effect.callee_source.as_ref().unwrap();
    assert_eq!(source.shard, Some(shard));
    assert_eq!(source.lsn, callee.lsn);
    assert_eq!(source.branch, "trial");
    assert_eq!(answer(effect).turn_id, callee.id);
    assert_ne!(caller.id, callee.id);
}

async fn fork(h: &History, code: &CodeStore, callee: &str, at: Point) -> ClusterReplay {
    h.capture(Start::At(at), Point::Head)
        .await
        .into_replay("trial", code, &kinds(code, callee), None, |_| None)
        .unwrap()
}

#[tokio::test]
async fn extending_the_reviewed_cut_matches_a_fresh_replay_of_late_receipts_and_replies() {
    let code = code();
    let target = actor(2);
    let logs = recording(
        &code,
        vec![
            input(&target, 1, "increment", ""),
            input(&caller(), 10, "call", &format!("{target} increment")),
        ],
    )
    .await;
    let call = history_of(logs);
    let send = reversed(&code).await;
    for (h, heads, changes, shortened) in [
        (
            &call,
            [0, 0, 2],
            kinds(&code, "counter-step2").to_vec(),
            true,
        ),
        (&send, [0, 1, 2], vec![guest(&code, "counter-relay")], false),
    ] {
        let start = Start::At(Point::Time(0));
        let old = h
            .source(&|s| Some(heads[s as usize]))
            .capture(start, Point::Head)
            .await
            .unwrap();
        assert_eq!(old.end.shortened, shortened);
        if shortened {
            assert_eq!(old.end.positions, [0, 0, 1]);
        } else {
            assert_eq!(old.end.pending.len(), 3);
        }
        let extended = h
            .source(&|s| Some(h.heads[s as usize]))
            .resume(old.saved, Some(Point::Head))
            .await
            .unwrap();
        assert_eq!(extended.end.positions, h.heads);
        let fresh = h.capture(start, Point::Head).await;
        let run = |w: ClusterWindow| {
            w.into_replay("p-review", &code, &changes, None, |_| None)
                .unwrap()
        };
        let (extended, fresh) = (run(extended), run(fresh));
        let a = extended.continuous().await.unwrap();
        let b = fresh.continuous().await.unwrap();
        for (caught, full) in a.iter().zip(&b) {
            assert_eq!(
                caught.store.state_hash().unwrap(),
                full.store.state_hash().unwrap()
            );
        }
        let rules = RuleSet::defaults();
        let a = extended
            .compare(
                Default::default(),
                &rules,
                extended.isolated().await.unwrap(),
                a,
            )
            .unwrap();
        let b = fresh
            .compare(
                Default::default(),
                &rules,
                fresh.isolated().await.unwrap(),
                b,
            )
            .unwrap();
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.policy, b.policy);
        assert_eq!(a.diff.proposal_id.as_deref(), Some("p-review"));
    }
}

#[tokio::test]
async fn only_the_remote_callee_changes_and_the_caller_observes_its_fork_reply() {
    let code = code();
    let b = actor(2);
    let h = history_of(
        recording(
            &code,
            vec![input(&caller(), 10, "call", &format!("{b} increment"))],
        )
        .await,
    );
    for (kind, expected) in [("counter", "reply 1"), ("counter-step2", "reply 2")] {
        let replay = fork(&h, &code, kind, Point::Lsn(0)).await;
        let shards = replay.continuous().await.unwrap();
        let trees = replay.isolated().await.unwrap();
        assert_eq!(trees.len(), 1);
        if kind == "counter" {
            assert_identity(&shards, &trees);
        }
        for (a, b) in [
            (&shards[0].turns, &shards[2].turns),
            (&trees[0].shards[0], &trees[0].shards[2]),
        ] {
            assert_eq!((a.len(), b.len()), (1, 1));
            assert_eq!(a[0].lsn, b[0].lsn);
            assert_eq!(response(&a[0]), expected);
            check_source(&a[0], &b[0], 2);
        }
        let result = replay
            .compare(DiffOptions::default(), &RuleSet::defaults(), trees, shards)
            .unwrap();
        let d = result.diff;
        assert_eq!(d.summary.root_inputs, 1);
        assert_eq!(d.summary.turns_prod, 2);
        if kind == "counter" {
            assert!(!d.summary.changed);
        } else {
            assert_eq!((d.summary.origins, d.summary.consequences), (1, 1), "{d:?}");
            assert_eq!(d.causes.len(), 1);
            assert_eq!(d.causes[0].kind, "counter");
            assert_eq!(d.causes[0].consequences, 1);
            assert_eq!(d.kinds[0].kind, "caller");
            assert_eq!(d.kinds[0].consequences, 1);
            assert_eq!(d.kinds[1].origins, 1);
            assert!(d.samples.origins[0].starts_with("trial:2:r0-1."));
            assert!(d.samples.consequences[0].starts_with("trial:0:r0-1."));
        }
    }
    let mut changed = kinds(&code, "counter");
    changed[0].1 = guest(&code, "notes").1;
    let removed = h
        .capture(Start::At(Point::Lsn(0)), Point::Head)
        .await
        .into_replay("trial", &code, &changed, None, |_| None)
        .unwrap();
    assert!(removed.continuous().await.unwrap()[2].turns.is_empty());
    assert!(removed.isolated().await.unwrap()[0].shards[2].is_empty());
}

#[tokio::test]
async fn a_caller_retains_and_reads_a_new_http_body_from_another_shard() {
    use kronik_blob::{BlobStore, StoreConfig};

    let code = code();
    let h = media_history("call?to=b&op=write?size=64&keep=1", "held-sum");
    let fork = h
        .capture(Start::At(Point::Lsn(0)), Point::Head)
        .await
        .into_replay("trial", &code, &[guest(&code, "media")], None, |i| {
            let path = h.source(&|_| None).data_at(i);
            Some(BlobStore::replay(
                h.env.clone(),
                &path,
                StoreConfig::default(),
                path.join("scratch"),
                None,
            ))
        })
        .unwrap();
    let shards = fork.continuous().await.unwrap();
    let call = &shards[1].turns[0];
    check_source(call, &shards[0].turns[0], 0);
    let reply = answer(&call.record.effects[0]).reply.unwrap();
    assert_eq!(reply.name, "http 200");
    let actor = call.record.actor.as_ref().unwrap();
    let blob = &reply.blobs[0];
    let db = shards[1].store.db();
    let held = db.held(&actor.kind, &actor.key, &blob.hash).unwrap();
    assert_eq!(held.as_ref(), Some(blob));

    let read = shards[1].turns[1].record.outcome.as_ref().unwrap();
    let Some(pb::outcome::Output::Http(response)) = &read.output else {
        panic!("{read:?}")
    };
    let Some(pb::body::Value::Inline(sum)) = &response.body.as_ref().unwrap().value else {
        panic!("{response:?}")
    };
    assert_eq!(sum.plain().unwrap(), b"64 65910efaf0f13cbe");
}

#[tokio::test]
async fn a_call_waits_for_earlier_receiver_state_and_can_call_back_to_a_different_actor() {
    let code = code();
    let b = actor(2);
    let mut logs = recording(
        &code,
        vec![
            input(&b, 5, "increment", ""),
            input(&caller(), 10, "call", &format!("{b} increment")),
            input(&caller(), 30, "call", &format!("{b} call")),
        ],
    )
    .await;
    logs[2][0].logical_time_ms = 12;
    logs[2][1].logical_time_ms = 15;
    let h = history_of(logs);
    let replay = fork(&h, &code, "counter", Point::Lsn(0)).await;
    let shards = replay.continuous().await.unwrap();
    let trees = replay.isolated().await.unwrap();
    assert_identity(&shards, &trees);
    assert_eq!(response(&shards[0].turns[0]), "reply 2");
    assert_eq!(response(&shards[0].turns[2]), "reply reply 1");
    check_source(&shards[0].turns[2], &shards[2].turns[2], 2);
    check_source(&shards[2].turns[2], &shards[0].turns[1], 0);
}

#[tokio::test]
async fn a_remote_call_reserves_its_first_local_callee_before_an_independent_input() {
    let code = code();
    let x = ActorRef::new("counter", "x").unwrap();
    let mut logs = recording(
        &code,
        vec![
            input(&actor(2), 10, "call", &format!("{} call", actor(0))),
            input(&x, 20, "increment", ""),
        ],
    )
    .await;
    logs[0].swap(1, 2);
    set_source(&mut logs[2][0].effects[0], &TurnId::on("main", 0, 3));
    let h = history_of(logs);
    let replay = fork(&h, &code, "counter", Point::Lsn(0)).await;
    let shards = replay.continuous().await.unwrap();
    let trees = replay.isolated().await.unwrap();
    assert_identity(&shards, &trees);
    assert_eq!(response(&shards[2].turns[0]), "reply reply 1");
    assert_eq!(response(&shards[0].turns[1]), "2");
    distributed::assert_both(&h, &code, &replay, &shards, &trees).await;
}

#[tokio::test]
async fn a_new_orphan_on_the_return_path_is_counted_once_across_modes() {
    let code = code();
    let b = actor(2);
    let mut logs = recording(
        &code,
        vec![input(&caller(), 10, "call-fail", &format!("{b} increment"))],
    )
    .await;
    let effect = &mut logs[0][0].effects[0];
    effect.status = pb::EffectStatus::Failed as i32;
    effect.response = None;
    effect.callee_source = None;
    logs[2].clear();
    let h = history_of(logs);
    let replay = fork(&h, &code, "counter", Point::Lsn(0)).await;
    let result = replay
        .diff(DiffOptions::default(), &RuleSet::defaults())
        .await
        .unwrap();
    assert_eq!(result.diff.errors.new_orphans, 1);
    assert_eq!(
        result.diff.errors.items[0].turn_prod.as_deref(),
        Some("main:0:1")
    );
    assert!(
        result
            .policy
            .fired
            .iter()
            .any(|r| r.name == "no-new-orphans")
    );
}

#[tokio::test]
async fn distributed_callbacks_and_in_flight_compensation_use_the_proposed_callee() {
    let code = code();
    let b = actor(2);
    let mut logs = recording(
        &code,
        vec![
            input(
                &caller(),
                10,
                "call-fail",
                &format!("{b} increment increment"),
            ),
            input(&caller(), 30, "call", &format!("{b} call")),
            input(&actor(1), 40, "increment", ""),
        ],
    )
    .await;
    logs[2][1].logical_time_ms = 20;
    let h = history_of(logs);
    for (at, expected) in [(Point::Lsn(0), b"4"), (Point::Time(10), b"3")] {
        let replay = fork(&h, &code, "counter-step2", at).await;
        let shards = replay.continuous().await.unwrap();
        let trees = replay.isolated().await.unwrap();
        let origin = &shards[0].turns;
        let callee = shards[2].turns.last().unwrap();
        let outer = origin.last().unwrap();
        assert_eq!(response(outer), "reply reply 2");
        check_source(outer, callee, 2);
        check_source(callee, &origin[origin.len() - 2], 0);
        assert!(shards[0].store.db().orphans(false).unwrap().is_empty());
        assert_eq!(
            shards[2]
                .store
                .db()
                .kv_get("counter", &b.key, "n")
                .unwrap()
                .unwrap(),
            expected
        );
        distributed::assert_both(&h, &code, &replay, &shards, &trees).await;
    }
}

#[tokio::test]
async fn a_failed_caller_keeps_one_orphan_until_its_remote_compensation_commits() {
    let code = code();
    let b = actor(2);
    for (suffix, n, unresolved) in [("", b"1", 1), (" increment", b"2", 0), (" fail", b"1", 1)] {
        let mut logs = recording(
            &code,
            vec![input(
                &caller(),
                10,
                "call-fail",
                &format!("{b} increment{suffix}"),
            )],
        )
        .await;
        if let Some(compensation) = logs[2].get_mut(1) {
            compensation.logical_time_ms = 20;
        }
        let turns = logs[2].len();
        let h = history_of(logs);
        for (at, count) in [
            (Point::Lsn(0), turns),
            (Point::Time(10), turns - 1),
            (Point::Head, 0),
        ] {
            let mut window = h.capture(Start::At(at), Point::Head).await;
            if let Some(retry) = window.start.pending.first().cloned() {
                window.start.pending.push(retry);
            }
            let replay = window
                .into_replay("trial", &code, &kinds(&code, "counter"), None, |_| None)
                .unwrap();
            let shards = replay.continuous().await.unwrap();
            assert_eq!(shards[2].turns.len(), count);
            assert_eq!(
                shards[2]
                    .store
                    .db()
                    .kv_get("counter", &b.key, "n")
                    .unwrap()
                    .unwrap(),
                n
            );
            {
                let db = shards[0].store.db();
                assert_eq!(db.orphans(true).unwrap().len(), 1);
                assert_eq!(db.orphans(false).unwrap().len(), unresolved);
                assert!(db.mailbox().unwrap().is_empty());
            }
            let trees = replay.isolated().await.unwrap();
            assert_eq!(
                trees.iter().map(|t| t.shards[2].len()).sum::<usize>(),
                count
            );
        }
    }
}

async fn timeout(code: &CodeStore, op: &str) -> [Vec<pb::TurnRecord>; 3] {
    let b = actor(2);
    let mut logs = recording(
        code,
        vec![input(
            &caller(),
            10,
            op,
            &format!("{b} increment increment"),
        )],
    )
    .await;
    let effect = &mut logs[0][0].effects[0];
    effect.status = pb::EffectStatus::Timeout as i32;
    effect.response = None;
    effect.callee_source = None;
    logs[2][0].logical_time_ms = 20;
    if let Some(compensation) = logs[2].get_mut(1) {
        compensation.logical_time_ms = 30;
    }
    logs
}

fn with_receipt(mut logs: [Vec<pb::TurnRecord>; 3], ran: bool) -> History {
    let failed = logs[0].pop().unwrap();
    let receipt = pb::CallReceipt {
        call_message_id: causal::message_id(
            failed.causal_key.as_ref().unwrap(),
            failed.effects[0].ordinal,
        ),
        callee: Some(actor(2).to_pb()),
        shard: 2,
        lsn: 1,
        state: if ran {
            pb::call_receipt::State::Committed
        } else {
            pb::call_receipt::State::Failed
        } as i32,
    };
    let mut h = history_of(logs);
    log(
        h.data.path(),
        0,
        &[Record::TurnRecord(failed), Record::CallReceipt(receipt)],
    );
    h.heads[0] = 2;
    h
}

#[tokio::test]
async fn rebase_resolves_a_timeout_then_acknowledges_its_compensation_without_copying_inputs() {
    use pb::rebase_delivery::Action;
    use pb::state_rebase::Part;

    let code = code();
    let logs = timeout(&code, "call-fail").await;
    let compensation = logs[0][0].compensations[0].message_id.clone();
    let h = with_receipt(logs, true);
    let replay = fork(&h, &code, "counter", Point::Lsn(0)).await.for_rebase();
    let (_, shards, parts) = replay.rebase(&DiffOptions::default()).await.unwrap();
    let [
        Part::Turn(_),
        Part::Delivery(call),
        Part::Delivery(ack),
        Part::Delivery(comp),
    ] = parts[0].as_slice()
    else {
        panic!("{:?}", parts[0]);
    };
    assert!(matches!(&ack.action, Some(Action::Ack(a))
        if a.message_ids == std::slice::from_ref(&compensation)));
    for (delivery, source, receiver) in [
        (call, pb::MessageSource::Call, &shards[2].turns[0]),
        (comp, pb::MessageSource::Compensation, &shards[2].turns[1]),
    ] {
        let Some(Action::Finish(f)) = &delivery.action else {
            panic!("{delivery:?}");
        };
        let Some(pb::input::Kind::Message(m)) = &receiver.record.input.as_ref().unwrap().kind
        else {
            panic!();
        };
        assert!(f.committed);
        assert_eq!(f.actor, receiver.record.actor);
        assert_eq!(
            f.input,
            Some(pb::MessageInput {
                source: source as i32,
                message_id: m.message_id.clone(),
                compensates: m.compensates.clone(),
                ..Default::default()
            })
        );
        if source == pb::MessageSource::Call {
            assert_eq!(
                shards[2]
                    .store
                    .db()
                    .remote_outcome(&m.message_id, false)
                    .unwrap(),
                Some((receiver.lsn, pb::call_receipt::State::Committed))
            );
        }
    }
    let db = shards[0].store.db();
    assert!(db.mailbox().unwrap().is_empty());
    assert!(db.orphans(false).unwrap().is_empty());
}

#[tokio::test]
async fn a_pre_switch_compensation_cannot_resolve_a_rebased_orphan() {
    use pb::state_rebase::Part;

    let code = code();
    let target = actor(2);
    let logs = recording(
        &code,
        vec![input(
            &caller(),
            10,
            "call-fail",
            &format!("{target} increment increment"),
        )],
    )
    .await;
    let mut h = History::new([0; 3]);
    h.pins.insert(caller());
    let stage = |part| {
        Record::StateRebase(pb::StateRebase {
            rebase_id: "attempt".into(),
            part: Some(part),
        })
    };
    let verified = logs.each_ref().map(|l| l.len() as u64 + 2);
    let hash = guest(&code, "counter").1.hash;
    for (i, turns) in logs.into_iter().enumerate() {
        let mut records = vec![deploy(1), deploy(2)];
        records.extend(turns.iter().cloned().map(Record::TurnRecord));
        let mut turn = 0;
        if let Some(record) = turns.into_iter().next() {
            turn = verified[i] + 1;
            records.push(stage(Part::Turn(pb::RebasedTurn {
                fork_lsn: 2,
                record: Some(record),
            })));
        }
        let Record::Deployment(mut old) = deploy(1) else {
            unreachable!()
        };
        old.kinds[0].code_hash = hash.0.to_vec();
        let switch = pb::RebaseSwitch {
            base_lsn: 1,
            rolled_back_epoch: 2,
            verified_through_lsn: verified[i],
            first_turn_lsn: turn,
            last_turn_lsn: turn,
            turns: u64::from(turn != 0),
            deployment: Some(pb::Deployment {
                epoch: 3,
                rollback_of_epoch: 2,
                cause: pb::DeploymentCause::Rollback as i32,
                proposal_id: "r-previous".into(),
                verified_through_lsn: verified[i],
                verified_shards: verified.to_vec(),
                ..old
            }),
            ..Default::default()
        };
        if i != 0 {
            records.push(stage(Part::Prepare(switch.clone())));
        }
        records.push(stage(Part::Switch(switch)));
        h.heads[i] = records.len() as u64;
        log(h.data.path(), i as u32, &records);
    }
    let replay = fork(&h, &code, "counter", Point::Head).await.for_rebase();
    let (_, shards, parts) = replay.rebase(&DiffOptions::default()).await.unwrap();
    let db = shards[0].store.db();
    assert_eq!(db.orphans(false).unwrap().len(), 1);
    assert_eq!(db.mailbox().unwrap().len(), 1);
    assert!(parts[0].is_empty());
}

#[tokio::test]
async fn a_caller_snapshot_preserves_late_calls_and_their_compensations() {
    let code = code();
    let b = actor(2);
    for (op, expected) in [("call-fail", b"4"), ("call", b"2")] {
        let logs = timeout(&code, op).await;
        let h = if op == "call-fail" {
            with_receipt(logs, true)
        } else {
            history_of(logs)
        };
        let before = fork(&h, &code, "counter-step2", Point::Time(10)).await;
        let shards = before.continuous().await.unwrap();
        let trees = before.isolated().await.unwrap();
        assert_eq!(
            shards[2].store.db().kv_get("counter", &b.key, "n").unwrap(),
            Some(expected.to_vec())
        );
        let source = &before.setups[0].index;
        let store = cursor(source).unwrap();
        advance(&store, source, source.fork_lsn).unwrap();
        let snap = snapshots::snapshots_dir(h.data.path(), "main")
            .join(format!("{:020}", source.fork_lsn));
        publish_snapshot(&snap, store.snapshot_to(&snap).unwrap());

        let after = fork(&h, &code, "counter-step2", Point::Time(10)).await;
        assert_eq!(after.setups[0].index.base.as_ref().unwrap().lsn, 1);
        let replayed = after.continuous().await.unwrap();
        let isolated = after.isolated().await.unwrap();
        distributed::continuous(&replayed, &shards);
        distributed::isolated(&isolated, &trees);
        distributed::assert_both(&h, &code, &before, &shards, &trees).await;
        let rules = RuleSet::defaults();
        let a = before
            .compare(Default::default(), &rules, trees, shards)
            .unwrap();
        let b = after
            .compare(Default::default(), &rules, isolated, replayed)
            .unwrap();
        assert_eq!(a.bytes, b.bytes);
    }
}

#[tokio::test]
async fn a_lost_answer_does_not_rerun_the_callee_or_release_compensation_for_an_unrun_call() {
    let code = code();
    let b = actor(2);
    let mut logs = timeout(&code, "call-fail").await;
    for ran in [true, false] {
        if !ran {
            logs[2].truncate(1);
            let closed = &mut logs[2][0];
            closed.random_seed.clear();
            closed.writes.clear();
            closed.outcome = Some(pb::Outcome {
                kind: pb::OutcomeKind::Failed as i32,
                error_code: "UNAVAILABLE".into(),
                message: "lost on restart".into(),
                output: None,
            });
        }
        let turns = logs[2].len();
        let h = with_receipt(logs.clone(), ran);
        let window = h.capture(Start::At(Point::Time(20)), Point::Head).await;
        assert_eq!(window.start.positions, [2, 0, 1]);
        assert_eq!(window.end.positions, h.heads);
        if ran {
            let id = &logs[0][0].compensations[0].message_id;
            assert_eq!(&window.start.pending[0].1.message_id, id);
            assert_eq!(window.end.unacknowledged, [(0, id.clone())]);
        } else {
            assert!(window.start.pending.is_empty());
            assert!(window.end.unacknowledged.is_empty());
        }
        for (at, count) in [
            (Point::Lsn(0), turns),
            (Point::Time(10), turns),
            (Point::Time(20), turns - 1),
            (Point::Head, 0),
        ] {
            let replay = fork(&h, &code, "counter", at).await;
            let shards = replay.continuous().await.unwrap();
            if let Some(caller) = shards[0].turns.first() {
                assert!(caller.record.effects[0].timed_out_call());
                assert!(
                    caller
                        .record
                        .outcome
                        .as_ref()
                        .unwrap()
                        .message
                        .contains("Timeout")
                );
            }
            assert_eq!(shards[2].turns.len(), count);
            assert_eq!(
                shards[2].store.db().kv_get("counter", &b.key, "n").unwrap(),
                ran.then(|| b"2".to_vec())
            );
            {
                let db = shards[0].store.db();
                assert_eq!(db.orphans(true).unwrap().len(), usize::from(ran));
                assert!(db.orphans(false).unwrap().is_empty());
                assert!(db.waiting_timed_out_calls().unwrap().is_empty());
                assert!(db.mailbox().unwrap().is_empty());
            }
            let trees = replay.isolated().await.unwrap();
            assert_eq!(
                trees.iter().map(|tree| tree.shards[2].len()).sum::<usize>(),
                count
            );
        }
    }
}

#[tokio::test]
async fn erased_answers_stay_erased_and_an_impossible_position_stops_replay() {
    let code = code();
    let b = actor(2);
    let mut logs = recording(
        &code,
        vec![input(&caller(), 10, "call", &format!("{b} subject"))],
    )
    .await;
    let effect = &mut logs[0][0].effects[0];
    effect.status = pb::EffectStatus::Failed as i32;
    effect.error = kronik_proto::ERASED_CALL_MESSAGE.into();
    effect.response = None;
    let h = history_of(logs.clone());
    let replay = fork(&h, &code, "counter", Point::Lsn(0)).await;
    let shards = replay.continuous().await.unwrap();
    let trees = replay.isolated().await.unwrap();
    for a in [&shards[0].turns[0], &trees[0].shards[0][0]] {
        assert!(kronik_sched::effects::erased_answer_recorded(
            &a.record.effects[0]
        ));
        assert!(response(a).starts_with("error"));
    }
    assert_eq!(shards[2].turns[0].record.writes.len(), 2);
    logs[2][0].logical_time_ms = 9;
    let h = history_of(logs);
    let replay = fork(&h, &code, "counter", Point::Lsn(0)).await;
    assert!(matches!(
        replay.continuous().await,
        Err(ReplayError::Unavailable(_))
    ));
    assert!(matches!(
        replay.isolated().await,
        Err(ReplayError::Unavailable(_))
    ));
}
