mod calls;
mod comparison;
mod distributed;
mod rebase;

use super::*;
use crate::diff::{ContinuousView, DiffInput, build};
use crate::replay::{
    cluster::{ClusterReplay, ClusterTree, ShardResult},
    production_store,
};
use crate::{Continuous, DiffOptions, ForkKind, ForkTurn, Mode, ReplayError, ReplaySetup};
use kronik_log::{Committed, Position};
use kronik_policy::{Action, RuleSet};
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use kronik_sched::snapshots;

fn code() -> CodeStore {
    CodeStore::new(build_engine(PoolSize::instances(8)).unwrap(), None).unwrap()
}

fn guest(code: &CodeStore, name: &str) -> (String, ForkKind) {
    let file = format!(
        "{}/../../tests/guests/{name}.wasm",
        env!("CARGO_MANIFEST_DIR")
    );
    let (hash, program) = code.add(&std::fs::read(file).unwrap()).unwrap();
    (
        name.split('-').next().unwrap().into(),
        ForkKind {
            hash,
            program,
            schema_version: u32::from(name == "notes"),
        },
    )
}

fn input(actor: &ActorRef, time: u64, op: &str, body: &str) -> pb::TurnRecord {
    let mut t = root(actor, time);
    t.random_seed = vec![time as u8; 32];
    let Some(pb::input::Kind::Message(m)) = &mut t.input.as_mut().unwrap().kind else {
        unreachable!()
    };
    m.msg = Some(pb::Message {
        name: op.into(),
        body: Some(pb::Sealable::new_plain(None, body.as_bytes())),
        ..Default::default()
    });
    t
}

pub(super) fn publish_snapshot(snap: &Path, copy: kronik_store::snapshot::SnapshotCopy) {
    let manifest = snapshots::Manifest {
        format: 1,
        id: format!("main-{:020}", copy.lsn),
        branch: "main".into(),
        lsn: copy.lsn,
        engine_version: kronik_runtime::ENGINE_VERSION.into(),
        created_wall_ms: copy.logical_time_ms,
        logical_time_ms: copy.logical_time_ms,
        segments: vec![kronik_log::segment_name(1)],
        files: Vec::new(),
        state_hash: copy.state_hash,
        reason: "manual".into(),
        blobs: Default::default(),
    };
    std::fs::write(
        snap.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
}

fn response(t: &ForkTurn) -> String {
    let Some(pb::outcome::Output::Reply(m)) =
        t.record.outcome.as_ref().and_then(|o| o.output.as_ref())
    else {
        panic!("{:?}", t.record.outcome)
    };
    let Some(pb::sealable::Value::Plain(bytes)) = m.body.as_ref().and_then(|b| b.value.as_ref())
    else {
        unreachable!()
    };
    String::from_utf8(bytes.clone()).unwrap()
}

async fn reference(
    inputs: Vec<pb::TurnRecord>,
    kinds: std::collections::BTreeMap<String, ForkKind>,
) -> Vec<ForkTurn> {
    let records: Vec<_> = inputs
        .into_iter()
        .enumerate()
        .map(|(i, t)| Committed {
            lsn: i as u64 + 1,
            pos: Position {
                segment: 1,
                offset: 0,
            },
            record: Record::TurnRecord(t),
        })
        .collect();
    let end = records.len() as u64;
    let index = ProductionIndex::from_records(records, 0, end);
    let setup = ReplaySetup::recorded(
        "reference".into(),
        Arc::new(index),
        kinds,
        Default::default(),
        None,
    );
    let mut reference = Continuous::start(Arc::new(setup), &[]).unwrap();
    reference.run().await.unwrap();
    reference.turns()
}

async fn history(inputs: Vec<pb::TurnRecord>, pins: &[ActorRef], code: &CodeStore) -> History {
    let mut logs = [Vec::new(), Vec::new(), Vec::new()];
    for turn in reference(inputs, [guest(code, "counter")].into()).await {
        let mut t = turn.record;
        let a = ActorRef::from_pb(t.actor.as_ref().unwrap());
        let shard = if pins.contains(&a) {
            0
        } else {
            shard_of(&a, 3)
        };
        if !t.causal_key.as_ref().unwrap().path.is_empty() {
            t.logical_time_ms += 10;
        }
        logs[shard as usize].push(Record::TurnRecord(t));
    }
    let mut h = History::new(logs.each_ref().map(|l| l.len() as u64));
    h.pins.extend(pins.iter().cloned());
    for (i, records) in logs.iter().enumerate() {
        log(h.data.path(), i as u32, records);
    }
    h
}

async fn reversed(code: &CodeStore) -> History {
    let (a, b) = (actor(1), actor(2));
    let pins = ["f0", "f1"].map(|key| ActorRef::new("counter", key).unwrap());
    history(
        vec![
            input(&b, 5, "increment", ""),
            input(&b, 10, "fanout", "2"),
            input(&a, 10, "fanout", "1"),
        ],
        &pins,
        code,
    )
    .await
}

async fn replay(h: &History, code: &CodeStore, kind: &str, at: Point) -> ClusterReplay {
    let dir = tempfile::tempdir().unwrap();
    h.capture(Start::At(at), Point::Head)
        .await
        .save(dir.path())
        .unwrap();
    h.source(&|s| Some(h.heads[s as usize]))
        .reopen(dir.path())
        .await
        .unwrap()
        .into_replay("trial", code, &[guest(code, kind)], None, |_| None)
        .unwrap()
}

#[tokio::test]
async fn matched_sends_execute_b_then_a_with_no_identity_diff() {
    let code = code();
    let h = reversed(&code).await;
    let fork = replay(&h, &code, "counter", Point::Lsn(0)).await;
    let results = fork.continuous().await.unwrap();
    let trees = fork.isolated().await.unwrap();
    assert_eq!(
        results[0]
            .store
            .db()
            .kv_get("counter", "f0", "last")
            .unwrap()
            .unwrap(),
        b"1"
    );
    assert_eq!(
        results[0]
            .turns
            .iter()
            .map(|t| t.prod_lsn.unwrap())
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_identity(&results, &trees);
}

fn assert_identity(results: &[ShardResult], trees: &[ClusterTree]) {
    for (i, shard) in results.iter().enumerate() {
        let prod = production_store(&shard.index).unwrap();
        let diff = build(DiffInput {
            fork: "trial",
            proposal_id: None,
            index: &shard.index,
            before: vec![],
            after: vec![],
            options: &DiffOptions {
                mode: Mode::Continuous,
                ..Default::default()
            },
            isolated: None,
            continuous: Some(ContinuousView {
                turns: &shard.turns,
                fork: &shard.store,
                prod: &prod,
                skipped: &shard.skipped,
            }),
            rebase: false,
        })
        .unwrap();
        assert!(!diff.summary.changed, "shard {i}: {diff:?}");
        let isolated: Vec<_> = trees.iter().flat_map(|t| &t.shards[i]).collect();
        assert_eq!(isolated.len(), shard.turns.len());
        for t in isolated.into_iter().chain(&shard.turns) {
            let (lsn, recorded) = shard
                .index
                .turn(t.record.causal_key.as_ref().unwrap())
                .unwrap();
            assert_eq!(t.prod_lsn, Some(lsn));
            assert_eq!(t.record.random_seed, recorded.random_seed);
            assert_eq!(t.record.logical_time_ms, recorded.logical_time_ms);
            assert_eq!(t.record.writes, recorded.writes);
            assert_eq!(t.record.outcome, recorded.outcome);
        }
        assert!(shard.store.db().mailbox().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_cut_inherits_pending_work_once_but_not_a_lost_acknowledgement() {
    let code = code();
    let h = reversed(&code).await;
    for (at, count) in [(Point::Time(10), 3), (Point::Lsn(1), 2)] {
        let mut window = h.capture(Start::At(at), Point::Head).await;
        assert_eq!(window.start.pending.len(), count);
        assert_eq!(window.start.unacknowledged.len(), 3 - count);
        window.start.pending.reverse();
        window.start.pending.push(window.start.pending[0].clone());
        let fork = window
            .into_replay(
                "trial",
                &code,
                &[guest(&code, "counter-relay")],
                None,
                |_| None,
            )
            .unwrap();
        let shards = fork.continuous().await.unwrap();
        assert_eq!(shards[0].turns.len(), count);
        assert_eq!(
            shards[0]
                .store
                .db()
                .kv_get("counter", "f0", "last")
                .unwrap()
                .unwrap(),
            b"1"
        );
        assert!(
            shards
                .iter()
                .all(|s| s.store.db().mailbox().unwrap().is_empty())
        );
        assert_eq!(
            fork.isolated()
                .await
                .unwrap()
                .iter()
                .map(|t| t.shards[0].len())
                .sum::<usize>(),
            count
        );
    }
}

#[tokio::test]
async fn changed_code_removes_a_and_changes_the_payload_without_phantom_receivers() {
    let code = code();
    let h = reversed(&code).await;
    for (kind, expected, count) in [("counter-relay", b"2", 1), ("counter-step2", b"2", 3)] {
        let fork = replay(&h, &code, kind, Point::Lsn(0)).await;
        let shards = fork.continuous().await.unwrap();
        let receiver = &shards[0];
        assert_eq!(receiver.turns.len(), count);
        assert_eq!(
            receiver
                .store
                .db()
                .kv_get("counter", "f0", "last")
                .unwrap()
                .unwrap(),
            expected
        );
        let f1 = receiver.store.db().kv_get("counter", "f1", "last").unwrap();
        assert_eq!(f1, (count == 3).then(|| b"4".to_vec()));
        let isolated = fork.isolated().await.unwrap();
        assert_eq!(
            isolated.iter().map(|t| t.shards[0].len()).sum::<usize>(),
            count
        );
        if count == 1 {
            assert_eq!(receiver.turns[0].prod_lsn, Some(1));
        }
    }
}

#[tokio::test]
async fn new_and_redirected_sends_follow_their_cause_and_failed_turns_send_nothing() {
    let code = code();
    let (a, b) = (actor(1), actor(2));
    let old = ActorRef::new("counter", "old").unwrap();
    let moved = ActorRef::new("counter", "old-moved").unwrap();
    let h = history(
        vec![
            input(&a, 3, "forward", "old"),
            input(&a, 4, "relay", &format!("{b} relay {a} store returned")),
            input(&a, 5, "relay-fail", &format!("{b} store phantom")),
        ],
        &[old, moved],
        &code,
    )
    .await;
    let fork = replay(&h, &code, "counter-relay", Point::Lsn(0)).await;
    let shards = fork.continuous().await.unwrap();
    {
        let db = shards[0].store.db();
        assert!(db.actor("counter", "old").unwrap().is_none());
        assert_eq!(
            db.kv_get("counter", "old-moved", "n").unwrap().unwrap(),
            b"1"
        );
    }
    assert_eq!(shards[0].turns[0].prod_lsn, None);
    assert_eq!(shards[0].turns[0].record.logical_time_ms, 3);
    assert_eq!(shards[2].turns.len(), 1);
    assert_eq!(
        shards[1]
            .store
            .db()
            .kv_get("counter", &a.key, "stored")
            .unwrap()
            .unwrap(),
        b"returned"
    );
    assert_eq!(
        shards[1]
            .turns
            .iter()
            .map(|t| t.record.logical_time_ms)
            .collect::<Vec<_>>(),
        [3, 4, 4, 5]
    );
    let isolated = fork.isolated().await.unwrap();
    assert!(
        isolated
            .iter()
            .any(|t| t.shards[1].len() == 2 && t.shards[2].len() == 1)
    );
    assert_eq!(isolated.iter().map(|t| t.shards[2].len()).sum::<usize>(), 1);
    distributed::assert_both(&h, &code, &fork, &shards, &isolated).await;
}

#[tokio::test]
async fn equal_time_new_sends_follow_matched_turns_and_fork_timers_in_sender_order() {
    let code = code();
    let (a, b, dest) = (actor(1), actor(2), actor(0));
    for at in [9, 10] {
        let h = History::new([3, 1, 1]);
        log(
            h.data.path(),
            0,
            &[
                Record::TurnRecord(input(&dest, 2, "schedule", "8 store\ntimer")),
                Record::TurnRecord(input(&dest, at, "store", "matched")),
                Record::TurnRecord(input(&dest, 11, "get", "")),
            ],
        );
        log(
            h.data.path(),
            1,
            &[Record::TurnRecord(input(
                &a,
                10,
                "relay",
                &format!("{dest} store A1\n{dest} store A2"),
            ))],
        );
        log(
            h.data.path(),
            2,
            &[Record::TurnRecord(input(
                &b,
                10,
                "relay",
                &format!("{dest} store B"),
            ))],
        );
        let fork = replay(&h, &code, "counter-relay", Point::Lsn(0)).await;
        let shards = fork.continuous().await.unwrap();
        let turns = &shards[0].turns;
        assert_eq!(
            turns
                .iter()
                .map(|t| t.record.logical_time_ms)
                .collect::<Vec<_>>(),
            [2, at, 10, 10, 10, 10, 11]
        );
        let values: Vec<_> = turns
            .iter()
            .flat_map(|t| &t.record.writes)
            .filter_map(|w| w.value.as_ref())
            .map(|v| v.value.clone().unwrap())
            .collect();
        let mut expected = ["matched", "timer", "A1", "A2", "B"];
        if at == 10 {
            expected.swap(0, 1);
        }
        assert_eq!(
            values,
            expected.map(|v| pb::sealable::Value::Plain(v.as_bytes().into()))
        );
        assert_eq!(
            shards[0]
                .store
                .db()
                .kv_get("counter", &dest.key, "stored")
                .unwrap()
                .unwrap(),
            b"B"
        );
    }
}

#[tokio::test]
async fn an_equal_time_relay_cannot_overtake_a_write_already_delivered() {
    let code = code();
    let (dest, via, sender) = (actor(0), actor(1), actor(2));
    let body = format!("{dest} store A\n{via} relay {dest} store B");
    let h = history(vec![input(&sender, 10, "relay", &body)], &[], &code).await;
    let fork = replay(&h, &code, "counter-relay", Point::Lsn(0)).await;
    let shards = fork.continuous().await.unwrap();
    let trees = fork.isolated().await.unwrap();
    for turns in [&shards[0].turns, &trees[0].shards[0]] {
        let writes: Vec<_> = turns
            .iter()
            .map(|t| t.record.writes[0].value.as_ref().unwrap().plain().unwrap())
            .collect();
        assert_eq!(writes, [b"A", b"B"]);
    }
    assert_eq!(
        shards[0]
            .store
            .db()
            .kv_get("counter", &dest.key, "stored")
            .unwrap()
            .unwrap(),
        b"B"
    );
}

#[tokio::test]
async fn a_time_zero_send_from_the_cut_waits_for_an_equal_time_lower_shard() {
    let code = code();
    let h = History::new([1, 1, 0]);
    let dest = actor(2);
    let read = input(&actor(0), 0, "relay", &format!("{dest} get"));
    let mut increment = root(&actor(1), 0);
    child(&mut increment, &dest, 0, false);
    log(h.data.path(), 0, &[Record::TurnRecord(read)]);
    log(h.data.path(), 1, &[Record::TurnRecord(increment)]);
    log(h.data.path(), 2, &[]);
    let fork = replay(&h, &code, "counter-relay", Point::Lsn(0)).await;
    let shards = fork.continuous().await.unwrap();
    let replies: Vec<_> = shards[2].turns.iter().map(response).collect();
    assert_eq!(replies, ["0", "1"]);
}

#[tokio::test]
async fn isolated_rolls_back_both_shards_including_sql_migrations() {
    let code = code();
    let a = actor(1);
    let notes = ActorRef::new("notes", "inbox").unwrap();
    let h = history(
        vec![
            input(&a, 10, "relay", "notes/inbox add one"),
            input(&a, 11, "relay", "notes/inbox add two"),
        ],
        &[notes],
        &code,
    )
    .await;
    let fork = h
        .capture(Start::At(Point::Lsn(0)), Point::Head)
        .await
        .into_replay(
            "trial",
            &code,
            &[guest(&code, "counter-relay"), guest(&code, "notes")],
            None,
            |_| None,
        )
        .unwrap();
    let trees = fork.isolated().await.unwrap();
    for tree in &trees {
        assert_eq!(response(&tree.shards[1][0]), "1");
        assert_eq!(tree.shards[0].len(), 2);
        assert!(!tree.shards[0][0].record.sql_schema.is_empty());
        assert_eq!(response(&tree.shards[0][1]), "1");
    }
    let shards = fork.continuous().await.unwrap();
    distributed::assert_both(&h, &code, &fork, &shards, &trees).await;
    assert_eq!(shards[0].turns.len(), 3);
    assert_eq!(response(&shards[0].turns[2]), "2");
    assert_eq!(response(&shards[1].turns[1]), "2");
    assert_eq!(
        shards[0]
            .store
            .db()
            .actor("notes", "inbox")
            .unwrap()
            .unwrap()
            .schema_version,
        1
    );
}

#[tokio::test]
async fn pending_messages_are_masked_and_an_intervening_erasure_tombstones_the_input() {
    use kronik_privacy::{MasterKey, keystore::Keystore, sealer::Sealer};

    let code = code();
    let mut h = History::new([2, 2, 1]);
    let master = MasterKey::from_bytes([7; 32]).unwrap();
    let keys = Keystore::open_memory(&master).unwrap();
    let pseudonyms = kronik_privacy::keystore::Pseudonyms::new(&master).unwrap();
    let sealer = Arc::new(Sealer::new(Arc::new(keys)).with_pseudonyms(pseudonyms));
    sealer.set_on(true);
    h.privacy = ForkPrivacy {
        sealer: sealer.clone(),
        no_pii: true,
    };
    let (a, b) = (actor(1), actor(0));
    let mut sender = root(&a, 1);
    let mut receiver = child(&mut sender, &b, 3, false);
    let mut msg = message();
    msg.name = "store".into();
    msg.body = Some(pb::Sealable::new_plain(Some("user:1".into()), b"private"));
    sender.messages[0].msg = Some(msg.clone());
    let Some(pb::input::Kind::Message(m)) = &mut receiver.input.as_mut().unwrap().kind else {
        unreachable!()
    };
    m.msg = Some(msg);
    m.sent_logical_time_ms = 1;
    let mut sent = Record::TurnRecord(sender);
    let mut received = Record::TurnRecord(receiver);
    sealer
        .seal_record(&mut sent, &crate::privacy::fill(3), 1)
        .unwrap();
    sealer
        .seal_record(&mut received, &crate::privacy::fill(4), 3)
        .unwrap();
    let mut erasure = None;
    for erased in [false, true] {
        for i in 0..3 {
            let mut rows = vec![];
            if i == 1 {
                rows.push(sent.clone());
            }
            rows.push(Record::TurnRecord(root(&actor(i), 2)));
            rows.extend(erasure.clone());
            if i == 0 {
                rows.push(received.clone());
            }
            h.heads[i as usize] = rows.len() as u64;
            log(h.data.path(), i, &rows);
        }
        let fork = replay(&h, &code, "counter", Point::Time(1)).await;
        let shards = fork.continuous().await.unwrap();
        let trees = fork.isolated().await.unwrap();
        distributed::assert_both(&h, &code, &fork, &shards, &trees).await;
        let inherited = trees
            .iter()
            .find(|t| t.root == format!("{}-1", a.key))
            .unwrap();
        for t in [&shards[0].turns[1], &inherited.shards[0][0]] {
            if erased {
                assert_eq!(
                    t.record.outcome.as_ref().unwrap().kind(),
                    pb::OutcomeKind::Failed
                );
                assert!(t.record.writes.is_empty());
            } else {
                assert!(t.pseudonyms);
                let Some(pb::sealable::Value::Plain(v)) = t.record.writes[0]
                    .value
                    .as_ref()
                    .and_then(|v| v.value.as_ref())
                else {
                    unreachable!()
                };
                assert!(v.starts_with(b"pii:"));
            }
        }
        let result = fork
            .compare(
                DiffOptions {
                    no_pii: true,
                    ..Default::default()
                },
                &RuleSet::defaults(),
                trees,
                shards,
            )
            .unwrap();
        let d = &result.diff;
        assert!(d.options.no_pii);
        assert_eq!(d.summary.root_inputs, 3);
        assert_eq!(d.summary.replayed, 3);
        assert!(d.summary.pii_masked > 0);
        if erased {
            assert!(d.summary.unverifiable > 0);
        }
        for text in [
            String::from_utf8(result.bytes).unwrap(),
            crate::markdown::render(d, None),
            crate::markdown::summary(d, None, &[]),
        ] {
            assert!(
                !text.contains("private") && !text.contains("user:1"),
                "{text}"
            );
        }
        if !erased {
            erasure = Some(Record::Erasure(pb::Erasure {
                epoch: 1,
                subject: "user:1".into(),
                key_version: distributed::erase_before_reply(&h, &code, &fork, "user:1").await,
                ..Default::default()
            }));
        }
    }
}

fn media_history(first: &str, second: &str) -> History {
    let mut h = History::new([0, 2, 0]);
    let a = (0..)
        .map(|i| ActorRef::new("media", format!("a{i}")).unwrap())
        .find(|a| shard_of(a, 3) == 1)
        .unwrap();
    h.pins.insert(ActorRef::new("media", "b").unwrap());
    log(h.data.path(), 0, &[]);
    log(
        h.data.path(),
        1,
        &[
            Record::TurnRecord(input(&a, 1, first, "")),
            Record::TurnRecord(input(&a, 2, second, "")),
        ],
    );
    log(h.data.path(), 2, &[]);
    h
}

#[tokio::test]
async fn a_new_blob_is_read_at_the_destination_without_writing_main() {
    use kronik_blob::{BlobMeta, BlobStore, Space, StoreConfig};

    let code = code();
    let h = media_history("put?size=64", "send?to=b&op=sum");
    let mut stores = Vec::new();
    for i in 0..3 {
        let path = h.source(&|_| None).data_at(i);
        stores.push(
            BlobStore::open(h.env.clone(), &path, StoreConfig::default())
                .await
                .unwrap(),
        );
    }
    let fork = h
        .capture(Start::At(Point::Lsn(0)), Point::Head)
        .await
        .into_replay("trial", &code, &[guest(&code, "media")], None, |i| {
            Some(stores[i as usize].clone())
        })
        .unwrap();
    let shards = fork.continuous().await.unwrap();
    let sent = &shards[1].turns[1].record.messages[0];
    let blob = &sent.msg.as_ref().unwrap().blobs[0];
    let meta = BlobMeta::from_pb(blob).unwrap();
    let received = &shards[0].turns[0].record;
    assert_eq!(
        received.outcome.as_ref().unwrap().kind(),
        pb::OutcomeKind::Committed
    );
    assert_eq!(meta.size, 64);
    for store in &stores[..2] {
        assert!(!store.contains(&Space::Main, &meta.id).await.unwrap());
        let reader = store
            .reader(&Space::Fork("trial".into()), &meta, &kronik_blob::NoKeys)
            .await
            .unwrap();
        reader.verify(&kronik_blob::NoKeys).await.unwrap();
    }
}

#[tokio::test]
async fn the_fork_never_uses_live_effects_or_a_recorded_remote_call_answer() {
    let code = code();
    let (a, b) = (actor(1), actor(2));
    let h = History::new([1, 2, 1]);
    let grant = Record::Grant(pb::Grant {
        epoch: 1,
        kind: "counter".into(),
        op: pb::GrantOp::Grant as i32,
        capability: "http:example.invalid".into(),
        ..Default::default()
    });
    log(h.data.path(), 0, std::slice::from_ref(&grant));
    log(h.data.path(), 2, std::slice::from_ref(&grant));
    log(
        h.data.path(),
        1,
        &[
            grant,
            Record::TurnRecord(input(
                &a,
                1,
                "relay",
                &format!("{b} fetch GET https://example.invalid/?key=protected-query"),
            )),
        ],
    );
    let fork = replay(&h, &code, "counter-relay", Point::Lsn(1)).await;
    let shards = fork.continuous().await.unwrap();
    let effects = &shards[2].turns[0].record.effects;
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].grounding(), pb::Grounding::Synthetic);
    assert_eq!(effects[0].status(), pb::EffectStatus::Denied);
    let mut d = fork
        .diff(DiffOptions::default(), &RuleSet::defaults())
        .await
        .unwrap()
        .diff;
    assert_eq!((d.summary.synthetic, d.effects.added), (1, 1));
    assert_eq!(d.grounding[0].synthetic, 1);
    assert!(
        d.effects.items[0]
            .turn_fork
            .as_ref()
            .unwrap()
            .starts_with("trial:2:r1-2.")
    );
    assert!(crate::markdown::render(&d, None).contains("protected-query"));
    assert!(!crate::markdown::summary(&d, None, &[]).contains("protected-query"));
    d.redact_for_read(true);
    assert!(
        !String::from_utf8(d.to_bytes())
            .unwrap()
            .contains("protected-query")
    );
    assert!(!crate::markdown::render(&d, None).contains("protected-query"));
    let trees = fork.isolated().await.unwrap();
    distributed::assert_both(&h, &code, &fork, &shards, &trees).await;
    let h = History::new([0, 1, 0]);
    log(h.data.path(), 0, &[]);
    log(
        h.data.path(),
        1,
        &[Record::TurnRecord(input(
            &a,
            1,
            "call",
            &format!("{b} get"),
        ))],
    );
    log(h.data.path(), 2, &[]);
    let fork = replay(&h, &code, "counter", Point::Lsn(0)).await;
    let shards = fork.continuous().await.unwrap();
    let trees = fork.isolated().await.unwrap();
    distributed::assert_both(&h, &code, &fork, &shards, &trees).await;
    assert_eq!(trees.len(), 1);
    for (caller, callee) in [
        (&shards[1].turns, &shards[2].turns),
        (&trees[0].shards[1], &trees[0].shards[2]),
    ] {
        assert_eq!((caller.len(), callee.len()), (1, 1));
        assert_eq!(callee[0].prod_lsn, None);
        assert_eq!(response(&caller[0]), "reply 0");
    }
}
