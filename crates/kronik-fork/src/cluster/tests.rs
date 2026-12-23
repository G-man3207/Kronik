#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod replay;

use super::*;
use kronik_core::causal;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::snapshots;

fn actor(shard: u32) -> ActorRef {
    (0..)
        .map(|i| ActorRef::new("counter", format!("{shard}-{i}")).unwrap())
        .find(|a| shard_of(a, 3) == shard)
        .unwrap()
}

fn log(data: &Path, shard: u32, records: &[Record]) {
    let mut dir = data.to_owned();
    if shard > 0 {
        dir = dir.join("shards").join(shard.to_string());
    }
    let dir = dir.join("branches/main/log");
    std::fs::create_dir_all(&dir).unwrap();
    segment(&dir, 1, records);
}

fn segment(dir: &Path, start: Lsn, records: &[Record]) {
    let mut bytes = kronik_log::segment_header("main", start);
    for (i, record) in records.iter().enumerate() {
        kronik_log::encode_entry(start + i as u64, record, &mut bytes);
    }
    std::fs::write(dir.join(kronik_log::segment_name(start)), bytes).unwrap();
}

fn message() -> pb::Message {
    pb::Message {
        name: "increment".into(),
        body: Some(pb::Sealable::new_plain(None, b"")),
        ..Default::default()
    }
}

fn root(actor: &ActorRef, time: u64) -> pb::TurnRecord {
    let id = format!("{}-{time}", actor.key);
    pb::TurnRecord {
        execution_id: id.clone(),
        actor: Some(actor.to_pb()),
        logical_time_ms: time,
        causal_key: Some(causal::root(id)),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::Operator as i32,
                msg: Some(message()),
                ..Default::default()
            })),
        }),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn child(sender: &mut pb::TurnRecord, to: &ActorRef, time: u64, call: bool) -> pb::TurnRecord {
    let key = sender.causal_key.as_ref().unwrap();
    let id = causal::message_id(key, 1);
    let mut t = root(to, time);
    t.causal_key = Some(causal::child(
        key,
        &ActorRef::from_pb(sender.actor.as_ref().unwrap()),
        1,
    ));
    let source = if call {
        sender.effects.push(pb::EffectRecord {
            ordinal: 1,
            kind: "actor.call".into(),
            target: format!("actor:{to}"),
            status: pb::EffectStatus::Ok as i32,
            grounding: pb::Grounding::Live as i32,
            callee_source: Some(pb::ActorSource {
                branch: "main".into(),
                shard: Some(1),
                lsn: 2,
            }),
            ..Default::default()
        });
        pb::MessageSource::Call
    } else {
        sender.messages.push(pb::OutboundMessage {
            ordinal: 1,
            to: Some(to.to_pb()),
            msg: Some(message()),
            message_id: id.clone(),
        });
        pb::MessageSource::Actor
    };
    t.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: source as i32,
            sender: sender.actor.clone(),
            msg: Some(message()),
            message_id: id,
            ..Default::default()
        })),
    });
    t
}

struct History {
    data: tempfile::TempDir,
    env: Env,
    pins: BTreeSet<ActorRef>,
    privacy: ForkPrivacy,
    heads: [Lsn; 3],
}

impl History {
    fn new(heads: [Lsn; 3]) -> Self {
        Self {
            data: tempfile::tempdir().unwrap(),
            env: Env::real(tokio::runtime::Handle::current()),
            pins: BTreeSet::new(),
            privacy: ForkPrivacy::plain(),
            heads,
        }
    }

    fn source<'a>(
        &'a self,
        committed: &'a (dyn Fn(u32) -> Option<Lsn> + Sync),
    ) -> ClusterHistory<'a> {
        ClusterHistory {
            data: self.data.path(),
            env: &self.env,
            pinned: &self.pins,
            privacy: &self.privacy,
            history: Duration::from_secs(60),
            shards: 3,
            cluster_id: "three",
            committed,
        }
    }

    async fn snapshot(&self, shard: u32) {
        let history = self.source(&|_| None);
        let data = history.data_at(shard);
        let head = self.heads[shard as usize];
        let index = ProductionIndex::load_from(&history.reader(&data), None, head, head)
            .await
            .unwrap();
        let store = crate::replay::production_store(&index).unwrap();
        let snap = snapshots::snapshots_dir(&data, "main").join(format!("{head:020}"));
        replay::publish_snapshot(&snap, store.snapshot_to(&snap).unwrap());
    }

    async fn recover(&self) -> Result<RecoveryCut, ApiError> {
        recovery_cut(
            &self.env,
            self.data.path(),
            "three",
            &self.pins,
            &self.heads,
            self.privacy.sealer.clone(),
        )
        .await
    }

    async fn capture(&self, start: Start, to: Point) -> ClusterWindow {
        self.source(&|s| self.heads.get(s as usize).copied())
            .capture(start, to)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn both_bounds_close_a_three_shard_chain_despite_overlapping_lsns_and_clock_skew() {
    let mut h = History::new([2, 2, 2]);
    let (a, b) = (actor(2), actor(1));
    let c = (0..)
        .map(|i| ActorRef::new("counter", format!("third-{i}")).unwrap())
        .find(|x| shard_of(x, 3) == 2)
        .unwrap();
    h.pins.insert(a.clone());
    let mut send = root(&a, 50);
    let mut forward = child(&mut send, &b, 5, false);
    let receive = child(&mut forward, &c, 6, false);
    for (i, first, second) in [
        (0, root(&a, 10), send),
        (1, root(&b, 1), forward),
        (2, root(&c, 1), receive),
    ] {
        log(
            h.data.path(),
            i,
            &[Record::TurnRecord(first), Record::TurnRecord(second)],
        );
    }
    let w = h.capture(Start::At(Point::Lsn(1)), Point::Head).await;
    assert_eq!(w.start.positions, [1, 1, 1]);
    assert!(w.start.shortened);
    assert_eq!(w.end.positions, [2, 2, 2]);
    assert_eq!(w.end.unacknowledged.len(), 2);
    assert!(w.end.pending.is_empty());
    let w = h.capture(Start::At(Point::Lsn(0)), Point::Time(10)).await;
    assert_eq!(w.end.positions, [1, 1, 1]);
    assert!(w.end.shortened);
    assert!(w.end.unacknowledged.is_empty());
    h.heads = [2, 2, 1];
    let w = h.capture(Start::At(Point::Head), Point::Head).await;
    assert_eq!(w.start.unacknowledged[0].0, 0);
    assert_eq!(w.start.pending[0].1.to, c);
    assert_eq!(w.start.pending[0].0, 1);
}

#[tokio::test]
async fn recovery_reads_the_outbox_and_timers_before_a_trimmed_ack_not_from_the_head_snapshot() {
    let h = History::new([4, 0, 0]);
    let (a, b) = (actor(0), actor(1));
    let mut sender = root(&a, 1);
    child(&mut sender, &b, 2, false);
    let ack = pb::OutboxDelivered {
        shard: 1,
        message_ids: vec![sender.messages[0].message_id.clone()],
    };
    let schedule = |time| {
        let mut t = root(&a, time);
        t.timers.push(pb::TimerOp {
            kind: pb::TimerOpKind::Schedule as i32,
            timer_id: 7,
            due_ms: time + 10,
            msg: Some(message()),
            ordinal: 1,
        });
        t
    };
    let timer = schedule(2);
    let expected = BTreeSet::from([sender.execution_id.clone(), timer.execution_id.clone()]);
    log(
        h.data.path(),
        0,
        &[
            Record::TurnRecord(sender),
            Record::TurnRecord(timer),
            Record::OutboxDelivered(ack),
            Record::TurnRecord(schedule(3)),
        ],
    );
    log(h.data.path(), 1, &[]);
    log(h.data.path(), 2, &[]);
    h.snapshot(0).await;

    let cut = h.recover().await.unwrap();
    assert_eq!(cut.positions, [2, 0, 0]);
    assert_eq!(cut.roots, expected);
}

#[tokio::test]
async fn recovery_checks_receipts_inside_the_oldest_snapshot_and_refuses_missing_evidence() {
    let mut h = History::new([1, 2, 1]);
    let mut send = root(&actor(0), 1);
    let receive = Record::TurnRecord(child(&mut send, &actor(1), 2, false));
    let limits = Record::Limits(pb::Limits {
        epoch: 1,
        ..Default::default()
    });
    for shard in [0, 2] {
        log(h.data.path(), shard, std::slice::from_ref(&limits));
    }
    log(h.data.path(), 1, &[limits.clone(), receive.clone()]);
    h.snapshot(1).await;
    let dir = h.source(&|_| None).data_at(1).join("branches/main/log");
    std::fs::remove_file(dir.join(kronik_log::segment_name(1))).unwrap();
    segment(&dir, 2, &[receive]);
    let error = h.recover().await.unwrap_err();
    assert!(error.message.contains("outside retained"), "{error}");

    log(h.data.path(), 0, &[limits, Record::TurnRecord(send)]);
    h.heads[0] = 2;
    let cut = h.recover().await.unwrap();
    assert_eq!(cut.positions, h.heads);
    assert!(cut.roots.is_empty());

    std::fs::remove_file(dir.join(kronik_log::segment_name(2))).unwrap();
    segment(&dir, 3, &[]);
    let error = h.recover().await.unwrap_err();
    assert!(error.message.contains("before retained LSN"), "{error}");
}

#[tokio::test]
async fn recovery_keeps_the_root_of_a_compensation_still_held_after_a_timeout() {
    let h = History::new([1, 0, 0]);
    let (a, b) = (actor(0), actor(1));
    let mut caller = root(&a, 1);
    child(&mut caller, &b, 2, true);
    caller.effects[0].status = pb::EffectStatus::Timeout as i32;
    caller.effects[0].callee_source = None;
    caller.outcome.as_mut().unwrap().kind = pb::OutcomeKind::Failed as i32;
    let key = causal::compensation(caller.causal_key.as_ref().unwrap(), &a, 1, &b);
    caller.compensations.push(pb::OutboundMessage {
        ordinal: 1,
        to: Some(b.to_pb()),
        msg: Some(message()),
        message_id: causal::causal_id(&key),
    });
    log(h.data.path(), 0, &[Record::TurnRecord(caller)]);
    log(h.data.path(), 1, &[]);
    log(h.data.path(), 2, &[]);
    let cut = h.recover().await.unwrap();
    assert_eq!(cut.positions, h.heads);
    assert_eq!(cut.roots, BTreeSet::from([key.root]));
}

#[tokio::test]
async fn an_ack_cannot_overtake_a_receipt_and_a_lost_ack_is_not_pending() {
    let mut h = History::new([2, 0, 0]);
    let (a, b) = (actor(0), actor(1));
    let mut send = root(&a, 1);
    let receipt = child(&mut send, &b, 2, false);
    let id = send.messages[0].message_id.clone();
    log(
        h.data.path(),
        0,
        &[
            Record::TurnRecord(send),
            Record::OutboxDelivered(pb::OutboxDelivered {
                shard: 1,
                message_ids: vec![id.clone()],
            }),
        ],
    );
    log(h.data.path(), 1, &[Record::TurnRecord(receipt)]);
    log(h.data.path(), 2, &[]);
    let w = h.capture(Start::Window(10), Point::Head).await;
    assert_eq!(w.end.positions, [1, 0, 0]);
    assert!(w.end.shortened);
    assert_eq!(w.end.pending[0].1.message_id, id);
    h.heads = [2, 1, 0];
    let w = h.capture(Start::At(Point::Time(1)), Point::Head).await;
    assert_eq!(w.start.positions, [1, 0, 0]);
    assert_eq!(w.start.pending[0].1.message_id, id);
    assert_eq!(w.end.positions, [2, 1, 0]);
    assert!(w.end.pending.is_empty());
    assert!(w.end.unacknowledged.is_empty());
    h.heads = [1, 1, 0];
    let w = h.capture(Start::Window(10), Point::Head).await;
    assert_eq!(w.end.unacknowledged, [(0, id)]);
    assert!(w.end.pending.is_empty());
    assert!(h.recover().await.unwrap().roots.is_empty());
}

#[tokio::test]
async fn a_callee_commit_and_the_callers_reply_cannot_straddle_either_cut() {
    let mut h = History::new([3, 2, 0]);
    let (a, b) = (actor(0), actor(1));
    let mut caller = root(&a, 25);
    let callee = child(&mut caller, &b, 15, true);
    let begin = pb::TurnBegin {
        execution_id: caller.execution_id.clone(),
        actor: caller.actor.clone(),
        causal_key: caller.causal_key.clone(),
        input: caller.input.clone(),
        logical_time_ms: 25,
        ..Default::default()
    };
    log(
        h.data.path(),
        0,
        &[
            Record::TurnRecord(root(&a, 1)),
            Record::TurnBegin(begin),
            Record::TurnRecord(caller),
        ],
    );
    log(
        h.data.path(),
        1,
        &[Record::TurnRecord(root(&b, 1)), Record::TurnRecord(callee)],
    );
    log(h.data.path(), 2, &[]);
    let w = h.capture(Start::At(Point::Lsn(2)), Point::Head).await;
    assert_eq!(w.start.positions, [1, 1, 0]);
    assert_eq!(w.end.positions, [3, 2, 0]);
    assert_eq!(w.shards[0].roots.len(), 1);
    assert!(w.shards[1].roots.is_empty());
    for heads in [[2, 2, 0], [3, 1, 0]] {
        h.heads = heads;
        let w = h.capture(Start::Window(60), Point::Head).await;
        assert_eq!(w.end.positions, [1, 1, 0]);
        assert!(w.end.shortened);
        assert_eq!(h.recover().await.unwrap().positions, [1, 1, 0]);
    }
}

fn deploy(epoch: u64) -> Record {
    Record::Deployment(pb::Deployment {
        epoch,
        effective_lsn: if epoch == 1 { 1 } else { 4 },
        cause: pb::DeploymentCause::Deploy as i32,
        kinds: vec![pb::KindVersion {
            kind: "counter".into(),
            code_hash: vec![epoch as u8; 32],
            manifest: Some(pb::Manifest {
                kind: "counter".into(),
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    })
}

#[tokio::test]
async fn rollback_uses_local_deployment_positions_and_reopens_before_a_split_call() {
    let h = History::new([5, 3, 2]);
    let (a, b) = (actor(0), actor(1));
    let mut caller = root(&a, 25);
    let callee = child(&mut caller, &b, 15, true);
    let begin = Record::TurnBegin(pb::TurnBegin {
        execution_id: caller.execution_id.clone(),
        actor: caller.actor.clone(),
        causal_key: caller.causal_key.clone(),
        input: caller.input.clone(),
        logical_time_ms: 25,
        ..Default::default()
    });
    let mut zero = [
        deploy(1),
        Record::TurnRecord(root(&a, 1)),
        begin,
        deploy(2),
        Record::TurnRecord(caller),
    ];
    log(h.data.path(), 0, &zero);
    log(
        h.data.path(),
        1,
        &[deploy(1), Record::TurnRecord(callee), deploy(2)],
    );
    log(h.data.path(), 2, &[deploy(1), deploy(2)]);
    let start = Start::BeforeDeployment(2);
    let window = h.capture(start, Point::Head).await;
    assert_eq!(window.start.positions, [2, 1, 1]);
    assert!(window.start.shortened);
    assert_eq!(window.start.epoch, 1);
    assert_eq!(window.end.epoch, 2);
    assert_eq!(window.shards[0].roots[0].lsn, 5);
    let dir = tempfile::tempdir().unwrap();
    window.save(dir.path()).unwrap();
    let heads = |s: u32| Some(h.heads[s as usize]);
    let source = h.source(&heads);
    let reopened = source.reopen(dir.path()).await.unwrap();
    assert_eq!(reopened.start.positions, [2, 1, 1]);
    assert!(reopened.start.shortened);
    for shard in &reopened.shards {
        assert_eq!(shard.kinds_at(shard.fork_lsn)["counter"].code_hash, [1; 32]);
    }

    zero.swap(0, 2);
    log(h.data.path(), 0, &zero);
    let err = source.capture(start, Point::Head).await.err().unwrap();
    assert!(err.message.contains("configuration before deployment 2"));
}

#[tokio::test]
async fn rollback_refuses_missing_copies_and_lost_configuration() {
    let h = History::new([3; 3]);
    let records = |epoch| {
        [
            deploy(1),
            Record::Limits(pb::Limits {
                epoch,
                ..Default::default()
            }),
            deploy(3),
        ]
    };
    for i in 0..3 {
        log(h.data.path(), i, &records(2));
    }
    let start = Start::BeforeDeployment(3);
    let lagging = h.source(&|s| Some(if s == 2 { 2 } else { 3 }));
    assert!(lagging.capture(start, Point::Head).await.is_err());
    let window = h.capture(start, Point::Head).await;
    assert_eq!(window.start.positions, [2; 3]);
    assert!(!window.start.shortened);
    assert_eq!(window.start.epoch, 2);
    log(h.data.path(), 1, &records(1));
    let source = h.source(&|_| Some(3));
    assert!(source.capture(start, Point::Head).await.is_err());
}

#[tokio::test]
async fn replay_after_a_switch_uses_only_the_rebased_outbox_and_new_receipts() {
    use pb::state_rebase::Part;

    let h = History::new([5, 6, 4]);
    let mut sender = root(&actor(0), 10);
    let mut receipt = child(&mut sender, &actor(1), 20, false);
    let id = sender.messages[0].message_id.clone();
    let stage = |part| {
        Record::StateRebase(pb::StateRebase {
            rebase_id: "attempt".into(),
            part: Some(part),
        })
    };
    let switch = |i: usize| {
        let verified_shards = vec![3, 3, 2];
        let verified_through_lsn = verified_shards[i];
        let turn = if i == 0 { 4 } else { 0 };
        let Record::Deployment(old) = deploy(1) else {
            unreachable!()
        };
        pb::RebaseSwitch {
            base_lsn: 1,
            rolled_back_epoch: 2,
            verified_through_lsn,
            first_turn_lsn: turn,
            last_turn_lsn: turn,
            turns: u64::from(i == 0),
            deployment: Some(pb::Deployment {
                epoch: 3,
                rollback_of_epoch: 2,
                cause: pb::DeploymentCause::Rollback as i32,
                proposal_id: "r-1".into(),
                verified_through_lsn,
                verified_shards,
                ..old
            }),
            ..Default::default()
        }
    };
    let mut zero = vec![deploy(1), deploy(2), Record::TurnRecord(sender.clone())];
    sender.execution_id = "replacement".into();
    zero.push(stage(Part::Turn(pb::RebasedTurn {
        fork_lsn: 1,
        record: Some(sender),
    })));
    zero.push(stage(Part::Switch(switch(0))));
    log(h.data.path(), 0, &zero);
    let mut one = vec![deploy(1), deploy(2), Record::TurnRecord(receipt.clone())];
    one.push(stage(Part::Prepare(switch(1))));
    one.push(stage(Part::Switch(switch(1))));
    receipt.execution_id = "fresh-delivery".into();
    one.push(Record::TurnRecord(receipt));
    log(h.data.path(), 1, &one);
    log(
        h.data.path(),
        2,
        &[
            deploy(1),
            deploy(2),
            stage(Part::Prepare(switch(2))),
            stage(Part::Switch(switch(2))),
        ],
    );
    let staged = h.source(&|s| Some([4, 4, 3][s as usize]));
    let before = staged
        .capture(Start::Window(60), Point::Head)
        .await
        .unwrap();
    assert_eq!(before.end.epoch, 2);
    assert_eq!(before.shards[0].roots.len(), 1);
    let heads = |s: u32| Some(h.heads[s as usize]);
    let source = h.source(&heads);
    assert!(source.resume(before.saved, None).await.is_err());
    let after = h.capture(Start::Window(60), Point::Head).await;
    assert_eq!(after.start.epoch, 3);
    assert_eq!(after.start.positions, [5, 5, 4]);
    assert!(after.start.shortened);
    assert_eq!(after.start.pending[0].1.message_id, id);
    assert_eq!(after.end.positions, h.heads);
    assert_eq!(after.end.unacknowledged, [(0, id)]);
    assert!(after.shards[0].roots.is_empty());
    for shard in 0..3 {
        h.snapshot(shard).await;
    }
    let restored = h.recover().await.unwrap();
    assert_eq!(restored.positions, h.heads);
    assert_eq!(restored.barrier.unwrap().lsns, [5, 5, 4]);
    assert!(restored.roots.is_empty());
}

#[tokio::test]
async fn saved_windows_bind_the_history_and_require_every_group_even_when_idle() {
    let h = History::new([0, 2, 0]);
    let actor = actor(1);
    log(h.data.path(), 0, &[]);
    log(h.data.path(), 2, &[]);
    let write = |time| {
        log(
            h.data.path(),
            1,
            &[
                Record::TurnRecord(root(&actor, 10)),
                Record::TurnRecord(root(&actor, time)),
            ],
        )
    };
    write(100);
    let dir = tempfile::tempdir().unwrap();
    let w = h.capture(Start::Window(100), Point::Head).await;
    w.save(dir.path()).unwrap();
    let heads = |s: u32| Some(h.heads[s as usize]);
    let mut history = h.source(&heads);
    let early = history
        .capture(Start::At(Point::Time(0)), Point::Time(10))
        .await
        .unwrap();
    assert_eq!(history.gap(&early.saved).await.unwrap(), Some((1, 90)));
    let reopened = history.reopen(dir.path()).await.unwrap();
    assert_eq!(reopened.end.positions, [0, 2, 0]);
    assert_eq!(reopened.shards[1].roots.len(), 2);
    history.cluster_id = "other";
    assert!(history.reopen(dir.path()).await.is_err());
    history.cluster_id = "three";
    history.history = Duration::from_millis(1);
    assert!(history.reopen(dir.path()).await.is_err());
    assert!(
        history
            .resume(early.saved.clone(), Some(Point::Head))
            .await
            .is_err()
    );
    let short = history
        .capture(Start::Window(100), Point::Head)
        .await
        .unwrap();
    assert_eq!(short.start.positions, [0, 2, 0]);
    assert!(short.start.shortened);
    let missing = h.source(&|s| if s == 2 { None } else { Some(0) });
    assert!(
        missing
            .resume(early.saved.clone(), Some(Point::Head))
            .await
            .is_err()
    );
    assert!(
        missing
            .capture(Start::Window(100), Point::Head)
            .await
            .is_err()
    );
    write(101);
    let error = h.source(&heads).reopen(dir.path()).await.err().unwrap();
    assert!(error.message.contains("different history"));
    assert!(
        h.source(&heads)
            .resume(w.saved, Some(Point::Head))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_last_common_configuration_applies_even_when_one_copy_is_late() {
    let mut h = History::new([2, 1, 0]);
    let limits = Record::Limits(pb::Limits {
        epoch: 1,
        ..Default::default()
    });
    let barrier = Record::ClusterMeta(pb::ClusterMeta {
        change: Some(pb::cluster_meta::Change::Barrier(pb::ClusterBarrier {
            source_lsn: 1,
            lsns: vec![1, 1, 1],
            epoch: 1,
        })),
    });
    for i in [1, 2] {
        log(h.data.path(), i, std::slice::from_ref(&limits));
    }
    log(h.data.path(), 0, &[limits, barrier]);
    let w = h.capture(Start::Window(0), Point::Head).await;
    assert_eq!(w.end.positions, [0, 0, 0]);
    assert!(w.end.shortened);
    h.heads[2] = 1;
    let w = h.capture(Start::Window(0), Point::Head).await;
    assert_eq!(w.end.positions, [2, 1, 1]);
    assert_eq!(w.end.epoch, 1);
}

#[tokio::test]
async fn recovery_rebuilds_the_common_barrier_and_routes_at_the_cut() {
    let h = History::new([2, 2, 1]);
    let deployment = pb::Deployment {
        epoch: 1,
        cause: pb::DeploymentCause::Deploy as i32,
        ..Default::default()
    };
    let first = Record::Deployment(deployment.clone());
    let later = Record::Deployment(pb::Deployment {
        epoch: 2,
        ..deployment.clone()
    });
    log(h.data.path(), 0, &[first.clone(), later]);
    log(
        h.data.path(),
        1,
        &[Record::TurnRecord(root(&actor(1), 1)), first.clone()],
    );
    log(h.data.path(), 2, &[first]);
    let cut = h.recover().await.unwrap();
    assert_eq!(cut.positions, [1, 2, 1]);
    assert_eq!(cut.deployments, [(1, deployment)]);
    assert_eq!(
        cut.barrier,
        Some(pb::ClusterBarrier {
            epoch: 1,
            source_lsn: 1,
            lsns: vec![1, 2, 1],
        })
    );
}

#[tokio::test]
async fn recovery_refuses_to_trim_an_erasure_not_yet_copied_everywhere() {
    use kronik_privacy::{MasterKey, keystore::Keystore};

    let mut h = History::new([1, 0, 0]);
    let master = MasterKey::from_bytes([7; 32]).unwrap();
    let keys = Keystore::open_memory(&master).unwrap();
    h.privacy.sealer = Arc::new(Sealer::new(Arc::new(keys)));
    let erase = Record::Erasure(pb::Erasure {
        epoch: 1,
        subject: "user:1".into(),
        key_version: h.privacy.sealer.erase("user:1", 2).unwrap(),
        ..Default::default()
    });
    log(h.data.path(), 0, &[erase]);
    log(h.data.path(), 1, &[]);
    log(h.data.path(), 2, &[]);
    let error = h.recover().await.unwrap_err();
    assert!(error.message.contains("predates erasure"), "{error}");
}

#[tokio::test]
async fn v1_empty_cluster_fixture_reopens_but_unknown_schemas_do_not() {
    const V1: &str = concat!(
        r#"{"schema":1,"cluster_id":"three","pinned_hash":"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262","#,
        r#""no_pii":false,"start":{"positions":[0,0,0],"shortened":false},"#,
        r#""end":{"positions":[0,0,0],"shortened":false},"history_hash":""}"#,
    );
    let h = History::new([0; 3]);
    let empty = Store::memory().unwrap().state_hash().unwrap();
    let mut hash = blake3::Hasher::new();
    hash.update(V1.as_bytes());
    for i in 0..3 {
        log(h.data.path(), i, &[]);
        hash.update(empty.as_bytes());
    }
    let bytes = V1.replace(r#""""#, &format!(r#""{}""#, hash.finalize().to_hex()));
    let file = h.data.path().join(FILE);
    std::fs::write(&file, &bytes).unwrap();
    let source = h.source(&|_| Some(0));
    let w = source.reopen(h.data.path()).await.unwrap();
    assert_eq!(w.start.positions, [0; 3]);
    assert_eq!(w.end.positions, [0; 3]);
    std::fs::write(&file, bytes.replace(r#""schema":1"#, r#""schema":3"#)).unwrap();
    let error = source.reopen(h.data.path()).await.err().unwrap();
    assert!(error.message.contains("incompatible cluster replay window"));
}
