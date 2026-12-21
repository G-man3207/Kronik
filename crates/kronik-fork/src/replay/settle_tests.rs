use std::cell::Cell;

use super::*;

thread_local! {
    static COPIED: Cell<usize> = const { Cell::new(0) };
}

impl Clone for RunPosition {
    fn clone(&self) -> Self {
        COPIED.set(COPIED.get() + 1);
        Self(self.0)
    }
}

fn runner(base: Lsn, turns: impl IntoIterator<Item = pb::TurnRecord>) -> Arc<Runner> {
    let records: Vec<_> = (1..)
        .zip(turns)
        .map(|(lsn, turn)| Committed {
            lsn,
            pos: Position {
                segment: 1,
                offset: 0,
            },
            record: Record::TurnRecord(turn),
        })
        .collect();
    let end = records.len() as Lsn;
    let setup = ReplaySetup::recorded(
        "trial".into(),
        Arc::new(ProductionIndex::from_records(records, base, end)),
        BTreeMap::new(),
        Config::default(),
        None,
    );
    Runner::new(
        Arc::new(setup),
        Store::memory().unwrap(),
        "trial:".into(),
        false,
        base,
    )
}

fn settle(runner: &Runner, key: &pb::CausalKey, erased: bool) {
    let (lsn, turn) = runner.setup.index.turn(key).unwrap();
    runner.settle(key, turn, Some((lsn, turn)), &[lsn], erased);
}

#[test]
fn erased_leaves_copy_no_run_positions() {
    for n in [512, 1024] {
        let keys = (1..=n).map(|i| causal::root(i.to_string()));
        let runner = runner(
            0,
            keys.clone().map(|key| pb::TurnRecord {
                causal_key: Some(key),
                ..Default::default()
            }),
        );
        COPIED.set(0);
        for key in keys {
            settle(&runner, &key, true);
        }
        assert_eq!(COPIED.get(), 0, "{n} erased leaves");
        let control = lock(&runner.ran).clone();
        assert_eq!(control.len(), n);
        assert_eq!(COPIED.get(), n);
    }
}

#[test]
fn an_erased_parent_marks_only_missing_children_from_their_own_positions() {
    let actor = ActorRef::parse("counter/a").unwrap();
    let parent = causal::root("root".into());
    let child = |ordinal, key: &str| pb::TurnRecord {
        actor: Some(actor.to_pb()),
        causal_key: Some(causal::child(&parent, &actor, ordinal)),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        writes: vec![pb::StateWrite {
            key: key.into(),
            op: pb::StateOp::Set as i32,
            value: Some(pb::Sealable::new_plain(None, "1")),
        }],
        ..Default::default()
    };
    let runner = runner(
        1,
        [
            child(0, "base"),
            child(1, "ran"),
            pb::TurnRecord {
                causal_key: Some(parent.clone()),
                ..Default::default()
            },
            child(2, "missing"),
        ],
    );
    settle(&runner, &causal::child(&parent, &actor, 1), false);
    settle(&runner, &parent, true);
    let taint = lock(&runner.taint);
    assert!(!taint.key("counter/a", "base", 4));
    assert!(!taint.key("counter/a", "ran", 4));
    assert!(!taint.key("counter/a", "missing", 3));
    assert!(taint.key("counter/a", "missing", 4));
}
