use super::*;
use kronik_log::Mutation;
use pb::call_receipt::State;
use pb::input::Kind;
use pb::{MessageSource, OutcomeKind};

const CALLER: u32 = 1;
const CALLEE: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Success,
    DelayedRequest,
    LostReply,
    FailedCompensation,
}

pub(super) struct Scenario {
    case: Case,
    delayed: Mutex<Option<Vec<RemoteJob>>>,
    mutation: Option<Mutation>,
}

impl Scenario {
    pub(super) fn mutation(&self, shard: u32) -> Option<Mutation> {
        self.mutation.filter(|_| shard == CALLEE)
    }

    pub(super) async fn run(
        &self,
        w: &Arc<World>,
        shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> Result<Vec<RemoteDone>, ApiError> {
        assert_eq!(shard, CALLEE);
        let source = match jobs[0].input.as_ref().and_then(|i| i.kind.as_ref()) {
            Some(Kind::Message(m)) => Some(m.source()),
            _ => None,
        };
        let call = source == Some(MessageSource::Call);
        if call && self.case == Case::DelayedRequest {
            assert!(self.delayed.lock().unwrap().replace(jobs).is_none());
            return std::future::pending().await;
        }
        let lost = || ApiError::new(ErrorCode::Unavailable, "lost reply");
        let answers = w.deliver(shard, jobs).await.ok_or_else(lost)?;
        let answer = &answers[0];
        let not_run = answer
            .receipt
            .as_ref()
            .is_some_and(|r| r.state() == State::NotRun);
        let compensation = source == Some(MessageSource::Compensation) && !answer.delivered;
        if call || not_run || compensation {
            w.kill(shard, true);
            w.start(shard);
        }
        if call && self.case != Case::Success {
            return std::future::pending().await;
        }
        if compensation {
            return Err(lost());
        }
        Ok(answers)
    }
}

fn key(shard: u32) -> String {
    (0..)
        .map(|n| format!("call-{n}"))
        .find(|key| shard_of("counter", key) == shard)
        .unwrap()
}

fn settled(node: &Node, case: Case) -> bool {
    let db = node.store().db();
    db.waiting_timed_out_calls().unwrap().is_empty()
        && db.mailbox().unwrap().is_empty()
        && (matches!(case, Case::Success | Case::DelayedRequest)
            || db
                .orphans(true)
                .unwrap()
                .iter()
                .any(|o| o.remote_attempt.is_some()))
}

async fn exercise(w: &Arc<World>, case: Case) {
    while w.node(0).is_none() {
        w.handle.sleep(Duration::from_millis(10)).await;
    }
    let (_, zero) = w.node(0).unwrap();
    zero.deploy(
        COUNTER,
        audit(),
        false,
        zero.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    zero.settle_epoch().await;
    let caller = key(CALLER);
    let callee = key(CALLEE);
    let (op, status) = if case == Case::Success {
        ("call", 200)
    } else {
        ("call-fail", 500)
    };
    let undo = if case == Case::FailedCompensation {
        "flaky"
    } else {
        "increment"
    };
    let body = format!("counter/{callee} increment {undo}");
    let response = w
        .request("POST", &caller, Some(op), &body, None)
        .await
        .unwrap();
    assert_eq!(response.0, status, "{response:?}");
    w.kill(CALLER, true);
    w.start(CALLER);
    loop {
        if let Some((_, node)) = w.node(CALLER)
            && settled(&node, case)
            && w.node(CALLEE).is_some()
        {
            break;
        }
        w.handle.sleep(Duration::from_millis(20)).await;
    }
    let (_, from) = w.node(CALLER).unwrap();
    let (_, to) = w.node(CALLEE).unwrap();
    let log = w.read(CALLER, 1, from.applied_lsn()).await;
    let mut roots = log.iter().filter_map(|(_, r)| r.turn());
    let root = roots.next().unwrap();
    assert!(roots.next().is_none());
    let [effect] = root.effects.as_slice() else {
        panic!("expected one call")
    };
    let id = kronik_core::causal::message_id(root.causal_key.as_ref().unwrap(), effect.ordinal);
    if case == Case::Success {
        assert!(effect.successful_call());
    } else {
        assert!(effect.timed_out_call(), "{effect:?}");
        assert_eq!(root.compensations.len(), 1);
    }
    let receipts = log
        .iter()
        .filter_map(|(_, r)| {
            let Record::CallReceipt(r) = r else {
                return None;
            };
            assert_eq!(r.call_message_id, id);
            assert_eq!(r.shard, CALLEE);
            Some((r.state(), r.lsn))
        })
        .collect::<Vec<_>>();
    if case == Case::DelayedRequest {
        assert!(
            matches!(receipts.as_slice(), [(State::NotRun, _)]),
            "{receipts:?}"
        );
        let jobs = w
            .calls
            .as_ref()
            .unwrap()
            .delayed
            .lock()
            .unwrap()
            .take()
            .unwrap();
        let late = w.deliver(CALLEE, jobs).await.unwrap();
        if late[0].error().is_none() {
            assert_eq!(
                late[0].outcome.as_ref().unwrap().kind(),
                OutcomeKind::Committed
            );
            assert!(to.store().db().delivery(&id).unwrap().is_some());
            w.breach(format!("delayed call committed after NotRun: {id}"));
            return;
        }
    }
    let remote = w.read(CALLEE, 1, to.applied_lsn()).await;
    let mut turns = remote.iter().filter_map(|(lsn, r)| {
        let t = r.turn()?;
        let Some(Kind::Message(m)) = t.input.as_ref()?.kind.as_ref() else {
            panic!("unexpected callee input")
        };
        assert_eq!(t.actor.as_ref().unwrap().key, callee);
        Some((*lsn, m, t.outcome.as_ref().unwrap().kind()))
    });
    let db = from.store().db();
    let all = db.orphans(true).unwrap();
    let unresolved = db.orphans(false).unwrap();
    let n = to.store().db().kv_get("counter", &callee, "n").unwrap();
    if case == Case::DelayedRequest {
        assert!(turns.next().is_none() && n.is_none() && all.is_empty());
        assert_eq!(
            to.store().db().probe_call(&id, "").unwrap(),
            Some((receipts[0].1, State::NotRun))
        );
        return;
    }
    let (lsn, call, outcome) = turns.next().unwrap();
    assert_eq!(call.source(), MessageSource::Call);
    assert_eq!(call.message_id, id);
    assert_eq!(outcome, OutcomeKind::Committed);
    if case == Case::Success {
        assert!(receipts.is_empty() && all.is_empty());
        assert_eq!(n.unwrap(), b"1");
    } else {
        let (attempt, comp, outcome) = turns.next().unwrap();
        assert_eq!(comp.source(), MessageSource::Compensation);
        assert_eq!(comp.compensates, id);
        assert_eq!(comp.message_id, root.compensations[0].message_id);
        let failed = case == Case::FailedCompensation;
        let state = if failed {
            State::DeadLetter
        } else {
            State::Compensated
        };
        assert_eq!(receipts, [(State::Committed, lsn), (state, attempt)]);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].call_message_id, id);
        assert_eq!(all[0].callee_turn, to.turn_id(lsn).to_string());
        assert_eq!(all[0].remote_attempt, Some(to.turn_id(attempt).to_string()));
        assert_eq!(all[0].resolved_lsn.is_none(), failed);
        assert_eq!(unresolved.len(), usize::from(failed));
        if failed {
            assert_eq!(unresolved[0].call_message_id, id);
            assert_eq!(outcome, OutcomeKind::Failed);
            assert_eq!(n.unwrap(), b"1");
        } else {
            assert_eq!(outcome, OutcomeKind::Committed);
            assert_eq!(n.unwrap(), b"2");
        }
    }
    assert!(turns.next().is_none(), "duplicate delivery for {id}");
}

fn run(seed: u64, case: Case, mutation: Option<Mutation>) {
    println!("call seed {seed}: {case:?} {mutation:?}");
    let scenario = Scenario {
        case,
        delayed: Mutex::default(),
        mutation,
    };
    let (exec, w) = start_world(seed, Some(scenario));
    w.handle
        .spawn(OUTSIDE, "copier", Box::pin(copier(w.clone())));
    let client = w.clone();
    w.handle.spawn(
        OUTSIDE,
        "call",
        Box::pin(async move {
            exercise(&client, case).await;
            client.done.store(true, Ordering::Relaxed);
        }),
    );
    exec.run(1_000_000, || {
        w.done.load(Ordering::Relaxed) || w.handle.now() > Duration::from_secs(60)
    });
    for s in 0..SHARDS {
        w.kill(s, false);
    }
    w.handle.kill_node(OUTSIDE);
    assert!(
        w.done.load(Ordering::Relaxed),
        "seed {seed}: {case:?} did not settle: {:?}",
        w.events.lock().unwrap()
    );
    let breaches = w.breaches.lock().unwrap();
    assert!(breaches.is_empty(), "seed {seed}: {breaches:?}");
}

#[test]
fn compensated_calls_survive_power_loss() {
    for seed in sim_seeds(SEEDS) {
        for case in [
            Case::Success,
            Case::DelayedRequest,
            Case::LostReply,
            Case::FailedCompensation,
        ] {
            run(seed, case, None);
        }
    }
}

#[test]
#[should_panic(expected = "delayed call committed after NotRun")]
fn planted_answer_before_the_fence_is_synced() {
    for seed in 0..SEEDS {
        run(seed, Case::DelayedRequest, Some(Mutation::AckBeforeFsync));
    }
}
