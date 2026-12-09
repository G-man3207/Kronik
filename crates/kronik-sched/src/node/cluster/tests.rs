//! #1427: once a node lost its shard's leadership, an input another shard
//! sent that it dequeues and then stops at `run_job`'s entry did not begin:
//! it is answered as not queued, so its sender sends it to the next leader.
//! A re-run's turn began before: its answer leaves `not_queued` unset.

use kronik_core::env::Env;

use super::*;
use crate::start_local;

/// An operator's message for `counter/a`, queued as `run_remote` queues it.
fn queue(node: &Node, rerun: Option<Rerun>) -> oneshot::Receiver<Result<TurnResult, ApiError>> {
    let (tx, rx) = oneshot::channel();
    let input = pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(pb::Message {
                name: "increment".into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };
    let job = Job {
        input,
        causal_key: kronik_core::causal::root("r".into()),
        parent_time: 0,
        subject: None,
        reply: Some(tx),
        rerun,
        origin: OperationOrigin::Internal,
        born: node.born_now(),
    };
    node.enqueue_local(ActorRef::parse("counter/a").unwrap(), job);
    rx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turn_the_halt_kept_from_beginning_is_answered_not_queued() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let node = start_local(env, dir.path(), NodeConfig::default())
        .await
        .unwrap();
    node.halt("shard 1's leadership went".into());

    let done = node
        .finish_remote(queue(&node, None), Check::default())
        .await;
    assert!(done.not_queued, "{done:?}");
    assert_eq!(done.error_code, "NOT_LEADER", "{done:?}");

    let rerun = Rerun {
        begin: pb::TurnBegin::default(),
        recorded: Vec::new(),
    };
    let done = node
        .finish_remote(queue(&node, Some(rerun)), Check::default())
        .await;
    assert!(!done.not_queued, "{done:?}");
    assert_eq!(done.error_code, "UNAVAILABLE", "{done:?}");
}
