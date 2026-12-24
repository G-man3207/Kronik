use std::sync::Barrier;
use std::sync::atomic::Ordering;

use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_sched::{NodeConfig, start_local};

use super::*;

fn guest(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guests");
    std::fs::read(dir.join(format!("{name}.wasm"))).unwrap()
}

async fn send(node: &Node, actor: &str, name: &str) {
    let msg = pb::Message {
        name: name.into(),
        body: Some(pb::Sealable::new_plain(None, "test")),
        ..Default::default()
    };
    node.send(
        ActorRef::parse(actor).unwrap(),
        msg,
        pb::Audit::default(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
}

async fn setup(data: &Path) -> (Arc<Proposals>, Lsn) {
    let env = Env::real(tokio::runtime::Handle::current());
    let node = start_local(env, data, NodeConfig::default()).await.unwrap();
    let auth = node.local_operator_authority().unwrap();
    for name in ["counter", "notes"] {
        node.deploy(&guest(name), pb::Audit::default(), false, auth.clone())
            .await
            .unwrap();
    }
    send(&node, "notes/a", "add").await;
    let at = node.snapshot("manual", auth.clone()).await.unwrap().lsn;
    let review = "[[rule]]\nname = 'review'\nwhen = 'true'\naction = 'require_approval'\n";
    node.set_policy(review, pb::Audit::default(), false, auth)
        .await
        .unwrap();
    for _ in 0..4 {
        send(&node, "counter/a", "increment").await;
    }
    (
        Arc::new(Proposals::open(node, data.to_owned()).unwrap()),
        at,
    )
}

async fn submit(props: &Arc<Proposals>, at: Lsn) -> Proposal {
    let request = ProposeRequest {
        wasm: vec![guest("counter-step2")],
        names: Vec::new(),
        window_ms: None,
        at: Some(at),
        options: DiffOptions {
            sample: 0.5,
            ..Default::default()
        },
        workers: Some(2),
        audit: pb::Audit::default(),
        dry_run: false,
    };
    let auth = props.node.local_operator_authority().unwrap();
    props.propose(request, auth).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_first_cursors_load_one_snapshot_and_keep_writes_private() {
    let dir = tempfile::tempdir().unwrap();
    let (props, at) = setup(dir.path()).await;
    let head = props.node.applied_lsn();
    let index = props.index(at, head, false).await.unwrap();
    let start = Barrier::new(4);
    let cursors = std::thread::scope(|scope| {
        let workers = [(); 4].map(|_| {
            scope.spawn(|| {
                start.wait();
                replay::cursor(&index).unwrap()
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    assert_eq!(index.snapshot_loads.load(Ordering::Relaxed), 1);

    replay::advance(&cursors[0], &index, head).unwrap();
    let count = |i: usize| cursors[i].db().kv_get("counter", "a", "n").unwrap();
    assert_eq!(count(0), Some(b"4".to_vec()));
    for i in 1..cursors.len() {
        assert_eq!(count(i), None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_snapshot_load_can_be_retried_on_the_same_index() {
    let dir = tempfile::tempdir().unwrap();
    let (props, at) = setup(dir.path()).await;
    let index = props.index(at, at, false).await.unwrap();
    let state = index.base.as_ref().unwrap().dir.join("state.db");
    let away = dir.path().join("state.away");
    std::fs::rename(&state, &away).unwrap();
    assert!(matches!(
        replay::cursor(&index),
        Err(replay::ReplayError::Store(_))
    ));
    std::fs::rename(away, state).unwrap();
    assert_eq!(replay::cursor(&index).unwrap().applied.get(), at);
    assert_eq!(index.snapshot_loads.load(Ordering::Relaxed), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_jobs_release_trees_records_and_images_but_keep_the_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let (props, at) = setup(dir.path()).await;
    let first = submit(&props, at).await;
    let (records, image, store, turn) = {
        let entries = props.entries.lock().await;
        let live = entries.by_id[&first.id].live.as_ref().unwrap();
        assert_eq!(live.trees.len(), 2);
        (
            Arc::downgrade(&live.index.records),
            Arc::downgrade(lock(&live.index.snapshot).as_ref().unwrap()),
            Arc::downgrade(&live.continuous.as_ref().unwrap().store),
            live.trees[0].turns[0].id.clone(),
        )
    };
    let diff = props.diff(&first.id, false, false).await.unwrap();
    let trace = props.fork_tree(&turn).await.unwrap().unwrap();
    for _ in 0..CACHED_REPLAYS {
        submit(&props, at).await;
    }
    assert!(records.upgrade().is_none());
    assert!(image.upgrade().is_none());
    assert!(store.upgrade().is_none());
    assert_eq!(props.get(&first.id).await.unwrap(), first);
    assert_eq!(props.diff(&first.id, false, false).await.unwrap(), diff);
    assert_eq!(
        props.fork_tree(&turn).await.unwrap().unwrap().turns,
        trace.turns
    );

    let deny = "[[rule]]\nname = 'deny'\nwhen = 'true'\naction = 'deny'\n";
    let auth = props.node.local_operator_authority().unwrap();
    props
        .node
        .set_policy(deny, pb::Audit::default(), false, auth)
        .await
        .unwrap();
    for _ in 0..=CACHED_REPLAYS {
        let rejected = submit(&props, at).await;
        assert_eq!(rejected.status, "rejected");
        let bytes = props.diff(&rejected.id, false, false).await.unwrap();
        assert_eq!(diff::diff_hash(&bytes), rejected.diff_hash);
        let entries = props.entries.lock().await;
        assert!(entries.by_id[&rejected.id].live.is_none());
    }
    let entries = props.entries.lock().await;
    assert!(entries.by_id[&first.id].live.is_none());
    let trees: usize = entries
        .by_id
        .values()
        .filter_map(|e| e.live.as_ref())
        .map(|l| l.trees.len())
        .sum();
    assert_eq!(trees, CACHED_REPLAYS * 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_promote_matches_warm_catch_up_and_keeps_the_approval() {
    let dir = tempfile::tempdir().unwrap();
    let (props, at) = setup(dir.path()).await;
    let mut others = Vec::new();
    for _ in 0..CACHED_REPLAYS {
        others.push(submit(&props, at).await.id);
    }
    let id = submit(&props, at).await.id;
    send(&props.node, "counter/a", "increment").await;
    let auth = props.node.local_operator_authority().unwrap();
    let promote = |id| props.promote(id, pb::Audit::default(), false, auth.clone());
    assert_eq!(
        promote(&id).await.unwrap_err().code,
        ErrorCode::ApprovalRequired
    );
    let warm = props.get(&id).await.unwrap();
    let diff = props.diff(&id, false, false).await.unwrap();
    assert_eq!(warm.summary["root_inputs"], 5);
    assert_eq!(warm.sampled.as_ref().unwrap().len(), 3);
    for other in &others {
        assert_eq!(
            promote(other).await.unwrap_err().code,
            ErrorCode::ApprovalRequired
        );
    }
    assert!(props.entries.lock().await.by_id[&id].live.is_none());
    assert_eq!(
        promote(&id).await.unwrap_err().code,
        ErrorCode::ApprovalRequired
    );
    assert_eq!(props.get(&id).await.unwrap(), warm);
    assert_eq!(props.diff(&id, false, false).await.unwrap(), diff);

    let (approved, _) = props
        .approve(
            &id,
            pb::Audit::default(),
            false,
            Some(&warm.diff_hash),
            None,
            auth.clone(),
        )
        .await
        .unwrap();
    for _ in 0..CACHED_REPLAYS {
        submit(&props, at).await;
    }
    assert!(props.entries.lock().await.by_id[&id].live.is_none());
    assert_eq!(props.get(&id).await.unwrap().approved, Some(approved));
    send(&props.node, "counter/a", "get").await;
    let head = props.node.applied_lsn();
    let result = promote(&id).await.unwrap();
    assert_eq!(result.verified_through_lsn, head);
    assert_eq!(result.unverified_inputs, 0);
    let after = props.get(&id).await.unwrap();
    assert_eq!(after.status, "promoted");
    assert_eq!(after.summary["root_inputs"], 6);
    assert!(warm.sampled.unwrap().is_subset(&after.sampled.unwrap()));
}
