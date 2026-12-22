#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod shards;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use common::*;
use kronik_core::env::BoxFuture;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, shard_of};
use kronik_fork::ReplayError;
use kronik_fork::cluster::{ClusterHistory, Coordinator, Topology};
use kronik_fork::privacy::ForkPrivacy;
use kronik_fork::proposal::Proposals;
use kronik_fork::replay::cluster::distributed::Work;
use kronik_sched::Node;
use shards::Two;

const HEALTHY: u8 = 0;
const LOST: u8 = 1;
const STEP_DOWN: u8 = 2;
const STALLED: u8 = 3;
const REFUSED: u8 = 4;
const GROWING: u8 = 5;
const UNCONFIRMED: u8 = 6;

/// A counter of shard 1.
fn counter_on_one() -> ActorRef {
    (0..)
        .map(|i| ActorRef::new("counter", format!("one{i}")).unwrap())
        .find(|a| shard_of(a, 2) == 1)
        .unwrap()
}

struct Member {
    two: Two,
    data: PathBuf,
    fault: AtomicU8,
}

impl Coordinator for Member {
    fn topology(&self) -> Result<Topology, ApiError> {
        Ok(Topology {
            cluster_id: "pair".into(),
            pinned: BTreeSet::new(),
            history: Duration::from_secs(60),
            leader: 1,
            term: 1,
            members: vec![1],
        })
    }

    fn committed(&self, shard: u32) -> Option<u64> {
        match shard {
            0 => Some(self.two.zero.applied_lsn()),
            1 => Some(self.two.one.applied_lsn()),
            _ => None,
        }
    }

    fn current(&self, leader: u64, term: u64) -> bool {
        (leader, term) == (1, 1) && self.fault.load(Ordering::SeqCst) != STEP_DOWN
    }

    fn heads(&self) -> BoxFuture<'_, Result<Vec<u64>, ApiError>> {
        Box::pin(async move {
            let mut heads = vec![self.two.zero.applied_lsn()];
            match self.fault.load(Ordering::SeqCst) {
                LOST => (),
                STALLED => std::future::pending().await,
                _ => heads.push(self.two.one.applied_lsn()),
            }
            Ok(heads)
        })
    }

    fn rpc(&self, member: u64, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, ReplayError>> {
        Box::pin(async move {
            if self
                .fault
                .compare_exchange(UNCONFIRMED, HEALTHY, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Err(ReplayError::LeaderUnconfirmed(member));
            }
            let refused =
                self.fault
                    .compare_exchange(REFUSED, HEALTHY, Ordering::SeqCst, Ordering::SeqCst);
            if refused.is_ok() {
                return Err(ReplayError::Unavailable(format!(
                    "member {member} refused cluster replay (status 503)"
                )));
            }
            let zero = &self.two.zero;
            let work = Work::decode(&body)?;
            assert_eq!(work.member(), member);
            let privacy = ForkPrivacy {
                sealer: zero.sealer().clone(),
                no_pii: work.no_pii(),
            };
            let history = ClusterHistory {
                data: &self.data,
                env: zero.env(),
                cluster_id: "pair",
                pinned: &BTreeSet::new(),
                history: Duration::from_secs(60),
                shards: 2,
                privacy: &privacy,
                committed: &|s| self.committed(s),
            };
            let reply = work
                .execute(
                    &history,
                    zero.code(),
                    zero.secrets().cloned(),
                    |s| {
                        if s == 0 { zero } else { &self.two.one }
                            .blob_store()
                            .cloned()
                    },
                    &zero.local_operator_authority().unwrap(),
                )
                .await;
            if self.fault.load(Ordering::SeqCst) == GROWING {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let authority = zero.local_operator_authority().unwrap();
                let sent = zero.send(
                    counter_on_one(),
                    msg("increment", ""),
                    audit(),
                    false,
                    authority,
                );
                assert!(sent.await.unwrap().unwrap().committed());
            }
            reply
        })
    }
}

#[test]
fn single_node_catch_up_checks_removals_beyond_the_item_limit() {
    let dir = tempdir();
    let p = Proc::open(dir.path(), Default::default());
    p.rt.block_on(check_removals(dir.path(), &p.node, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_catch_up_checks_removals_beyond_the_item_limit() {
    let dir = tempdir();
    let member = Arc::new(Member {
        two: Two::start(dir.path()).await,
        data: dir.path().to_path_buf(),
        fault: AtomicU8::new(HEALTHY),
    });
    check_removals(dir.path(), &member.two.zero, Some(&member)).await;
}

async fn check_removals(dir: &Path, node: &Arc<Node>, member: Option<&Arc<Member>>) {
    let owner = || node.local_operator_authority().unwrap();
    let open = || {
        let props = Proposals::open(node.clone(), dir.to_path_buf()).unwrap();
        Arc::new(props.with_cluster(member.map(|m| m.clone() as Arc<dyn Coordinator>)))
    };
    let wasm = std::fs::read(guest("counter-fetch-extra")).unwrap();
    node.deploy(&wasm, audit(), false, owner()).await.unwrap();
    node.grant(
        "counter",
        "http:127.0.0.1",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        owner(),
    )
    .await
    .unwrap();
    node.set_policy(
        r#"
        [[rule]]
        name = "review-removals"
        when = "diff.effects.removed > 0"
        action = "require_approval"
        "#,
        audit(),
        false,
        owner(),
    )
    .await
    .unwrap();
    if let Some(m) = member {
        m.two.copy().await;
    }
    let actor = (0..)
        .map(|i| ActorRef::new("counter", format!("one{i}")).unwrap())
        .find(|a| shard_of(a, 2) == 1)
        .unwrap();
    let (addr, _) = server();
    let fetch = |path: &str, extra: usize| {
        let spec = format!("GET http://{addr}/{path}{}", "\nT extra".repeat(extra - 1));
        node.send(
            actor.clone(),
            msg("fetch-ok", &spec),
            audit(),
            false,
            owner(),
        )
    };
    assert!(fetch("a", 200).await.unwrap().unwrap().committed());
    let props = open();
    let request = propose_request(vec![std::fs::read(guest("counter")).unwrap()]);
    let (meta, _) = props.propose(request, owner()).await.unwrap();
    let id = &meta.id;
    assert_eq!(meta.policy["outcome"], "require_approval");
    let (approved, _) = props
        .approve(id, audit(), false, Some(&meta.diff_hash), None, owner())
        .await
        .unwrap();
    assert_eq!(
        approved.targets,
        BTreeSet::from(["http.fetch GET 127.0.0.1/a/extra".into()])
    );

    assert!(fetch("z", 1).await.unwrap().unwrap().committed());
    let epoch = node.epoch();
    let error = props
        .promote(id, audit(), false, owner())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::ApprovalRequired, "{error}");
    assert_eq!(node.epoch(), epoch);
    let bytes = props.diff(id, false, false).await.unwrap();
    let diff: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    check_schema("catch-up with a new removed target", &diff);
    assert_eq!(diff["effects"]["removed"], 201);
    let items = diff["effects"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 200);
    assert!(items.iter().all(|i| i["route"] == "/a/extra"));
    assert!(
        diff["grounding"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["route"] != "/z/extra")
    );

    drop(props);
    let props = open();
    let caught = props.get(id).await.unwrap();
    assert_eq!(caught.status, "evaluated");
    assert_eq!(caught.approved, Some(approved));
    let (reviewed, _) = props
        .approve(id, audit(), false, Some(&caught.diff_hash), None, owner())
        .await
        .unwrap();
    assert!(
        reviewed
            .targets
            .contains("http.fetch GET 127.0.0.1/z/extra")
    );
    assert!(fetch("z", 1).await.unwrap().unwrap().committed());
    props.promote(id, audit(), false, owner()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_cannot_bridge_missing_coverage_or_a_stricter_policy_after_restart() {
    let dir = tempdir();
    let member = Arc::new(Member {
        two: Two::start(dir.path()).await,
        data: dir.path().to_path_buf(),
        fault: AtomicU8::new(HEALTHY),
    });
    let zero = &member.two.zero;
    let owner = || zero.local_operator_authority().unwrap();
    let open = || {
        Proposals::open(zero.clone(), member.data.clone())
            .unwrap()
            .with_cluster(Some(member.clone()))
    };
    let wasm = std::fs::read(guest("counter")).unwrap();
    zero.deploy(&wasm, audit(), false, owner()).await.unwrap();
    zero.set_policy(
        r#"
        [[rule]]
        name = "review-more-traffic"
        when = "diff.summary.root_inputs > 1"
        action = "require_approval"
    "#,
        audit(),
        false,
        owner(),
    )
    .await
    .unwrap();
    member.two.copy().await;
    let target = (0..)
        .map(|i| ActorRef::new("counter", format!("one{i}")).unwrap())
        .find(|a| shard_of(a, 2) == 1)
        .unwrap();
    let increment = || {
        zero.send(
            target.clone(),
            msg("increment", ""),
            audit(),
            false,
            owner(),
        )
    };
    assert!(increment().await.unwrap().unwrap().committed());
    let epoch = zero.epoch();
    let props = Arc::new(open());
    let request = propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()]);
    member.fault.store(UNCONFIRMED, Ordering::SeqCst);
    let (meta, _) = props.propose(request, owner()).await.unwrap();
    let id = &meta.id;
    let hash = &meta.diff_hash;
    assert_eq!(meta.policy["outcome"], "allow");
    assert_eq!(meta.summary["root_inputs"], 1);
    let diff = props.diff(id, false, false).await.unwrap();
    let (_, command, _) = props
        .request_approval(id, audit(), true, owner())
        .await
        .unwrap();
    assert!(command.contains(&format!("--diff-hash {hash}")));
    let approved = props
        .approve(id, audit(), false, Some(hash), None, owner())
        .await
        .unwrap()
        .0;
    assert_eq!(approved.cluster, meta.cluster);
    drop(props);
    let props = open();
    assert_eq!(props.get(id).await.unwrap().approved, Some(approved));
    let d: serde_json::Value = serde_json::from_slice(&diff).unwrap();
    let sample = d["samples"]["origins"][0].as_str().unwrap();
    let trace = props.fork_tree(sample).await.unwrap().unwrap();
    assert_eq!(trace.target.actor.unwrap().key, target.key);
    let before = zero.applied_lsn();
    assert!(increment().await.unwrap().unwrap().committed());
    assert_eq!(before, zero.applied_lsn());
    for fault in [LOST, STEP_DOWN, STALLED] {
        member.fault.store(fault, Ordering::SeqCst);
        let props = open().with_promote(Duration::ZERO, Duration::from_millis(100));
        let e = props
            .promote(id, audit(), false, owner())
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::ProposalStale, "{e}");
        assert!(e.hint.is_some());
        assert_eq!(zero.epoch(), epoch);
        assert_eq!(props.diff(id, false, false).await.unwrap(), diff);
    }
    member.fault.store(HEALTHY, Ordering::SeqCst);
    let props = open();
    for dry in [true, false] {
        let err = props.promote(id, audit(), dry, owner()).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::ApprovalRequired, "{err}");
        assert_eq!(zero.epoch(), epoch);
        assert_eq!(props.diff(id, false, false).await.unwrap() == diff, dry);
    }
    let caught = props.get(id).await.unwrap();
    assert_eq!(caught.summary["root_inputs"], 2);
    assert_ne!(&caught.diff_hash, hash);
    let mismatch = props
        .approve(id, audit(), false, Some(hash), None, owner())
        .await
        .unwrap_err();
    assert_eq!(mismatch.code, ErrorCode::ApprovalDiffMismatch);
    props
        .approve(id, audit(), false, Some(&caught.diff_hash), None, owner())
        .await
        .unwrap();
    let mut empty = audit();
    empty.reason.clear();
    assert_eq!(
        props
            .promote(id, empty, true, owner())
            .await
            .unwrap_err()
            .code,
        ErrorCode::ReasonRequired
    );
    member.fault.store(REFUSED, Ordering::SeqCst);
    let proposed = props.promote(id, audit(), true, owner()).await.unwrap();
    assert_eq!(
        member.fault.load(Ordering::SeqCst),
        HEALTHY,
        "a refused round ran again"
    );
    assert_eq!(zero.epoch(), epoch);
    member.fault.store(UNCONFIRMED, Ordering::SeqCst);
    let promoted = props.promote(id, audit(), false, owner()).await.unwrap();
    assert_eq!(promoted.cluster, proposed.cluster);
    assert_eq!(promoted.diff_hash, proposed.diff_hash);
    assert_eq!(promoted.epoch, epoch + 1);
    let verified = promoted.cluster.unwrap().windows;
    assert_eq!(
        verified[1].verified_through_lsn,
        member.two.one.applied_lsn()
    );
    member.two.copy().await;
    let local = member
        .two
        .one
        .store()
        .db()
        .deployments()
        .unwrap()
        .pop()
        .unwrap()
        .1;
    assert_eq!(local.verified_through_lsn, verified[1].to_lsn);
    assert_eq!(local.unverified_inputs, 0);
    assert_eq!(open().get(id).await.unwrap().status, "promoted");
}

/// #2406: each catch-up round rebuilds the window from the proposal's start,
/// so under steady traffic a round ends about as far behind its heads as it
/// takes. Once a round ends no closer than the one before, promote fails at
/// once with the gap and `max_gap`, not after `catch_up_timeout`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catch_up_that_rebuilds_cannot_bring_within_max_gap_fails_with_the_gap() {
    let dir = tempdir();
    let member = Arc::new(Member {
        two: Two::start(dir.path()).await,
        data: dir.path().to_path_buf(),
        fault: AtomicU8::new(HEALTHY),
    });
    let zero = &member.two.zero;
    let owner = || zero.local_operator_authority().unwrap();
    let wasm = std::fs::read(guest("counter")).unwrap();
    zero.deploy(&wasm, audit(), false, owner()).await.unwrap();
    member.two.copy().await;
    let increment = || {
        zero.send(
            counter_on_one(),
            msg("increment", ""),
            audit(),
            false,
            owner(),
        )
    };
    assert!(increment().await.unwrap().unwrap().committed());
    let props = Arc::new(
        Proposals::open(zero.clone(), member.data.clone())
            .unwrap()
            .with_cluster(Some(member.clone()))
            .with_promote(Duration::ZERO, Duration::from_secs(600)),
    );
    let request = propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()]);
    let (meta, _) = props.propose(request, owner()).await.unwrap();
    assert!(increment().await.unwrap().unwrap().committed());
    let epoch = zero.epoch();
    member.fault.store(GROWING, Ordering::SeqCst);
    let e = props
        .promote(&meta.id, audit(), false, owner())
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ProposalStale, "{e}");
    assert!(e.message.contains("shard 1 is still"), "{e}");
    assert!(e.message.contains("promote.max_gap is 0ns"), "{e}");
    assert!(e.hint.unwrap().contains("[promote] max_gap"));
    assert_eq!(zero.epoch(), epoch);
}
