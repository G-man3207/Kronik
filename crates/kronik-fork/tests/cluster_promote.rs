#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod shards;

use std::collections::BTreeSet;
use std::path::PathBuf;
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
use shards::Two;

const HEALTHY: u8 = 0;
const LOST: u8 = 1;
const STEP_DOWN: u8 = 2;
const STALLED: u8 = 3;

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
            work.execute(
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
            .await
        })
    }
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
    let proposed = props.promote(id, audit(), true, owner()).await.unwrap();
    assert_eq!(zero.epoch(), epoch);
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
