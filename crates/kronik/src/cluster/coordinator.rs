use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kronik_cluster::group::GroupStatus;
use kronik_cluster::member::Member;
use kronik_cluster::raft::NodeId;
use kronik_cluster::transport::{self, Links, REQUEST_TIMEOUT};
use kronik_core::env::BoxFuture;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_fork::ReplayError;
use kronik_fork::cluster::{Coordinator, Topology};
use serde::{Deserialize, Serialize};

use super::{Cluster, loopback, replay, replay_pinned, superseded};

pub(super) const HEADS: &str = "/fork/heads";

struct Live {
    member: Arc<Member>,
    links: Arc<Links>,
    local: String,
    cluster_id: String,
    data: PathBuf,
    history: Duration,
}

impl Cluster {
    pub(crate) fn coordinator(&self, history: Duration) -> Option<Arc<dyn Coordinator>> {
        if self.member.shards() <= 1 {
            return None;
        }
        Some(Arc::new(Live {
            member: self.member.clone(),
            links: self.ctx.links.clone(),
            local: loopback(&self.file.listen),
            cluster_id: self.file.cluster_id.clone(),
            data: self.ctx.data.clone(),
            history,
        }))
    }
}

pub(super) fn live(status: &GroupStatus, leader: NodeId) -> bool {
    status.fatal.is_none()
        && status.live_leader == Some(leader)
        && !status.transferring
        && status.membership_index <= status.commit
        && status.membership.voters.contains(&leader)
}

fn leading(status: &GroupStatus, me: NodeId) -> bool {
    status.leads() && status.ready && live(status, me)
}

pub(super) fn committed(member: &Member, shard: u32) -> Option<u64> {
    let group = member.group(shard)?;
    group.status().fatal.is_none().then(|| group.commit())
}

fn unavailable(message: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, message)
        .with_hint("Check `kronik cluster status` for a live leader and replica lag on each shard, then retry.")
}

fn missing(shard: u32) -> ApiError {
    unavailable(format!(
        "shard {shard}: cannot verify the current leader's commit index"
    ))
}

pub(super) async fn reached(member: &Member, targets: &[u64]) -> Result<(), ApiError> {
    if targets.len() != member.shards() as usize {
        return Err(unavailable("incomplete cluster replay positions"));
    }
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    for (shard, &target) in (0..member.shards()).zip(targets) {
        let group = member.group(shard).ok_or_else(|| missing(shard))?;
        let mut status = group.status();
        if status.commit < target && status.fatal.is_none() {
            let ready = group.wait_for(|s| s.commit >= target || s.fatal.is_some());
            status = tokio::time::timeout_at(deadline, ready)
                .await
                .map_err(|_| {
                    unavailable(format!(
                        "shard {shard}: local commit {} did not reach LSN {target} in time",
                        group.commit()
                    ))
                })?;
        }
        if status.fatal.is_some() {
            return Err(missing(shard));
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Report {
    member: NodeId,
    shards: Vec<Option<(u64, u64)>>,
}

pub(super) fn serve_heads(member: &Member, from: NodeId, body: &[u8]) -> (u16, Bytes) {
    let meta = member.status();
    if !live(&meta, from)
        || member.is_removed()
        || body != meta.term.to_le_bytes()
        || member.leader().is_none_or(|m| m.node != from || m.removed)
    {
        return (409, Bytes::new());
    }
    let shards = (0..member.shards())
        .map(|shard| {
            let group = member.group(shard)?;
            let status = group.status();
            leading(&status, member.id).then(|| (status.term, group.commit()))
        })
        .collect();
    match serde_json::to_vec(&Report {
        member: member.id,
        shards,
    }) {
        Ok(reply) => (200, reply.into()),
        Err(_) => (500, Bytes::new()),
    }
}

impl Live {
    fn leader(&self) -> Result<GroupStatus, ApiError> {
        let status = self.member.status();
        if !leading(&status, self.member.id) || self.member.is_removed() {
            return Err(superseded());
        }
        Ok(status)
    }

    async fn sample(&self) -> Result<Vec<u64>, ApiError> {
        let term = self.leader()?.term;
        let count = self.member.shards() as usize;
        let mut heads = Vec::with_capacity(count);
        let mut owners = Vec::with_capacity(count);
        let mut remote = BTreeMap::<NodeId, Vec<u32>>::new();
        for shard in 0..self.member.shards() {
            let group = self.member.group(shard).ok_or_else(|| missing(shard))?;
            let status = group.status();
            let leader = status
                .live_leader
                .filter(|&id| live(&status, id))
                .ok_or_else(|| missing(shard))?;
            if leader != self.member.id {
                remote.entry(leader).or_default().push(shard);
            } else if !leading(&status, leader) {
                return Err(missing(shard));
            }
            owners.push((leader, status.term));
            heads.push(group.commit());
        }
        let mut calls = tokio::task::JoinSet::new();
        for (leader, shards) in remote {
            let address = self
                .links
                .address(leader)
                .ok_or_else(|| missing(shards[0]))?;
            let tls = self.links.client_config();
            calls.spawn(async move {
                let request = Bytes::copy_from_slice(&term.to_le_bytes());
                let call = transport::call(&address, tls, HEADS, request);
                let Ok(Ok((200, body))) = tokio::time::timeout(REQUEST_TIMEOUT, call).await else {
                    return Err(missing(shards[0]));
                };
                let report: Report =
                    serde_json::from_slice(&body).map_err(|_| missing(shards[0]))?;
                if report.member != leader || report.shards.len() != count {
                    return Err(missing(shards[0]));
                }
                Ok((shards, report))
            });
        }
        while let Some(answer) = calls.join_next().await {
            let (shards, report) =
                answer.map_err(|_| unavailable("cluster replay head request stopped"))??;
            for shard in shards {
                let i = shard as usize;
                let (leader_term, head) = report.shards[i].ok_or_else(|| missing(shard))?;
                if leader_term != owners[i].1 || head < heads[i] {
                    return Err(missing(shard));
                }
                heads[i] = head;
            }
        }
        reached(&self.member, &heads).await?;
        if !self.current(self.member.id, term) {
            return Err(superseded());
        }
        for (shard, (leader, term)) in (0..self.member.shards()).zip(owners) {
            let status = self
                .member
                .group(shard)
                .ok_or_else(|| missing(shard))?
                .status();
            if status.term != term || !live(&status, leader) {
                return Err(missing(shard));
            }
        }
        Ok(heads)
    }
}

impl Coordinator for Live {
    fn topology(&self) -> Result<Topology, ApiError> {
        let status = self.leader()?;
        let leader = self.member.id;
        let book = self.member.members();
        let members = std::iter::once(leader)
            .chain(
                status
                    .membership
                    .voters
                    .into_iter()
                    .filter(|id| *id != leader && book.get(id).is_some_and(|m| !m.removed)),
            )
            .take(8)
            .collect();
        Ok(Topology {
            cluster_id: self.cluster_id.clone(),
            pinned: replay_pinned(&self.data)
                .map_err(|_| unavailable("cannot read the cluster's pinned actors"))?,
            history: self.history,
            leader,
            term: status.term,
            members,
        })
    }

    fn committed(&self, shard: u32) -> Option<u64> {
        committed(&self.member, shard)
    }

    fn current(&self, leader: u64, term: u64) -> bool {
        leader == self.member.id && self.leader().is_ok_and(|s| s.term == term)
    }

    fn rpc(&self, member: u64, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, ReplayError>> {
        Box::pin(async move {
            let status = self
                .leader()
                .map_err(|e| ReplayError::Prerequisite(e.code))?;
            let eligible = |s: &GroupStatus| {
                s.term == status.term
                    && leading(s, self.member.id)
                    && s.membership.voters.contains(&member)
            };
            if !eligible(&status) {
                return Err(ReplayError::Unavailable(format!(
                    "member {member} is no longer a replay voter"
                )));
            }
            let remote;
            let address = if member == self.member.id {
                &self.local
            } else {
                remote = self.links.address(member).ok_or_else(|| {
                    ReplayError::Unavailable(format!("member {member} has no replay address"))
                })?;
                &remote
            };
            let meta = self.member.meta();
            let call = transport::call_within(
                address,
                self.links.client_config(),
                replay::PATH,
                body.into(),
                None,
            );
            let answer = tokio::select! {
                biased;
                _ = meta.wait_for(|s| !eligible(s)) => return Err(ReplayError::Prerequisite(ErrorCode::NotLeader)),
                answer = call => answer,
            };
            match answer {
                Ok((200, reply)) => Ok(Vec::from(reply)),
                Ok((403, reply))
                    if reply.as_ref() == ErrorCode::ScopeMissing.as_str().as_bytes() =>
                {
                    Err(ReplayError::Prerequisite(ErrorCode::ScopeMissing))
                }
                Ok((403, reply))
                    if reply.as_ref() == ErrorCode::Unauthenticated.as_str().as_bytes() =>
                {
                    Err(ReplayError::Prerequisite(ErrorCode::Unauthenticated))
                }
                Ok((409, _)) => Err(ReplayError::Prerequisite(ErrorCode::NotLeader)),
                Ok((413, _)) | Err(transport::TransportError::TooLarge(_)) => {
                    Err(ReplayError::Prerequisite(ErrorCode::PayloadTooLarge))
                }
                Ok((status, _)) => Err(ReplayError::Unavailable(format!(
                    "member {member} refused cluster replay (status {status})"
                ))),
                Err(_) => Err(ReplayError::Unavailable(format!(
                    "member {member} did not answer the replay request"
                ))),
            }
        })
    }

    fn heads(&self) -> BoxFuture<'_, Result<Vec<u64>, ApiError>> {
        Box::pin(self.sample())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[tokio::test]
    async fn a_shard_head_is_reported_only_to_the_live_metadata_leader_in_its_term() {
        let root = tempfile::tempdir().unwrap();
        let (member, _) = crate::cluster::tests::first_member(root.path()).await;
        let term = member.status().term;
        let sample = |from, term: u64| serve_heads(&member, from, &term.to_le_bytes());
        assert_eq!(sample(member.id + 1, term).0, 409);
        assert_eq!(sample(member.id, term - 1).0, 409);
        let (code, body) = sample(member.id, term);
        assert_eq!(code, 200);
        let report: Report = serde_json::from_slice(&body).unwrap();
        assert_eq!(report.shards, [Some((term, member.meta().commit()))]);
        let mut follower = member.status();
        follower.role = Some(kronik_cluster::raft::Role::Follower);
        assert!(!leading(&follower, member.id));
    }

    #[tokio::test]
    async fn a_replica_waits_for_the_sampled_commit_not_the_uncommitted_tail() {
        use kronik_proto::log::v1 as pb;

        let root = tempfile::tempdir().unwrap();
        let (member, _) = crate::cluster::tests::first_member(root.path()).await;
        let target = [member.meta().commit() + 1];
        let waiting = reached(&member, &target);
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            result = &mut waiting => panic!("released missing history: {result:?}"),
            () = std::future::ready(()) => {}
        }
        let change = pb::cluster_meta::Change::Tokens(pb::ClusterTokens { revision: 1 });
        member.record(change).await.unwrap();
        waiting.await.unwrap();
        assert!(member.meta().commit() >= target[0]);
    }
}
