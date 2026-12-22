use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use anyhow::{Context as _, ensure};
use bytes::Bytes;
use kronik_api::auth::Scope;
use kronik_api::tokens::TokenCopy;
use kronik_blob::{BlobStore, StoreConfig};
use kronik_cluster::group::GroupStatus;
use kronik_cluster::member::Member;
use kronik_cluster::raft::NodeId;
use kronik_cluster::transport::{MAX_BODY, REQUEST_TIMEOUT};
use kronik_core::authority::{AuthLease, Authority, Principal};
use kronik_core::env::BoxFuture;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_fork::cluster::ClusterHistory;
use kronik_fork::privacy::ForkPrivacy;
pub(super) use kronik_fork::replay::cluster::distributed::PATH;
use kronik_fork::replay::cluster::distributed::{Purpose, Work, check_privacy};
use kronik_privacy::keystore::Pseudonyms;
use kronik_privacy::sealer::Sealer;

use super::coordinator::{committed, live, reached};
use super::{Ctx, replay_pinned, shard_data, superseded};

#[derive(Clone)]
struct Assignment {
    member: Arc<Member>,
    leader: NodeId,
    term: u64,
}

impl Assignment {
    fn current(&self, status: &GroupStatus) -> bool {
        status.term == self.term
            && live(status, self.leader)
            && (status.membership.voters.contains(&self.member.id)
                || status.membership.learners.contains(&self.member.id))
    }
}

impl Authority for Assignment {
    fn check(&self) -> Result<(), ApiError> {
        if self.current(&self.member.status())
            && !self.member.is_removed()
            && self
                .member
                .leader()
                .is_some_and(|m| m.node == self.leader && !m.removed)
        {
            Ok(())
        } else {
            Err(superseded())
        }
    }

    fn cancelled(&self) -> BoxFuture<'static, ()> {
        let assignment = self.clone();
        Box::pin(async move {
            assignment
                .member
                .meta()
                .wait_for(|status| !assignment.current(status))
                .await;
        })
    }

    fn admit(&self, _: &mut dyn FnMut() -> Result<(), ApiError>) -> Result<(), ApiError> {
        Err(ApiError::new(
            ErrorCode::ScopeMissing,
            "replay is read-only",
        ))
    }

    fn principal(&self) -> Option<Principal> {
        Some(Principal::Local)
    }
}

fn authority(ctx: &Ctx, work: &Work) -> Result<AuthLease, ApiError> {
    let execution: AuthLease = Arc::new(Assignment {
        member: ctx.member.clone(),
        leader: work.leader(),
        term: work.term(),
    });
    execution.check()?;
    let Principal::Token(name) = work.principal() else {
        return Ok(execution);
    };
    token_authority(
        &ctx.prerequisites.tokens,
        &name,
        work.purpose(),
        work.no_pii(),
        execution,
    )
}

fn token_authority(
    tokens: &Arc<TokenCopy>,
    name: &str,
    purpose: Purpose,
    no_pii: bool,
    execution: AuthLease,
) -> Result<AuthLease, ApiError> {
    let lease = match purpose {
        Purpose::Fork => tokens.authority(name, Scope::Fork, execution)?,
        Purpose::Propose => tokens.authority(name, Scope::Propose, execution)?,
        Purpose::Promote => tokens.authority(name, Scope::Promote, execution)?,
        Purpose::Replay => match tokens.authority(name, Scope::Fork, execution.clone()) {
            Err(e) if e.code == ErrorCode::ScopeMissing => {
                tokens.authority(name, Scope::Propose, execution)?
            }
            other => other?,
        },
    };
    if no_pii {
        Ok(lease)
    } else {
        tokens.authority(name, Scope::PiiRead, lease)
    }
}

fn unconfirmed(from: NodeId, term: Option<u64>, status: &GroupStatus) -> (u16, Bytes) {
    tracing::warn!(
        leader = from,
        requested_term = ?term,
        local_term = status.term,
        role = ?status.role,
        live_leader = ?status.live_leader,
        "refused cluster replay: cannot confirm shard 0's leader"
    );
    (409, Bytes::from_static(b"NOT_LEADER"))
}

pub(super) async fn serve(ctx: &Ctx, cluster: &str, from: NodeId, body: Bytes) -> (u16, Bytes) {
    let status = ctx.member.status();
    if status.live_leader.is_none() {
        return unconfirmed(from, None, &status);
    }
    if status.live_leader != Some(from) {
        return (403, Bytes::from_static(b"not the shard 0 leader"));
    }
    let Ok(work) = Work::decode(&body) else {
        return (400, Bytes::from_static(b"invalid replay assignment"));
    };
    drop(body);
    if from != work.leader() || work.member() != ctx.member.id {
        return (403, Bytes::from_static(b"wrong replay sender or receiver"));
    }
    let term = work.term();
    let refused = |e: ApiError| {
        if e.code == ErrorCode::NotLeader {
            unconfirmed(from, Some(term), &ctx.member.status())
        } else {
            (403, Bytes::from(e.code.to_string()))
        }
    };
    let lease = match authority(ctx, &work) {
        Ok(lease) => lease,
        Err(e) => return refused(e),
    };
    let result = tokio::select! {
        biased;
        () = lease.cancelled() => return refused(lease.check().err().unwrap_or_else(superseded)),
        result = execute(ctx, cluster, work, &lease) => result,
    };
    if let Err(e) = lease.check() {
        return refused(e);
    }
    match result {
        Ok(body) if body.len() <= MAX_BODY => (200, Bytes::from(body)),
        Ok(_) => (413, Bytes::from_static(b"replay result too large")),
        Err(e) => {
            tracing::warn!(
                leader = from,
                error = format!("{e:#}"),
                "cannot replay a cluster replay assignment on this member"
            );
            (
                503,
                Bytes::from_static(b"cannot replay this window on this member"),
            )
        }
    }
}

async fn execute(
    ctx: &Ctx,
    cluster: &str,
    work: Work,
    authority: &AuthLease,
) -> anyhow::Result<Vec<u8>> {
    reached(&ctx.member, &work.ends()?)
        .await
        .map_err(|e| anyhow::anyhow!(e.message))?;
    let p = &ctx.prerequisites;
    let leader = work.leader();
    let sealing = work.sealing();
    let node = ctx.running.node(0);
    if leader == ctx.member.id {
        ensure!(node.as_ref().is_some_and(|n| n.sealer().is_on() == sealing));
    }
    let master = p.master().await.map_err(anyhow::Error::msg)?;
    let expected = work.privacy_stamp()?;
    p.keystore.wait_for_copy(leader).await?;
    let store = p.slot.get().map(|keys| keys.store());
    let sealer = if store.is_some() {
        Sealer::shared(p.slot.clone())
    } else {
        ensure!(!sealing && node.is_none() && !ctx.data.join("keys/keystore.db").try_exists()?);
        Sealer::plain()
    }
    .with_pseudonyms(Pseudonyms::new(master)?)
    .with_clock(ctx.env.clock.clone());
    sealer.set_on(sealing);
    let privacy = ForkPrivacy {
        sealer: Arc::new(sealer),
        no_pii: work.no_pii(),
    };
    let secrets = if let Some(node) = &node {
        node.secrets().cloned()
    } else if ctx.data.join("keys/secrets.db").try_exists()? {
        Some(ctx.handle.link.secrets().await?)
    } else {
        None
    };
    let pinned = replay_pinned(&ctx.data)?;
    let history = ClusterHistory {
        env: &ctx.env,
        data: &ctx.data,
        cluster_id: cluster,
        shards: ctx.member.shards(),
        pinned: &pinned,
        history: ctx.template.storage.as_ref().context("no storage")?.history,
        privacy: &privacy,
        committed: &|shard| committed(&ctx.member, shard),
    };
    let scratch = tempfile::Builder::new()
        .prefix("replay-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(ctx.data.join(super::DIR))?;
    let free = ctx.env.fs.available(scratch.path().to_owned()).await?;
    let config = ctx.template.blobs.as_ref().context("no blob store")?;
    let mut files = Vec::new();
    let mut floors = Vec::new();
    let mut stores = Vec::with_capacity(history.shards as usize);
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    for shard in 0..history.shards {
        let leases = if let Some(node) = ctx.running.node(shard) {
            let store = node.blob_store().context("missing shard blob store")?;
            let floor = store.leases().floor("replay", 0);
            floor.keep_alive(&ctx.env);
            floors.push(floor);
            Some(store.leases().clone())
        } else {
            files.push(
                tokio::time::timeout_at(deadline, ctx.files[shard as usize].lock())
                    .await
                    .with_context(|| {
                        format!("shard {shard}: a snapshot copy or a starting node kept its files")
                    })?,
            );
            None
        };
        let store = BlobStore::replay(
            ctx.env.clone(),
            &shard_data(&ctx.data, shard),
            StoreConfig {
                reserve: config.disk_reserve,
                lease_ttl: config.lease_ttl,
                ..StoreConfig::default()
            },
            scratch.path().join(shard.to_string()),
            leases,
        );
        store.set_free(free);
        stores.push(store);
    }
    let result = work
        .execute(
            &history,
            &ctx.handle.code,
            secrets,
            |shard| stores.get(shard as usize).cloned(),
            authority,
        )
        .await?;
    kronik_sched::test_hold(
        ctx.template.test_hold.as_ref(),
        &ctx.env.fs,
        kronik_sched::HoldPoint::ReplayReply,
        ctx.env.clock.as_ref(),
    )
    .await;
    p.keystore.wait_for_copy(leader).await?;
    if store != p.slot.get().map(|keys| keys.store()) {
        ensure!(store.is_some(), "a plain replay acquired a keystore");
        check_privacy(&privacy, expected, sealing)?;
    }
    ensure!(node.as_ref().is_none_or(|n| n.sealer().is_on() == sealing));
    Ok(result)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use kronik_api::tokens::{Change, TokenStore};

    #[tokio::test]
    async fn only_unspecified_work_can_use_either_replay_scope() {
        let root = tempfile::tempdir().unwrap();
        let (member, _) = crate::cluster::tests::first_member(root.path()).await;
        let execution: AuthLease = Arc::new(Assignment {
            leader: member.id,
            term: member.status().term,
            member,
        });
        let path = root.path().join("keys/tokens.db");
        let store = TokenStore::open_file(&path).unwrap();
        let change = Change {
            wall_ms: 1,
            by: "unix:uid=0",
            reason: "test",
        };
        for scope in [Scope::Fork, Scope::Propose, Scope::Promote] {
            store
                .create(
                    scope.as_str(),
                    [scope].into(),
                    [scope as u8; 32],
                    &change,
                    false,
                )
                .unwrap();
        }
        let tokens = Arc::new(TokenCopy::new(path));
        tokens.reload().unwrap();
        let lease = |name, purpose, masked| {
            token_authority(&tokens, name, purpose, masked, execution.clone())
        };
        for (name, purpose) in [
            ("fork", Purpose::Fork),
            ("propose", Purpose::Propose),
            ("promote", Purpose::Promote),
        ] {
            let authorized = lease(name, purpose, true).unwrap();
            assert_eq!(authorized.principal(), Some(Principal::Token(name.into())));
            assert_eq!(
                lease(name, purpose, false).err().unwrap().code,
                ErrorCode::ScopeMissing
            );
            assert_eq!(
                lease(name, Purpose::Replay, true).is_ok(),
                name != "promote"
            );
            for other in ["fork", "propose", "promote"] {
                if other != name {
                    assert_eq!(
                        lease(other, purpose, true).err().unwrap().code,
                        ErrorCode::ScopeMissing
                    );
                }
            }
        }
        let promotion = lease("promote", Purpose::Promote, true).unwrap();
        store.revoke("promote", &change, false).unwrap();
        tokens.reload().unwrap();
        assert_eq!(
            promotion.check().unwrap_err().code,
            ErrorCode::Unauthenticated
        );
    }
}
