//! A reviewed M18 window, installed as one M13 state replacement (ADR 0233).
use super::*;
use kronik_blob::{BlobMeta, BlobStore, Space, StoreConfig};
use kronik_core::authority::Principal;
use kronik_sched::{RebaseCommand, RebaseOp, RebaseStage};
use pb::state_rebase::Part;
use std::path::PathBuf;

/// Each replay reads that shard's local replica, never another shard's main.
pub(super) struct Scratch(PathBuf);

impl Scratch {
    pub(super) fn new(props: &Proposals) -> Result<Self, ApiError> {
        let path = props
            .data
            .join(format!("rebase-{}", random_id(props.node.env())?));
        std::fs::create_dir(&path).map_err(internal)?;
        Ok(Self(path))
    }

    pub(super) fn store(&self, props: &Proposals, shard: u32) -> Option<Arc<BlobStore>> {
        let store = props.node.blob_store()?;
        let data = if shard == 0 {
            props.data.clone()
        } else {
            props.data.join("shards").join(shard.to_string())
        };
        Some(BlobStore::replay(
            props.node.env().clone(),
            &data,
            StoreConfig {
                lease_ttl: store.lease_ttl(),
                ..Default::default()
            },
            self.0.join(shard.to_string()),
            (shard == 0).then(|| store.leases().clone()),
        ))
    }

    async fn publish(
        &self,
        node: &Node,
        cmd: &RebaseCommand,
    ) -> Result<Option<kronik_blob::Lease>, ApiError> {
        let Some(store) = node.blob_store() else {
            return Ok(None);
        };
        let refs = cmd.blobs();
        if refs.is_empty() {
            return Ok(None);
        }
        let space = Space::Scratch(self.0.join(cmd.shard.to_string()));
        let lease = store.leases().take("rebase");
        lease.keep_alive(node.env());
        let mut ids = BTreeSet::new();
        for blob in refs {
            let meta = BlobMeta::from_pb(blob).map_err(internal)?;
            if !ids.contains(&meta.id)
                && store.contains(&space, &meta.id).await.map_err(internal)?
            {
                store
                    .import(&space, &Space::Main, &meta, &lease)
                    .await
                    .map_err(internal)?;
                ids.insert(meta.id);
            }
        }
        store
            .ensure_durable(&Space::Main, &ids.into_iter().collect::<Vec<_>>())
            .await
            .map_err(internal)?;
        Ok(Some(lease))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!(error = %e, "removing rebase scratch space");
        }
    }
}

impl Proposals {
    pub(in crate::proposal) async fn create_cluster_rebase(
        &self,
        req: RebaseRequest,
        kinds: Vec<pb::KindVersion>,
        authority: AuthLease,
    ) -> Result<(Proposal, bool), ApiError> {
        let topology = self.coordinator()?.topology()?;
        let run = self.cluster_run(&topology, req.options.no_pii)?;
        let window = run
            .capture(Start::BeforeDeployment(req.epoch), Point::Head)
            .await?;
        let (base_lsn, head) = window.saved.zero();
        let id = format!("r-{}", &random_id(self.node.env())?[..12]);
        let mut meta = Proposal {
            fork: id.clone(),
            id,
            fork_lsn: base_lsn,
            created_lsn: head,
            options: req.options,
            kinds: kinds.iter().map(encode_kind).collect(),
            shards: Some(shards(&window.saved)),
            reason: req.audit.reason,
            rebase: Some(RebaseInfo {
                rolled_back_epoch: req.epoch,
                base_lsn,
                irreversible_effects: 0,
                switch_lsn: None,
            }),
            ..Default::default()
        };
        let mut evidence = run
            .replay(
                &meta,
                window,
                JobSpec {
                    purpose: Purpose::Propose,
                    authority: &authority,
                    workers: self.replay_workers(req.workers),
                    progress: None,
                    dry_run: req.dry_run,
                },
            )
            .await?;
        evidence.update(&mut meta)?;
        if !req.dry_run {
            self.save_cluster(&meta, &evidence).await?;
            self.entries.lock().await.by_id.insert(
                meta.id.clone(),
                Entry {
                    meta: meta.clone(),
                    live: None,
                },
            );
        }
        Ok((meta, req.dry_run))
    }
}

struct Attempt<'a> {
    id: String,
    term: u64,
    token: String,
    audit: pb::Audit,
    authority: &'a AuthLease,
    node: &'a Node,
}

impl Attempt<'_> {
    fn commands(
        &self,
        meta: &Proposal,
        evidence: &Evidence,
    ) -> Result<Vec<RebaseCommand>, ApiError> {
        let info = meta
            .rebase
            .as_ref()
            .ok_or_else(|| stale("missing rollback epoch"))?;
        let coverage = meta
            .cluster
            .as_ref()
            .ok_or_else(|| stale("missing shard windows"))?;
        if coverage.windows.len() != evidence.staging.len() || evidence.epoch != self.node.epoch() {
            return Err(stale("incomplete replay or epoch changed"));
        }
        let deployment = pb::Deployment {
            epoch: evidence.epoch + 1,
            kinds: meta.kind_versions()?,
            cause: pb::DeploymentCause::Rollback as i32,
            verified_shards: coverage
                .windows
                .iter()
                .map(|w| w.verified_through_lsn)
                .collect(),
            proposal_id: meta.id.clone(),
            rollback_of_epoch: info.rolled_back_epoch,
            audit: Some(self.audit.clone()),
            ..Default::default()
        };
        Ok(coverage
            .windows
            .iter()
            .zip(&evidence.staging)
            .map(|(w, parts)| {
                let turns = parts.iter().filter(|p| matches!(p, Part::Turn(_))).count() as u64;
                let sw = pb::RebaseSwitch {
                    base_lsn: w.fork_lsn,
                    rolled_back_epoch: info.rolled_back_epoch,
                    verified_through_lsn: w.verified_through_lsn,
                    turns,
                    deliveries: parts.len() as u64 - turns,
                    diff_hash: meta.diff_hash.clone(),
                    irreversible_effects: info.irreversible_effects,
                    audit: Some(self.audit.clone()),
                    deployment: Some(pb::Deployment {
                        verified_through_lsn: w.verified_through_lsn,
                        ..deployment.clone()
                    }),
                    ..Default::default()
                };
                RebaseCommand {
                    shard: w.shard,
                    op: RebaseOp::Prepare as i32,
                    attempt: self.id.clone(),
                    proposal: meta.id.clone(),
                    term: self.term,
                    epoch: evidence.epoch,
                    token: self.token.clone(),
                    switch: Some(sw),
                    ..Default::default()
                }
            })
            .collect())
    }

    async fn stage(
        &self,
        commands: &[RebaseCommand],
        evidence: &Evidence,
        previous: Option<(&RebaseStage, &Evidence)>,
    ) -> Result<(), ApiError> {
        for (i, parts) in evidence.staging.iter().enumerate() {
            let mut tail = parts.as_slice();
            if let Some((_, old)) = previous {
                tail = tail
                    .strip_prefix(old.staging[i].as_slice())
                    .ok_or_else(|| stale("the final replay changed an already staged prefix"))?;
                if tail.is_empty() {
                    continue;
                }
            }
            loop {
                self.authority.check()?;
                let mut cmd = commands[i].clone();
                cmd.op = RebaseOp::Stage as i32;
                let mut bytes = 0;
                while let Some((part, rest)) = tail.split_first() {
                    let record = pb::StateRebase {
                        rebase_id: self.id.clone(),
                        part: Some(part.clone()),
                    };
                    bytes += record.encoded_len();
                    if !cmd.records.is_empty() && bytes > 32 << 20 {
                        break;
                    }
                    cmd.records.push(record);
                    tail = rest;
                    if cmd.records.len() == 512 {
                        break;
                    }
                }
                let _lease = match &evidence.scratch {
                    Some(dir) => dir.publish(self.node, &cmd).await?,
                    None => None,
                };
                if let (0, Some((pause, _))) = (i, previous) {
                    pause.extend(cmd, self.authority.clone()).await?;
                } else {
                    self.node.send_rebase(cmd, self.authority.clone()).await?;
                }
                if tail.is_empty() {
                    break;
                }
            }
        }
        Ok(())
    }
}

impl Run<'_> {
    pub(super) async fn switch_rebase(
        &self,
        entry: &mut Entry,
        mut meta: Proposal,
        mut evidence: Evidence,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<PromoteResult, ApiError> {
        let props = self.proposals;
        let node = &props.node;
        let kinds = meta.kind_versions()?;
        let attempt = Attempt {
            id: random_id(node.env())?,
            term: self.topology.term,
            audit,
            node,
            authority: &authority,
            token: match authority.principal() {
                Some(Principal::Local) => String::new(),
                Some(Principal::Token(name)) => name,
                None => return Err(stale("cluster promotion needs the original principal")),
            },
        };
        let mut commands = attempt.commands(&meta, &evidence)?;
        let epoch = evidence.epoch + 1;
        let lsn = if dry_run {
            0
        } else {
            self.check(&evidence, &authority)?;
            attempt.stage(&commands, &evidence, None).await?;
            let pause = node
                .begin_cluster_rebase(
                    attempt.id.clone(),
                    props.rebase_max_pause,
                    authority.clone(),
                )
                .await?;
            let remaining = pause.remaining();
            let final_round = async {
                let mut changed = pause.changed(meta.verified_through_lsn).await?;
                for mut cmd in commands.iter().skip(1).cloned() {
                    cmd.op = RebaseOp::Freeze as i32;
                    cmd.remaining_ms = pause.remaining().as_millis() as u64;
                    changed |= node.send_rebase(cmd, authority.clone()).await?;
                }
                if changed {
                    let (mut last, _, _) = self
                        .round(&meta, &evidence.saved, &kinds, &authority, false)
                        .await?
                        .ok_or_else(|| stale("the drained shard heads are not a closed cut"))?;
                    last.update(&mut meta)?;
                    props.judge_cluster(entry, &mut meta, &last, false).await?;
                    commands = attempt.commands(&meta, &last)?;
                    attempt
                        .stage(&commands, &last, Some((&pause, &evidence)))
                        .await?;
                    evidence = last;
                }
                self.check(&evidence, &authority)?;
                let mut iter = commands.into_iter();
                let zero = iter.next().ok_or_else(|| stale("missing shard zero"))?;
                for cmd in iter {
                    node.send_rebase(cmd, authority.clone()).await?;
                }
                self.check(&evidence, &authority)?;
                pause.decide(zero, authority.clone()).await
            };
            let lsn = node
                .env()
                .timeout(remaining, final_round)
                .await
                .map_err(|_| {
                    ApiError::new(
                        ErrorCode::Unavailable,
                        "rebase.max_pause elapsed; check the deployment before retrying",
                    )
                })??;
            meta.status = "promoted".into();
            meta.promoted = Some(Promoted { epoch, lsn });
            if let Some(info) = &mut meta.rebase {
                info.switch_lsn = Some(lsn);
            }
            props.save(&meta, None)?;
            entry.meta = meta.clone();
            node.settle_epoch().await;
            lsn
        };
        let info = meta.rebase.ok_or_else(|| stale("missing rebase"))?;
        Ok(PromoteResult {
            epoch,
            lsn,
            verified_through_lsn: meta.verified_through_lsn,
            unverified_inputs: 0,
            warnings: connection_warnings(node, &kinds),
            kinds,
            cluster: meta.cluster,
            diff_hash: meta.diff_hash,
            policy: meta.policy,
            rebase: Some(RebaseDone {
                lsn,
                base_lsn: info.base_lsn,
                turns: evidence
                    .staging
                    .iter()
                    .flatten()
                    .filter(|p| matches!(p, Part::Turn(_)))
                    .count() as u64,
                irreversible_effects: info.irreversible_effects,
            }),
        })
    }
}
