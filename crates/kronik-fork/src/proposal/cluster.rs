use super::*;
use crate::cluster::{ClusterHistory, ClusterWindow, privacy_stamp};
use crate::diff::ClusterDiff;
use crate::privacy::ForkPrivacy;
use crate::replay::cluster::distributed::{Pool, Purpose, RETRY};

mod rebase;

pub(super) fn markdown(mut text: String, d: &diff::Diff, bytes: &[u8]) -> Vec<u8> {
    if d.base.cluster.is_some() {
        text.push_str(&format!("\nDiff hash: `{}`\n", diff::diff_hash(bytes)));
    }
    text.into_bytes()
}

pub(super) fn shards(saved: &Saved) -> ShardCoverage {
    let count = saved.count();
    ShardCoverage {
        count,
        replayed: (0..count).collect(),
    }
}

fn stale(reason: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        ErrorCode::ProposalStale,
        format!("cluster verification failed: {reason}"),
    )
    .with_hint("Check each shard's leadership and retention, then run kronik propose again.")
}

fn replay_failure(error: replay::ReplayError) -> ApiError {
    match error {
        replay::ReplayError::Prerequisite(ErrorCode::NotLeader) => {
            ApiError::new(ErrorCode::NotLeader, "cluster replay leadership changed")
        }
        replay::ReplayError::Unavailable(message) => ApiError::new(ErrorCode::Unavailable, message)
            .with_hint("Check the cluster members and retry on the leader of shard 0."),
        other => replay_error(other),
    }
}

pub(super) struct Run<'a> {
    proposals: &'a Proposals,
    member: &'a dyn Coordinator,
    topology: &'a Topology,
    shards: u32,
    privacy: ForkPrivacy,
}

struct Evidence {
    saved: Saved,
    report: ClusterDiff,
    sampled: BTreeSet<(u32, Lsn)>,
    turns: Vec<crate::ForkTurn>,
    epoch: u64,
    privacy: blake3::Hash,
    staging: Vec<Vec<pb::state_rebase::Part>>,
    scratch: Option<rebase::Scratch>,
}

impl Evidence {
    fn update(&mut self, meta: &mut Proposal) -> Result<(), ApiError> {
        let d = &mut self.report.diff;
        if let Some(info) = &mut meta.rebase {
            info.irreversible_effects = d.irreversible.as_ref().map_or(0, |i| i.count);
        }
        meta.manifest = Some(self.saved.clone());
        meta.cluster = d.base.cluster.clone();
        meta.cluster_sampled = Some(std::mem::take(&mut self.sampled));
        meta.verified_through_lsn = d.summary.verified_through_lsn;
        meta.diff_hash.clone_from(&self.report.hash);
        meta.summary = serde_json::to_value(&d.summary).map_err(internal)?;
        if !meta.plain_fork {
            meta.additional_effect_targets = std::mem::take(&mut d.effects.additional_targets);
            meta.policy = serde_json::to_value(&self.report.policy).map_err(internal)?;
            meta.status = if meta.policy["outcome"] == "deny" {
                "rejected"
            } else {
                "evaluated"
            }
            .into();
        }
        Ok(())
    }
}

impl Run<'_> {
    fn history<'a>(
        &'a self,
        committed: &'a (dyn Fn(u32) -> Option<Lsn> + Sync),
    ) -> ClusterHistory<'a> {
        ClusterHistory {
            env: self.proposals.node.env(),
            data: &self.proposals.data,
            cluster_id: &self.topology.cluster_id,
            shards: self.shards,
            pinned: &self.topology.pinned,
            history: self.topology.history,
            privacy: &self.privacy,
            committed,
        }
    }

    fn current(&self) -> bool {
        self.member
            .current(self.topology.leader, self.topology.term)
    }

    async fn heads(&self) -> Result<Vec<Lsn>, ApiError> {
        let heads = self.member.heads().await?;
        if !self.current() || heads.len() != self.shards as usize {
            return Err(stale("leadership changed or a shard was lost"));
        }
        Ok(heads)
    }

    pub(super) async fn capture(&self, start: Start, to: Point) -> Result<ClusterWindow, ApiError> {
        let heads = self.heads().await?;
        self.history(&|s| heads.get(s as usize).copied())
            .capture(start, to)
            .await
    }

    async fn resume(&self, saved: &Saved, to: Point) -> Result<ClusterWindow, ApiError> {
        let heads = self.heads().await?;
        self.history(&|s| heads.get(s as usize).copied())
            .resume(saved.clone(), Some(to))
            .await
    }

    fn check(&self, evidence: &Evidence, authority: &AuthLease) -> Result<(), ApiError> {
        authority.check()?;
        if !self.current() || privacy_stamp(&self.privacy)? != evidence.privacy {
            return Err(stale("leadership or privacy history changed during replay"));
        }
        Ok(())
    }

    async fn replay(
        &self,
        meta: &Proposal,
        window: ClusterWindow,
        job: JobSpec<'_>,
    ) -> Result<Evidence, ApiError> {
        let props = self.proposals;
        let node = &props.node;
        let saved = window.saved.clone();
        let epoch = window.end.epoch;
        let privacy = window.privacy_stamp;
        let kinds = props.overrides(&meta.kind_versions()?)?;
        let scratch = if meta.rebase.is_some() && node.blob_store().is_some() {
            Some(rebase::Scratch::new(props)?)
        } else {
            None
        };
        let replay = window
            .into_replay(
                &meta.id,
                node.code(),
                &kinds,
                node.secrets().cloned(),
                |shard| match &scratch {
                    Some(dir) => dir.store(props, shard),
                    None => node.blob_store().cloned(),
                },
            )
            .map_err(replay_failure)?;
        let members = &self.topology.members;
        let pool = Pool {
            env: node.env(),
            leader: self.topology.leader,
            term: self.topology.term,
            members: &members[..members.len().min(job.workers)],
            authority: job.authority,
            current: &|| self.current(),
        };
        let slot = props.replay_pool.lock().await;
        let (replay, trees, continuous, staging) = if meta.rebase.is_some() {
            let replay = replay.for_rebase();
            let (trees, continuous, staging) = Box::pin(replay.rebase(&meta.options))
                .await
                .map_err(replay_failure)?;
            (replay, trees, continuous, staging)
        } else {
            let results = replay
                .distributed_job(
                    &pool,
                    node.code(),
                    &meta.options,
                    job.purpose,
                    job.progress,
                    |member, body| self.member.rpc(member, body),
                )
                .await
                .map_err(replay_failure)?;
            (
                replay,
                results.isolated.unwrap_or_default(),
                results.continuous.unwrap_or_default(),
                Vec::new(),
            )
        };
        drop(slot);
        let sampled = trees.iter().map(|tree| tree.anchor).collect();
        let mut turns = Vec::new();
        let report = replay
            .compare_with(
                meta.options.clone(),
                &props.rules()?.0,
                trees,
                continuous,
                |batch| {
                    if !job.dry_run {
                        turns.append(batch);
                    }
                },
            )
            .map_err(replay_failure)?;
        let evidence = Evidence {
            saved,
            report,
            sampled,
            turns,
            epoch,
            privacy,
            staging,
            scratch,
        };
        self.check(&evidence, job.authority)?;
        Ok(evidence)
    }

    /// Rounds until every shard is within `promote.max_gap` of its head
    /// (ADR 0220). A round that a member or a shard's leadership could not
    /// run (`UNAVAILABLE`) runs again, and `refused` keeps its error. Each
    /// round rebuilds the window from the proposal's start, so two rounds in
    /// a row that end no closer show that a rebuild cannot get within
    /// `max_gap` under this traffic: `PROPOSAL_STALE` names the gap.
    async fn catch_up(
        &self,
        meta: &Proposal,
        saved: &Saved,
        authority: &AuthLease,
        dry_run: bool,
        refused: &mut Option<ApiError>,
    ) -> Result<(Evidence, Vec<pb::KindVersion>), ApiError> {
        let props = self.proposals;
        let kinds = meta.kind_versions()?;
        let env = props.node.env();
        let max_gap = props.max_gap.as_millis() as u64;
        let mut behind = None;
        loop {
            authority.check()?;
            let round = match self.round(meta, saved, &kinds, authority, dry_run).await {
                Err(e) if e.code == ErrorCode::Unavailable => {
                    tracing::warn!(error = %e.message, "a catch-up round could not run; it runs again");
                    *refused = Some(e);
                    env.clock.sleep(RETRY).await;
                    continue;
                }
                round => round?,
            };
            let Some((evidence, pinned, gap)) = round else {
                env.clock.sleep(Duration::from_millis(20)).await;
                continue;
            };
            match gap {
                Some((_, ms)) if ms <= max_gap => return Ok((evidence, pinned)),
                Some((shard, ms)) if behind.is_some_and(|before| ms >= before) => {
                    return Err(stale(format!(
                        "shard {shard} is still {:?} of root inputs behind its head after \
                         two catch-up rounds, and promote.max_gap is {:?}",
                        Duration::from_millis(ms),
                        props.max_gap
                    ))
                    .with_hint(
                        "Each catch-up round rebuilds the window from the proposal's start, \
                         so under steady traffic it ends about as far behind as it takes. \
                         Raise [promote] max_gap in kronik.toml above that, then propose again.",
                    ));
                }
                gap => behind = gap.map(|(_, ms)| ms),
            }
        }
    }

    /// One catch-up round through the current heads: its evidence, the
    /// kinds it pins and the gap after it (`Plan::gap`); `None` while the
    /// heads' cut is not closed.
    async fn round(
        &self,
        meta: &Proposal,
        saved: &Saved,
        kinds: &[pb::KindVersion],
        authority: &AuthLease,
        dry_run: bool,
    ) -> Result<Option<(Evidence, Vec<pb::KindVersion>, Option<(u32, u64)>)>, ApiError> {
        let props = self.proposals;
        let window = self.resume(saved, Point::Head).await.map_err(|e| {
            if e.code == ErrorCode::BadRequest {
                stale(e.message)
            } else {
                e
            }
        })?;
        if window.end.shortened {
            return Ok(None);
        }
        let pinned = props.pins(meta, kinds, &window.shards[0])?;
        props.node.check_pins(&pinned)?;
        let evidence = self
            .replay(
                meta,
                window,
                JobSpec {
                    purpose: Purpose::Promote,
                    workers: props.workers,
                    progress: None,
                    authority,
                    dry_run,
                },
            )
            .await?;
        if evidence.report.diff.base.cluster.as_ref() != Some(&evidence.saved.coverage(true)) {
            return Err(stale("not every shard was verified through its end"));
        }
        let heads = self.heads().await?;
        let committed = |s: u32| heads.get(s as usize).copied();
        let gap = self.history(&committed).gap(&evidence.saved).await?;
        Ok(Some((evidence, pinned, gap)))
    }
}

struct JobSpec<'a> {
    purpose: Purpose,
    workers: usize,
    progress: Option<&'a replay::Progress>,
    authority: &'a AuthLease,
    dry_run: bool,
}

impl Proposals {
    pub(super) fn initial(&self, p: &Prepared) -> Proposal {
        let manifest = p.cluster.as_ref().map(|(_, saved)| saved.clone());
        Proposal {
            id: p.id.clone(),
            fork: p.id.clone(),
            status: "running".into(),
            fork_lsn: p.fork_lsn,
            created_lsn: p.head,
            verified_through_lsn: p.fork_lsn,
            options: p.options.clone(),
            kinds: p.kinds.iter().map(encode_kind).collect(),
            reason: p.reason.clone(),
            unchanged: p.unchanged.iter().map(encode_kind).collect(),
            window_cut: p.window_cut.clone(),
            shards: Some(
                manifest
                    .as_ref()
                    .map_or_else(|| ShardCoverage::of(&self.node), shards),
            ),
            cluster: manifest.as_ref().map(|s| s.coverage(false)),
            manifest,
            ..Default::default()
        }
    }

    pub(super) fn pins(
        &self,
        meta: &Proposal,
        kinds: &[pb::KindVersion],
        index: &ProductionIndex,
    ) -> Result<Vec<pb::KindVersion>, ApiError> {
        let mut pinned = meta.unchanged_versions()?;
        let at_creation = index.kinds_at(meta.created_lsn);
        pinned.extend(kinds.iter().map(|k| {
            if self
                .node
                .deployed(&k.kind)
                .is_some_and(|d| d.code_hash == k.code_hash)
            {
                return k.clone();
            }
            at_creation
                .get(&k.kind)
                .cloned()
                .unwrap_or_else(|| pb::KindVersion {
                    kind: k.kind.clone(),
                    ..Default::default()
                })
        }));
        Ok(pinned)
    }

    fn coordinator(&self) -> Result<&dyn Coordinator, ApiError> {
        self.cluster
            .as_deref()
            .ok_or_else(|| stale("no cluster replay coordinator"))
    }

    pub(super) fn cluster_run<'a>(
        &'a self,
        topology: &'a Topology,
        no_pii: bool,
    ) -> Result<Run<'a>, ApiError> {
        Ok(Run {
            proposals: self,
            member: self.coordinator()?,
            topology,
            shards: self
                .node
                .cluster_shards()
                .ok_or_else(|| stale("missing shard map"))?,
            privacy: self.privacy(no_pii),
        })
    }

    pub(super) async fn execute_cluster(
        &self,
        p: &Prepared,
        topology: &Topology,
        saved: &Saved,
        progress: Option<Arc<replay::Progress>>,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<Proposal, ApiError> {
        let run = self.cluster_run(topology, p.options.no_pii)?;
        let window = run
            .history(&|s| run.member.committed(s))
            .resume(saved.clone(), None)
            .await?;
        let mut meta = self.initial(p);
        let mut evidence = run
            .replay(
                &meta,
                window,
                JobSpec {
                    purpose: Purpose::Propose,
                    workers: p.workers,
                    progress: progress.as_deref(),
                    authority: &authority,
                    dry_run,
                },
            )
            .await?;
        evidence.update(&mut meta)?;
        if !dry_run {
            self.save_cluster(&meta, &evidence).await?;
            self.entries.lock().await.by_id.insert(
                meta.id.clone(),
                Entry {
                    meta: meta.clone(),
                    live: None,
                },
            );
        }
        Ok(meta)
    }

    pub(super) async fn replay_cluster_fork(
        &self,
        entry: &mut Entry,
        to: Option<Lsn>,
        options: DiffOptions,
        workers: Option<usize>,
        authority: AuthLease,
    ) -> Result<Proposal, ApiError> {
        let topology = self.coordinator()?.topology()?;
        let run = self.cluster_run(&topology, options.no_pii)?;
        let mut meta = entry.meta.clone();
        meta.options = options;
        let saved = meta
            .manifest
            .as_ref()
            .ok_or_else(|| stale("missing fork cut"))?;
        let window = run
            .resume(saved, to.map_or(Point::Head, Point::Lsn))
            .await?;
        let mut evidence = run
            .replay(
                &meta,
                window,
                JobSpec {
                    purpose: Purpose::Fork,
                    workers: self.replay_workers(workers),
                    progress: None,
                    authority: &authority,
                    dry_run: false,
                },
            )
            .await?;
        evidence.update(&mut meta)?;
        self.save_cluster(&meta, &evidence).await?;
        entry.meta = meta.clone();
        Ok(meta)
    }

    async fn save_cluster(&self, meta: &Proposal, evidence: &Evidence) -> Result<(), ApiError> {
        let ids = sample_ids(&evidence.report.diff);
        let selected: BTreeSet<_> = evidence
            .turns
            .iter()
            .filter(|t| ids.contains(&t.id))
            .filter_map(|t| trace_key(&t.id, &t.record))
            .collect();
        let fence = self.node.fork_seal_fence().await;
        let mut lines = BTreeMap::<Lsn, Vec<u8>>::new();
        for t in &evidence.turns {
            let Some(key) = trace_key(&t.id, &t.record) else {
                continue;
            };
            if !selected.contains(&key) {
                continue;
            }
            let mut record = Record::TurnRecord(shown_record(t));
            self.node
                .seal_fork_record_fenced(&fence, &mut record, self.fork_born(t))
                .await?;
            if let Record::TurnRecord(turn) = record {
                let root = trace_root(&t.id).unwrap_or_default();
                lines
                    .entry(root)
                    .or_default()
                    .extend(turn_index::isolated_line(
                        &t.id,
                        root,
                        &turn.encode_to_vec(),
                    ));
            }
        }
        let dir = self.dir(&meta.id);
        std::fs::create_dir_all(&dir).map_err(internal)?;
        turn_index::write_isolated(&dir, &lines.into_iter().collect::<Vec<_>>())?;
        self.save(meta, Some(&evidence.report.bytes))
    }

    pub(super) async fn saved_tree(
        &self,
        fork: &str,
        id: &str,
    ) -> Result<Option<ForkTree>, ApiError> {
        let local = isolated_id(id);
        let root = local
            .map(|(_, root, _)| root)
            .or_else(|| trace_root(id))
            .unwrap_or_default();
        let Some(text) = turn_index::isolated_lines(self.node.env(), &self.dir(fork), root).await
        else {
            return Ok(None);
        };
        let mut turns = Vec::new();
        for line in text.lines() {
            let v: Value = serde_json::from_str(line).map_err(internal)?;
            if v["root_lsn"].as_u64() != Some(root) {
                continue;
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(v["record"].as_str().unwrap_or_default())
                .map_err(internal)?;
            let turn = pb::TurnRecord::decode(bytes.as_slice()).map_err(internal)?;
            let name = v["id"].as_str().unwrap_or_default();
            let lsn = name
                .rsplit(':')
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or_default();
            turns.push((name.to_owned(), lsn, turn));
        }
        let Some(target) = turns.iter().find(|t| t.0 == id).map(|t| t.2.clone()) else {
            return Ok(None);
        };
        if local.is_none() {
            let key = trace_key(id, &target);
            turns.retain(|(turn_id, _, t)| trace_key(turn_id, t) == key);
        }
        Ok(Some(ForkTree { target, turns }))
    }

    fn approved_cluster(&self, meta: &Proposal, evidence: &Evidence) -> Result<bool, ApiError> {
        let Some(a) = &meta.approved else {
            return Ok(false);
        };
        let recorded = self.approvals(&meta.id)?.into_iter().any(|(lsn, record)| {
            lsn == a.lsn
                && a.diff_hash == format!("b3:{}", kronik_core::ids::hex(&record.diff_hash))
                && record
                    .audit
                    .is_some_and(|audit| !audit.reason.trim().is_empty())
        });
        Ok(recorded
            && meta
                .cluster_sampled
                .as_ref()
                .is_some_and(|sampled| covers(a, &evidence.report.diff, meta, sampled)))
    }

    pub(super) async fn promote_cluster(
        &self,
        entry: &mut Entry,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<PromoteResult, ApiError> {
        let result = self.switch_cluster(entry, audit, dry_run, authority).await;
        if !dry_run
            && result
                .as_ref()
                .is_err_and(|e| e.code == ErrorCode::ProposalStale)
        {
            entry.meta.status = "stale".into();
            self.save(&entry.meta, None)?;
        }
        result
    }

    async fn switch_cluster(
        &self,
        entry: &mut Entry,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<PromoteResult, ApiError> {
        let mut meta = entry.meta.clone();
        let saved = meta
            .manifest
            .as_ref()
            .ok_or_else(|| stale("the saved proposal lacks a full-cluster replay"))?;
        if meta.cluster.as_ref() != Some(&saved.coverage(true))
            || meta.shards.as_ref() != Some(&shards(saved))
        {
            return Err(stale("the saved proposal does not cover every shard"));
        }
        let bytes = std::fs::read(self.dir(&meta.id).join("diff.json")).map_err(stale)?;
        let previous: diff::Diff = serde_json::from_slice(&bytes).map_err(stale)?;
        if diff::diff_hash(&bytes) != meta.diff_hash
            || previous.base.cluster != meta.cluster
            || previous.proposal_id.as_ref() != Some(&meta.id)
        {
            return Err(stale("the saved diff does not match the proposal"));
        }
        if audit.reason.trim().is_empty() {
            return Err(ApiError::new(
                ErrorCode::ReasonRequired,
                "promotion needs a non-empty reason",
            ));
        }
        authority.check()?;
        let topology = self.coordinator()?.topology()?;
        if let Some(info) = &meta.rebase {
            self.check_newest(info.rolled_back_epoch)?;
        }
        let run = self.cluster_run(&topology, meta.options.no_pii)?;
        let mut refused = None;
        let caught = self
            .node
            .env()
            .timeout(
                self.catch_up_timeout,
                Box::pin(run.catch_up(&meta, saved, &authority, dry_run, &mut refused)),
            )
            .await;
        let (mut evidence, pinned) = caught.map_err(|_| {
            let last = refused.map_or_else(String::new, |e: ApiError| {
                format!("; the last round that could not run: {}", e.message)
            });
            stale(format!(
                "catch-up did not converge within {:?}{last}",
                self.catch_up_timeout
            ))
        })??;
        run.check(&evidence, &authority)?;
        evidence.update(&mut meta)?;
        self.judge_cluster(entry, &mut meta, &evidence, dry_run)
            .await?;
        if meta.rebase.is_some() {
            return Box::pin(run.switch_rebase(entry, meta, evidence, audit, dry_run, authority))
                .await;
        }
        let id = &meta.id;
        run.check(&evidence, &authority)?;
        let kinds = meta.kind_versions()?;
        let verified = meta.verified_through_lsn;
        let (epoch, lsn, unverified_inputs) = self
            .node
            .switch_cluster_code(
                CodeSwitch {
                    kinds: kinds.clone(),
                    pinned,
                    cause: pb::DeploymentCause::Promote,
                    verified_through_lsn: verified,
                    proposal_id: id.clone(),
                    rollback_of_epoch: 0,
                },
                evidence.saved.ends(),
                evidence.epoch,
                audit,
                dry_run,
                authority,
            )
            .await?;
        if !dry_run {
            entry.meta.status = "promoted".into();
            entry.meta.promoted = Some(Promoted { epoch, lsn });
            self.save(&entry.meta, None)?;
        }
        Ok(PromoteResult {
            epoch,
            lsn,
            verified_through_lsn: verified,
            unverified_inputs,
            warnings: connection_warnings(&self.node, &kinds),
            kinds,
            cluster: meta.cluster,
            diff_hash: meta.diff_hash,
            policy: meta.policy,
            rebase: None,
        })
    }

    async fn judge_cluster(
        &self,
        entry: &mut Entry,
        meta: &mut Proposal,
        evidence: &Evidence,
        dry_run: bool,
    ) -> Result<(), ApiError> {
        let verdict = match meta.policy["outcome"].as_str() {
            Some("allow") if meta.rebase.is_none() => Ok(()),
            Some("allow" | "require_approval") if self.approved_cluster(meta, evidence)? => {
                meta.status = "approved".into();
                Ok(())
            }
            Some("allow" | "require_approval") => Err(meta.approval_required(dry_run)),
            _ => Err(ApiError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "the policy denies proposal {}: {}",
                    meta.id,
                    fired_names(&meta.policy)
                ),
            )),
        };
        if !dry_run {
            self.save_cluster(meta, evidence).await?;
            entry.meta = meta.clone();
        }
        verdict
    }
}

fn trace_root(id: &str) -> Option<Lsn> {
    id.rsplit_once(":r")?
        .1
        .split_once('-')?
        .1
        .split_once('.')?
        .0
        .parse()
        .ok()
}

fn trace_key<'a>(id: &str, turn: &'a pb::TurnRecord) -> Option<(bool, &'a str)> {
    Some((trace_root(id).is_some(), &turn.causal_key.as_ref()?.root))
}

pub(super) fn covers(
    a: &Approved,
    d: &diff::Diff,
    meta: &Proposal,
    sampled: &BTreeSet<(u32, Lsn)>,
) -> bool {
    let Some(approved) = a.cluster.as_ref() else {
        return false;
    };
    let Some(current) = &d.base.cluster else {
        return false;
    };
    (a.outcome == "require_approval"
        || (meta.rebase.is_some() && a.outcome == "allow" && meta.policy["outcome"] == "allow"))
        && approved.windows.len() == current.windows.len()
        && approved
            .windows
            .iter()
            .zip(&current.windows)
            .all(|(old, new)| {
                old.shard == new.shard
                    && old.fork_lsn == new.fork_lsn
                    && old.to_lsn == old.verified_through_lsn
                    && old.to_lsn <= new.to_lsn
            })
        && (a.diff_hash == meta.diff_hash
            || a.cluster_sampled
                .as_ref()
                .is_some_and(|s| s.is_subset(sampled)))
        && meta
            .changed_targets(d, &meta.diff_hash)
            .is_subset(&a.targets)
}
