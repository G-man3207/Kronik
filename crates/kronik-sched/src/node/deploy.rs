//! Deploys, routes, pins and code switches.
use super::*;

enum SwitchCheck {
    Ordinary,
    Watch(u64),
    Cluster {
        expected_epoch: u64,
        verified_shards: Vec<Lsn>,
    },
}

impl Node {
    /// `kronik deploy` of a kind without history.
    pub async fn deploy(
        &self,
        bytes: &[u8],
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<DeployResult, ApiError> {
        authority.check()?;
        self.check_running()?;
        let guard = self.lock_deploy_authorized(&authority).await?;
        let (hash, program, manifest) = self
            .prepare_code(bytes, !dry_run, authority.clone())
            .await?;
        let kind = manifest.kind.clone();
        let current = self.kind(&kind);
        let epoch = self.epoch.load(Ordering::Acquire);
        let config = self.config_now();
        let warnings = manifest
            .capabilities
            .iter()
            // Grants do not need a deployed kind: skip the ones in force.
            .filter(|c| match c.strip_prefix("http:") {
                Some(host) => config.http_grant(&kind, host).is_none(),
                None => config.grant(&kind, c).is_none(),
            })
            .map(|c| {
                format!(
                    "capability {c} is not granted; run: kronik grant {kind} {c} --reason '...'"
                )
            })
            .collect();
        if let Some(c) = &current {
            if c.hash == hash {
                return Ok(DeployResult {
                    dry_run,
                    unchanged: true,
                    epoch,
                    lsn: 0,
                    code_hash: hash,
                    manifest,
                    warnings,
                });
            }
            if self.store.db().kind_has_history(&kind).map_err(store_err)? {
                return Err(ApiError::new(
                    ErrorCode::VerifyRequired,
                    format!(
                        "kind {kind:?} has history; deploying new code over it needs \
                         `kronik propose` and `kronik promote`"
                    ),
                ));
            }
        }
        self.check_routes_of(&[(&kind, &manifest)])?;
        let epoch = epoch + 1;
        if dry_run {
            return Ok(DeployResult {
                dry_run,
                unchanged: false,
                epoch,
                lsn: 0,
                code_hash: hash,
                manifest,
                warnings,
            });
        }
        let version = pb::KindVersion {
            kind: kind.clone(),
            code_hash: hash.0.to_vec(),
            schema_version: manifest.schema_version,
            manifest: Some(manifest.clone()),
            code_size: bytes.len() as u64,
        };
        let record = pb::Deployment {
            epoch,
            kinds: vec![version.clone()],
            effective_lsn: 0,
            verified_through_lsn: 0,
            unverified_inputs: 0,
            verified_shards: Vec::new(),
            cause: pb::DeploymentCause::Deploy as i32,
            proposal_id: String::new(),
            rollback_of_epoch: 0,
            audit: Some(audit),
        };
        let gate = self.switch_authorized(&authority).await?;
        let lsn = self
            .finish_switch(
                guard,
                gate,
                None,
                Record::Deployment(record),
                vec![(version, program, hash)],
                epoch,
                false,
                OperationOrigin::Request(authority),
            )
            .await?;
        tracing::info!(kind = %kind, code = %hash.short(), epoch, lsn, "deployed");
        Ok(DeployResult {
            dry_run,
            unchanged: false,
            epoch,
            lsn,
            code_hash: hash,
            manifest,
            warnings,
        })
    }

    /// Compiles, checks and describes a component without deploying it
    /// (deploy and proposals). With `persist` false—a dry run—the component
    /// is only kept in memory, so a proposal replay can still run it.
    pub async fn prepare_code(
        &self,
        bytes: &[u8],
        persist: bool,
        authority: AuthLease,
    ) -> Result<(CodeHash, Arc<Program>, pb::Manifest), ApiError> {
        authority.check()?;
        let code = self.code.clone();
        let bytes = bytes.to_vec();
        self.authorized_effect(authority, move || async move {
            let loaded = if persist {
                code.add(&bytes)
            } else {
                code.check(&bytes)
            };
            let (hash, program) = loaded.map_err(|e| match e {
                CodeError::ImportNotAllowed(bad) => ApiError::new(
                    ErrorCode::ImportNotAllowed,
                    format!("the component imports {}", bad.join(", ")),
                ),
                CodeError::Invalid(m) => ApiError::new(ErrorCode::BadRequest, m),
                other => internal(other),
            })?;
            let manifest = program.describe(TurnLimits::default()).await.map_err(|m| {
                ApiError::new(ErrorCode::TurnFailed, format!("describe failed: {m}"))
            })?;
            validate_manifest(&manifest)?;
            check_connection_export(&manifest, program.handles_connections())?;
            Ok((hash, program, manifest))
        })
        .await
    }

    /// ROUTE_CONFLICT when, after `set` replaced its kinds' code, two kinds
    /// would serve one route: a kind of the set against the other deployed
    /// kinds, or two kinds of the set against each other.
    pub fn check_set_routes(&self, set: &[pb::KindVersion]) -> Result<(), ApiError> {
        let set: Vec<(&str, &pb::Manifest)> = set
            .iter()
            .filter_map(|v| Some((v.kind.as_str(), v.manifest.as_ref()?)))
            .collect();
        self.check_routes_of(&set)
    }

    fn check_routes_of(&self, set: &[(&str, &pb::Manifest)]) -> Result<(), ApiError> {
        let (_, mut routes) = self.routes();
        routes.retain(|o| !set.iter().any(|(kind, _)| o.kind == *kind));
        for (kind, manifest) in set {
            for r in &manifest.routes {
                let norm = normalize_pattern(&r.pattern);
                if let Some(other) = routes.iter().find(|o| {
                    o.kind != *kind
                        && methods_conflict(&o.method, &r.method)
                        && normalize_pattern(&o.pattern) == norm
                }) {
                    return Err(ApiError::new(
                        ErrorCode::RouteConflict,
                        format!(
                            "{} {} is already served by kind {:?} ({} {})",
                            r.method, r.pattern, other.kind, other.method, other.pattern
                        ),
                    ));
                }
            }
            routes.extend(manifest.routes.iter().map(|r| RouteEntry {
                kind: (*kind).to_owned(),
                method: r.method.clone(),
                pattern: r.pattern.clone(),
            }));
        }
        Ok(())
    }

    /// The code `kind` runs on this branch now.
    pub fn deployed(&self, kind: &str) -> Option<pb::KindVersion> {
        self.kind(kind).map(|k| k.version.clone())
    }

    /// `PROPOSAL_STALE` unless every kind runs its pinned code on main (an
    /// empty hash: the kind must not exist). [`Node::switch_code`] checks
    /// this under the deploy lock; promote also calls it before catch-up, so
    /// a stale proposal fails before it replays.
    pub fn check_pins(&self, pinned: &[pb::KindVersion]) -> Result<(), ApiError> {
        for v in pinned {
            let same = self.kind(&v.kind).map_or(v.code_hash.is_empty(), |k| {
                k.hash.0.as_slice() == v.code_hash.as_slice()
            });
            if same {
                continue;
            }
            let changed_by = self
                .store()
                .db()
                .deployments()
                .ok()
                .and_then(|ds| {
                    ds.into_iter()
                        .rev()
                        .find(|(_, d)| d.kinds.iter().any(|k| k.kind == v.kind))
                })
                .map_or_else(String::new, |(_, d)| {
                    format!(" (deployment {} changed it)", d.epoch)
                });
            let message = match CodeHash::from_slice(&v.code_hash) {
                Some(h) => format!(
                    "kind {:?} no longer runs {}, the code it ran when the proposal was made{changed_by}",
                    v.kind,
                    h.short()
                ),
                None => format!(
                    "kind {:?} did not exist when the proposal was made and now runs code{changed_by}",
                    v.kind
                ),
            };
            return Err(ApiError::new(ErrorCode::ProposalStale, message).with_hint(
                "See what changed it: kronik deployments list. Propose again: kronik propose <wasm>... --reason \"...\"",
            ));
        }
        Ok(())
    }

    /// A plain rollback cannot lower any deployed schema version. Watches
    /// preview this check; the switch runs it under the deploy lock.
    pub fn check_rollback_schemas(&self, targets: &[pb::KindVersion]) -> Result<(), ApiError> {
        let deployed = lock(&self.kinds);
        for target in targets {
            if let Some(current) = deployed.get(&target.kind)
                && target.schema_version < current.version.schema_version
            {
                return Err(ApiError::new(
                    ErrorCode::RollbackSchemaChanged,
                    format!(
                        "kind {:?} would go from schema version {} back to {}",
                        target.kind, current.version.schema_version, target.schema_version
                    ),
                ));
            }
        }
        Ok(())
    }

    /// `PROPOSAL_STALE` unless deployment `epoch` is still the last one of
    /// every pinned kind. A watch's rollback undoes the watched deployment
    /// only: a later deployment of its kinds, even of the same code, ends
    /// the watch (ADR 0024). Checked under the deploy lock.
    fn check_last_deployment(
        &self,
        epoch: u64,
        pinned: &[pb::KindVersion],
    ) -> Result<(), ApiError> {
        let kinds = self.store().db().kinds().map_err(store_err)?;
        for v in pinned {
            let last = kinds
                .iter()
                .find(|k| k.version.kind == v.kind)
                .map_or(0, |k| k.epoch);
            if last != epoch {
                return Err(ApiError::new(
                    ErrorCode::ProposalStale,
                    format!(
                        "deployment {epoch} is no longer the latest deployment of kind {:?}: \
                         deployment {last} changed it since",
                        v.kind
                    ),
                )
                .with_hint("See what changed it: kronik deployments list"));
            }
        }
        Ok(())
    }

    /// Switches a set of kinds to other code with one `Deployment` (promote,
    /// rollback): one epoch and one LSN for the whole set. Turns that start
    /// after it run the new code of every kind in the set, running turns
    /// finish with the old. Returns `(epoch, lsn, unverified_inputs)`; `lsn`
    /// is 0 for a dry run, whose count is a projection over main's state at
    /// that point. A promote counts the root inputs in
    /// `(verified_through_lsn, lsn]` under the switch gate and orders every
    /// turn-commit append below or above its own Deployment; other causes
    /// count none.
    pub async fn switch_code(
        &self,
        switch: CodeSwitch,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn, u64), ApiError> {
        authority.check()?;
        self.switch_code_impl(
            switch,
            audit,
            dry_run,
            OperationOrigin::Request(authority),
            SwitchCheck::Ordinary,
        )
        .await
    }

    /// Promotes on shard 0 at the configuration epoch used for policy judgment.
    /// `verified_shards` is indexed by shard; the returned LSN and gap are shard 0's.
    pub async fn switch_cluster_code(
        &self,
        switch: CodeSwitch,
        verified_shards: Vec<u64>,
        expected_epoch: u64,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn, u64), ApiError> {
        self.switch_code_impl(
            switch,
            audit,
            dry_run,
            OperationOrigin::Request(authority),
            SwitchCheck::Cluster {
                expected_epoch,
                verified_shards,
            },
        )
        .await
    }

    /// Configured Watch rollback only; ordinary requests cannot choose this host origin.
    pub async fn switch_code_from_guard(
        &self,
        mut switch: CodeSwitch,
        mut audit: pb::Audit,
    ) -> Result<(u64, Lsn, u64), ApiError> {
        let reason = audit
            .reason
            .strip_prefix("watch ")
            .and_then(|reason| reason.split_once(": guard `"))
            .and_then(|(watch, rest)| rest.strip_suffix("` fired").map(|guard| (watch, guard)))
            .is_some_and(|(watch, guard)| !watch.is_empty() && !guard.is_empty());
        let exact_pins = switch.kinds.len() == switch.pinned.len()
            && switch.kinds.iter().enumerate().all(|(i, kind)| {
                !switch.kinds[..i]
                    .iter()
                    .any(|previous| previous.kind == kind.kind)
                    && switch
                        .pinned
                        .iter()
                        .filter(|pin| pin.kind == kind.kind)
                        .count()
                        == 1
            });
        if switch.cause != pb::DeploymentCause::Rollback
            || switch.rollback_of_epoch == 0
            || switch.kinds.is_empty()
            || !exact_pins
            || switch
                .pinned
                .iter()
                .any(|pin| CodeHash::from_slice(&pin.code_hash).is_none())
            || !switch.proposal_id.is_empty()
            || switch.verified_through_lsn != 0
            || !reason
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "invalid configured watch rollback",
            ));
        }
        // Audit fields are metadata, never the capability selecting this fixed host path.
        switch.cause = pb::DeploymentCause::Rollback;
        audit.token_id.clear();
        audit.token_id.push_str("kronik");
        let check = SwitchCheck::Watch(switch.rollback_of_epoch);
        self.switch_code_impl(switch, audit, false, OperationOrigin::Internal, check)
            .await
    }

    pub(super) fn cluster_verified_lsn(
        &self,
        verified_shards: &[Lsn],
        zero: Lsn,
    ) -> Result<Lsn, ApiError> {
        if self
            .cluster_shards()
            .is_some_and(|n| n as usize == verified_shards.len())
            && verified_shards.first() == Some(&zero)
            && let Some(&verified) = verified_shards.get(self.cfg.shard as usize)
        {
            return Ok(verified);
        }
        Err(ApiError::new(
            ErrorCode::ProposalStale,
            "the proposal's verified positions do not cover the current cluster",
        )
        .with_hint("Propose again with a replay covering every shard."))
    }

    /// The turn-commit half of a promote, giving up when the request that
    /// asked for it goes away: no turn appends its record while this is held,
    /// so the barrier after it covers every turn that reached the log first.
    async fn hold_turn_commits(
        &self,
        origin: &OperationOrigin,
    ) -> Result<tokio::sync::OwnedRwLockWriteGuard<()>, ApiError> {
        match origin {
            OperationOrigin::Internal => Ok(self.gate.switch_commits().await),
            OperationOrigin::Request(authority) => tokio::select! {
                biased;
                () = authority.cancelled() => Err(ApiError::new(
                    ErrorCode::Unauthenticated,
                    "promote request revoked while waiting for turn appends",
                )),
                held = self.gate.switch_commits() => Ok(held),
            },
        }
    }

    /// The last LSN every append queued before this has. Writes nothing; the
    /// caller serializes the appends it wants behind it.
    pub(crate) async fn log_barrier(&self) -> Result<Lsn, ApiError> {
        self.log.barrier().await.map_err(|e| {
            self.fatal.set(e.stop());
            ApiError::new(ErrorCode::Unavailable, e.to_string())
        })
    }

    pub(super) async fn hold_promotion(
        &self,
        deployment: &mut pb::Deployment,
        origin: &OperationOrigin,
    ) -> Result<tokio::sync::OwnedRwLockWriteGuard<()>, ApiError> {
        let commits = self.hold_turn_commits(origin).await?;
        let through = self.log_barrier().await?;
        let after = deployment.verified_through_lsn;
        let mut seen = after;
        let mut roots = 0;
        if after < through {
            self.reader
                .read(after + 1, through, |c| {
                    seen += 1;
                    if let Record::TurnRecord(t) = &c.record
                        && causal::is_root_input(t)
                    {
                        roots += 1;
                    }
                    Ok(())
                })
                .await
                .map_err(log_err)?;
        }
        if !deployment.verified_shards.is_empty() && seen != through {
            return Err(ApiError::new(
                ErrorCode::ProposalStale,
                format!(
                    "shard {} cannot establish the promotion gap from verified LSN {after} \
                     through its log head {through}",
                    self.cfg.shard
                ),
            )
            .with_hint("Check the shard's retained history and propose again."));
        }
        deployment.unverified_inputs = roots;
        Ok(commits)
    }

    async fn switch_code_impl(
        &self,
        switch: CodeSwitch,
        audit: pb::Audit,
        dry_run: bool,
        origin: OperationOrigin,
        check: SwitchCheck,
    ) -> Result<(u64, Lsn, u64), ApiError> {
        origin.check()?;
        // Promote and rollback: needed in an incident, also on a full disk.
        self.check_alive()?;
        let guard = match &origin {
            OperationOrigin::Internal => self.deploy_lock.clone().lock_owned().await,
            OperationOrigin::Request(authority) => self.lock_deploy_authorized(authority).await?,
        };
        let current = self.epoch();
        let promote = switch.cause == pb::DeploymentCause::Promote;
        let verified_shards = match check {
            SwitchCheck::Cluster {
                expected_epoch,
                verified_shards,
            } => {
                if !promote || self.cfg.shard != 0 {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        "a cluster promotion must be submitted on shard 0",
                    ));
                }
                if current != expected_epoch {
                    return Err(ApiError::new(
                        ErrorCode::ProposalStale,
                        format!(
                            "configuration changed from epoch {expected_epoch} to {current} \
                             after policy evaluation"
                        ),
                    )
                    .with_hint("Run promote again to evaluate the current configuration."));
                }
                self.cluster_verified_lsn(&verified_shards, switch.verified_through_lsn)?;
                verified_shards
            }
            SwitchCheck::Ordinary if promote && self.sharded().is_some() => {
                return Err(ApiError::new(
                    ErrorCode::ProposalStale,
                    "a cluster promotion needs verified positions for every shard",
                )
                .with_hint("Propose again with a replay covering every shard."));
            }
            SwitchCheck::Ordinary => Vec::new(),
            SwitchCheck::Watch(epoch) => {
                self.check_last_deployment(epoch, &switch.pinned)?;
                Vec::new()
            }
        };
        self.check_pins(&switch.pinned)?;
        if switch.cause == pb::DeploymentCause::Rollback {
            self.check_rollback_schemas(&switch.kinds)?;
        }
        self.check_set_routes(&switch.kinds)?;
        let mut installs = Vec::with_capacity(switch.kinds.len());
        for v in &switch.kinds {
            let hash = CodeHash::from_slice(&v.code_hash).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("kind {:?}: bad code hash", v.kind),
                )
            })?;
            let program = self.code.get(&hash).map_err(internal)?;
            installs.push((v.clone(), program, hash));
        }
        let epoch = current + 1;
        let gate = if dry_run {
            None
        } else {
            Some(match &origin {
                OperationOrigin::Internal => self.gate.switch().await,
                OperationOrigin::Request(authority) => self.switch_authorized(authority).await?,
            })
        };
        let mut record = pb::Deployment {
            epoch,
            kinds: switch.kinds,
            effective_lsn: 0,
            verified_through_lsn: switch.verified_through_lsn,
            unverified_inputs: 0,
            verified_shards,
            cause: switch.cause as i32,
            proposal_id: switch.proposal_id,
            rollback_of_epoch: switch.rollback_of_epoch,
            audit: Some(audit),
        };
        let commits = if promote {
            Some(self.hold_promotion(&mut record, &origin).await?)
        } else {
            None
        };
        let unverified_inputs = record.unverified_inputs;
        let Some(gate) = gate else {
            return Ok((epoch, 0, unverified_inputs));
        };
        let lsn = self
            .finish_switch(
                guard,
                gate,
                commits,
                Record::Deployment(record),
                installs,
                epoch,
                true,
                origin,
            )
            .await?;
        tracing::info!(epoch, lsn, "switched code");
        Ok((epoch, lsn, unverified_inputs))
    }
}
