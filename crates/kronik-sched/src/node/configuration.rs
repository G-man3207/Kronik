//! Configuration commits: policy, grants, simulators, foreign actors and limits, each a record at the next epoch.
use super::*;

impl Node {
    /// `kronik policy set`: a `Policy` record at the next epoch (the rules
    /// are validated by the caller). Returns (epoch, lsn); lsn is 0 for a
    /// dry run.
    pub async fn set_policy(
        &self,
        rules_toml: &str,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn), ApiError> {
        authority.check()?;
        self.check_running()?;
        let guard = self.lock_deploy_authorized(&authority).await?;
        let epoch = self.epoch.load(Ordering::Acquire) + 1;
        if dry_run {
            return Ok((epoch, 0));
        }
        let record = Record::Policy(pb::Policy {
            epoch,
            rules_toml: rules_toml.to_owned(),
            rules_hash: blake3::hash(rules_toml.as_bytes()).as_bytes().to_vec(),
            audit: Some(audit),
        });
        let lsn = self
            .commit_config_authorized(guard, epoch, record, authority)
            .await?;
        Ok((epoch, lsn))
    }

    /// Appends a configuration record for the next epoch (deploy lock held).
    ///
    /// The commit and what follows it (the configuration and epoch in
    /// memory, the sealer for a privacy mode, the snapshot after an erasure)
    /// run on a task of their own that holds the deploy lock (`guard`), as a
    /// code switch does: a caller that goes away never leaves a committed
    /// record half applied.
    pub(crate) async fn commit_config(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        epoch: u64,
        record: Record,
    ) -> Result<Lsn, ApiError> {
        self.commit_config_origin(guard, epoch, record, OperationOrigin::Internal, None)
            .await
    }

    /// [`Node::commit_config`] of an `Erasure` record whose keys
    /// [`Node::erase_keys`] deleted behind `fence`: the fence holds until the
    /// record is applied, and goes before the snapshot that follows an
    /// erasure (crate::erasure).
    pub(crate) async fn commit_erasure(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        epoch: u64,
        record: Record,
        fence: ErasureFence,
    ) -> Result<Lsn, ApiError> {
        self.commit_config_origin(guard, epoch, record, OperationOrigin::Internal, Some(fence))
            .await
    }

    pub(crate) async fn commit_config_authorized(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        epoch: u64,
        record: Record,
        authority: AuthLease,
    ) -> Result<Lsn, ApiError> {
        self.commit_config_origin(
            guard,
            epoch,
            record,
            OperationOrigin::Request(authority),
            None,
        )
        .await
    }

    async fn commit_config_origin(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        epoch: u64,
        record: Record,
        origin: OperationOrigin,
        fence: Option<ErasureFence>,
    ) -> Result<Lsn, ApiError> {
        let node = self.arc()?;
        let task = self.env.spawn("config", async move {
            node.commit_config_locked(&guard, epoch, record, origin, fence)
                .await
        });
        task.await.unwrap_or_else(|| {
            Err(ApiError::new(
                ErrorCode::Unavailable,
                "the node is stopping",
            ))
        })
    }

    /// Applies one immutable configuration command while its caller retains
    /// the deploy lock, including an already-admitted reseal continuation.
    /// `fence`: an erasure's (crate::erasure), released once its record is
    /// applied.
    pub(crate) async fn commit_config_locked(
        &self,
        _guard: &tokio::sync::OwnedMutexGuard<()>,
        epoch: u64,
        record: Record,
        origin: OperationOrigin,
        fence: Option<ErasureFence>,
    ) -> Result<Lsn, ApiError> {
        let erasure = match &record {
            Record::Erasure(e) => Some((e.subject.clone(), e.key_version)),
            _ => None,
        };
        let privacy = matches!(record, Record::PrivacyMode(_));
        let mode_changed = matches!(
            &record,
            Record::PrivacyMode(mode) if mode.mode != self.privacy_mode().0 as i32
        );
        let _privacy_drain = if mode_changed {
            Some(match &origin {
                OperationOrigin::Internal => self.drain(Duration::from_secs(2)).await?,
                OperationOrigin::Request(authority) => tokio::select! {
                    biased;
                    () = authority.cancelled() => return Err(ApiError::new(ErrorCode::Unauthenticated, "privacy request revoked while draining")),
                    drain = self.drain(Duration::from_secs(2)) => drain?,
                },
            })
        } else {
            None
        };
        let _privacy_gate = if mode_changed {
            Some(match &origin {
                OperationOrigin::Internal => self.gate.switch().await,
                OperationOrigin::Request(authority) => self.switch_authorized(authority).await?,
            })
        } else {
            None
        };
        let committed = self.commit_origin(record.clone(), origin).await;
        if committed.is_ok() {
            lock(&self.config).push(record);
            self.publish_secret_config_epoch(|| self.epoch.store(epoch, Ordering::Release));
        }
        if privacy {
            self.sealer
                .set_on(self.privacy_mode().0 == pb::PrivacyState::On);
        }
        let lsn = match committed {
            Ok(lsn) => lsn,
            Err(error) => {
                if let Some((subject, key_version)) = &erasure {
                    self.stop_for_unrecorded_erasure(subject, *key_version);
                    return Err(error.with_hint(
                        "Restart the daemon: the start records the erasure. The subject's keys are already deleted",
                    ));
                }
                return Err(error);
            }
        };
        if let Some((subject, key_version)) = &erasure {
            self.erasure_applied(subject, *key_version, lsn, epoch);
        }
        drop(fence);
        drop(_privacy_gate);
        drop(_privacy_drain);
        // Before the snapshot that follows an erasure, which needs nothing
        // from it: the reads that remove secret values answer
        // SECRET_UNAVAILABLE from the epoch's publication until this ends
        // (#1061). The snapshot is taken even when this fails.
        let recertified = self.recertify_cached_secret_inventory().await;
        if erasure.is_some() {
            self.after_erasure(lsn).await?;
        }
        recertified?;
        Ok(lsn)
    }

    /// The keys are gone and the `Erasure` record is not in the log. The mark
    /// stays. The same deletes an applied record runs make the rows unreadable,
    /// and the node stops so no turn commits a read of them; the next start
    /// records the erasure ([`Node::recover_erasures`]).
    fn stop_for_unrecorded_erasure(&self, subject: &str, key_version: u32) {
        if self.fatal().is_none() {
            self.fatal.set(format!(
                "erasure of {subject} was not recorded; the node stops until a start records it"
            ));
        }
        if let Err(error) = self.store.erase_again(subject, key_version) {
            tracing::error!(
                subject,
                error = %error,
                "hiding the rows of an unrecorded erasure failed"
            );
        }
    }

    /// `kronik grant`: writes a `Grant` record. Returns (epoch, lsn); lsn is 0
    /// for a dry run.
    // The public grant API mirrors the CLI and the wire record.
    #[allow(clippy::too_many_arguments)]
    pub async fn grant(
        &self,
        kind: &str,
        capability: &str,
        delivery: Option<Delivery>,
        rate: Option<Rate>,
        in_forks: kronik_effects::InForks,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn), ApiError> {
        authority.check()?;
        self.check_running()?;
        if !kronik_core::ids::valid_kind(kind) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("{kind:?} is not a valid kind"),
            ));
        }
        let cap = Capability::parse(capability).ok_or_else(|| {
            ApiError::new(
                ErrorCode::BadRequest,
                kronik_effects::config::http_capability_rejection(capability).unwrap_or_else(
                    || {
                        format!(
                            "{capability:?} is not a capability (http:<host>, http:*.<domain>, \
                         foreign:<name>, secret:<name>, secret-reveal:<name>, \
                         connection:send-now)"
                        )
                    },
                ),
            )
        })?;
        if cap == Capability::ConnectionSendNow {
            // M24 §4.4: always unsafe, and paced by its connection.
            if rate.is_some() || delivery.as_ref().is_some_and(|d| *d != Delivery::Unsafe) {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "send-now is always unsafe; its pace is the connection's (no --rate, \
                     and --delivery only unsafe)",
                ));
            }
        } else if (delivery.is_some() || rate.is_some())
            && !matches!(cap, Capability::Http(_) | Capability::Foreign(_))
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "delivery and rate apply to http: and foreign: capabilities only",
            ));
        }
        let guard = self.lock_deploy_authorized(&authority).await?;
        let epoch = self.epoch() + 1;
        if dry_run {
            return Ok((epoch, 0));
        }
        let record = Record::Grant(pb::Grant {
            epoch,
            op: pb::GrantOp::Grant as i32,
            kind: kind.into(),
            capability: cap.render(),
            delivery: delivery.map(Delivery::to_pb),
            rate: rate.map(|r| r.to_pb()),
            audit: Some(audit),
            // Explicit: an empty field is an older record and means compute.
            in_forks: in_forks.as_str().to_owned(),
        });
        let lsn = self
            .commit_config_authorized(guard, epoch, record, authority)
            .await?;
        tracing::info!(kind, capability = %cap.render(), epoch, lsn, "granted");
        Ok((epoch, lsn))
    }

    /// `kronik stubs set`: writes a `SimulatorConfig` record for one target
    /// (docs/design/m12-simulators.md §2). Returns (epoch, lsn); lsn is 0
    /// for a dry run.
    pub async fn set_simulators(
        &self,
        mut record: pb::SimulatorConfig,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn), ApiError> {
        authority.check()?;
        self.check_running()?;
        kronik_effects::simulator::check_config(&record)
            .map_err(|m| ApiError::new(ErrorCode::BadRequest, m))?;
        let guard = self.lock_deploy_authorized(&authority).await?;
        let epoch = self.epoch() + 1;
        if dry_run {
            return Ok((epoch, 0));
        }
        record.epoch = epoch;
        record.audit = Some(audit);
        let target = record.target.clone();
        let lsn = self
            .commit_config_authorized(guard, epoch, Record::SimulatorConfig(record), authority)
            .await?;
        tracing::info!(target, epoch, lsn, "simulators set");
        Ok((epoch, lsn))
    }

    /// `kronik revoke`.
    pub async fn revoke(
        &self,
        kind: &str,
        capability: &str,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn), ApiError> {
        authority.check()?;
        self.check_alive()?;
        let cap = Capability::parse(capability)
            .map(|c| c.render())
            .unwrap_or_else(|| capability.to_owned());
        let guard = self.lock_deploy_authorized(&authority).await?;
        if self.config_now().grant(kind, &cap).is_none() {
            return Err(ApiError::new(
                ErrorCode::CapabilityNotGranted,
                format!("kind {kind:?} has no grant {cap}"),
            ));
        }
        let epoch = self.epoch() + 1;
        if dry_run {
            return Ok((epoch, 0));
        }
        let record = Record::Grant(pb::Grant {
            epoch,
            op: pb::GrantOp::Revoke as i32,
            kind: kind.into(),
            capability: cap.clone(),
            delivery: None,
            rate: None,
            audit: Some(audit),
            in_forks: String::new(),
        });
        let lsn = self
            .commit_config_authorized(guard, epoch, record, authority)
            .await?;
        tracing::info!(kind, capability = %cap, epoch, lsn, "revoked");
        Ok((epoch, lsn))
    }

    /// Brings the sandboxes in line with the declarations current when
    /// the foreign host takes its reconcile lock.
    pub(super) async fn reconcile_foreign(self: &Arc<Self>) {
        let Some(host) = &self.foreign else {
            return;
        };
        let node = self.clone();
        let declared = Box::new(move || {
            node.config_now()
                .foreign_actors()
                .map(|actor| (actor.name.clone(), actor.clone()))
                .collect()
        });
        let secrets = self
            .native_recovery_authority()
            .ok()
            .and_then(|authority| self.foreign_secret_source(authority));
        host.reconcile(declared, secrets).await;
    }

    /// Where a foreign actor's start and `foreign add` get the value of a
    /// secret: the node's resolver, through the same cache as the effects
    /// of turns, with the configuration of the moment (m23 §6). `original`
    /// is the authority the resolver's provider I/O runs under: the node's
    /// own for the supervisor's starts, the caller's for an add. `None` on a
    /// node without a secret store.
    pub fn foreign_secret_source(
        &self,
        original: AuthLease,
    ) -> Option<kronik_effects::foreign::SecretSource> {
        self.secrets.as_ref()?;
        Some(Arc::new(crate::secrets::ForeignSecretSource {
            node: self.me.clone(),
            original,
        }))
    }

    /// `kronik foreign add`: writes a `ForeignActor` add record, then starts
    /// the sandbox. `image_hold` pins the fetched image until the host takes
    /// over. Returns (epoch, lsn); lsn is 0 for a dry run.
    pub async fn foreign_add(
        &self,
        mut record: pb::ForeignActor,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
        image_hold: impl Send + 'static,
    ) -> Result<(u64, Lsn), ApiError> {
        authority.check()?;
        self.check_running()?;
        if !kronik_effects::foreign::valid_name(&record.name) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "{:?} is not a foreign actor name (DNS-style labels of a-z, 0-9 and -, \
                     joined by dots, at most 63 characters)",
                    record.name
                ),
            ));
        }
        let guard = self.lock_deploy_authorized(&authority).await?;
        if self.config_now().foreign(&record.name).is_some() {
            return Err(ApiError::new(
                ErrorCode::ForeignExists,
                format!("foreign actor {} is already declared", record.name),
            ));
        }
        record.op = pb::ForeignOp::Add as i32;
        self.commit_foreign(guard, record, audit, dry_run, authority, image_hold)
            .await
    }

    /// `kronik foreign remove`: writes a `ForeignActor` remove record, then
    /// stops the sandbox. Returns (epoch, lsn); lsn is 0 for a dry run.
    pub async fn foreign_remove(
        &self,
        name: &str,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn), ApiError> {
        authority.check()?;
        self.check_alive()?;
        let guard = self.lock_deploy_authorized(&authority).await?;
        if self.config_now().foreign(name).is_none() {
            return Err(ApiError::new(
                ErrorCode::ForeignNotFound,
                format!("no foreign actor {name} is declared"),
            ));
        }
        let record = pb::ForeignActor {
            op: pb::ForeignOp::Remove as i32,
            name: name.to_owned(),
            ..Default::default()
        };
        self.commit_foreign(guard, record, audit, dry_run, authority, ())
            .await
    }

    async fn commit_foreign(
        &self,
        guard: tokio::sync::OwnedMutexGuard<()>,
        mut record: pb::ForeignActor,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
        image_hold: impl Send + 'static,
    ) -> Result<(u64, Lsn), ApiError> {
        let epoch = self.epoch() + 1;
        if dry_run {
            return Ok((epoch, 0));
        }
        record.epoch = epoch;
        record.audit = Some(audit);
        let node = self.arc()?;
        let task = self.env.spawn("config", async move {
            let _image_hold = image_hold;
            let name = record.name.clone();
            let remove = record.op == pb::ForeignOp::Remove as i32;
            let committed = node
                .commit_config_locked(
                    &guard,
                    epoch,
                    Record::ForeignActor(record),
                    OperationOrigin::Request(authority),
                    None,
                )
                .await;
            let published = node.epoch() == epoch;
            drop(guard);
            if let Ok(lsn) = committed {
                if remove {
                    tracing::info!(name, epoch, lsn, "foreign actor removed");
                } else {
                    tracing::info!(name, epoch, lsn, "foreign actor added");
                }
            }
            if published {
                node.reconcile_foreign().await;
            }
            committed.map(|lsn| (epoch, lsn))
        });
        task.await
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "the node is stopping"))?
    }

    /// `kronik limits set`: unset fields keep their value. Answers the
    /// kind's limits and fingerprint rules in force after it.
    pub async fn set_limits(
        &self,
        mut limits: pb::Limits,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn, KindLimits, FingerprintRules), ApiError> {
        authority.check()?;
        self.check_alive()?;
        if !kronik_core::ids::valid_kind(&limits.kind) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("{:?} is not a valid kind", limits.kind),
            ));
        }
        // The fingerprint lists (ADR 0134) are checked here and recorded
        // canonical: lowercase headers, sorted, without duplicates or the
        // default headers, which are always left out.
        let bad = |message: String| ApiError::new(ErrorCode::BadRequest, message);
        let mut checked = FingerprintRules::default();
        if let Some(list) = limits.fingerprint_exclude_headers.as_mut() {
            checked.set_headers(&list.names).map_err(bad)?;
            list.names = checked.headers().to_vec();
        }
        if let Some(list) = limits.fingerprint_exclude_query.as_mut() {
            checked.set_query(&list.names).map_err(bad)?;
            list.names = checked.query().to_vec();
        }
        let guard = self.lock_deploy_authorized(&authority).await?;
        let epoch = self.epoch() + 1;
        limits.epoch = epoch;
        limits.audit = Some(audit);
        let mut preview = (*self.config_now()).clone();
        let record = Record::Limits(limits.clone());
        preview.apply(&record);
        let effective = preview.limits(&limits.kind);
        let rules = preview.fingerprint_rules(&limits.kind);
        // A threshold set above the message size is refused; lowering the
        // message size alone lowers the effective threshold with it
        // (KindLimits::blob_threshold), so existing settings keep working.
        if let Some(threshold) = limits.blob_threshold_bytes
            && threshold > effective.message_bytes
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "blob_threshold_bytes ({threshold}) must not be above message_bytes ({}): \
                     a body at the threshold stays inline",
                    effective.message_bytes
                ),
            ));
        }
        if dry_run {
            return Ok((epoch, 0, effective, rules));
        }
        let lsn = self
            .commit_config_authorized(guard, epoch, record, authority)
            .await?;
        Ok((epoch, lsn, effective, rules))
    }
}
