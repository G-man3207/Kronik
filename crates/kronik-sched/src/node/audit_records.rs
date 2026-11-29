//! Approval, guard, audit-event and control-operation records written outside a turn.
use super::*;

impl Node {
    /// Writes an `Approval` record in this branch's log, its command
    /// scrubbed of stored secret values and tokens (review M5). Refused
    /// with `SECRET_UNAVAILABLE` while the scrub inventory cannot be
    /// certified (#268).
    pub async fn record_approval(
        &self,
        mut approval: pb::Approval,
        authority: AuthLease,
    ) -> Result<Lsn, ApiError> {
        authority.check()?;
        self.check_alive()?;
        let owner = approval
            .audit
            .as_ref()
            .map(|a| a.token_id.as_str())
            .unwrap_or_default();
        if !approval.request && owner.starts_with("oidc:") && approval.verified_identity.is_none() {
            return Err(ApiError::new(
                ErrorCode::Unauthenticated,
                "OIDC approval requires protected historical identity",
            ));
        }
        if let Some(identity) = &approval.verified_identity {
            kronik_proto::validate_approval(&approval).map_err(|_| {
                ApiError::new(
                    ErrorCode::Unauthenticated,
                    "invalid protected approval identity",
                )
            })?;
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Identity {
                issuer: String,
                subject: String,
            }
            let opened = self.sealer().open(identity);
            let bytes = opened.bytes().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Unavailable,
                    "protected approval identity cannot be authenticated",
                )
            })?;
            let pair: Identity = serde_json::from_slice(bytes).map_err(|_| {
                ApiError::new(
                    ErrorCode::Unauthenticated,
                    "invalid protected approval identity",
                )
            })?;
            if pair.issuer.is_empty()
                || pair.issuer.len() > 1024
                || pair.issuer.chars().any(char::is_control)
                || pair.subject.is_empty()
                || pair.subject.len() > 255
                || pair.subject.chars().any(char::is_control)
            {
                return Err(ApiError::new(
                    ErrorCode::Unauthenticated,
                    "invalid protected approval identity",
                ));
            }
            let binding = self
                .sealer()
                .keyed_hash(
                    "kronik oidc binding v1",
                    &[pair.issuer.as_bytes(), pair.subject.as_bytes()],
                )
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::Unavailable,
                        "approval identity binding key is unavailable",
                    )
                })?;
            if owner.strip_prefix("oidc:") != Some(kronik_core::ids::hex(&binding).as_str()) {
                return Err(ApiError::new(
                    ErrorCode::Unauthenticated,
                    "protected approval identity does not match its audit principal",
                ));
            }
        }
        // The command is operator free text: while the scrub inventory
        // cannot be certified the record is refused, never persisted
        // unscrubbed (#268). A rebuild window is waited out first, as for
        // a mutation reason, so only a failing keystore refuses.
        self.wait_out_rebuild_window().await;
        let secrets = self.secret_values()?;
        let patterns = crate::effects::secret_patterns(&secrets);
        approval.command = crate::scrub::for_log(&approval.command, Some(&patterns));
        self.commit_authorized(Record::Approval(approval), authority)
            .await
    }

    /// Writes a `GuardTriggered` record (`kronik watch`, M11) in this
    /// branch's log. Allowed below `[log] disk_reserve`: it records an
    /// incident (a rollback that already happened, or an alert).
    pub async fn record_guard(&self, mut guard: pb::GuardTriggered) -> Result<Lsn, ApiError> {
        self.check_alive()?;
        let audit = guard.audit.as_mut().ok_or_else(|| {
            ApiError::new(
                ErrorCode::BadRequest,
                "guard observation has no audit metadata",
            )
        })?;
        audit.token_id.clear();
        audit.token_id.push_str("kronik");
        self.commit(Record::GuardTriggered(guard)).await
    }

    /// Writes a canonically scrubbed `AuditEvent`, including mutation intents
    /// before effects. Allowed below the disk reserve; waits for apply.
    pub async fn record_system_audit_event(
        &self,
        origin: SystemAudit,
        target: &str,
        details: BTreeMap<String, String>,
        mut audit: pb::Audit,
        authority: AuthLease,
    ) -> Result<Lsn, ApiError> {
        authority.check()?;
        let (action, identity) = origin.identity();
        audit.token_id.clear();
        audit.token_id.push_str(identity);
        // A fixed system producer keeps recording while the inventory
        // cannot be read: the reason withholds and the structured fields
        // stay, as for the metadata-gap receipt. Operator free text never
        // flows through here; it goes through `audit_event_record`.
        let secrets = match self.secret_values() {
            Ok(values) => Some(values),
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    "scrub inventory unreadable; recording the system event with its reason withheld"
                );
                None
            }
        };
        let patterns = secrets
            .as_ref()
            .map(|values| crate::effects::secret_patterns(values));
        let record =
            self.audit_event_record_scrubbed(action, target, details, audit, patterns.as_deref())?;
        self.commit_authorized(record, authority).await
    }

    pub async fn record_audit_event_authorized(
        &self,
        action: &str,
        target: &str,
        details: std::collections::BTreeMap<String, String>,
        audit: pb::Audit,
        authority: AuthLease,
    ) -> Result<Lsn, ApiError> {
        authority.check()?;
        let record = self
            .audit_event_record_waiting(action, target, details, audit)
            .await?;
        self.commit_authorized(record, authority).await
    }

    /// Builds an audit event after a bounded wait for a certified scrub
    /// inventory, scrubbing against the exact inventory it observed. The
    /// documented fail-closed windows close in milliseconds; on expiry the
    /// record is refused (`SECRET_UNAVAILABLE`), never persisted with
    /// unverified free text (#268).
    pub(crate) async fn audit_event_record_waiting(
        &self,
        action: &str,
        target: &str,
        details: std::collections::BTreeMap<String, String>,
        audit: pb::Audit,
    ) -> Result<Record, ApiError> {
        if self.secret_runtime.is_none() {
            return self.audit_event_record(action, target, details, audit);
        }
        match self.wait_for_secret_values(false).await {
            Some(values) => {
                let patterns = crate::effects::secret_patterns(&values);
                self.audit_event_record_scrubbed(action, target, details, audit, Some(&patterns))
            }
            None => self.audit_event_record(action, target, details, audit),
        }
    }

    pub(crate) fn audit_event_record(
        &self,
        action: &str,
        target: &str,
        details: std::collections::BTreeMap<String, String>,
        audit: pb::Audit,
    ) -> Result<Record, ApiError> {
        // Operator free text must be matched against a certified
        // inventory: an unreadable one refuses the record rather than
        // persisting fields the node could not verify (#268).
        let secrets = self.secret_values()?;
        let patterns = crate::effects::secret_patterns(&secrets);
        self.audit_event_record_scrubbed(action, target, details, audit, Some(&patterns))
    }

    /// Builds an audit event against a proven scrub inventory. Callers that
    /// await the inventory first use this so the reason is scrubbed against
    /// the exact inventory they observed: checking certification and then
    /// re-fetching it would race a retirement in between and withhold a
    /// reason that the inventory was available for.
    pub(crate) fn audit_event_record_scrubbed(
        &self,
        action: &str,
        target: &str,
        mut details: std::collections::BTreeMap<String, String>,
        mut audit: pb::Audit,
        patterns: Option<&crate::scrub::Secrets<'_>>,
    ) -> Result<Record, ApiError> {
        self.check_alive()?;
        if action == "audit.gap" && details.contains_key("namespace") {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "namespaced metadata coverage has a fixed original-execution producer",
            ));
        }
        let positions = crate::scrub::AuditPositions::parse(action, &details)
            .map_err(|message| ApiError::new(ErrorCode::BadRequest, message))?;
        audit.reason = crate::scrub::for_log(&audit.reason, patterns);
        let target = crate::scrub::for_target(target, patterns);
        // Detail keys whose value is operator free text: they carry the same
        // withholding contract as the reason. Every other detail field is
        // operator metadata (codes, names, identifiers, positions) and is
        // scrubbed against the inventory when it is available, left plain
        // when it is not — withholding a failure code would erase the very
        // fact the audit record exists to keep.
        const FREE_TEXT_DETAIL_KEYS: &[&str] = &["note"];
        for (field, value) in &mut details {
            if positions
                .and_then(|positions| positions.value(field))
                .is_none()
            {
                *value = if FREE_TEXT_DETAIL_KEYS.contains(&field.as_str()) {
                    crate::scrub::for_log(value, patterns)
                } else {
                    crate::scrub::for_target(value, patterns)
                };
            }
        }
        let event = pb::AuditEvent {
            action: action.to_owned(),
            target,
            details,
            audit: Some(audit),
            operation: None,
        };
        kronik_proto::control::validate_event(&event)
            .map_err(|error| ApiError::new(ErrorCode::BadRequest, error.to_string()))?;
        Ok(Record::AuditEvent(event))
    }

    /// Native committed control state; member control uses its actual metadata owner.
    pub fn control_operation(
        &self,
        kind: kronik_proto::control::ControlKind,
    ) -> Result<Option<(kronik_core::ids::SourcePos, pb::audit_event::Operation)>, ApiError> {
        self.local_operator_authority()?;
        self.check_alive()?;
        self.store
            .db()
            .control_state(kind)
            .map(|state| {
                state.map(|(lsn, operation)| {
                    (
                        kronik_core::ids::SourcePos::Actor { shard: None, lsn },
                        operation,
                    )
                })
            })
            .map_err(store_err)
    }

    /// Own this exact ordinary configuration mutation through real fsync and apply.
    pub async fn record_control_operation(
        &self,
        operation: pb::audit_event::Operation,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<Option<kronik_core::ids::SourcePos>, ApiError> {
        self.local_operator_authority()?;
        authority.check()?;
        if operation.kind().is_none() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "this control operation has a dedicated producer",
            ));
        }
        operation
            .validate()
            .map_err(|error| ApiError::new(ErrorCode::BadRequest, error.to_string()))?;
        if matches!(
            &operation,
            pb::audit_event::Operation::InstallationIdentity(_)
        ) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "installation identity has a fixed startup producer",
            ));
        }
        // The reason is scrubbed under the deploy lock below. A rebuild that
        // has retired the certificate is waited out first, with no lock held.
        self.wait_out_rebuild_window().await;
        let held = self.lock_deploy_authorized(&authority).await?;
        let node = self.arc()?;
        let task = self.env().spawn("control-operation", async move {
            let _held = held;
            async {
                authority.check()?;
                let previous = node.store.db().control_operation(&operation).map_err(store_err)?;
                operation.validate_transition(previous.as_ref())
                    .map_err(|error| ApiError::new(ErrorCode::BadRequest, error.to_string()).with_hint("Read the current control configuration before submitting a new transition."))?;
                if dry_run { return Ok(None); }
                let record = node.control_audit_record(operation, audit)?;
                let lsn = node.commit_authorized(record, authority).await?;
                Ok(Some(kronik_core::ids::SourcePos::Actor { shard: None, lsn }))
            }
            .await
        });
        task.await.ok_or_else(|| {
            ApiError::new(ErrorCode::Unavailable, "control operation worker stopped")
        })?
    }

    /// Only the original private browser-session capability can derive this tombstone.
    pub async fn record_auth_session_revoked(
        &self,
        audit: pb::Audit,
        dry_run: bool,
        session: kronik_core::authority::SessionLease,
    ) -> Result<Option<kronik_core::ids::SourcePos>, ApiError> {
        self.local_operator_authority()?;
        let revoked = session.revocation().clone();
        let authority: AuthLease = session;
        authority.check()?;
        self.check_alive()?;
        self.wait_out_rebuild_window().await;
        if !matches!(
            revoked.config_source,
            Some(pb::auth_session_revoked::ConfigSource::NativeLsn(_))
        ) {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "session revocation requires its metadata owner",
            ));
        }
        self.store
            .db()
            .validate_auth_session_revoked(&revoked)
            .map_err(store_err)?;
        if revoked.expires_at_ms <= self.env().clock.wall_ms() {
            return Err(ApiError::new(
                ErrorCode::Unauthenticated,
                "the original browser session expired",
            ));
        }
        let record = self.control_audit_record(
            pb::audit_event::Operation::AuthSessionRevoked(revoked),
            audit,
        )?;
        if dry_run {
            authority.check()?;
            return Ok(None);
        }
        let lsn = self.commit_authorized(record, authority).await?;
        Ok(Some(kronik_core::ids::SourcePos::Actor {
            shard: None,
            lsn,
        }))
    }

    pub(super) fn control_audit_record(
        &self,
        operation: pb::audit_event::Operation,
        audit: pb::Audit,
    ) -> Result<Record, ApiError> {
        self.check_alive()?;
        // An operator reason requires a certified inventory: an unreadable
        // one refuses the control record (#268). Callers have waited out
        // the rebuild window before taking their locks.
        let secrets = self.secret_values()?;
        let patterns = crate::effects::secret_patterns(&secrets);
        self.control_audit_record_scrubbed(operation, audit, Some(&patterns))
    }

    /// The control record of a fixed system producer, the installation
    /// identity: like [`Node::record_system_audit_event`] it keeps recording
    /// while the inventory cannot be read, with its reason withheld (#962).
    pub(super) fn system_control_audit_record(
        &self,
        operation: pb::audit_event::Operation,
        audit: pb::Audit,
    ) -> Result<Record, ApiError> {
        self.check_alive()?;
        let secrets = match self.secret_values() {
            Ok(values) => Some(values),
            Err(error) => {
                tracing::warn!(
                    code = %error.code,
                    "scrub inventory unreadable; recording the system control record with its reason withheld"
                );
                None
            }
        };
        let patterns = secrets
            .as_ref()
            .map(|values| crate::effects::secret_patterns(values));
        self.control_audit_record_scrubbed(operation, audit, patterns.as_deref())
    }

    fn control_audit_record_scrubbed(
        &self,
        operation: pb::audit_event::Operation,
        mut audit: pb::Audit,
        patterns: Option<&crate::scrub::Secrets<'_>>,
    ) -> Result<Record, ApiError> {
        audit.reason = crate::scrub::for_log(&audit.reason, patterns);
        let event = pb::AuditEvent {
            action: operation.action().into(),
            target: operation.target().into(),
            details: Default::default(),
            audit: Some(audit),
            operation: Some(operation),
        };
        kronik_proto::control::validate_event(&event)
            .map_err(|error| ApiError::new(ErrorCode::BadRequest, error.to_string()))?;
        Ok(Record::AuditEvent(event))
    }
}
