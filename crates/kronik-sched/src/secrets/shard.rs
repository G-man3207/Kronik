//! Secrets on the shards above 0 of a cluster (M16, ADR 0178). Shard 0's
//! node holds the secrets. The node of another shard has its records, copied
//! as configuration is, and the member's copy of shard 0's store: a built-in
//! version its turn's epoch names is read from that copy and checked against
//! the hash the record names. Anything else, such as a value of an external
//! backend or a version the copy does not have, is asked of shard 0's leader.

use super::*;
use crate::ClusterLink;
use crate::node::cluster::transient;

/// The node of another shard asks shard 0's leader for a secret.
#[derive(Clone, PartialEq, prost::Message)]
pub struct SecretQuery {
    #[prost(string, tag = "1")]
    pub name: String,
    /// 0: the version in force.
    #[prost(uint64, tag = "2")]
    pub version: u64,
    /// The asking turn's configuration epoch.
    #[prost(uint64, tag = "3")]
    pub epoch: u64,
    /// Set: the value of this recorded version, which is only to be
    /// scrubbed.
    #[prost(message, optional, tag = "4")]
    pub scrub: Option<pb::SecretRef>,
}

/// The answer to a [`SecretQuery`]: an error, no secret, or a value.
#[derive(Clone, PartialEq, prost::Message)]
#[prost(skip_debug)]
pub struct SecretAnswer {
    #[prost(string, tag = "1")]
    error_code: String,
    #[prost(string, tag = "2")]
    error_message: String,
    #[prost(bool, tag = "3")]
    found: bool,
    #[prost(uint64, tag = "4")]
    version: u64,
    #[prost(bytes = "vec", tag = "5")]
    version_hash: Vec<u8>,
    #[prost(uint64, tag = "6")]
    created_wall_ms: u64,
    #[prost(bytes = "vec", tag = "7")]
    value: Vec<u8>,
}

impl std::fmt::Debug for SecretAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretAnswer")
            .field("error_code", &self.error_code)
            .field("found", &self.found)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl SecretAnswer {
    fn of(result: Result<Option<SecretValue>, ApiError>) -> Self {
        match result {
            Ok(Some(secret)) => Self {
                found: true,
                version: secret.meta.version,
                version_hash: secret.meta.version_hash,
                created_wall_ms: secret.meta.created_wall_ms,
                value: secret.value,
                ..Self::default()
            },
            Ok(None) => Self::default(),
            Err(error) => Self {
                error_code: error.code.as_str().to_owned(),
                error_message: error.message,
                ..Self::default()
            },
        }
    }

    fn result(self, name: &str) -> Result<Option<SecretValue>, ApiError> {
        if !self.error_code.is_empty() {
            let code = ErrorCode::parse(&self.error_code).unwrap_or(ErrorCode::Internal);
            return Err(ApiError::new(code, self.error_message));
        }
        Ok(self.found.then(|| SecretValue {
            meta: SecretMeta {
                name: name.to_owned(),
                version: self.version,
                version_hash: self.version_hash,
                created_wall_ms: self.created_wall_ms,
            },
            value: self.value,
        }))
    }
}

impl Node {
    /// The member's link on a node of a shard above 0.
    pub(super) fn shard_link(&self) -> Option<Arc<dyn ClusterLink>> {
        self.sharded().filter(|_| self.cfg.shard != 0)
    }

    /// Answers another shard's node, on shard 0's leader.
    pub async fn answer_secret(&self, query: SecretQuery) -> SecretAnswer {
        SecretAnswer::of(self.find_secret(query).await)
    }

    async fn find_secret(&self, query: SecretQuery) -> Result<Option<SecretValue>, ApiError> {
        self.check_alive()?;
        if self.cfg.shard != 0 {
            return Err(ApiError::new(
                ErrorCode::NotLeader,
                "the secrets are shard 0's",
            ));
        }
        if let Some(reference) = query.scrub {
            let bytes = self.scrub_secret(&reference).await?;
            return Ok(Some(SecretValue {
                meta: SecretMeta {
                    version: reference.resolved_version().map_err(|_| gone())?,
                    name: reference.name,
                    version_hash: reference.version_hash,
                    created_wall_ms: 0,
                },
                value: bytes.to_vec(),
            }));
        }
        invalid_name(&query.name)?;
        if self.epoch() < query.epoch {
            return Err(unavailable());
        }
        let mut config = self.config_at(query.epoch);
        let scope = Scope::config(&query.name, &config);
        let mut version = (query.version > 0).then_some(query.version);
        if scope.backend == "file" {
            let rows = self.secret_rows(Some(&query.name)).await?;
            let row = match version {
                // A version the turn was given, which it names again.
                Some(version) => rows.iter().find(|row| row.version == version),
                // The version in force at the turn's epoch, which may be older
                // than the newest. Epoch 0 is not an epoch (ADR 0178): without
                // a version of an epoch in range, the answer is the newest
                // version from before the cluster had several shards. A
                // reserved version a start finished behind a newer one is
                // epoch 0 too, but was never in force (#1468).
                None => match rows
                    .iter()
                    .rev()
                    .find(|row| {
                        active(row)
                            && row.backend == "file"
                            && row.epoch > 0
                            && row.epoch <= query.epoch
                    })
                    .or_else(|| {
                        // Versions are ordered by number. An epoch-0 alias
                        // recorded by an older build after a sharded set
                        // cannot predate the shards (#1865). Keep it for
                        // exact replay, not for this fallback.
                        rows.iter()
                            .take_while(|row| row.epoch == 0)
                            .filter(|row| active(row) && row.backend == "file" && !row.superseded)
                            .last()
                    }) {
                    Some(row) if row.deleted => return Ok(None),
                    None => return Ok(None),
                    row => row,
                },
            };
            // A built-in version is read in the scope it was recorded under.
            // After an unlink, the version in force is one from before the
            // link until a set or delete of the name has an epoch the turn
            // has: the newest version of the unlink's generation may be later
            // than the turn, and is not its answer (#1672).
            if let Some(row) = row.filter(|row| row.backend == "file") {
                version = Some(row.version);
                if Scope::row(row) != scope {
                    config = Arc::new(self.recorded_config(row).await?);
                }
            }
        }
        self.resolve_secret(
            &query.name,
            version,
            &config,
            self.native_recovery_authority()?,
        )
        .await
    }

    /// [`Node::resolve_secret`] on a shard above 0.
    pub(super) async fn shard_secret(
        &self,
        link: Arc<dyn ClusterLink>,
        name: &str,
        version: Option<u64>,
        config: &Config,
        original: AuthLease,
    ) -> Result<Option<SecretValue>, ApiError> {
        let row = match version {
            None => config
                .secret_version(name)
                .filter(|row| Scope::row(row) == Scope::config(name, config))
                .cloned(),
            Some(version) => self.copied_row(name, version).await?,
        };
        if let Some(row) = row {
            if row.deleted && version.is_none() {
                return Ok(None);
            }
            if let Some(value) = self.copied_value(&link, &row, false).await {
                original.check()?;
                return Ok(Some(SecretValue {
                    meta: meta(&row),
                    value: value.to_vec(),
                }));
            }
        }
        let query = SecretQuery {
            name: name.to_owned(),
            version: version.unwrap_or(0),
            epoch: config.epoch,
            scrub: None,
        };
        let found = self.ask_shard_0(&link, query).await?;
        original.check()?;
        Ok(found)
    }

    /// The value of a recorded version, for scrubbing only: never to be used
    /// or revealed. No provider is contacted.
    pub(crate) async fn scrub_secret(
        &self,
        reference: &pb::SecretRef,
    ) -> Result<Arc<Zeroizing<Vec<u8>>>, ApiError> {
        if let Some(cache) = self.secret_cache() {
            return cache.scrub_reference(reference);
        }
        let link = self.shard_link().ok_or_else(unavailable)?;
        let corrupt = || {
            ApiError::new(
                ErrorCode::StorageCorrupt,
                "Invalid recorded secret scrub identity",
            )
        };
        invalid_name(&reference.name).map_err(|_| corrupt())?;
        let version = reference.resolved_version().map_err(|_| corrupt())?;
        if let Some(row) = self.copied_row(&reference.name, version).await? {
            if row.version_hash != reference.version_hash {
                return Err(corrupt());
            }
            if let Some(value) = self.copied_value(&link, &row, true).await {
                return Ok(Arc::new(value));
            }
        }
        let query = SecretQuery {
            name: reference.name.clone(),
            scrub: Some(crate::effects::header_reference(reference, "")),
            ..SecretQuery::default()
        };
        match self.ask_shard_0(&link, query).await? {
            Some(secret) => Ok(Arc::new(Zeroizing::new(secret.value))),
            None => Err(unavailable()),
        }
    }

    /// This shard's copy of shard 0's record of the built-in version, when it
    /// is an epoch.
    async fn copied_row(
        &self,
        name: &str,
        version: u64,
    ) -> Result<Option<pb::SecretVersion>, ApiError> {
        Ok(self
            .secret_rows(Some(name))
            .await?
            .into_iter()
            .find(|row| row.version == version && row.epoch > 0))
    }

    /// The value of `row` in the member's copy of shard 0's store; `None`
    /// when the copy does not have that value: it is behind, or the version
    /// is deleted.
    async fn copied_value(
        &self,
        link: &Arc<dyn ClusterLink>,
        row: &pb::SecretVersion,
        scrub: bool,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let physical = row.source_version.parse::<u64>().ok()?;
        let store = match link.secrets().await {
            Ok(store) => store,
            Err(error) => {
                tracing::debug!(error = %error.message, "the member's copy of the secret store");
                return None;
            }
        };
        let row = row.clone();
        self.env
            .blocking("shard-secret", move || {
                let stored = if scrub {
                    store.retained_version_for_scrub(&row.name, physical)
                } else {
                    store.version(&row.name, physical)
                };
                let value = Zeroizing::new(stored.ok()??.value);
                (store.version_hash(&row.name, row.version, &value).ok()? == row.version_hash)
                    .then_some(value)
            })
            .await?
    }

    /// Asks shard 0's leader until it answers, at most `[secrets]
    /// fetch_timeout`.
    async fn ask_shard_0(
        &self,
        link: &Arc<dyn ClusterLink>,
        query: SecretQuery,
    ) -> Result<Option<SecretValue>, ApiError> {
        let ask = async {
            let mut wait = Duration::from_millis(20);
            loop {
                let answer = match link.secret(query.clone()).await {
                    Ok(answer) => answer.result(&query.name),
                    Err(error) => Err(error),
                };
                match answer {
                    Err(error) if transient(&error) => {
                        tracing::debug!(name = %query.name, error = %error.message, "asking shard 0 for a secret failed; retrying");
                        self.env.clock.sleep(wait).await;
                        wait = (wait * 2).min(Duration::from_secs(1));
                    }
                    answer => return answer,
                }
            }
        };
        self.env
            .timeout(self.cfg.secret_settings.fetch_timeout, ask)
            .await
            .unwrap_or_else(|_| Err(unavailable()))
    }

    /// What this shard's log needs before the copy of a secret record of
    /// shard 0: the format floor, and an active version's reservation.
    pub(crate) async fn prepare_secret_copy(&self, record: &Record) -> Result<(), ApiError> {
        let reservation = match record {
            Record::SecretLink(_) => None,
            Record::SecretVersion(row) => Some(pb::SecretVersion {
                phase: Phase::Reserved as i32,
                epoch: 0,
                ..row.clone()
            }),
            _ => return Ok(()),
        };
        if self.secret_format_floor().await?.is_none() {
            self.commit(Record::SecretVersion(pb::SecretVersion {
                phase: Phase::Fence as i32,
                audit: Some(system_audit(&self.env, "secret format initialization")),
                ..Default::default()
            }))
            .await?;
        }
        if let Some(row) = reservation {
            self.commit(Record::SecretVersion(row)).await?;
        }
        Ok(())
    }
}

// Tests run on real tokio time and tasks.
#[cfg(test)]
mod tests;
