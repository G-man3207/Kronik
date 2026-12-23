use super::*;
use crate::cluster::ClusterHistory;

/// A single, stateless job. The member port authenticates both endpoints and
/// checks the leader's term and original principal before admitting the job.
pub struct Work {
    request: Request,
    id: blake3::Hash,
}

impl Work {
    pub fn decode(body: &[u8]) -> Result<Self, ReplayError> {
        let r: Request = wire::decode(body)?;
        let assignment = if r.width == 0 {
            !r.shards.is_empty() && r.shards.windows(2).all(|s| s[0] < s[1])
        } else {
            r.shards.is_empty() && r.lane < r.width && r.width as usize <= MAX_WORKERS
        };
        if r.version != VERSION
            || r.engine != kronik_runtime::ENGINE_VERSION
            || r.attempt.len() != 16
            || r.purpose.is_none_or(|p| !Purpose::is_valid(p))
            || !(r.sample > 0.0 && r.sample <= 1.0)
            || !assignment
            || r.local == r.token.is_some()
            || r.token.as_ref().is_some_and(String::is_empty)
        {
            return Err(unavailable("incompatible cluster replay request"));
        }
        Ok(Self {
            request: r,
            id: blake3::hash(body),
        })
    }

    pub fn leader(&self) -> u64 {
        self.request.leader
    }
    pub fn member(&self) -> u64 {
        self.request.member
    }
    pub fn term(&self) -> u64 {
        self.request.term
    }
    pub fn fork(&self) -> &str {
        &self.request.fork
    }
    pub fn purpose(&self) -> Purpose {
        self.request.purpose()
    }
    pub fn ends(&self) -> Result<Vec<u64>, ReplayError> {
        serde_json::from_slice(&self.request.manifest)
            .map(crate::cluster::Saved::ends)
            .map_err(unavailable)
    }
    pub fn no_pii(&self) -> bool {
        self.request.no_pii
    }
    pub fn sealing(&self) -> bool {
        self.request.sealing
    }

    /// The coordinator's privacy stamp, for checking a replica refreshed before reply.
    pub fn privacy_stamp(&self) -> Result<blake3::Hash, ReplayError> {
        blake3::Hash::from_slice(&self.request.privacy).map_err(unavailable)
    }

    /// Continuous assignments, in shard order. Isolated jobs take entire trees.
    pub fn shards(&self) -> &[u32] {
        &self.request.shards
    }

    pub fn principal(&self) -> Principal {
        self.request
            .token
            .clone()
            .map_or(Principal::Local, Principal::Token)
    }

    /// Reopen the coordinator's exact interval from local committed data. No
    /// replay state, authority or floor lease outlives the returned future.
    pub async fn execute(
        self,
        history: &ClusterHistory<'_>,
        code: &CodeStore,
        secrets: Option<Arc<SecretStore>>,
        blobs: impl Fn(u32) -> Option<Arc<BlobStore>>,
        authority: &AuthLease,
    ) -> Result<Vec<u8>, ReplayError> {
        check(authority)?;
        if authority.principal() != Some(self.principal()) {
            return Err(unavailable("cluster replay principal mismatch"));
        }
        let request = self.request;
        if request.no_pii != history.privacy.no_pii
            || request.sealing != history.privacy.sealer.is_on()
            || request.blobs.len() != history.shards as usize
            || request.shards.last().is_some_and(|&s| s >= history.shards)
        {
            return Err(unavailable("incompatible cluster replay member"));
        }
        let run = async {
            let window = history
                .reopen_manifest(&request.manifest)
                .await
                .map_err(unavailable)?;
            if window.privacy_stamp.as_bytes().as_slice() != request.privacy {
                return Err(unavailable("cluster replay privacy mismatch"));
            }
            let mut proposed = Vec::with_capacity(request.proposed.len());
            let scratch = CodeStore::new(code.engine().clone(), None).map_err(unavailable)?;
            for component in request.proposed {
                let hash = CodeHash::of(&component.bytes);
                let program = match code.get(&hash) {
                    Ok(program) => program,
                    Err(kronik_runtime::CodeError::Missing(_)) => {
                        scratch.check(&component.bytes).map_err(unavailable)?.1
                    }
                    Err(e) => return Err(unavailable(e)),
                };
                proposed.push((
                    component.name,
                    ForkKind {
                        hash,
                        program,
                        schema_version: component.schema,
                    },
                ));
            }
            drop(scratch);
            let secrets = secrets.filter(|_| request.secrets.is_some());
            let replay = window.into_replay(&request.fork, code, &proposed, secrets, |s| {
                if request.blobs[s as usize] {
                    blobs(s)
                } else {
                    None
                }
            })?;
            if replay
                .setups
                .iter()
                .zip(request.blobs)
                .any(|(s, required)| required != s.blobs.is_some())
            {
                return Err(unavailable("cluster replay blob store unavailable"));
            }
            replay.check_inputs(&request.secrets, request.sealing)?;
            let mut reply = Reply {
                request: self.id.as_bytes().to_vec(),
                ..Default::default()
            };
            if request.width == 0 {
                replay.execute_shards(&request.shards, &mut reply).await?;
            } else {
                let trees = replay
                    .isolated_on(
                        request.lane as usize,
                        request.width as usize,
                        request.sample,
                    )
                    .await?;
                reply.isolated = trees
                    .into_iter()
                    .map(|tree| Overlay {
                        root: tree.root,
                        shards: tree
                            .shards
                            .into_iter()
                            .map(|turns| Turns { turns })
                            .collect(),
                    })
                    .collect();
            }
            replay.check_inputs(&request.secrets, request.sealing)?;
            tracing::debug!(
                member = request.member,
                trees = reply.isolated.len(),
                shards = reply.continuous.len(),
                "cluster replay work completed"
            );
            wire::encode(&reply)
        };
        let result = tokio::select! {
            biased;
            () = authority.cancelled() => return Err(unavailable("cluster replay authority revoked")),
            result = run => result?,
        };
        check(authority)?;
        Ok(result)
    }
}

impl ClusterReplay {
    async fn execute_shards(&self, assigned: &[u32], reply: &mut Reply) -> Result<(), ReplayError> {
        let stores = self.stores()?;
        let mut shards = self.shards(&stores, None);
        let sends = self.prepare(&mut shards)?;
        for (i, shard) in shards.iter_mut().enumerate() {
            shard.assigned = assigned.binary_search(&(i as u32)).is_ok();
            shard.journal = shard.assigned.then(Vec::new);
        }
        if let Some((from, to)) = self.cumulative(&mut shards, sends).await? {
            reply.dependency = Some(Dependency {
                from: from as u32,
                to: to as u32,
            });
            return Ok(());
        }
        for (i, shard) in shards.into_iter().enumerate() {
            if let Some(journal) = shard.journal {
                reply.continuous.push(Output {
                    shard: i as u32,
                    turns: std::mem::take(&mut *lock(&shard.runner.turns)),
                    skipped: std::mem::take(&mut *lock(&shard.runner.skipped)),
                    journal,
                    state: self.saved.state_hash(&shard.runner.store)?,
                });
            }
        }
        Ok(())
    }
}
