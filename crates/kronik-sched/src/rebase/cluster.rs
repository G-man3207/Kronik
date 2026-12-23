//! A participant's promise survives its leadership. Only shard zero decides,
//! under the same deploy lock that serializes a recovery inquiry with a switch.
use super::*;
use crate::gate::Drain;
use crate::node::OperationOrigin;
use pb::state_rebase::Part;
use prost::Message;
use std::time::Duration;
use tokio::sync::OwnedMutexGuard;

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RebaseOp {
    Stage = 1,
    Freeze = 2,
    Prepare = 3,
    Resolve = 4,
}

/// Private member RPC. A new attempt, never the proposal id, names a log range.
#[derive(Clone, PartialEq, Message)]
pub struct RebaseCommand {
    #[prost(enumeration = "RebaseOp", tag = "1")]
    pub op: i32,
    #[prost(uint32, tag = "2")]
    pub shard: u32,
    #[prost(string, tag = "3")]
    pub attempt: String,
    #[prost(string, tag = "4")]
    pub proposal: String,
    #[prost(uint64, tag = "5")]
    pub epoch: u64,
    #[prost(string, tag = "6")]
    pub token: String,
    #[prost(uint64, tag = "7")]
    pub term: u64,
    #[prost(uint64, tag = "8")]
    pub remaining_ms: u64,
    #[prost(message, optional, tag = "9")]
    pub switch: Option<pb::RebaseSwitch>,
    #[prost(message, repeated, tag = "10")]
    pub records: Vec<pb::StateRebase>,
}

impl RebaseCommand {
    pub fn blobs(&self) -> Vec<&pb::BlobRef> {
        let mut refs = Vec::new();
        for record in &self.records {
            if let Some(Part::Turn(t)) = &record.part
                && let Some(t) = &t.record
            {
                kronik_proto::blobs::turn(t, &mut refs);
            }
        }
        refs
    }
}

pub(crate) struct Fence {
    attempt: String,
    durable: bool,
    pub(crate) reject: bool,
}

pub(crate) fn undecided() -> ApiError {
    ApiError::new(
        ErrorCode::Unavailable,
        "cluster rebase not settled; check the deployment and retry",
    )
}

/// Shard zero holds its deploy lock until it has decided or abandoned the attempt.
pub struct RebaseStage {
    pause: Drain,
    node: Arc<Node>,
    attempt: String,
}

impl Drop for RebaseStage {
    fn drop(&mut self) {
        self.node.expire_rebase(&self.attempt, false);
    }
}

fn record(id: String, part: Part) -> Record {
    Record::StateRebase(pb::StateRebase {
        rebase_id: id,
        part: Some(part),
    })
}

impl Node {
    pub(crate) fn rebase_blocked(&self) -> bool {
        lock(&self.gate.drain).rebase.is_some()
    }

    pub(crate) fn recover_rebase_fence(&self) -> Result<(), StoreError> {
        if self.sharded().is_none() {
            return Ok(());
        }
        let db = self.store().db();
        let pending = db.prepared_rebase()?;
        let epoch = db.rebase_epoch()?;
        if pending.is_some()
            || self
                .sharded()
                .is_some_and(|link| link.barrier_epoch() < epoch)
        {
            lock(&self.gate.drain).rebase = Some(Fence {
                attempt: pending
                    .as_ref()
                    .map(|p| p.rebase_id.clone())
                    .unwrap_or_default(),
                durable: true,
                reject: true,
            });
            if pending.is_none() {
                self.await_rebase_barrier(epoch);
            }
        }
        Ok(())
    }

    pub(crate) fn release_rebase(&self) {
        lock(&self.gate.drain).rebase = None;
        self.gate.changed.notify_waiters();
    }

    pub(crate) fn await_rebase_barrier(&self, epoch: u64) {
        if !self.rebase_blocked() {
            return;
        }
        let Some(node) = self.me() else { return };
        let weak = Arc::downgrade(&node);
        drop(self.env.spawn("rebase-barrier", async move {
            while let Some(node) = weak.upgrade() {
                if node.lost_leadership() {
                    break;
                }
                if node
                    .sharded()
                    .is_some_and(|link| link.barrier_epoch() >= epoch)
                {
                    node.release_rebase();
                    break;
                }
                let retry = node.env.clock.sleep(Duration::from_millis(10));
                drop(node);
                retry.await;
            }
        }));
    }

    fn expire_rebase(&self, id: &str, deadline: bool) {
        let mut state = lock(&self.gate.drain);
        if let Some(f) = &mut state.rebase
            && f.attempt == id
        {
            if !f.durable {
                state.rebase = None;
            } else if deadline {
                f.reject = true;
            }
            self.gate.changed.notify_waiters();
        }
    }

    fn promise(&self, id: &str) -> Result<(), ApiError> {
        let mut state = lock(&self.gate.drain);
        let f = state
            .rebase
            .as_mut()
            .filter(|f| f.attempt == id && !f.durable)
            .ok_or_else(|| stale("the shard's pause expired or its leader changed"))?;
        f.durable = true;
        Ok(())
    }

    async fn freeze(&self, id: &str, pause: &Drain) -> Result<(), ApiError> {
        let _deliveries = self.delivery_gate.write().await;
        let node = Arc::downgrade(&self.arc()?);
        let remaining = pause.remaining();
        let mut state = lock(&self.gate.drain);
        if state.running != 0 || state.rebase.is_some() || remaining.is_zero() {
            return Err(stale(
                "could not freeze a quiet shard before rebase.max_pause",
            ));
        }
        state.rebase = Some(Fence {
            attempt: id.into(),
            durable: false,
            reject: false,
        });
        drop(state);
        let id = id.to_owned();
        let sleep = self.env.clock.sleep(remaining);
        drop(self.env.spawn("rebase-deadline", async move {
            sleep.await;
            if let Some(node) = node.upgrade() {
                node.expire_rebase(&id, true);
            }
        }));
        Ok(())
    }

    pub async fn begin_cluster_rebase(
        &self,
        attempt: String,
        max: Duration,
        authority: AuthLease,
    ) -> Result<RebaseStage, ApiError> {
        if self.shard() != 0 || self.sharded().is_none() || self.rebase_blocked() {
            return Err(undecided());
        }
        let pause = self.rebase_pause(max, authority).await?;
        self.env
            .timeout(pause.remaining(), self.freeze(&attempt, &pause))
            .await
            .map_err(|_| stale("rebase.max_pause expired"))??;
        Ok(RebaseStage {
            pause,
            node: self.arc()?,
            attempt,
        })
    }

    async fn tail_changed(&self, after: Lsn) -> Result<bool, ApiError> {
        let head = self.log_barrier().await?;
        self.wait_applied_or_fatal(head).await?;
        let mut seen = after;
        let mut changed = false;
        if after < head {
            self.reader()
                .read(after + 1, head, |c| {
                    seen += 1;
                    changed |= matches!(
                        c.record,
                        Record::TurnBegin(_)
                            | Record::TurnRecord(_)
                            | Record::OutboxDelivered(_)
                            | Record::CallReceipt(_)
                    );
                    Ok(())
                })
                .await
                .map_err(internal)?;
        }
        if seen != head {
            return Err(stale("the verified log prefix is unavailable"));
        }
        Ok(changed)
    }

    /// The promotion drives shard zero directly and addresses every other leader via the member link.
    pub async fn send_rebase(
        &self,
        cmd: RebaseCommand,
        authority: AuthLease,
    ) -> Result<bool, ApiError> {
        authority.check()?;
        if cmd.shard == self.shard() {
            self.receive_rebase(cmd, authority).await
        } else {
            self.sharded().ok_or_else(undecided)?.rebase(cmd).await
        }
    }

    pub async fn receive_rebase(
        &self,
        mut cmd: RebaseCommand,
        authority: AuthLease,
    ) -> Result<bool, ApiError> {
        authority.check()?;
        self.check_alive()?;
        if self.sharded().is_none() || self.shard() != cmd.shard || cmd.attempt.is_empty() {
            return Err(undecided());
        }
        let op = RebaseOp::try_from(cmd.op).map_err(internal)?;
        if op == RebaseOp::Resolve && self.shard() == 0 {
            let _deploy = self.deploy_lock.lock().await;
            let committed = || -> Result<bool, ApiError> {
                Ok(self
                    .store()
                    .db()
                    .deployments()
                    .map_err(store_err)?
                    .iter()
                    .any(|(_, d)| d.epoch == cmd.epoch && d.proposal_id == cmd.proposal))
            };
            if committed()? {
                return Ok(false);
            }
            self.commit(record(cmd.attempt, Part::Abort(true))).await?;
            return Ok(!committed()?);
        }
        let sw = cmd
            .switch
            .take()
            .ok_or_else(|| stale("missing shard window"))?;
        if op == RebaseOp::Freeze && self.shard() != 0 {
            let max = Duration::from_millis(cmd.remaining_ms);
            return self
                .env
                .timeout(max, async {
                    let pause = self.rebase_pause(max, authority).await?;
                    self.freeze(&cmd.attempt, &pause).await?;
                    self.tail_changed(sw.verified_through_lsn).await
                })
                .await
                .map_err(|_| stale("rebase.max_pause expired while freezing a shard"))?;
        }
        let deploy = self.lock_deploy_authorized(&authority).await?;
        match op {
            RebaseOp::Stage => self.stage_shard(cmd, sw, authority).await?,
            RebaseOp::Prepare if self.shard() != 0 => {
                let node = self.arc()?;
                let _snap = self.snapshot_lock.clone().lock_owned().await;
                let sw = self.complete_range(&cmd, sw, &authority).await?;
                self.promise(&cmd.attempt)?;
                let task = self.env.spawn("rebase-vote", async move {
                    let _held = (deploy, _snap);
                    let vote = record(cmd.attempt, Part::Prepare(sw));
                    if let Err(e) = node.commit_authorized(vote, authority).await {
                        if node.fatal().is_none() {
                            node.release_rebase();
                        }
                        return Err(e);
                    }
                    Ok(())
                });
                task.await.ok_or_else(undecided)??;
            }
            _ => return Err(stale("unexpected rebase operation")),
        }
        Ok(false)
    }

    async fn stage_shard(
        &self,
        cmd: RebaseCommand,
        sw: pb::RebaseSwitch,
        authority: AuthLease,
    ) -> Result<(), ApiError> {
        self.check_running()?;
        if self.epoch() != cmd.epoch
            || lock(&self.gate.drain)
                .rebase
                .as_ref()
                .is_some_and(|f| f.attempt != cmd.attempt || f.durable)
        {
            return Err(stale("the staging epoch or attempt changed"));
        }
        self.rebase_erasure_check(sw.verified_through_lsn)?;
        self.rebase_prepare(&cmd.attempt, sw.base_lsn, authority.clone())
            .await?;
        let bytes = cmd.encoded_len() as u64;
        if self
            .disk_budget()
            .is_some_and(|room| bytes + bytes / 4 > room)
        {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "staging would take the shard below disk_reserve",
            ));
        }
        let _lease = self.import_rebase_blobs(&cmd.proposal, cmd.blobs()).await?;
        for r in cmd.records {
            if r.rebase_id != cmd.attempt
                || !matches!(r.part, Some(Part::Turn(_) | Part::Delivery(_)))
            {
                return Err(stale("unexpected staged rebase record"));
            }
            let mut record = Record::StateRebase(r);
            let _seal = self
                .seal_fork_record(&mut record, Born::Lsn(sw.verified_through_lsn))
                .await?;
            self.commit_authorized(record, authority.clone()).await?;
        }
        self.rebase_refresh(&cmd.attempt, authority).await
    }

    async fn complete_range(
        &self,
        cmd: &RebaseCommand,
        mut sw: pb::RebaseSwitch,
        authority: &AuthLease,
    ) -> Result<pb::RebaseSwitch, ApiError> {
        let d = sw
            .deployment
            .as_ref()
            .ok_or_else(|| stale("missing deployment"))?;
        if d.epoch != self.epoch() + 1
            || d.proposal_id != cmd.proposal
            || d.verified_shards.len() != self.cluster_shards().unwrap_or_default() as usize
            || d.verified_shards.get(self.shard() as usize) != Some(&sw.verified_through_lsn)
            || self.tail_changed(sw.verified_through_lsn).await?
        {
            return Err(stale("a shard changed after the final replay"));
        }
        self.rebase_erasure_check(sw.verified_through_lsn)?;
        self.rebase_still_valid(&sw, &d.kinds)?;
        if let Some(storage) = self.storage_config() {
            let from = self
                .rebase
                .snapshot_at_most(sw.base_lsn)
                .map_or(0, |(at, _)| at);
            if self.log_first(storage)? > from + 1 {
                return Err(stale("the shard no longer retains the rebase history"));
            }
        }
        for kind in &d.kinds {
            let hash =
                CodeHash::from_slice(&kind.code_hash).ok_or_else(|| stale("invalid code hash"))?;
            self.code().get(&hash).map_err(internal)?;
        }
        self.rebase_prepare(&cmd.attempt, sw.base_lsn, authority.clone())
            .await?;
        let live = lock(&self.rebase.live);
        let s = live
            .as_ref()
            .filter(|s| s.rebase_id == cmd.attempt)
            .ok_or_else(undecided)?;
        sw.first_turn_lsn = s.first_turn;
        sw.last_turn_lsn = s.last_turn;
        s.check(&sw).map_err(store_err)?;
        Ok(sw)
    }

    /// Called by the normal configuration copier, including on a replacement leader.
    pub async fn resolve_prepared(&self) -> Result<(), ApiError> {
        if !self.rebase_blocked() {
            return Ok(());
        }
        let Some(p) = self.store().db().prepared_rebase().map_err(store_err)? else {
            return Ok(());
        };
        let Some(Part::Prepare(sw)) = p.part else {
            return Err(undecided());
        };
        let d = sw.deployment.ok_or_else(undecided)?;
        let abort = self
            .sharded()
            .ok_or_else(undecided)?
            .rebase(RebaseCommand {
                op: RebaseOp::Resolve as i32,
                attempt: p.rebase_id.clone(),
                proposal: d.proposal_id,
                epoch: d.epoch,
                ..Default::default()
            })
            .await?;
        if abort {
            let _deploy = self.deploy_lock.lock().await;
            if self
                .store()
                .db()
                .prepared_rebase()
                .map_err(store_err)?
                .is_some_and(|v| v.rebase_id == p.rebase_id)
            {
                self.commit(record(p.rebase_id, Part::Abort(true))).await?;
                self.rebase.clear_live();
                self.release_rebase();
            }
        }
        Ok(())
    }

    pub(crate) async fn install_prepared(
        &self,
        id: &str,
        decision: &pb::RebaseSwitch,
        deploy: OwnedMutexGuard<()>,
    ) -> Result<Lsn, ApiError> {
        let p = self
            .store()
            .db()
            .prepared_rebase()
            .map_err(store_err)?
            .filter(|p| p.rebase_id == id)
            .ok_or_else(undecided)?;
        let Some(Part::Prepare(sw)) = p.part else {
            return Err(undecided());
        };
        let mut expected = decision.deployment.clone().ok_or_else(undecided)?;
        expected.verified_through_lsn = sw.verified_through_lsn;
        if sw.deployment.as_ref() != Some(&expected) || sw.diff_hash != decision.diff_hash {
            return Err(internal("rebase decision disagrees with this shard's vote"));
        }
        self.install_range(id.to_owned(), sw, deploy, OperationOrigin::Internal)
            .await
    }

    async fn install_range<H: Send + 'static>(
        &self,
        id: String,
        sw: pb::RebaseSwitch,
        held: H,
        origin: OperationOrigin,
    ) -> Result<Lsn, ApiError> {
        let d = sw.deployment.as_ref().ok_or_else(undecided)?;
        let epoch = d.epoch;
        let mut installs = Vec::with_capacity(d.kinds.len());
        for v in &d.kinds {
            let hash =
                CodeHash::from_slice(&v.code_hash).ok_or_else(|| stale("invalid code hash"))?;
            installs.push((v.clone(), self.code().get(&hash).map_err(internal)?, hash));
        }
        let deliveries = self.delivery_gate.clone().write_owned().await;
        let gate = self.gate.switch().await;
        if self.shard() == 0 {
            self.promise(&id)?;
        }
        let lsn = self
            .finish_switch(
                (held, deliveries),
                gate,
                None,
                record(id, Part::Switch(sw)),
                installs,
                epoch,
                true,
                origin,
            )
            .await?;
        let node = self.arc()?;
        drop(self.env.spawn("rebase-snapshot", async move {
            node.snapshot_after_rebase().await;
        }));
        Ok(lsn)
    }
}

impl RebaseStage {
    pub fn remaining(&self) -> Duration {
        self.pause.remaining()
    }

    pub async fn changed(&self, after: Lsn) -> Result<bool, ApiError> {
        self.node.tail_changed(after).await
    }

    pub async fn extend(
        &self,
        mut cmd: RebaseCommand,
        authority: AuthLease,
    ) -> Result<(), ApiError> {
        let sw = cmd.switch.take().ok_or_else(undecided)?;
        self.node.stage_shard(cmd, sw, authority).await
    }

    pub async fn decide(
        self,
        mut cmd: RebaseCommand,
        authority: AuthLease,
    ) -> Result<Lsn, ApiError> {
        let node = self.node.clone();
        let snap = node.snapshot_lock.clone().lock_owned().await;
        let sw = cmd.switch.take().ok_or_else(undecided)?;
        let sw = node.complete_range(&cmd, sw, &authority).await?;
        authority.check()?;
        if self.pause.expired() {
            return Err(stale("rebase.max_pause expired before the decision"));
        }
        node.install_range(
            cmd.attempt,
            sw,
            (self, snap),
            OperationOrigin::Request(authority),
        )
        .await
    }
}
