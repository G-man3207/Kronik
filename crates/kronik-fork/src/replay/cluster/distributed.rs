//! Bounded member replay of a saved window (ADR 0218).

mod wire;
mod worker;

use std::future::poll_fn;
use std::marker::Send;
use std::task::Poll;
use std::time::Duration;

use super::*;
use crate::cluster::{Saved, privacy_stamp};
use crate::diff::{DiffOptions, Mode};
use crate::privacy::ForkPrivacy;
use kronik_core::authority::Principal;
pub(super) use wire::{Action, Change, Finish};
use wire::{Component, Dependency, Output, Overlay, Reply, Request, Turns};
pub use worker::Work;

/// Private to the authenticated member port.
pub const PATH: &str = "/fork/replay";
const VERSION: u32 = 2;
const MAX_WORKERS: usize = 8;
pub(crate) const RETRY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Purpose {
    Replay = 0,
    Fork = 1,
    Propose = 2,
    Promote = 3,
}

/// `current` checks that this member is still leader in this term. Members
/// are in placement order and may include the leader itself.
pub struct Pool<'a> {
    pub env: &'a Env,
    pub leader: u64,
    pub term: u64,
    pub members: &'a [u64],
    pub authority: &'a AuthLease,
    pub current: &'a (dyn Fn() -> bool + Sync),
}

/// Released together, only after all requested assignments have finished.
pub struct Results {
    pub continuous: Option<Vec<ShardResult>>,
    pub isolated: Option<Vec<ClusterTree>>,
}

fn unavailable(e: impl std::fmt::Display) -> ReplayError {
    ReplayError::Unavailable(e.to_string())
}

/// Check the live replica, including any keystore installed while preparing the reply.
pub fn check_privacy(
    privacy: &ForkPrivacy,
    expected: blake3::Hash,
    sealing: bool,
) -> Result<(), ReplayError> {
    if privacy.sealer.is_on() != sealing || privacy_stamp(privacy).map_err(unavailable)? != expected
    {
        return Err(unavailable("cluster replay privacy changed"));
    }
    Ok(())
}

fn check(authority: &AuthLease) -> Result<(), ReplayError> {
    authority
        .check()
        .map_err(|e| ReplayError::Prerequisite(e.code))
}

impl Pool<'_> {
    fn check(&self) -> Result<(), ReplayError> {
        check(self.authority)?;
        if !(self.current)() {
            return Err(ReplayError::Prerequisite(ErrorCode::NotLeader));
        }
        Ok(())
    }

    async fn dispatch<F>(
        &self,
        request: &mut Request,
        assignments: &[Vec<u32>],
        rpc: &impl Fn(u64, Vec<u8>) -> F,
    ) -> Result<Vec<Reply>, ReplayError>
    where
        F: Future<Output = Result<Vec<u8>, ReplayError>> + Send,
    {
        let mut retry = request.purpose() != Purpose::Promote;
        loop {
            match self.attempt(request, assignments, rpc).await {
                Err(e @ ReplayError::LeaderUnconfirmed(_)) => {
                    self.check()?;
                    if !retry {
                        return Err(unavailable(e));
                    }
                    retry = false;
                    self.env.clock.sleep(RETRY).await;
                }
                result => return result,
            }
        }
    }

    async fn attempt<F>(
        &self,
        request: &mut Request,
        assignments: &[Vec<u32>],
        rpc: &impl Fn(u64, Vec<u8>) -> F,
    ) -> Result<Vec<Reply>, ReplayError>
    where
        F: Future<Output = Result<Vec<u8>, ReplayError>> + Send,
    {
        self.check()?;
        self.env
            .entropy
            .fill(&mut request.attempt)
            .map_err(unavailable)?;
        let mut jobs = Vec::with_capacity(assignments.len());
        let mut replies = Vec::with_capacity(assignments.len());
        for (lane, shards) in assignments.iter().enumerate() {
            request.member = self.members[lane];
            request.lane = lane as u32;
            request.shards.clone_from(shards);
            let body = wire::encode(request)?;
            let id = blake3::hash(&body);
            jobs.push((lane, id, Box::pin(rpc(request.member, body))));
            replies.push(Reply::default());
        }
        poll_fn(|cx| {
            self.check()?;
            let mut i = 0;
            while i < jobs.len() {
                let (lane, id, job) = &mut jobs[i];
                let Poll::Ready(result) = job.as_mut().poll(cx) else {
                    i += 1;
                    continue;
                };
                let reply: Reply = wire::decode(&result?)?;
                if reply.request.as_slice() != id.as_bytes() {
                    return Poll::Ready(Err(unavailable(
                        "stale or misdirected cluster replay reply",
                    )));
                }
                replies[*lane] = reply;
                drop(jobs.swap_remove(i));
            }
            if jobs.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        })
        .await?;
        self.check()?;
        Ok(replies)
    }
}

impl ClusterReplay {
    fn secret_stamp(&self) -> Result<Option<Vec<u8>>, ReplayError> {
        let Some(secrets) = &self.setups[0].secrets else {
            return Ok(None);
        };
        let mut hash = blake3::Hasher::new();
        for meta in secrets.list().map_err(unavailable)? {
            hash.update(&(meta.name.len() as u64).to_le_bytes());
            hash.update(meta.name.as_bytes());
            hash.update(&meta.version.to_le_bytes());
            hash.update(&meta.version_hash);
        }
        Ok(Some(hash.finalize().as_bytes().to_vec()))
    }

    fn check_inputs(&self, secrets: &Option<Vec<u8>>, sealing: bool) -> Result<(), ReplayError> {
        check_privacy(&self.setups[0].privacy, self.privacy_stamp, sealing)?;
        if self.secret_stamp()? != *secrets {
            return Err(unavailable("cluster replay prerequisites changed"));
        }
        Ok(())
    }

    fn request(
        &self,
        pool: &Pool<'_>,
        code: &CodeStore,
        purpose: Purpose,
        sample: f64,
    ) -> Result<Request, ReplayError> {
        let token = match pool.authority.principal() {
            Some(Principal::Local) => None,
            Some(Principal::Token(name)) => Some(name),
            None => return Err(unavailable("cluster replay needs the original principal")),
        };
        let setup = &self.setups[0];
        let mut proposed = Vec::new();
        let mut total = 0usize;
        for (name, hash, schema) in &self.proposed {
            let bytes = code.bytes(hash).map_err(unavailable)?;
            total += bytes.len();
            if total > wire::MAX_BODY {
                return Err(unavailable("cluster replay components exceed 64 MiB"));
            }
            proposed.push(Component {
                name: name.clone(),
                schema: *schema,
                bytes: bytes.as_ref().clone(),
            });
        }
        Ok(Request {
            version: VERSION,
            leader: pool.leader,
            term: pool.term,
            attempt: vec![0; 16],
            local: token.is_none(),
            token,
            purpose: Some(purpose as i32),
            sample,
            fork: setup.fork.clone(),
            manifest: serde_json::to_vec(&self.saved).map_err(unavailable)?,
            engine: kronik_runtime::ENGINE_VERSION.into(),
            proposed,
            no_pii: setup.privacy.no_pii,
            sealing: setup.privacy.sealer.is_on(),
            privacy: self.privacy_stamp.as_bytes().to_vec(),
            secrets: self.secret_stamp()?,
            blobs: self.setups.iter().map(|s| s.blobs.is_some()).collect(),
            ..Default::default()
        })
    }

    /// Run one saved fork using member-port calls to [`PATH`]. The transport
    /// must authenticate both members and cancel outstanding calls on drop.
    pub async fn distributed<F>(
        &self,
        pool: &Pool<'_>,
        code: &CodeStore,
        mode: Mode,
        rpc: impl Fn(u64, Vec<u8>) -> F + Sync,
    ) -> Result<Results, ReplayError>
    where
        F: Future<Output = Result<Vec<u8>, ReplayError>> + Send,
    {
        self.distributed_job(
            pool,
            code,
            &DiffOptions {
                mode,
                ..Default::default()
            },
            Purpose::Replay,
            None,
            rpc,
        )
        .await
    }

    pub(crate) async fn distributed_job<F>(
        &self,
        pool: &Pool<'_>,
        code: &CodeStore,
        options: &DiffOptions,
        purpose: Purpose,
        progress: Option<&Progress>,
        rpc: impl Fn(u64, Vec<u8>) -> F + Sync,
    ) -> Result<Results, ReplayError>
    where
        F: Future<Output = Result<Vec<u8>, ReplayError>> + Send,
    {
        pool.check()?;
        self.check_cluster_options(options)?;
        if pool.members.is_empty()
            || pool.members.len() > MAX_WORKERS
            || pool.members.iter().collect::<BTreeSet<_>>().len() != pool.members.len()
        {
            return Err(unavailable(
                "cluster replay needs one to eight distinct members",
            ));
        }
        let mut request = self.request(pool, code, purpose, options.sample)?;
        self.check_inputs(&request.secrets, request.sealing)?;
        let run = async {
            let mut results = Results {
                continuous: None,
                isolated: None,
            };
            if options.mode.continuous() {
                results.continuous = Some(
                    self.distribute_shards(pool, &mut request, progress, &rpc)
                        .await?,
                );
            }
            if options.mode.isolated() {
                results.isolated = Some(
                    self.distribute_trees(pool, &mut request, progress, &rpc)
                        .await?,
                );
            }
            self.check_inputs(&request.secrets, request.sealing)?;
            pool.check()?;
            Ok(results)
        };
        tokio::select! {
            biased;
            () = pool.authority.cancelled() => Err(unavailable("cluster replay authority revoked")),
            result = run => result,
        }
    }

    async fn distribute_trees<F>(
        &self,
        pool: &Pool<'_>,
        request: &mut Request,
        progress: Option<&Progress>,
        rpc: &impl Fn(u64, Vec<u8>) -> F,
    ) -> Result<Vec<ClusterTree>, ReplayError>
    where
        F: Future<Output = Result<Vec<u8>, ReplayError>> + Send,
    {
        let mut inputs = 0;
        let roots: Vec<_> = self
            .trees(&self.stores()?, request.sample)?
            .into_iter()
            .map(|((_, root), tree)| {
                let input =
                    progress.is_some() && tree.inputs.iter().any(|(_, _, p)| p.key.path.is_empty());
                inputs += u64::from(input);
                self.anchor(&root, &tree)
                    .map(|anchor| (root, anchor, input))
            })
            .collect::<Result<_, _>>()?;
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        let wait_for_input = async || {
            if let Some(gate) = progress.and_then(|p| p.gate.as_ref())
                && let Ok(permit) = gate.acquire().await
            {
                permit.forget();
            }
        };
        if let Some(progress) = progress
            && inputs > 0
        {
            progress.isolated_total.fetch_add(inputs, Ordering::Relaxed);
            wait_for_input().await;
        }
        let width = pool.members.len().min(roots.len());
        request.width = width as u32;
        let replies = pool
            .dispatch(request, &vec![Vec::new(); width], rpc)
            .await?;
        let mut lanes = Vec::with_capacity(width);
        for (lane, reply) in replies.into_iter().enumerate() {
            if !reply.continuous.is_empty()
                || reply.dependency.is_some()
                || reply.isolated.len() != (roots.len() - lane).div_ceil(width)
            {
                return Err(unavailable("incomplete isolated replay"));
            }
            lanes.push(reply.isolated.into_iter());
        }
        let mut results = Vec::with_capacity(roots.len());
        for (i, (root, anchor, input)) in roots.into_iter().enumerate() {
            let tree = lanes[i % width]
                .next()
                .ok_or_else(|| unavailable("missing replay tree"))?;
            if tree.root != root || tree.shards.len() != self.setups.len() {
                return Err(unavailable("wrong isolated replay tree"));
            }
            results.push(ClusterTree {
                root,
                anchor,
                shards: tree.shards.into_iter().map(|s| s.turns).collect(),
            });
            if input && let Some(progress) = progress {
                progress.isolated_done.fetch_add(1, Ordering::Relaxed);
                inputs -= 1;
                if inputs > 0 {
                    wait_for_input().await;
                }
            }
        }
        Ok(results)
    }

    async fn distribute_shards<F>(
        &self,
        pool: &Pool<'_>,
        request: &mut Request,
        progress: Option<&Progress>,
        rpc: &impl Fn(u64, Vec<u8>) -> F,
    ) -> Result<Vec<ShardResult>, ReplayError>
    where
        F: Future<Output = Result<Vec<u8>, ReplayError>> + Send,
    {
        if let Some(progress) = progress {
            let inputs = self.setups.iter().map(|s| s.index.roots.len() as u64).sum();
            progress
                .continuous_total
                .fetch_add(inputs, Ordering::Relaxed);
        }
        let stores = self.stores()?;
        let mut groups = Groups((0..stores.len()).collect());
        let mut shards = self.shards(&stores, None);
        let sends = self.prepare(&mut shards)?;
        for (i, shard) in shards.into_iter().enumerate() {
            for receipt in shard.receipts {
                groups.join(i, receipt.sender);
            }
        }
        for send in sends {
            groups.join(
                send.order.1 as usize,
                self.routing.owner(&send.pending.actor) as usize,
            );
        }
        loop {
            let assignments = groups.place(pool.members.len());
            let replies = pool.dispatch(request, &assignments, rpc).await?;
            let mut regroup = false;
            for (reply, assigned) in replies.iter().zip(&assignments) {
                if !reply.isolated.is_empty() {
                    return Err(unavailable("unexpected isolated replay"));
                }
                if let Some(edge) = &reply.dependency {
                    if !reply.continuous.is_empty()
                        || !assigned.contains(&edge.from)
                        || assigned.contains(&edge.to)
                        || edge.to as usize >= stores.len()
                    {
                        return Err(unavailable("invalid replay dependency"));
                    }
                    groups.join(edge.from as usize, edge.to as usize);
                    regroup = true;
                } else if reply
                    .continuous
                    .iter()
                    .map(|s| s.shard)
                    .ne(assigned.iter().copied())
                {
                    return Err(unavailable("incomplete continuous replay"));
                }
            }
            if regroup {
                continue;
            }
            let mut outputs: Vec<_> = replies.into_iter().flat_map(|r| r.continuous).collect();
            outputs.sort_unstable_by_key(|s| s.shard);
            return outputs
                .into_iter()
                .zip(stores)
                .zip(&self.setups)
                .map(|((output, store), setup)| {
                    let result = output.restore(store, setup, &self.saved)?;
                    if let Some(progress) = progress {
                        progress
                            .continuous_done
                            .fetch_add(result.index.roots.len() as u64, Ordering::Relaxed);
                    }
                    Ok(result)
                })
                .collect();
        }
    }
}

struct Groups(Vec<usize>);

impl Groups {
    fn join(&mut self, a: usize, b: usize) {
        let (left, right) = (self.0[a], self.0[b]);
        if left != right {
            for group in &mut self.0 {
                if *group == right {
                    *group = left;
                }
            }
        }
    }

    fn place(&self, workers: usize) -> Vec<Vec<u32>> {
        let mut lanes = BTreeMap::new();
        let mut assigned = vec![Vec::new(); workers];
        for (shard, group) in self.0.iter().enumerate() {
            let next = lanes.len() % workers;
            let lane = *lanes.entry(group).or_insert(next);
            assigned[lane].push(shard as u32);
        }
        assigned.truncate(lanes.len().min(workers));
        assigned
    }
}

impl Output {
    fn restore(
        self,
        store: Arc<Store>,
        setup: &ReplaySetup,
        saved: &Saved,
    ) -> Result<ShardResult, ReplayError> {
        let mut journal = self.journal.into_iter().peekable();
        let mut turns = self.turns.iter();
        loop {
            while let Some(change) = journal.next_if(|c| c.after == store.applied.get()) {
                match change.action {
                    Some(Action::Ack(ack)) => apply_ack(&store, ack)?,
                    Some(Action::Finish(f)) => {
                        store
                            .db()
                            .finish_fork_call(&f.input, &f.actor, f.committed)?
                    }
                    Some(Action::Erase(at)) => {
                        let Some(Record::Erasure(e)) = setup.index.record(at).map(|c| &c.record)
                        else {
                            return Err(unavailable("missing replay erasure"));
                        };
                        store.erase_again(&e.subject, e.key_version)?;
                    }
                    None => return Err(unavailable("unknown cluster replay operation")),
                }
            }
            let Some(turn) = turns.next() else { break };
            if turn.lsn != store.applied.get() + 1 {
                return Err(unavailable("non-consecutive cluster replay turns"));
            }
            store.apply(&[Committed {
                lsn: turn.lsn,
                pos: Position {
                    segment: 0,
                    offset: 0,
                },
                record: Record::TurnRecord(turn.record.clone()),
            }])?;
        }
        if journal.next().is_some() || saved.state_hash(&store)? != self.state {
            return Err(unavailable("cluster replay state mismatch"));
        }
        Ok(ShardResult {
            shard: self.shard,
            index: setup.index.clone(),
            store,
            turns: self.turns,
            skipped: self.skipped,
        })
    }
}
