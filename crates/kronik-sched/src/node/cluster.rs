//! A node that runs one shard of a cluster (M16,
//! docs/design/m16-cluster.md §8): inputs for actors of other shards leave
//! through [`ClusterLink`], and the node runs the inputs other shards send
//! it ([`Node::run_remote`]).
//!
//! A message to another shard keeps its mailbox row in the sender's store.
//! The sender's outbox for that shard takes the messages in order, in
//! batches, to the shard's leader, which deduplicates them on their message
//! id and answers once each turn that took one has committed; the sender
//! then writes `OutboxDelivered`, which removes the rows and their pins.
//! The sender's charge lasts until its next turn. A node that stops
//! before that sends them again from its mailbox when it starts, and the
//! receiver answers the ones it has as delivered: each runs once.
//!
//! The inputs of a connection whose owner is on another shard wait in a
//! queue of their own, in the order the gateway's hub admitted them
//! (`connections/remote.rs`, ADR 0180).

use std::collections::VecDeque;

use prost::Message as _;

use super::*;
use crate::connections::remote::{Edge, GatewayAnswer, GatewayCall};
use crate::privacy::shard::{PrivacyAnswer, PrivacyQuery};
use kronik_core::authority::Principal;
use kronik_core::env::BoxFuture;
use kronik_store::db::{MailboxCursor, MailboxRow};
use tokio::sync::RwLockReadGuard;

mod calls;
pub(super) use calls::CallProbe;

#[cfg(test)]
mod tests;

/// The most messages one delivery to a shard carries.
const BATCH: usize = 256;
/// No frame is added to a connection's batch past this, nor a message to an
/// outbox's batch that would take it past this unless it is the batch's
/// first: the cluster port takes 64 MiB (#1646).
const BATCH_BYTES: usize = 16 << 20;

/// What the node of a shard needs from its cluster member.
pub trait ClusterLink: Send + Sync + 'static {
    /// The cluster's number of shards.
    fn shards(&self) -> u32;
    /// The shard of `actor`.
    fn shard_of(&self, actor: &ActorRef) -> u32;
    /// The configuration epoch of the last barrier committed on shard 0:
    /// every shard's log holds it (docs/design/m16-cluster.md §8). With
    /// more than one shard, a node starts a turn only under this epoch.
    fn barrier_epoch(&self) -> u64;
    /// Runs `jobs` on the node that leads `shard`, in order; resolves with
    /// one result per input. A link-level `NotLeader` means no job was
    /// dispatched; a lost answer after dispatch is `Unavailable` instead.
    /// A link-level `PayloadTooLarge` can mean the request or the answer
    /// exceeded the port limit. The latter can follow committed turns.
    /// A result with [`RemoteDone::not_queued`] was refused before its turn
    /// was queued.
    fn run(
        &self,
        shard: u32,
        jobs: Vec<RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<RemoteDone>, ApiError>>;
    /// Waits until a send under `rate` for `key` (grant and target) may go
    /// out, paced for the whole cluster by the leader of shard 0.
    fn pace(&self, key: String, rate: kronik_effects::config::Rate) -> BoxFuture<'static, ()>;
    /// The member's copy of shard 0's secret store: shard 0's own where
    /// shard 0's node runs.
    fn secrets(&self) -> BoxFuture<'static, Result<Arc<SecretStore>, ApiError>>;
    /// Asks the node that leads shard 0 for a secret.
    fn secret(
        &self,
        query: crate::secrets::SecretQuery,
    ) -> BoxFuture<'static, Result<crate::secrets::SecretAnswer, ApiError>>;
    /// Asks the node that leads `shard` about privacy. An answer with an LSN
    /// resolves once this member's log of shard 0 has committed through it:
    /// its copy of the keystore is as new as the answer.
    fn privacy(
        &self,
        shard: u32,
        query: PrivacyQuery,
    ) -> BoxFuture<'static, Result<PrivacyAnswer, ApiError>>;
    /// Asks the gateway (the node that leads shard 0) about the connections
    /// it holds. `NOT_LEADER`: the call did not get there; after any other
    /// error it may have.
    fn gateway(&self, call: GatewayCall) -> BoxFuture<'static, Result<GatewayAnswer, ApiError>>;
    fn rebase(&self, _: crate::RebaseCommand) -> BoxFuture<'static, Result<bool, ApiError>> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorCode::Unavailable,
                "this link cannot coordinate a state rebase",
            ))
        })
    }
    /// The authority of an operator's send or resend that shard 0's API
    /// forwarded for the API token `token` (#1717): the token as this
    /// member's copy of the token store has it, under `execution`, this
    /// node's local operator. `UNAUTHENTICATED` when the token is revoked or
    /// unknown, or the member has no copy.
    fn operator(&self, token: &str, _execution: AuthLease) -> Result<AuthLease, ApiError> {
        Err(ApiError::new(
            ErrorCode::Unauthenticated,
            format!("this member cannot check the token {token:?}"),
        ))
    }
}

/// [`NodeConfig::cluster`]: the member's link, and the code store and
/// permits its nodes share.
#[derive(Clone)]
pub struct Cluster {
    pub link: Arc<dyn ClusterLink>,
    pub code: Arc<CodeStore>,
    pub permits: Arc<Semaphore>,
    /// The snapshots after an erasure that the nodes of shards above 0 take
    /// at once: every shard the member leads copies an erasure at one time.
    pub snapshots: Arc<Semaphore>,
    /// What the nodes of the shards above 0 read shard 0's keystore from:
    /// shard 0's node puts its own there.
    pub keystore: Arc<kronik_privacy::sealer::KeystoreSlot>,
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cluster")
    }
}

/// An input for an actor of another shard.
#[derive(Clone, PartialEq, prost::Message)]
pub struct RemoteJob {
    #[prost(message, optional, tag = "1")]
    pub to: Option<pb::ActorRef>,
    #[prost(message, optional, tag = "2")]
    pub input: Option<pb::Input>,
    #[prost(message, optional, tag = "3")]
    pub causal_key: Option<pb::CausalKey>,
    /// The sender's logical time: the turn's is not lower (I15).
    #[prost(uint64, tag = "4")]
    pub parent_time: u64,
    #[prost(string, optional, tag = "5")]
    pub subject: Option<String>,
    /// The session of the hub that sends a connection's open (ADR 0180).
    #[prost(string, tag = "6")]
    pub gateway: String,
    /// The epoch of the sender's newest erasure: what the input has of a
    /// subject erased since predates it ([`Born::Epoch`]).
    #[prost(uint64, tag = "7")]
    pub erasures: u64,
    /// An operator's message: the name of the API token it was sent with,
    /// which the receiver checks again before it queues the turn (#1717).
    /// Empty for the local operator, for every other input, and from a
    /// sender that does not set it.
    #[prost(string, tag = "8")]
    pub token: String,
    /// With no input: reconcile a timed-out call or its compensation.
    #[prost(string, tag = "9")]
    pub probe_call: String,
    #[prost(string, tag = "10")]
    pub probe_compensation: String,
    /// Generation of a message, call or probe. Root inputs survive a rebase.
    #[prost(uint64, tag = "11")]
    pub rebase_epoch: u64,
}

/// What an operator's send or resend carries to another shard for its
/// caller ([`RemoteJob::token`]): the API token's name, or nothing for the
/// local operator. A lease that names neither cannot be checked there.
pub fn forwarded_token(authority: &AuthLease) -> Result<String, ApiError> {
    match authority.principal() {
        Some(Principal::Token(name)) => Ok(name),
        Some(Principal::Local) => Ok(String::new()),
        None => Err(ApiError::new(
            ErrorCode::Unauthenticated,
            "this request's authority cannot be checked on another shard",
        )),
    }
}

/// What became of a [`RemoteJob`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct RemoteDone {
    /// Empty when the job ran (or ran before); else why it did not.
    #[prost(string, tag = "1")]
    pub error_code: String,
    #[prost(string, tag = "2")]
    pub error_message: String,
    /// The message was delivered before; there is no result.
    #[prost(bool, tag = "3")]
    pub delivered: bool,
    #[prost(string, tag = "4")]
    pub turn_id: String,
    #[prost(message, optional, tag = "5")]
    pub outcome: Option<pb::Outcome>,
    /// A call's callee turn, for its caller's record.
    #[prost(message, optional, tag = "6")]
    pub source: Option<pb::ActorSource>,
    /// The leader refused this job before queueing its turn, or lost its
    /// leadership before the turn began (#1427). Absent on an answer from a
    /// leader that does not set it, which is treated as queued.
    #[prost(bool, tag = "7")]
    pub not_queued: bool,
    #[prost(message, optional, boxed, tag = "8")]
    pub receipt: Option<Box<pb::CallReceipt>>,
}

impl RemoteDone {
    fn failed(e: &ApiError) -> RemoteDone {
        RemoteDone {
            error_code: e.code.as_str().to_owned(),
            error_message: e.message.clone(),
            ..RemoteDone::default()
        }
    }

    /// Refused before `Node::enqueue_local`, or dropped before its turn
    /// began: the turn did not run.
    pub fn refused(e: &ApiError) -> RemoteDone {
        RemoteDone {
            not_queued: true,
            ..Self::failed(e)
        }
    }

    /// The job's error, if it failed.
    pub fn error(&self) -> Option<ApiError> {
        if self.error_code.is_empty() {
            return None;
        }
        let code = ErrorCode::parse(&self.error_code).unwrap_or(ErrorCode::Internal);
        Some(ApiError::new(code, self.error_message.clone()))
    }

    fn result(self) -> Result<TurnResult, ApiError> {
        if let Some(e) = self.error() {
            return Err(e);
        }
        let turn_id = TurnId::parse(&self.turn_id).ok_or_else(|| {
            ApiError::new(ErrorCode::Internal, "a shard answered without a turn id")
        })?;
        Ok(TurnResult {
            turn_id,
            outcome: self.outcome.unwrap_or_default(),
            scrubbed_with: None,
        })
    }
}

/// Whether a failure is worth another try: the shard's leader moves, starts
/// or is out of reach.
pub(crate) fn transient(e: &ApiError) -> bool {
    matches!(
        e.code,
        ErrorCode::Unavailable | ErrorCode::NotLeader | ErrorCode::Internal
    )
}

/// The message id of an input whose mailbox row waits for its delivery.
fn mailbox_message(input: &pb::Input) -> Option<String> {
    match &input.kind {
        Some(pb::input::Kind::Message(m))
            if matches!(
                pb::MessageSource::try_from(m.source),
                Ok(pb::MessageSource::Actor | pb::MessageSource::Compensation)
            ) =>
        {
            Some(m.message_id.clone())
        }
        _ => None,
    }
}

/// An input of a connection, as its gateway sends it.
enum ConnectionEvent {
    Open,
    /// The frame's incoming seq.
    Frame(u64),
    Close,
}

/// The connection of an input its gateway sends, and which input it is.
fn connection_event(input: Option<&pb::Input>) -> Option<(String, ConnectionEvent)> {
    use pb::connection_input::Event;
    let Some(pb::input::Kind::Connection(c)) = input.and_then(|i| i.kind.as_ref()) else {
        return None;
    };
    if !c.resend_of.is_empty() {
        return None;
    }
    let event = match c.event.as_ref()? {
        Event::Open(_) => ConnectionEvent::Open,
        Event::Frame(f) => ConnectionEvent::Frame(f.seq),
        Event::Close(_) => ConnectionEvent::Close,
    };
    Some((c.connection.clone(), event))
}

/// Makes a client's close of a connection whose shard refused a frame the
/// host's `unavailable` close (ADR 0180, point 2), with its code and an empty
/// reason tagged with the connection's subject; the counts stay the hub's.
fn unavailable(job: &mut RemoteJob) {
    use pb::connection_input::Event;
    let Some(pb::input::Kind::Connection(c)) = job.input.as_mut().and_then(|i| i.kind.as_mut())
    else {
        return;
    };
    let Some(Event::Close(close)) = c.event.as_mut() else {
        return;
    };
    if close.cause != pb::CloseCause::Client as i32 {
        return;
    }
    let cause = pb::CloseCause::Unavailable;
    close.cause = cause as i32;
    close.code = u32::from(crate::connections::host_code(cause));
    let subject = close.reason.as_ref().and_then(|r| r.subject.clone());
    close.reason = Some(pb::Sealable::new_plain(subject, Vec::new()));
}

/// The way to the gateway's hub for the node of a shard above 0.
pub(super) fn edge(cfg: &NodeConfig) -> Option<Arc<Edge>> {
    let link = &cfg.cluster.as_ref()?.link;
    (cfg.shard > 0 && link.shards() > 1).then(|| Arc::new(Edge::new(link.clone())))
}

type Reply = oneshot::Sender<Result<TurnResult, ApiError>>;

/// The inputs of a connection that wait for its owner's shard, in order.
#[derive(Default)]
struct ConnectionQueue {
    jobs: VecDeque<(RemoteJob, Option<Reply>)>,
    running: bool,
    /// The shard refused a frame: the connection closes, and the frames
    /// after it do not run. Kept until the close is there.
    refused: bool,
}

/// The outboxes of a node: one per shard it sends messages to, and one per
/// connection whose owner is on another shard.
pub(crate) struct Outboxes {
    epoch: AtomicU64,
    replaced: tokio::sync::Notify,
    calls: Mutex<Option<mpsc::Sender<()>>>,
    to: std::sync::Mutex<HashMap<u32, mpsc::Sender<()>>>,
    connections: std::sync::Mutex<HashMap<String, ConnectionQueue>>,
}

impl Outboxes {
    pub(super) fn new(epoch: u64) -> Self {
        Self {
            epoch: AtomicU64::new(epoch),
            replaced: tokio::sync::Notify::new(),
            calls: Mutex::default(),
            to: Mutex::default(),
            connections: Mutex::default(),
        }
    }

    /// Discard cursors, retries and pending probes, even if a reply never arrives.
    pub(super) fn replace(&self, epoch: u64) {
        let mut to = lock(&self.to);
        let mut calls = lock(&self.calls);
        to.clear();
        calls.take();
        self.epoch.store(epoch, Ordering::Release);
        self.replaced.notify_waiters();
    }

    async fn replaced(&self, epoch: u64) {
        let notified = self.replaced.notified();
        if self.epoch.load(Ordering::Acquire) == epoch {
            notified.await;
        }
    }
}

/// The epoch of a configuration record that shard 0 copies to the other
/// shards, in log order, so that an epoch names the same configuration on
/// every shard.
pub fn copied_epoch(record: &Record) -> Option<u64> {
    match record {
        Record::Deployment(d) => Some(d.epoch),
        Record::StateRebase(_) => record
            .rebase_switch()?
            .1
            .deployment
            .as_ref()
            .filter(|d| !d.verified_shards.is_empty())
            .map(|d| d.epoch),
        Record::Grant(g) => Some(g.epoch),
        Record::Limits(l) => Some(l.epoch),
        Record::Policy(p) => Some(p.epoch),
        Record::ForeignActor(f) => Some(f.epoch),
        Record::SimulatorConfig(c) => Some(c.epoch),
        Record::SecretLink(l) => Some(l.epoch),
        Record::SecretVersion(v) if v.epoch > 0 => Some(v.epoch),
        Record::PrivacyMode(m) => Some(m.epoch),
        Record::Erasure(e) => Some(e.epoch),
        _ => None,
    }
}

impl Node {
    /// The member's link when the cluster has more than one shard.
    pub(crate) fn sharded(&self) -> Option<Arc<dyn ClusterLink>> {
        self.cfg
            .cluster
            .as_ref()
            .filter(|c| c.link.shards() > 1)
            .map(|c| c.link.clone())
    }

    /// Whether this node is a cluster member's, with any number of shards.
    pub fn is_cluster_member(&self) -> bool {
        self.cfg.cluster.is_some()
    }

    /// The cluster's number of shards, when it has more than one: this node
    /// then has one shard's history, not the cluster's.
    pub fn cluster_shards(&self) -> Option<u32> {
        self.sharded().map(|link| link.shards())
    }

    /// With more than one shard, waits until the barrier of this node's
    /// epoch has committed, so a configuration change is in force on every
    /// shard when its request answers; at most 10 s; a shard without a
    /// leader holds the barrier back, and the change takes effect once it
    /// has one.
    pub async fn settle_epoch(&self) {
        let Some(link) = self.sharded() else {
            return;
        };
        let epoch = self.epoch();
        let deadline = self.env.clock.monotonic() + Duration::from_secs(10);
        while link.barrier_epoch() < epoch && self.env.clock.monotonic() < deadline {
            self.env.clock.sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until a turn may start under `epoch`: with more than one shard,
    /// once the barrier of the epoch has committed and no later one has.
    pub(crate) fn barrier_allows(&self, epoch: u64) -> bool {
        match self.sharded() {
            Some(link) => link.barrier_epoch() == epoch,
            None => true,
        }
    }

    /// Copies a configuration record of shard 0 (one [`copied_epoch`]
    /// names) into this shard's log and installs it, as the switch of shard
    /// 0 did; `None` when this shard has its epoch already. A cluster
    /// promotion records this shard's verified LSN and unverified inputs.
    /// Turns start under the new epoch once its barrier has committed.
    pub async fn copy_config(&self, record: Record) -> Result<Option<Lsn>, ApiError> {
        let epoch = copied_epoch(&record).ok_or_else(|| {
            ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "record kind {} is not a copied configuration",
                    record.kind()
                ),
            )
        })?;
        if self.cfg.shard == 0 {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "shard 0 is where configuration is written",
            ));
        }
        self.check_alive()?;
        let deploy = self.deploy_lock.clone().lock_owned().await;
        let current = self.epoch.load(Ordering::Acquire);
        if epoch <= current {
            return Ok(None);
        }
        if let Some((id, sw)) = record.rebase_switch() {
            return self.install_prepared(id, sw, deploy).await.map(Some);
        }
        if self.rebase_blocked() {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "waiting for a rebase decision",
            ));
        }
        if let Record::Deployment(mut d) = record {
            if !d.verified_shards.is_empty() {
                d.verified_through_lsn =
                    self.cluster_verified_lsn(&d.verified_shards, d.verified_through_lsn)?;
            }
            let (code, kinds) = (self.code.clone(), d.kinds.clone());
            let installs = self
                .env
                .blocking("compile", move || {
                    kinds
                        .into_iter()
                        .map(|v| {
                            let hash = CodeHash::from_slice(&v.code_hash)
                                .ok_or_else(|| internal("a deployment with a bad code hash"))?;
                            let program = code.get(&hash).map_err(internal)?;
                            Ok((v, program, hash))
                        })
                        .collect::<Result<Vec<_>, ApiError>>()
                })
                .await
                .ok_or_else(|| internal("the compile worker stopped"))??;
            let gate = self.gate.switch().await;
            let commits = if d.verified_shards.is_empty() {
                None
            } else {
                Some(
                    self.hold_promotion(&mut d, &OperationOrigin::Internal)
                        .await?,
                )
            };
            return self
                .finish_switch(
                    deploy,
                    gate,
                    commits,
                    Record::Deployment(d),
                    installs,
                    epoch,
                    false,
                    OperationOrigin::Internal,
                )
                .await
                .map(Some);
        }
        self.prepare_secret_copy(&record).await?;
        // A turn's record is sealed and appended under this fence: one after
        // a `PrivacyMode` is sealed by it, and one after an `Erasure` knows
        // of it (crate::erasure).
        let fence = match &record {
            Record::PrivacyMode(_) | Record::Erasure(_) => {
                Some(self.erase_lock.clone().write_owned().await)
            }
            _ => None,
        };
        let mut undo = None;
        if let Record::Erasure(e) = &record {
            self.check_erasure(&e.subject).inspect_err(|blocked| {
                tracing::error!(
                    shard = self.cfg.shard,
                    epoch,
                    error = %blocked.message,
                    "a row keeps this shard from copying an erasure: no turn of a shard that \
                     has copied it starts until the row goes"
                );
            })?;
            let mut marks = lock(&self.erasure_marks);
            undo = Some(marks.begin(&e.subject));
            marks.keys_erased(&e.subject, e.key_version);
        }
        let _gate = self.gate.switch().await;
        let committed = self
            .commit_origin(record.clone(), OperationOrigin::Internal)
            .await;
        let lsn = match (committed, undo) {
            (Ok(lsn), _) => lsn,
            (Err(e), undo) => {
                if let Some(undo) = undo {
                    lock(&self.erasure_marks).undo(undo);
                }
                return Err(e);
            }
        };
        let mut erased = None;
        match &record {
            Record::PrivacyMode(m) => {
                self.sealer.set_on(m.mode == pb::PrivacyState::On as i32);
            }
            Record::Erasure(e) => {
                self.sealer.forget(&e.subject);
                self.erasure_applied(&e.subject, e.key_version, lsn, epoch);
                erased = self.me();
            }
            _ => {}
        }
        lock(&self.config).push(record);
        self.publish_secret_config_epoch(|| self.epoch.store(epoch, Ordering::Release));
        drop(fence);
        if let Some(node) = erased {
            // In the background: the barrier waits for this copy, not for
            // the snapshot.
            self.env.spawn("erasure", async move {
                node.delete_erased_blobs_logged().await;
                node.wake_for_loose_erasures().await;
                if let Err(e) = node.after_erasure(lsn).await {
                    tracing::warn!(lsn, error = %e.message, "the snapshot after an erasure failed");
                }
            });
        }
        tracing::info!(
            shard = self.cfg.shard,
            epoch,
            lsn,
            "configuration copied from shard 0"
        );
        Ok(Some(lsn))
    }

    /// The LSN of this shard's record of configuration epoch `epoch`, if
    /// the log has one.
    pub fn epoch_lsn(&self, epoch: u64) -> Result<Option<Lsn>, ApiError> {
        let db = self.store.db();
        let lsn = match db.epoch_lsn(epoch) {
            // A `state.db` from before the column keeps no erasure's epoch.
            Ok(None) if epoch == self.epoch() => db.last_erasure_lsn(),
            lsn => lsn,
        };
        lsn.map_err(store_err)
    }

    /// The shard `actor` belongs to when it is not this node's.
    /// The link that paces rate-limited sends for the cluster: a cluster of
    /// several shards runs a grant's sends on several members.
    pub(crate) fn cluster_pacer(&self) -> Option<Arc<dyn ClusterLink>> {
        let link = self.cfg.cluster.as_ref()?.link.clone();
        (link.shards() > 1).then_some(link)
    }

    pub(crate) fn remote_shard(&self, actor: &ActorRef) -> Option<(Arc<dyn ClusterLink>, u32)> {
        let link = self.cfg.cluster.as_ref()?.link.clone();
        let shard = link.shard_of(actor);
        (shard != self.cfg.shard).then_some((link, shard))
    }

    /// The authority a send or resend that another shard's API took runs
    /// under here, for the caller [`forwarded_token`] named: its token,
    /// looked up again on this member ([`ClusterLink::operator`]), or this
    /// node's local operator.
    pub fn forwarded_operator(&self, token: &str) -> Result<AuthLease, ApiError> {
        let execution = self.local_operator_authority()?;
        if token.is_empty() {
            return Ok(execution);
        }
        match &self.cfg.cluster {
            Some(cluster) => cluster.link.operator(token, execution),
            None => Err(ApiError::new(
                ErrorCode::Unauthenticated,
                format!("a node outside a cluster cannot check the token {token:?}"),
            )),
        }
    }

    /// Replaces what an input for another shard has of a subject erased since
    /// `born` with the erasure's tombstone, and returns the erasures that
    /// the rest of it knows of ([`RemoteJob::erasures`]).
    pub(crate) fn leaves_shard(&self, input: &mut pb::Input, born: Born) -> u64 {
        let marks = lock(&self.erasure_marks);
        marks.tombstone(born, |f| {
            kronik_proto::sealables::input_mut(Some(input), f);
        });
        marks.epoch()
    }

    /// Queues a connection's input on its connection and sends a root
    /// input or a call to the shard at once.
    pub(super) fn send_remote(
        &self,
        link: Arc<dyn ClusterLink>,
        shard: u32,
        to: ActorRef,
        job: Job,
    ) {
        let mut job = job;
        let erasures = self.leaves_shard(&mut job.input, job.born);
        let operator = matches!(
            &job.input.kind,
            Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Operator as i32
        );
        let connection = connection_event(Some(&job.input));
        let gateway = match connection {
            Some((_, ConnectionEvent::Open)) => match self.hub.session() {
                Ok(session) => session.to_owned(),
                Err(error) => {
                    if let Some(reply) = job.reply {
                        let _ = reply.send(Err(error));
                    }
                    return;
                }
            },
            _ => String::new(),
        };
        // An operator's message runs there for its caller, whom that shard
        // checks again (#1717); this shard checks the lease before each try.
        let authority = match &job.origin {
            OperationOrigin::Request(authority) if operator => Some(authority.clone()),
            _ => None,
        };
        let token = match authority.as_ref().map(forwarded_token).transpose() {
            Ok(token) => token.unwrap_or_default(),
            Err(e) => {
                if let Some(reply) = job.reply {
                    let _ = reply.send(Err(e));
                }
                return;
            }
        };
        let remote = RemoteJob {
            to: Some(to.to_pb()),
            input: Some(job.input),
            causal_key: Some(job.causal_key),
            parent_time: job.parent_time,
            subject: job.subject,
            gateway,
            erasures,
            rebase_epoch: self.delivery_epoch(),
            token,
            ..RemoteJob::default()
        };
        if let Some((id, _)) = connection {
            let Some(me) = self.me() else { return };
            let mut queues = lock(&self.outboxes.connections);
            let queue = queues.entry(id.clone()).or_default();
            queue.jobs.push_back((remote, job.reply));
            if !std::mem::replace(&mut queue.running, true) {
                let outbox = me.connection_outbox(link, shard, id);
                drop(self.env.spawn("connection-outbox", outbox));
            }
            return;
        }
        let Some(mut reply) = job.reply else { return };
        let env = self.env.clone();
        drop(self.env.spawn("remote-job", async move {
            let mut wait = Duration::from_millis(20);
            let mut leader_stopped = false;
            loop {
                // Revoked before this try: the shard never had it.
                if let Some(Err(e)) = authority.as_ref().map(|a| a.check()) {
                    let _ = reply.send(Err(e));
                    return;
                }
                // A caller that stops waiting ends the request, which has
                // no answer timeout of its own (ADR 0173); an input that
                // reached the shard's leader runs there all the same.
                let done = tokio::select! {
                    biased;
                    () = reply.closed() => return,
                    done = link.run(shard, vec![remote.clone()]) => done,
                };
                // `not_queued` is a refusal before enqueue. An old leader
                // omits it, which is treated as queued.
                let (not_queued, done) = match done {
                    Err(e) => (e.code == ErrorCode::NotLeader, Err(e)),
                    Ok(results) => match <[_; 1]>::try_from(results) {
                        Ok([result]) => (result.not_queued, result.result()),
                        Err(_) => (
                            false,
                            Err(internal("expected one result from the shard")),
                        ),
                    },
                };
                match done {
                    Err(e)
                        if operator
                            && not_queued
                            && e.code != ErrorCode::NotLeader
                            && !(leader_stopped && e.code == ErrorCode::Unavailable) =>
                    {
                        let _ = reply.send(Err(e));
                        return;
                    }
                    Err(e) if operator && !not_queued && transient(&e) => {
                        tracing::warn!(
                            shard,
                            actor = %to,
                            error = %e.message,
                            "an operator's message may have run on another shard: it is not sent again"
                        );
                        let error = ApiError::new(
                            e.code,
                            format!(
                                "the message to {to} may have run on shard {shard}: {}",
                                e.message
                            ),
                        )
                        .with_hint(format!("Check `kronik history {to}` before sending again."));
                        let _ = reply.send(Err(error));
                        return;
                    }
                    Err(e) if transient(&e) => {
                        leader_stopped |= is_not_begun(&e);
                        env.clock.sleep(wait).await;
                        wait = (wait * 2).min(Duration::from_secs(2));
                    }
                    done => {
                        let _ = reply.send(done);
                        return;
                    }
                }
            }
        }));
    }

    pub(crate) fn delivery_epoch(&self) -> u64 {
        self.outboxes.epoch.load(Ordering::Acquire)
    }

    /// A prepared receiver cannot answer even from dedup: its receipts may change.
    fn incoming_delivery(&self, epoch: u64) -> Result<RwLockReadGuard<'_, ()>, ApiError> {
        self.delivery_gate
            .try_read()
            .ok()
            .filter(|_| epoch == self.delivery_epoch() && !self.rebase_blocked())
            .ok_or_else(|| {
                ApiError::new(ErrorCode::Unavailable, "delivery crosses a rebase switch")
            })
    }

    /// An abort resumes this worker. A switch starts another from the new mailbox.
    async fn delivery(&self, epoch: u64) -> Option<RwLockReadGuard<'_, ()>> {
        loop {
            let guard = self.delivery_gate.read().await;
            if epoch != self.delivery_epoch() {
                return None;
            }
            let changed = self.gate.changed.notified();
            if !self.rebase_blocked() {
                return Some(guard);
            }
            drop(guard);
            changed.await;
        }
    }

    pub(super) fn start_outboxes(&self, remote: BTreeSet<u32>) {
        if let Some(cluster) = &self.cfg.cluster {
            self.wake_call_recovery();
            for shard in remote {
                self.wake_outbox(cluster.link.clone(), shard);
            }
        }
    }

    /// One wakeup covers all sends committed before the next mailbox scan.
    pub(super) fn wake_outbox(&self, link: Arc<dyn ClusterLink>, shard: u32) {
        let mut outboxes = lock(&self.outboxes.to);
        let tx = outboxes.entry(shard).or_insert_with(|| {
            let (tx, mut rx) = mpsc::channel(1);
            let weak = self.me.clone();
            let epoch = self.delivery_epoch();
            self.env.spawn("outbox", async move {
                let mut cursor = MailboxCursor::default();
                while rx.recv().await.is_some() {
                    let Some(node) = weak.upgrade() else { return };
                    tokio::select! {
                        biased;
                        _ = node.fatal.wait() => return,
                        () = node.outboxes.replaced(epoch) => return,
                        result = node.outbox(&*link, shard, &mut cursor, epoch) => {
                            if let Err(e) = result {
                                node.stop(format!("reading the outbox for shard {shard}: {e}"));
                                return;
                            }
                        }
                    }
                }
            });
            tx
        });
        let _ = tx.try_send(());
    }

    fn outbox_job(&self, mut row: MailboxRow, rebase_epoch: u64) -> (String, RemoteJob) {
        let (parent_time, subject) = Self::mailbox_metadata(&row.input);
        let erasures = self.leaves_shard(&mut row.input, Born::Lsn(row.lsn));
        let job = RemoteJob {
            to: Some(row.to.to_pb()),
            input: Some(row.input),
            causal_key: Some(row.causal_key),
            parent_time,
            subject,
            erasures,
            rebase_epoch,
            ..RemoteJob::default()
        };
        (row.message_id, job)
    }

    /// Drains the durable mailbox for `shard` in release order. Only the
    /// current batch's ids survive the handoff to the cluster port.
    async fn outbox(
        &self,
        link: &dyn ClusterLink,
        shard: u32,
        cursor: &mut MailboxCursor,
        epoch: u64,
    ) -> Result<(), StoreError> {
        let mut wait = Duration::from_millis(20);
        let mut ids = Vec::new();
        loop {
            let Some(guard) = self.delivery(epoch).await else {
                return Ok(());
            };
            let mut jobs = Vec::new();
            if ids.is_empty() {
                let mut bytes = 0;
                let end = self.store.db().scan_mailbox(
                    cursor,
                    BATCH,
                    |to| link.shard_of(to) == shard,
                    |row| {
                        let (id, job) = self.outbox_job(row, epoch);
                        bytes += job.encoded_len();
                        if bytes > BATCH_BYTES && !jobs.is_empty() {
                            return false;
                        }
                        ids.push(id);
                        jobs.push(job);
                        true
                    },
                )?;
                if jobs.is_empty() {
                    if end {
                        return Ok(());
                    }
                    continue;
                }
            } else {
                let db = self.store.db();
                for id in &ids {
                    jobs.push(self.outbox_job(db.mailbox_message(id)?, epoch).1);
                }
            }
            let request = link.run(shard, jobs);
            drop(guard);
            let answers = match request.await {
                Ok(a) if a.len() == ids.len() => a,
                Ok(_) => {
                    tracing::warn!(
                        shard,
                        "a shard answered a delivery in part; sending it again"
                    );
                    self.env.clock.sleep(wait).await;
                    continue;
                }
                // Asking again gets the same answer, as for a message the
                // cluster port does not take (#1646): each message of the
                // batch is refused below, and the ones behind it go.
                Err(e) if !transient(&e) => vec![RemoteDone::failed(&e); ids.len()],
                Err(e) => {
                    tracing::debug!(shard, error = %e.message, "delivery to a shard failed; retrying");
                    self.env.clock.sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(2));
                    continue;
                }
            };
            wait = Duration::from_millis(20);
            let mut delivered = Vec::new();
            let mut again = Vec::new();
            for (id, done) in ids.drain(..).zip(answers) {
                match done.error() {
                    None => delivered.push(id),
                    Some(e) if transient(&e) => again.push(id),
                    Some(e) => {
                        // It cannot run there (no such kind, say): the row
                        // stays, as an undeliverable local message would.
                        tracing::warn!(shard, message = %id, error = %e.message, "a message for another shard was refused");
                    }
                }
            }
            if !delivered.is_empty() {
                let Some(_guard) = self.delivery(epoch).await else {
                    return Ok(());
                };
                let record = Record::OutboxDelivered(pb::OutboxDelivered {
                    shard,
                    message_ids: delivered,
                });
                if let Err(e) = self.commit_origin(record, OperationOrigin::Internal).await {
                    // The rows stay: the next start sends them again, and
                    // the receiver answers them as delivered.
                    tracing::warn!(shard, error = %e.message, "recording a delivery to another shard failed");
                    return Ok(());
                }
            }
            if !again.is_empty() {
                self.env.clock.sleep(wait).await;
            }
            ids = again;
        }
    }

    /// Takes a connection's inputs to `shard` in order: its frames in
    /// batches, each until the shard has run it, then the close. An open
    /// that may have run is not sent again, nor one whose client is gone:
    /// it gets the error.
    async fn connection_outbox(
        self: Arc<Self>,
        link: Arc<dyn ClusterLink>,
        shard: u32,
        id: String,
    ) {
        let first = Duration::from_millis(20);
        let mut wait = first;
        let mut batch: Vec<(RemoteJob, Option<Reply>)> = Vec::new();
        loop {
            {
                let mut queues = lock(&self.outboxes.connections);
                let Some(queue) = queues.get_mut(&id) else {
                    return;
                };
                let frame = |job: &RemoteJob| {
                    matches!(
                        connection_event(job.input.as_ref()),
                        Some((_, ConnectionEvent::Frame(_)))
                    )
                };
                if queue.refused {
                    batch.retain(|(job, _)| !frame(job));
                    queue.jobs.retain(|(job, _)| !frame(job));
                    // A client's close that came before the refusal would
                    // say that every frame its client sent ran (#1408).
                    queue.jobs.iter_mut().for_each(|(job, _)| unavailable(job));
                }
                let mut bytes: usize = batch.iter().map(|(j, _)| j.encoded_len()).sum();
                while batch.len() < BATCH
                    && bytes < BATCH_BYTES
                    && let Some((next, _)) = queue.jobs.front()
                    && (batch.is_empty() || frame(next))
                    && batch.first().is_none_or(|(job, _)| frame(job))
                {
                    bytes += next.encoded_len();
                    batch.extend(queue.jobs.pop_front());
                }
                queue.running = !batch.is_empty() && self.check_alive().is_ok();
                if !queue.running {
                    if !queue.refused {
                        queues.remove(&id);
                    }
                    return;
                }
            }
            let jobs: Vec<RemoteJob> = batch.iter().map(|(j, _)| j.clone()).collect();
            let of = |event: fn(&ConnectionEvent) -> bool| {
                jobs.iter()
                    .any(|j| connection_event(j.input.as_ref()).is_some_and(|(_, e)| event(&e)))
            };
            let open = of(|e| matches!(e, ConnectionEvent::Open));
            let close = of(|e| matches!(e, ConnectionEvent::Close));
            let answers = link.run(shard, jobs).await.and_then(|a| {
                if a.len() == batch.len() {
                    Ok(a)
                } else {
                    Err(internal("a shard answered a connection's inputs in part"))
                }
            });
            let reached = answers.is_ok();
            let answers = match answers {
                Ok(answers) => answers.into_iter().map(Ok).collect(),
                Err(e) => vec![Err(e); batch.len()],
            };
            let mut again = Vec::new();
            for ((job, reply), done) in batch.drain(..).zip(answers) {
                let error = match &done {
                    Ok(done) => done.error(),
                    Err(e) => Some(e.clone()),
                };
                let not_queued = done.as_ref().is_ok_and(|d| d.not_queued);
                let retry = error.as_ref().is_some_and(|e| {
                    if open {
                        // One that did not get there goes again while its
                        // client waits: no leader took it, or the shard
                        // refused it before queueing its turn, as when its
                        // body's blob could not be brought there (#1415).
                        (e.code == ErrorCode::NotLeader || (not_queued && transient(e)))
                            && self.hub.opening(&id)
                    } else {
                        // The shard's own INTERNAL is the turn's: it can
                        // have performed effects.
                        transient(e) && !(reached && e.code == ErrorCode::Internal)
                    }
                });
                if retry {
                    again.push((job, reply));
                    continue;
                }
                if let Some(e) = error
                    && !open
                {
                    tracing::info!(shard, connection = %id, error = %e.message, "a shard refused a connection's input: closing it");
                    if let Some(queue) = lock(&self.outboxes.connections).get_mut(&id) {
                        queue.refused = true;
                    }
                    self.hub.close_host(&id, pb::CloseCause::Unavailable);
                }
                // One that ran before has no result: what waits for it ends
                // without one.
                if let Some(reply) = reply
                    && !done.as_ref().is_ok_and(|d| d.delivered)
                {
                    let _ = reply.send(done.and_then(RemoteDone::result));
                }
            }
            if !again.is_empty() {
                self.env.clock.sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(2));
            } else if close {
                lock(&self.outboxes.connections).remove(&id);
                return;
            } else {
                wait = first;
            }
            batch = again;
        }
    }

    /// Whether this shard has run a connection's input (ADR 0180). A
    /// connection it does not know was refused, or closed before its
    /// retention's base.
    fn connection_input_ran(&self, id: &str, event: &ConnectionEvent) -> Result<bool, ApiError> {
        let row = self.store.db().connection_any(id).map_err(store_err)?;
        Ok(match (event, row) {
            (ConnectionEvent::Open, row) => row.is_some(),
            (_, None) => true,
            (ConnectionEvent::Frame(seq), Some(row)) => {
                row.closed_lsn.is_some() || *seq < row.frames_in
            }
            (ConnectionEvent::Close, Some(row)) => row.closed_lsn.is_some(),
        })
    }

    /// A connection's input from the gateway, before its turn: an error for
    /// one that ran before, and for a frame whose predecessor has not run.
    pub(super) fn check_connection_input(&self, input: &pb::Input) -> Result<(), ApiError> {
        let Some((id, event)) = connection_event(Some(input)) else {
            return Ok(());
        };
        if self.connection_input_ran(&id, &event)? {
            return Err(internal(format!("an input of connection {id} ran before")));
        }
        if let ConnectionEvent::Frame(seq) = event
            && let Some(row) = self.store.db().connection(&id).map_err(store_err)?
            && seq > row.frames_in
        {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                format!("a frame of connection {id} before frame {seq} has not run"),
            ));
        }
        Ok(())
    }

    /// Runs inputs another shard sent, in order, and answers each once its
    /// turn has committed: a message delivered before, and a connection's
    /// input that ran before, is answered as such, a call answered before
    /// with its saved outcome.
    pub async fn run_remote(&self, jobs: Vec<RemoteJob>) -> Vec<RemoteDone> {
        let mut started = Vec::with_capacity(jobs.len());
        for job in jobs {
            // What another gateway held closes before this one's opens.
            let ready = match &self.edge {
                Some(edge) if !job.gateway.is_empty() => edge.ready(&self.env, &job.gateway).await,
                _ => Ok(()),
            };
            started.push(ready.and_then(|()| self.start_remote(job)));
        }
        let mut out = Vec::with_capacity(started.len());
        for s in started {
            out.push(match s {
                Ok(Started::Done(d)) => d,
                Ok(Started::Probe(rx)) => rx
                    .await
                    .unwrap_or_else(|_| RemoteDone::failed(&not_begun())),
                Ok(Started::Running(rx, check)) => self.finish_remote(rx, check).await,
                Err(e) => RemoteDone::refused(&e),
            });
        }
        out
    }

    fn start_remote(&self, job: RemoteJob) -> Result<Started, ApiError> {
        self.check_alive()?;
        let bad = |what: &str| {
            ApiError::new(
                ErrorCode::BadRequest,
                format!("a remote job without {what}"),
            )
        };
        let to = ActorRef::from_pb(job.to.as_ref().ok_or_else(|| bad("an actor"))?);
        if self.remote_shard(&to).is_some() {
            return Err(ApiError::new(
                ErrorCode::NotLeader,
                format!("{}/{} is not on shard {}", to.kind, to.key, self.cfg.shard),
            ));
        }
        if !job.probe_call.is_empty() && job.input.is_none() {
            let _guard = self.incoming_delivery(job.rebase_epoch)?;
            return self.start_call_probe(to, job.probe_call, job.probe_compensation);
        }
        let mut input = job.input.ok_or_else(|| bad("an input"))?;
        let mut _delivery = None;
        if let Some(pb::input::Kind::Message(m)) = &mut input.kind {
            m.remote_call = m.source() == pb::MessageSource::Call;
            if matches!(
                m.source(),
                pb::MessageSource::Actor
                    | pb::MessageSource::Compensation
                    | pb::MessageSource::Call
            ) {
                _delivery = Some(self.incoming_delivery(job.rebase_epoch)?);
            }
        }
        let causal_key = job.causal_key.ok_or_else(|| bad("a causal key"))?;
        let db = self.store.db();
        let check = match &input.kind {
            Some(pb::input::Kind::Message(m)) => {
                let source = pb::MessageSource::try_from(m.source).ok();
                let message_id = mailbox_message(&input);
                if message_id.is_some()
                    && let Some(lsn) = db.delivery(&m.message_id).map_err(store_err)?
                {
                    return Ok(Started::Done(RemoteDone {
                        delivered: true,
                        turn_id: self.turn_id(lsn).to_string(),
                        ..RemoteDone::default()
                    }));
                }
                let call = (source == Some(pb::MessageSource::Call)).then(|| CallCheck {
                    callee: to.to_pb(),
                    caller: m.sender.clone(),
                    key: causal_key.clone(),
                    message_id: m.message_id.clone(),
                });
                drop(db);
                Check {
                    message_id: message_id.map(|id| (id, job.rebase_epoch)),
                    call,
                    connection: None,
                }
            }
            _ => {
                drop(db);
                let connection = match connection_event(Some(&input)) {
                    Some(c) if self.edge.is_some() => Some(c),
                    _ => None,
                };
                if let Some((id, event)) = &connection {
                    if self.connection_input_ran(id, event)? {
                        return Ok(Started::Done(RemoteDone {
                            delivered: true,
                            ..RemoteDone::default()
                        }));
                    }
                    if !matches!(event, ConnectionEvent::Close) {
                        self.check_running()?;
                    }
                }
                Check {
                    connection,
                    ..Check::default()
                }
            }
        };
        // An operator's message runs for the caller the sender named, whose
        // token is checked again here before the turn is queued (#1717).
        let origin = match &input.kind {
            Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Operator as i32 => {
                OperationOrigin::Request(self.forwarded_operator(&job.token)?)
            }
            _ => OperationOrigin::Internal,
        };
        let subject = job.subject;
        let (tx, rx) = oneshot::channel();
        self.enqueue_local(
            to,
            Job {
                input,
                probe: None,
                causal_key,
                parent_time: job.parent_time,
                subject,
                reply: Some(tx),
                rerun: None,
                origin,
                born: Born::Epoch(job.erasures),
            },
        );
        Ok(Started::Running(rx, check))
    }

    async fn finish_remote(
        &self,
        rx: oneshot::Receiver<Result<TurnResult, ApiError>>,
        check: Check,
    ) -> RemoteDone {
        let result = match rx.await {
            Ok(r) => r,
            Err(_) => Err(ApiError::new(
                ErrorCode::Unavailable,
                "the node is stopping",
            )),
        };
        match result {
            Ok(r) => {
                let source = match &check.call {
                    Some(c) => match self.call_source(r.turn_id.lsn, c).await {
                        Ok(s) => Some(s),
                        Err(e) => return RemoteDone::failed(&e),
                    },
                    None => None,
                };
                RemoteDone {
                    turn_id: r.turn_id.to_string(),
                    outcome: Some(r.outcome),
                    source,
                    ..RemoteDone::default()
                }
            }
            Err(_)
                if check
                    .connection
                    .as_ref()
                    .is_some_and(|(id, e)| self.connection_input_ran(id, e).unwrap_or(false)) =>
            {
                RemoteDone {
                    delivered: true,
                    ..RemoteDone::default()
                }
            }
            // The same message, queued twice, ran once: the second found it
            // delivered.
            Err(e) => match check.message_id.as_ref().and_then(|(id, epoch)| {
                let _guard = self.incoming_delivery(*epoch).ok()?;
                self.store.db().delivery(id).ok().flatten()
            }) {
                Some(lsn) => RemoteDone {
                    delivered: true,
                    turn_id: self.turn_id(lsn).to_string(),
                    ..RemoteDone::default()
                },
                // The leadership went before the turn began: the sender
                // sends it to the next leader (#1427).
                None if is_not_begun(&e) => RemoteDone::refused(&e),
                None => RemoteDone::failed(&e),
            },
        }
    }

    /// The callee turn at `lsn` of a call from another shard, as its
    /// caller's record names it.
    async fn call_source(&self, lsn: u64, c: &CallCheck) -> Result<pb::ActorSource, ApiError> {
        self.actor_source(lsn, |record| {
            let Record::TurnRecord(turn) = record else {
                return false;
            };
            turn.actor.as_ref() == Some(&c.callee)
                && turn.causal_key.as_ref() == Some(&c.key)
                && matches!(turn.input.as_ref().and_then(|i| i.kind.as_ref()),
                    Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Call as i32
                        && m.sender == c.caller && m.message_id == c.message_id)
        })
        .await
    }
}

enum Started {
    Probe(oneshot::Receiver<RemoteDone>),
    Done(RemoteDone),
    Running(oneshot::Receiver<Result<TurnResult, ApiError>>, Check),
}

#[derive(Default)]
struct Check {
    message_id: Option<(String, u64)>,
    call: Option<CallCheck>,
    connection: Option<(String, ConnectionEvent)>,
}

struct CallCheck {
    callee: pb::ActorRef,
    caller: Option<pb::ActorRef>,
    key: pb::CausalKey,
    message_id: String,
}
