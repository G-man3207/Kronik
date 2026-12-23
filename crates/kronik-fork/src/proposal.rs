//! Proposals (docs/design/m3-fork.md §8): propose new code, replay it over
//! the recent window, evaluate the policy; approve; promote with catch-up;
//! roll back a deployment.
//!
//! A proposal is a fork named `p-<12 hex>`. Its record and diff live in
//! `branches/<id>/` (`proposal.json`, `diff.json`) and are read back at
//! startup. A bounded cache keeps replay state for catch-up; a miss costs
//! one replay of the verified window, as after a restart.
//!
//! User lifecycle intents use the request's original revocable authority,
//! retained by detached jobs; revocation prevents later failure audit records,
//! but never undoes an already-admitted durable intent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use kronik_core::authority::AuthLease;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{CodeHash, Lsn, random_id};
use kronik_core::sync::lock;
use kronik_policy::RuleSet;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::{Born, CodeSwitch, Node};
use prost::Message as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cluster::{Coordinator, Point, Saved, Start, Topology};
use crate::diff::{self, ClusterCoverage, DiffOptions, ShardCoverage};
use crate::index::ProductionIndex;
use crate::replay::{self, Continuous, ForkKind, ReplaySetup, TreeResult};
use crate::{CodeEntry, fork_kinds, markdown, sample};

#[cfg(test)]
mod cache_tests;
mod cluster;
mod copies;
#[cfg(test)]
mod log_tests;
pub mod preview;
mod rebase;
mod turn_index;
pub use rebase::{RebaseDone, RebaseInfo, RebaseRequest};

/// A failed lifecycle attempt keeps its intent and original error.
pub(crate) async fn audit_failed(
    node: &Node,
    action: &str,
    target: &str,
    mut details: BTreeMap<String, String>,
    audit: pb::Audit,
    error: &ApiError,
    authority: AuthLease,
) -> Result<(), ApiError> {
    details.insert("code".into(), error.code.as_str().into());
    node.record_audit_event_authorized(
        &format!("{action}.failed"),
        target,
        details,
        audit,
        authority,
    )
    .await?;
    Ok(())
}

/// Catch-up converges when the newest root input is at most this far (in
/// logical time) ahead of the verified one (`[promote] max_gap`).
pub const MAX_GAP: Duration = Duration::from_secs(2);
/// Catch-up gives up after this long: `PROPOSAL_STALE`
/// (`[promote] catch_up_timeout`).
pub const CATCH_UP_TIMEOUT: Duration = Duration::from_secs(300);

/// An approval as the proposal remembers it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Approved {
    pub lsn: Lsn,
    pub diff_hash: String,
    pub outcome: String,
    /// Targets with approximate, forked or synthetic effects, or changed
    /// effects, when approved.
    pub targets: BTreeSet<String>,
    /// Root inputs the approved diff replayed in isolation (§6), sorted.
    /// A later catch-up diff may use this approval only if it replays all of
    /// them: evidence may not get narrower. `None` (an approval written
    /// before this field) cannot be checked and fails closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampled: Option<BTreeSet<Lsn>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_sampled: Option<BTreeSet<(u32, Lsn)>>,
}

/// A promotion as the proposal remembers it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Promoted {
    pub epoch: u64,
    pub lsn: Lsn,
}

/// The persisted proposal (`branches/<id>/proposal.json`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    pub fork: String,
    /// `running` (the replay is under way, M10), `evaluated`, `approved`,
    /// `promoted`, `rejected`, `stale` or `failed` (the run ended with
    /// [`Proposal::error`]).
    pub status: String,
    pub fork_lsn: Lsn,
    pub created_lsn: Lsn,
    pub verified_through_lsn: Lsn,
    pub diff_hash: String,
    /// The policy evaluation (§7 JSON).
    pub policy: Value,
    /// The diff's summary (§5.1).
    pub summary: Value,
    /// Changed effect targets outside the saved diff's item list (§5.5).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub additional_effect_targets: BTreeSet<String>,
    /// Root inputs the saved diff replayed in isolation (§6), sorted; `None`
    /// while running and for a proposal saved before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampled: Option<BTreeSet<Lsn>>,
    pub options: DiffOptions,
    /// The proposed code, as `pb::KindVersion` (base64 protobuf).
    pub kinds: Vec<String>,
    pub reason: String,
    pub approved: Option<Approved>,
    pub promoted: Option<Promoted>,
    /// A plain fork (`kronik fork create`) rather than a proposal: no policy,
    /// never promoted.
    #[serde(default)]
    pub plain_fork: bool,
    /// Components of the request whose code main ran at the fork point and
    /// still runs: skipped, not part of the fork's code, and pinned at
    /// promote (M9). As `pb::KindVersion` (base64 protobuf), like `kinds`.
    #[serde(default)]
    pub unchanged: Vec<String>,
    /// Set when retention cut the window short (the diff's
    /// `base.window_cut`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_cut: Option<diff::WindowCut>,
    /// The shards its replay covers (a single node's is its only one), so a
    /// node made into a cluster later does not change what is said of it.
    /// `None` for a proposal saved before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards: Option<ShardCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterCoverage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Saved>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_sampled: Option<BTreeSet<(u32, Lsn)>>,
    /// Why a `failed` proposal failed (M10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    /// Set on a preview fork (M11): a plain fork with status `preview`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<preview::Preview>,
    /// A rollback via replay (M13): what it rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebase: Option<RebaseInfo>,
}

/// The error for an operation that needs a finished proposal.
fn unfinished(meta: &Proposal) -> Option<ApiError> {
    match meta.status.as_str() {
        "running" => Some(
            ApiError::new(
                ErrorCode::ProposalRunning,
                format!("proposal {} is still running its replay", meta.id),
            )
            .with_hint(format!("kronik proposal wait {}", meta.id)),
        ),
        "failed" => Some(
            ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "proposal {} failed: {}",
                    meta.id,
                    meta.error.as_ref().map_or("", |e| e.message.as_str())
                ),
            )
            .with_hint("Propose again: kronik propose <wasm>... --reason \"...\""),
        ),
        _ => None,
    }
}

fn encode_kind(k: &pb::KindVersion) -> String {
    base64::engine::general_purpose::STANDARD.encode(k.encode_to_vec())
}

/// `b3:` and 12 hex characters of a code hash.
fn short(code_hash: &[u8]) -> String {
    CodeHash::from_slice(code_hash).map_or_else(|| "b3:?".to_owned(), |h| h.short())
}

impl Proposal {
    fn decode(&self, list: &[String]) -> Result<Vec<pb::KindVersion>, ApiError> {
        list.iter()
            .map(|k| {
                base64::engine::general_purpose::STANDARD
                    .decode(k)
                    .ok()
                    .and_then(|b| pb::KindVersion::decode(b.as_slice()).ok())
                    .ok_or_else(|| internal(format!("proposal {}: bad kind record", self.id)))
            })
            .collect()
    }

    pub fn kind_versions(&self) -> Result<Vec<pb::KindVersion>, ApiError> {
        self.decode(&self.kinds)
    }

    /// The skipped components ([`Proposal::unchanged`]).
    pub fn unchanged_versions(&self) -> Result<Vec<pb::KindVersion>, ApiError> {
        self.decode(&self.unchanged)
    }

    fn approval_required(&self, dry_run: bool) -> ApiError {
        let id = &self.id;
        let need = if self.rebase.is_some() {
            format!("a rollback via replay switches main's state and needs an approval for {id}")
        } else {
            format!(
                "proposal {id} needs an approval for this diff ({})",
                fired_names(&self.policy)
            )
        };
        ApiError::new(ErrorCode::ApprovalRequired, need).with_hint(if dry_run {
            "Run promote without --dry-run to save the updated diff for review.".to_owned()
        } else {
            format!(
                "Review kronik diff show {id}, then run kronik approve {id} --diff-hash {} --reason '...'",
                self.diff_hash
            )
        })
    }

    fn changed_targets(&self, d: &diff::Diff, hash: &str) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = d
            .grounding
            .iter()
            .filter(|g| g.approximate + g.synthetic + g.forked > 0)
            .map(|g| format!("{} {} {}{}", g.kind, g.method, g.host, g.route))
            .collect();
        out.extend(d.effects.items.iter().map(diff::EffectItem::target));
        if self.diff_hash == hash {
            out.extend(self.additional_effect_targets.iter().cloned());
        }
        out
    }

    fn update_rebase_effects(&mut self, d: &diff::Diff) {
        if let Some(info) = &mut self.rebase {
            info.irreversible_effects = d.irreversible.as_ref().map_or(0, |i| i.count);
        }
    }

    /// Points the record at `diff`, the bytes of its `diff.json`, when it
    /// describes another diff (#1708). `save` replaces `diff.json`, then
    /// `proposal.json`, so a process that stops between the two, or a diff
    /// write that fails once the record moved on, leaves them apart. The
    /// record takes the file's hash, summary and verified LSN. A proposal
    /// evaluates that file under the rules in force, as `approve` does
    /// (#1798). A plain fork still has no policy. The record's sample
    /// was the other diff's, so it keeps none, and an approval of the file
    /// holds for that diff alone. A file that does not parse is left to its
    /// readers, which refuse it. True when the record changed.
    fn adopt_diff(&mut self, node: &Node, diff: &[u8]) -> Result<bool, ApiError> {
        let hash = diff::diff_hash(diff);
        if hash == self.diff_hash {
            return Ok(false);
        }
        let Ok(d) = serde_json::from_slice::<diff::Diff>(diff) else {
            return Ok(false);
        };
        let summary = serde_json::to_value(&d.summary).map_err(internal)?;
        if !self.plain_fork {
            self.policy = evaluate(node, diff)?;
        }
        self.diff_hash = hash;
        self.summary = summary;
        self.verified_through_lsn = d.summary.verified_through_lsn;
        self.update_rebase_effects(&d);
        self.sampled = None;
        self.cluster_sampled = None;
        self.additional_effect_targets.clear();
        if self.manifest.is_some() && self.cluster != d.base.cluster {
            self.status = "stale".into();
            self.manifest = None;
            self.shards = Some(ShardCoverage::of(node));
            self.cluster = None;
        }
        Ok(true)
    }

    /// What retention kept the replay from covering, and a saved diff that
    /// covers less than the switch verified ([`Proposals::warnings`] has
    /// every warning).
    fn warnings(&self) -> Vec<String> {
        let mut warnings: Vec<String> = self
            .window_cut
            .iter()
            .map(|c| {
                format!(
                    "retention cut the window: {} back from the newest root input reaches \
                     before lsn {}, the oldest point the log and snapshots still hold, so \
                     only the root inputs after it were replayed",
                    crate::history_text(Duration::from_millis(c.window_ms)),
                    c.kept_from_lsn
                )
            })
            .collect();
        // A switch whose process stopped before it saved its diff (#1608).
        if self.promoted.is_some()
            && let Some(saved) = self.summary["verified_through_lsn"].as_u64()
            && saved < self.verified_through_lsn
        {
            warnings.push(format!(
                "the saved diff covers main through lsn {saved} only: the switch verified \
                 through lsn {}, and the process stopped before it saved that diff",
                self.verified_through_lsn
            ));
        }
        warnings
    }
}

/// What `propose` needs besides the code.
#[derive(Debug, Clone)]
pub struct ProposeRequest {
    pub wasm: Vec<Vec<u8>>,
    /// A name per component (the CLI's file names) for error messages;
    /// may be empty.
    pub names: Vec<String>,
    /// Logical time back from HEAD's newest root input (default 1 h).
    pub window_ms: Option<u64>,
    /// An explicit fork point instead of the window.
    pub at: Option<Lsn>,
    pub options: DiffOptions,
    /// Isolated replay workers (default: available cores, at most 16),
    /// clamped to the room the node's instance pool has for them and their
    /// calls.
    pub workers: Option<usize>,
    pub audit: pb::Audit,
    pub dry_run: bool,
}

/// The replay state kept for catch-up.
struct Live {
    /// A rebase proposal (M13): the diff lists irreversible effects.
    rebase: bool,
    index: Arc<ProductionIndex>,
    kinds: BTreeMap<String, ForkKind>,
    before: Vec<CodeEntry>,
    after: Vec<CodeEntry>,
    trees: Vec<TreeResult>,
    continuous: Option<Continuous>,
    /// The fork's leading records (BranchCreated, Deployment).
    head: Vec<Record>,
    /// The last LSN written to the fork's log (0: nothing yet).
    logged_to: Lsn,
    /// Set when retention cut the proposal's window short.
    window_cut: Option<diff::WindowCut>,
    /// The fork log's LSN the saved diff covers (previews rebuild it on
    /// read).
    diffed_to: Lsn,
    /// Preview requests no longer held in memory (P-F3): the diff counts
    /// them on top of the ones it sees.
    preview_dropped: u64,
    /// Preview requests this state took (N1): capped at
    /// [`preview::MAX_PREVIEW_REQUESTS`], since each leaves rows in memory.
    preview_requests: u64,
    /// The erasure count this state was built at (N4): a preview drops it
    /// when an erasure happened since.
    erasure: u64,
    /// Copies of `fork_mode = "sandbox"` foreign actors (M14); stopped when
    /// this state is dropped.
    copies: Option<copies::Copies>,
    /// What the diff says about each `sandbox` actor (`options.foreign`).
    foreign: Vec<crate::diff::ForeignFork>,
    /// Production's store, rebuilt during a continuous-only replay, with
    /// the index it was rebuilt from: the first diff of that index takes
    /// it (#611).
    prod: std::sync::Mutex<Option<(Arc<ProductionIndex>, Arc<kronik_store::Store>)>>,
}

struct Entry {
    meta: Proposal,
    live: Option<Live>,
}

/// Completed local proposals whose replay is kept for catch-up (ADR 0228).
pub const CACHED_REPLAYS: usize = 4;

struct Entries {
    by_id: BTreeMap<String, Entry>,
    cached: VecDeque<String>,
}

impl Entries {
    async fn reserve_replay(&mut self, id: &str) {
        self.cached
            .retain(|key| self.by_id.get(key).is_some_and(|e| e.live.is_some()));
        if self.cached.len() == CACHED_REPLAYS
            && let Some(oldest) = self.cached.pop_front()
            && let Some(entry) = self.by_id.get_mut(&oldest)
        {
            copies::retire(entry.live.take()).await;
        }
        self.cached.push_back(id.to_owned());
    }
}

impl Live {
    /// The isolated roots the current diff replayed (§6), sorted.
    fn sampled(&self) -> BTreeSet<Lsn> {
        self.trees.iter().map(|t| t.root_lsn).collect()
    }
}

/// Every proposal of the node.
pub struct Proposals {
    node: Arc<Node>,
    cluster: Option<Arc<dyn Coordinator>>,
    /// The member port admits one assignment per member. Each job uses
    /// the same pool, starting with the leader.
    replay_pool: tokio::sync::Mutex<()>,
    data: PathBuf,
    workers: usize,
    /// `[fork] live_allowlist`.
    live_allowlist: Vec<String>,
    /// `[simulators.model]` (M12, ADR 0015).
    model: Option<crate::simulators::ModelConfig>,
    max_gap: Duration,
    catch_up_timeout: Duration,
    /// `[fork] preview_ttl` (M11).
    preview_ttl: Duration,
    /// `[rebase] max_pause` (M13).
    rebase_max_pause: Duration,
    entries: Arc<tokio::sync::Mutex<Entries>>,
    /// Erasures so far (N4): previews compare it with their state's.
    erasures: std::sync::atomic::AtomicU64,
    /// Requests a preview's state takes ([`preview::MAX_PREVIEW_REQUESTS`]).
    max_preview_requests: u64,
    /// `[fork] preview_blob_bytes`: what a preview's blob space holds
    /// (0: no cap).
    preview_blob_bytes: u64,
    /// The byte budgets of live previews' blob spaces, by id, made on first
    /// use and dropped with the preview.
    preview_budgets: std::sync::Mutex<BTreeMap<String, Arc<kronik_blob::SpaceBudget>>>,
    /// Live previews' serving state (M11), outside `entries` (P-F4).
    previews: std::sync::Mutex<BTreeMap<String, Arc<preview::Served>>>,
    /// Proposals whose replay runs as a job (M10), by id.
    jobs: std::sync::Mutex<BTreeMap<String, Job>>,
    /// Test hook: each isolated root input of a job's replay takes a permit.
    gate: Option<Arc<tokio::sync::Semaphore>>,
}

/// A proposal's replay running on its own task: it outlives the request
/// that started it (M10, ADR 0022).
struct Job {
    progress: Arc<replay::Progress>,
    /// Closed when the job is done.
    done: Arc<tokio::sync::Semaphore>,
}

/// What `propose` checked and chose before the replay.
struct Prepared {
    id: String,
    cluster: Option<(Topology, Saved)>,
    fork_lsn: Lsn,
    head: Lsn,
    kinds: Vec<pb::KindVersion>,
    unchanged: Vec<pb::KindVersion>,
    options: DiffOptions,
    workers: usize,
    reason: String,
    window_cut: Option<diff::WindowCut>,
}

/// How far a running proposal's replay has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct JobProgress {
    pub isolated_done: u64,
    pub isolated_total: u64,
    pub continuous_done: u64,
    pub continuous_total: u64,
}

pub(crate) fn internal(m: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Internal, m.to_string())
}

pub(crate) fn path_error(path: &Path, err: impl std::fmt::Display) -> ApiError {
    internal(format!("{}: {err}", path.display()))
}

pub(crate) fn read_if_present<'a, T>(
    path: &'a Path,
    read: impl FnOnce(&'a Path) -> std::io::Result<T>,
) -> Result<Option<T>, ApiError> {
    match read(path) {
        Ok(value) => Ok(Some(value)),
        Err(err)
            if err.kind() == ErrorKind::NotFound
                && path
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(err) => Err(path_error(path, err)),
    }
}

/// A replay's error: a sealed value without its key and a blob without its
/// bytes have their own codes.
fn replay_error(e: replay::ReplayError) -> ApiError {
    match e {
        replay::ReplayError::Prerequisite(code) => ApiError::new(code,
            "The recorded operation cannot be verified with the available source data")
            .with_hint("Restore the original certified source or create a fresh replay with the required operation context."),
        replay::ReplayError::KeyMissing(run) => {
            ApiError::new(ErrorCode::KeystoreIncomplete, run.to_string()).with_hint(
                "The node's privacy keystore lacks a subject's key; `kronik integrity` lists \
                 the subjects. Restore it from a keystore backup that holds the key.",
            )
        }
        replay::ReplayError::BlobMissing(message) => ApiError::new(ErrorCode::BlobMissing, message),
        e @ replay::ReplayError::Erased => ApiError::new(ErrorCode::SubjectErased, e.to_string())
            .with_hint(
                "The subject was erased with `kronik privacy erase`: its values cannot be read \
                 again, by any replay.",
            ),
        e @ replay::ReplayError::Unavailable(_) => {
            ApiError::new(ErrorCode::Unavailable, e.to_string()).with_hint(
                "The daemon's Wasm instance pool had no room for a fork turn: forks, replays and \
                 previews share it with the node's turns, and a replayed call holds an instance \
                 for each callee. Nothing was compared. Run it again, with fewer --threads if \
                 it persists.",
            )
        }
        e @ replay::ReplayError::Store(kronik_store::StoreError::Corrupt(_)) => {
            ApiError::new(ErrorCode::StorageCorrupt, e.to_string())
        }
        e => internal(e),
    }
}

fn not_found(id: &str) -> ApiError {
    ApiError::new(
        ErrorCode::ProposalNotFound,
        format!("no proposal {id:?}; run: kronik proposals list"),
    )
}

fn outcome_rank(o: &str) -> u8 {
    match o {
        "allow" => 0,
        "require_approval" => 1,
        _ => 2,
    }
}

/// Whether an approval still answers the diff just built: that exact diff, or
/// a later diff after catch-up that is no stricter, changes only approved
/// targets, and replays every root input the approved diff sampled (§6, §11).
/// An approval that cannot be shown to cover the sample fails closed.
fn approval_holds(
    a: &Approved,
    outcome: &str,
    hash: &str,
    sampled: &BTreeSet<Lsn>,
    changed: &BTreeSet<String>,
) -> bool {
    changed.is_subset(&a.targets)
        && (a.diff_hash == hash
            || (outcome_rank(outcome) <= outcome_rank(&a.outcome)
                && a.sampled
                    .as_ref()
                    .is_some_and(|approved| approved.is_subset(sampled))))
}

/// The latest `Policy` record, or the defaults. Recovery needs the same
/// rules as approval before `Proposals::open` has built the entries.
pub fn current_rules(node: &Node) -> Result<(RuleSet, Option<pb::Policy>), ApiError> {
    match node.store().db().policy().map_err(internal)? {
        Some((_, p)) => {
            let rules = RuleSet::parse_toml(&p.rules_toml).map_err(|e| {
                let message = format!("the recorded policy no longer parses: {e}");
                if e.limit_exceeded {
                    ApiError::new(ErrorCode::BadRequest, message).with_hint(
                        "Set a smaller policy with `kronik policy set <rules.toml> --reason \"...\"`.",
                    )
                } else {
                    internal(message)
                }
            })?;
            Ok((rules, Some(p)))
        }
        None => Ok((RuleSet::defaults(), None)),
    }
}

fn evaluate(node: &Node, diff_bytes: &[u8]) -> Result<Value, ApiError> {
    let (rules, _) = current_rules(node)?;
    let v: Value = serde_json::from_slice(diff_bytes).map_err(internal)?;
    serde_json::to_value(rules.evaluate(&v)).map_err(internal)
}

impl Proposals {
    /// Loads the proposals and forks recorded under `data/branches/*`.
    pub fn open(node: Arc<Node>, data: PathBuf) -> Result<Proposals, ApiError> {
        let mut entries = BTreeMap::new();
        let branches = data.join("branches");
        if let Some(dir) = read_if_present(&branches, std::fs::read_dir)? {
            for entry in dir {
                let entry = entry.map_err(|err| path_error(&branches, err))?;
                let name = entry.file_name();
                if name == "main" {
                    continue;
                }
                let branch = entry.path();
                let meta = branch.metadata().map_err(|err| path_error(&branch, err))?;
                if !meta.is_dir() {
                    continue;
                }
                let path = branch.join("proposal.json");
                let Some(bytes) = read_if_present(&path, std::fs::read)? else {
                    // A preview whose creation stopped before its record
                    // was written (P-F7).
                    let name = name.to_string_lossy();
                    if name.starts_with(preview::ID_PREFIX)
                        && let Err(err) = std::fs::remove_dir_all(&branch)
                    {
                        tracing::warn!(preview = %name, error = %err, "deleting an unfinished preview");
                    }
                    continue;
                };
                let mut meta: Proposal =
                    serde_json::from_slice(&bytes).map_err(|err| path_error(&path, err))?;
                // A job does not survive the daemon: its proposal failed.
                let failed = meta.status == "running";
                if failed {
                    meta.status = "failed".into();
                    meta.error = Some(
                        ApiError::new(
                            ErrorCode::Unavailable,
                            "the daemon restarted while the proposal's replay was running",
                        )
                        .with_hint("Propose again: kronik propose <wasm>... --reason \"...\""),
                    );
                }
                // A process that stopped between the diff and its record
                // (#1708): what is listed describes the diff on disk. A
                // promoted record is final, with its deployment's verified
                // LSN (#1608).
                let adopted = if meta.status != "promoted"
                    && let Ok(diff) = std::fs::read(branch.join("diff.json"))
                {
                    meta.adopt_diff(&node, &diff)?
                } else {
                    false
                };
                if failed || adopted {
                    let bytes = serde_json::to_vec_pretty(&meta).map_err(internal)?;
                    write_atomic(&path, &bytes)?;
                }
                // Copies of foreign actors never survive the daemon (M14).
                let _ = std::fs::remove_dir_all(branch.join("foreign"));
                entries.insert(meta.id.clone(), Entry { meta, live: None });
            }
        }
        // The daemon's instance pool has room for a replay with this many
        // workers and their calls (kronik_sched::pool::node_instances).
        let workers = kronik_sched::pool::replay_workers_for(kronik_sched::pool::available_cpus());
        let previews = entries
            .values()
            .filter(|e| e.meta.preview.is_some())
            .map(|e| {
                (
                    e.meta.id.clone(),
                    preview::Served::new(
                        e.meta.clone(),
                        None,
                        preview::reopened_policies(&node, &e.meta),
                    ),
                )
            })
            .collect();
        Ok(Proposals {
            node,
            cluster: None,
            replay_pool: tokio::sync::Mutex::new(()),
            data,
            workers,
            live_allowlist: Vec::new(),
            model: None,
            max_gap: MAX_GAP,
            catch_up_timeout: CATCH_UP_TIMEOUT,
            preview_ttl: preview::PREVIEW_TTL,
            rebase_max_pause: Duration::from_secs(2),
            entries: Arc::new(tokio::sync::Mutex::new(Entries {
                by_id: entries,
                cached: VecDeque::new(),
            })),
            previews: std::sync::Mutex::new(previews),
            jobs: std::sync::Mutex::new(BTreeMap::new()),
            erasures: std::sync::atomic::AtomicU64::new(0),
            max_preview_requests: preview::MAX_PREVIEW_REQUESTS,
            preview_blob_bytes: preview::PREVIEW_BLOB_BYTES,
            preview_budgets: std::sync::Mutex::new(BTreeMap::new()),
            gate: None,
        })
    }

    pub fn with_cluster(mut self, cluster: Option<Arc<dyn Coordinator>>) -> Self {
        self.cluster = cluster;
        self
    }

    /// Test hook: each isolated root input of a proposal job's replay waits
    /// for a permit of `gate`, so a test can hold a job at a known point.
    #[doc(hidden)]
    pub fn with_test_gate(mut self, gate: Arc<tokio::sync::Semaphore>) -> Proposals {
        self.gate = Some(gate);
        self
    }

    /// A replay's isolated workers: what was asked for (or the default),
    /// clamped to the room the node's one instance pool has for the workers
    /// and their calls. The result does not depend on the count, so an
    /// over-large request runs with fewer workers instead of answering
    /// `UNAVAILABLE` when the pool has no instance left.
    pub fn replay_workers(&self, requested: Option<usize>) -> usize {
        kronik_sched::pool::replay_workers(
            requested.unwrap_or(self.workers),
            self.node.instance_pool(),
        )
    }

    /// `[fork] live_allowlist`: hosts whose unrecorded replay-safe GETs
    /// (without secret headers) may go out live from forks; empty by
    /// default. Kept as an `http:` grant spells a host (lowercase, an IPv6
    /// literal without brackets), the spelling the gate compares.
    pub fn with_live_allowlist(mut self, hosts: Vec<String>) -> Proposals {
        self.live_allowlist = hosts
            .iter()
            .map(|host| kronik_effects::config::http_capability_host(host))
            .collect();
        self
    }

    /// `[promote] max_gap` and `catch_up_timeout`.
    pub fn with_promote(mut self, max_gap: Duration, catch_up_timeout: Duration) -> Proposals {
        self.max_gap = max_gap;
        self.catch_up_timeout = catch_up_timeout;
        self
    }

    /// `[simulators.model]`: the model simulator for targets that allow it.
    pub fn with_model(mut self, model: Option<crate::simulators::ModelConfig>) -> Proposals {
        self.model = model;
        self
    }

    pub fn model_config(&self) -> Option<&crate::simulators::ModelConfig> {
        self.model.as_ref()
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.data.join("branches").join(id)
    }

    fn save(&self, meta: &Proposal, diff: Option<&[u8]>) -> Result<(), ApiError> {
        let dir = self.dir(&meta.id);
        std::fs::create_dir_all(&dir).map_err(internal)?;
        // Every fork, a proposal's and a preview's too, keeps the blobs its
        // base state roots in main's store while it exists (ADR 0120 §4):
        // written at its first save, before its proposal.json.
        if !dir.join(kronik_sched::blob_gc::FORK_ROOTS).exists() {
            self.node.write_fork_roots(&dir, meta.fork_lsn)?;
        }
        if let Some(d) = diff {
            write_atomic(&dir.join("diff.json"), d)?;
        }
        let bytes = serde_json::to_vec_pretty(meta).map_err(internal)?;
        write_atomic(&dir.join("proposal.json"), &bytes)
    }

    /// Where a fork turn's values were born: the production turn it copied,
    /// or now for a turn the fork computed itself.
    fn fork_born(&self, t: &crate::ForkTurn) -> Born {
        t.prod_lsn.map_or_else(|| self.node.born_now(), Born::Lsn)
    }

    /// Persists the isolated trees the diff names (samples, causes, changed
    /// responses, effects, errors) to `branches/<id>/isolated.jsonl`, so
    /// `kronik trace` finds `<fork>:r<root>.<n>` turns after a restart.
    async fn save_samples(&self, id: &str, live: &Live, d: &diff::Diff) -> Result<(), ApiError> {
        let roots: BTreeSet<Lsn> = sample_ids(d)
            .iter()
            .filter_map(|t| isolated_id(t).map(|(fork, root, _)| (fork.to_owned(), root)))
            .filter(|(fork, _)| fork == id)
            .map(|(_, root)| root)
            .collect();
        // One fence for the samples, held until they are written: an erasure
        // cannot delete the subject's keys between the tombstone check and
        // the key version a sample's seal creates (ADR 0123 §7).
        let fence = self.node.fork_seal_fence().await;
        let mut trees = Vec::new();
        for tree in live.trees.iter().filter(|t| roots.contains(&t.root_lsn)) {
            let mut lines = Vec::new();
            for t in &tree.turns {
                // Sealed like production's log: the fork's turns hold the
                // values it revealed (m8-privacy §5).
                let mut record = Record::TurnRecord(shown_record(t));
                self.node
                    .seal_fork_record_fenced(&fence, &mut record, self.fork_born(t))
                    .await?;
                let bytes = match &record {
                    Record::TurnRecord(r) => r.encode_to_vec(),
                    _ => Vec::new(),
                };
                lines.extend(turn_index::isolated_line(&t.id, tree.root_lsn, &bytes));
            }
            trees.push((tree.root_lsn, lines));
        }
        turn_index::write_isolated(&self.dir(id), &trees)?;
        drop(fence);
        Ok(())
    }

    /// A fork turn by id (`<fork>:<lsn>` from the fork's log,
    /// `<fork>:r<root>.<n>` from the persisted isolated trees) with every
    /// turn of its causal tree as (id, lsn, record); lsn is 0 for isolated
    /// turns.
    pub async fn fork_tree(&self, turn_id: &str) -> Result<Option<ForkTree>, ApiError> {
        let Some((fork, rest)) = turn_id.split_once(':') else {
            return Ok(None);
        };
        if self.get_any(fork).await.is_err() {
            return Ok(None);
        }
        if rest.contains(':') || isolated_id(turn_id).is_some() {
            return self.saved_tree(fork, turn_id).await;
        }
        let Ok(lsn) = rest.parse::<Lsn>() else {
            return Ok(None);
        };
        let dir = self.dir(fork).join("log");
        if let Some(tree) = turn_index::tree(self.node.env(), &dir, fork, lsn).await {
            return Ok(tree);
        }
        let Some(target) = self.fork_turn(fork, lsn).await? else {
            return Ok(None);
        };
        let root = target
            .causal_key
            .as_ref()
            .map(|k| k.root.clone())
            .unwrap_or_default();
        let reader = kronik_log::LogReader::new(self.node.env().clone(), dir, fork);
        let mut turns = Vec::new();
        reader
            .read(1, Lsn::MAX, |c| {
                if let Record::TurnRecord(t) = c.record
                    && t.causal_key.as_ref().is_some_and(|k| k.root == root)
                {
                    turns.push((format!("{fork}:{}", c.lsn), c.lsn, t));
                }
                Ok(())
            })
            .await
            .map_err(internal)?;
        Ok(Some(ForkTree { target, turns }))
    }

    /// The rules in force: the latest `Policy` record, else the defaults.
    pub fn rules(&self) -> Result<(RuleSet, Option<pb::Policy>), ApiError> {
        current_rules(&self.node)
    }

    /// Main's index over `(fork_lsn, to]`, read from the newest usable
    /// snapshot at or below `fork_lsn` (m6-storage §3); `BAD_REQUEST` when
    /// the window starts before what the log and snapshots still hold.
    async fn index(
        &self,
        fork_lsn: Lsn,
        to: Lsn,
        no_pii: bool,
    ) -> Result<ProductionIndex, ApiError> {
        let rebase = self.node.last_rebase()?;
        let base = crate::pick_base(&self.data, self.node.branch(), fork_lsn, false, rebase)?;
        let mut index = ProductionIndex::load_from(self.node.reader(), base, fork_lsn, to)
            .await
            .map_err(internal)?;
        index.close_calls();
        index.reveal(&self.privacy(no_pii));
        Ok(index)
    }

    /// What a fork sees of production's user data (M8 §5, §9).
    fn privacy(&self, no_pii: bool) -> crate::privacy::ForkPrivacy {
        crate::privacy::ForkPrivacy {
            sealer: self.node.sealer().clone(),
            no_pii,
        }
    }

    /// The fork point for a window: right before the first root input whose
    /// logical time is within `window_ms` of the newest one. Also says when
    /// the window reaches back before what the log and snapshots still
    /// hold, so the fork starts later than asked.
    async fn fork_point(
        &self,
        head: Lsn,
        window_ms: u64,
    ) -> Result<(Lsn, Option<diff::WindowCut>), ApiError> {
        let rebase = self.node.last_rebase()?;
        let base = crate::pick_base(&self.data, self.node.branch(), head, true, rebase)?;
        let from = base.as_ref().map_or(0, |b| b.lsn);
        let base_time = base.as_ref().and_then(|b| {
            kronik_sched::snapshots::list(&self.data, self.node.branch())
                .into_iter()
                .find(|(_, m)| m.lsn == b.lsn)
                .map(|(_, m)| m.logical_time_ms)
        });
        // Segment marks say which closed segments are older than the window.
        // The tail read finds the newest root; the retained span is not decoded.
        let segments = self.node.store().db().segments().map_err(internal)?;
        let found =
            crate::window::discover_window(self.node.reader(), &segments, head, window_ms, from)
                .await
                .map_err(internal)?;
        let Some(newest) = found.roots.last() else {
            return Ok((found.fork_lsn(head), None));
        };
        let start = newest.logical_time_ms.saturating_sub(window_ms);
        let mut fork_lsn = found.fork_lsn(head);
        // Turns before the base, inside the window, cannot be replayed.
        let mut cut = base_time.filter(|t| *t >= start).map(|_| diff::WindowCut {
            window_ms,
            kept_from_lsn: from,
        });
        // Retention keeps the log back to the window's base, which is older
        // than `[retention] history`, but a fork starts only inside that
        // window (m6-storage §5): a longer proposal window starts at the
        // oldest point a fork may take.
        if let Some(cutoff) = self.node.retention_cutoff()?
            && start < cutoff
            && let Some(first) = found.first_start(cutoff)
        {
            let before = first - 1;
            let at = match self.node.logical_time_at(before).await? {
                Some(t) if t < cutoff => first,
                _ => before,
            };
            if at > fork_lsn {
                fork_lsn = at;
                cut = Some(diff::WindowCut {
                    window_ms,
                    kept_from_lsn: at,
                });
            }
        }
        Ok((fork_lsn, cut))
    }

    /// Each kind's code hash on main at `lsn`, from the `Deployment` records
    /// (the code the fork runs for a kind outside its set).
    fn code_at(&self, lsn: Lsn) -> Result<BTreeMap<String, Vec<u8>>, ApiError> {
        let mut out = BTreeMap::new();
        for (at, d) in self.node.store().db().deployments().map_err(internal)? {
            if at <= lsn {
                for k in d.kinds {
                    out.insert(k.kind, k.code_hash);
                }
            }
        }
        Ok(out)
    }

    /// The replay setup of fork `id`. A dry run's model simulator answers
    /// from the saved cache only: it calls nothing and writes nothing (I12).
    /// A rebase's setup (`rebase`) answers from production's recordings
    /// only: no simulators, no model, no live GETs (m13-rebase §8), since
    /// its turns become main's state. A preview attaches no model: the one
    /// live effect it may make is an allowlisted secret-less GET (ADR 0025).
    #[allow(clippy::too_many_arguments)]
    fn setup(
        &self,
        id: &str,
        index: Arc<ProductionIndex>,
        kinds: BTreeMap<String, ForkKind>,
        options: &DiffOptions,
        progress: Option<Arc<replay::Progress>>,
        dry_run: bool,
        rebase: bool,
        copies: Option<crate::replay::ForkCopies>,
        authority: AuthLease,
    ) -> Result<Arc<ReplaySetup>, ApiError> {
        let config = crate::config_at_with(&index, index.fork_lsn, self.node.sql_bytes_per_actor());
        // A preview answers whoever has its URL: no production key computes
        // for it, so its HMACs and signatures are `no recording` (P-F10).
        let preview = id.starts_with(preview::ID_PREFIX);
        let secrets = if preview {
            None
        } else {
            self.node.secrets().cloned()
        };
        let mut setup = if rebase {
            ReplaySetup::recorded(id.to_owned(), index, kinds, config, secrets)
        } else {
            ReplaySetup::new(id.to_owned(), index, kinds, config, secrets, authority)
        };
        setup.preview = preview;
        // Production's turn record budget, so the replay decides as it did.
        setup.record_limit = self.node.turn_record_limit();
        // Blobs (M25 §9): fork turns read main's and write the fork's, and
        // the run holds a floor lease at its fork point (ADR 0120 §4).
        setup.blobs = self.node.blob_store().cloned();
        setup.blob_floor = setup.blobs.as_ref().map(|store| {
            let floor = store.leases().floor("replay", setup.index.fork_lsn);
            floor.keep_alive(self.node.env());
            floor
        });
        // Anyone with a preview's URL writes to its blob space: it has a cap.
        if preview {
            setup.blob_budget = self.preview_budget(id);
        }
        // Values of linked secrets this process holds; a preview computes nothing.
        if !preview {
            setup.held_secrets = self
                .node
                .secret_cache()
                .map(|cache| cache as Arc<dyn crate::replay::HeldKeys>);
        }
        setup.simulators = Arc::new(crate::simulators::Simulators::new(
            &setup.index,
            &options.simulator_overrides,
        ));
        setup.stubs = options.stubs.clone();
        setup.privacy = self.privacy(options.no_pii);
        if rebase {
            setup.rebase = true;
            setup.simulators = Arc::default();
            return Ok(Arc::new(setup));
        }
        setup.live = (!options.live_allowlist.is_empty()).then(|| crate::LiveAccess {
            hosts: options.live_allowlist.clone(),
            env: self.node.env().clone(),
        });
        setup.progress = progress;
        // Model answers are cached per proposal (ADR 0015). A preview does
        // not get one: that client POSTs to the configured endpoint, which
        // is not an allowlisted GET (ADR 0025, m11-preview §3).
        if !preview && let Some(config) = self.model.clone() {
            // On now, at the fork point (the base snapshot's configuration
            // may predate the window), or switched in the window.
            let privacy = self.node.privacy_mode().0 == pb::PrivacyState::On
                || setup.config.privacy().0 == pb::PrivacyState::On
                || setup
                    .index
                    .records
                    .iter()
                    .any(|c| matches!(c.record, Record::PrivacyMode(_)));
            let path = self.dir(id).join("simulator-cache.json");
            let original_node = Arc::downgrade(&self.node);
            let secret_snapshot: Arc<
                dyn Fn() -> Result<crate::simulators::ModelSecretSnapshot, ApiError> + Send + Sync,
            > = Arc::new(move || {
                let node = original_node.upgrade().ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::SecretUnavailable,
                        "The original model source node is unavailable",
                    )
                })?;
                if dry_run {
                    node.native_secret_snapshot()
                        .map(crate::simulators::ModelSecretSnapshot::Recorded)
                } else {
                    node.native_secret_snapshot_with_publication()
                        .map(|(snapshot, publication)| {
                            crate::simulators::ModelSecretSnapshot::Live {
                                snapshot,
                                publication,
                            }
                        })
                }
            });
            setup.model = Some(crate::simulators::ModelAccess {
                config,
                env: self.node.env().clone(),
                cache: Arc::new(
                    if dry_run {
                        crate::simulators::ModelCache::read_only(&path)
                    } else {
                        crate::simulators::ModelCache::open(&path)
                    }
                    .map_err(internal)?,
                ),
                privacy,
                secret_snapshot,
                offline: dry_run,
            });
        }
        setup.copies = copies;
        Ok(Arc::new(setup))
    }

    /// Writes the model answers a replay obtained.
    fn save_model_cache(&self, setup: &ReplaySetup) -> Result<(), ApiError> {
        match &setup.model {
            Some(m) if !m.offline && !m.cache.is_empty() => {
                std::fs::create_dir_all(self.dir(&setup.fork)).map_err(internal)?;
                m.cache.save().map_err(internal)
            }
            _ => Ok(()),
        }
    }

    /// Request options with the operator's live allowlist in force.
    fn with_allowlist(&self, options: &DiffOptions) -> DiffOptions {
        DiffOptions {
            live_allowlist: self.live_allowlist.clone(),
            ..options.clone()
        }
    }

    fn build(
        &self,
        id: &str,
        live: &Live,
        options: &DiffOptions,
    ) -> Result<(diff::Diff, Vec<u8>, String), ApiError> {
        // A catch-up since replaced the index: drop that store before
        // rebuilding, not after.
        let prebuilt = lock(&live.prod)
            .take()
            .filter(|(index, _)| Arc::ptr_eq(index, &live.index));
        let prod = match (&live.continuous, prebuilt) {
            (Some(_), Some((_, store))) => Some(store),
            (Some(_), None) => Some(replay::production_store(&live.index).map_err(internal)?),
            (None, _) => None,
        };
        let turns = live
            .continuous
            .as_ref()
            .map(Continuous::turns)
            .unwrap_or_default();
        let skipped = live
            .continuous
            .as_ref()
            .map(Continuous::skipped)
            .unwrap_or_default();
        let view = match (&live.continuous, &prod) {
            (Some(c), Some(p)) => Some(diff::ContinuousView {
                turns: &turns,
                fork: &c.store,
                prod: p,
                skipped: &skipped,
            }),
            _ => None,
        };
        let options = &DiffOptions {
            foreign: live.foreign.clone(),
            ..options.clone()
        };
        let d = diff::build(diff::DiffInput {
            fork: id,
            proposal_id: Some(id),
            index: &live.index,
            before: live.before.clone(),
            after: live.after.clone(),
            options,
            isolated: options.mode.isolated().then_some(live.trees.as_slice()),
            continuous: view,
            rebase: live.rebase,
        })
        .map_err(internal)?;
        let mut d = d;
        d.base.window_cut = live.window_cut.clone();
        d.base.shards = ShardCoverage::of(&self.node).partial();
        d.summary.preview_inputs += live.preview_dropped;
        let bytes = d.to_bytes();
        let hash = diff::diff_hash(&bytes);
        Ok((d, bytes, hash))
    }

    fn overrides(&self, kinds: &[pb::KindVersion]) -> Result<Vec<(String, ForkKind)>, ApiError> {
        let mut new = Vec::with_capacity(kinds.len());
        for v in kinds {
            let hash = CodeHash::from_slice(&v.code_hash)
                .ok_or_else(|| internal(format!("kind {:?}: bad code hash", v.kind)))?;
            let program = self.node.code().get(&hash).map_err(internal)?;
            new.push((
                v.kind.clone(),
                ForkKind {
                    hash,
                    program,
                    schema_version: v.schema_version,
                },
            ));
        }
        Ok(new)
    }

    /// Replays `(fork_lsn, to]` for a proposal (a rebase's when `rebase`);
    /// a dry run calls no model. `no_copies`: why this replay starts no
    /// copies of foreign actors (M14).
    #[allow(clippy::too_many_arguments)]
    async fn replay(
        &self,
        id: &str,
        fork_lsn: Lsn,
        to: Lsn,
        kinds: &[pb::KindVersion],
        options: &DiffOptions,
        workers: usize,
        progress: Option<Arc<replay::Progress>>,
        dry_run: bool,
        rebase: bool,
        no_copies: Option<&str>,
        authority: AuthLease,
    ) -> Result<Live, ApiError> {
        crate::ensure_fork_retained(&self.node, &self.data, fork_lsn).await?;
        let index = Arc::new(self.index(fork_lsn, to, options.no_pii).await?);
        let code = self.node.code();
        let new = self.overrides(kinds)?;
        let fc = fork_kinds(
            &index,
            fork_lsn,
            |h| code.get(h).map_err(|e| e.to_string()),
            &new,
        )
        .map_err(internal)?;
        let (copies, foreign) = if options.mode.continuous() {
            self.start_copies(id, &index, fork_lsn, options.no_pii, no_copies)
                .await?
        } else {
            (None, Vec::new())
        };
        let setup = self.setup(
            id,
            index.clone(),
            fc.kinds.clone(),
            options,
            progress,
            dry_run,
            rebase,
            copies.as_ref().map(copies::Copies::fork),
            authority,
        )?;
        let head = [
            Record::BranchCreated(pb::BranchCreated {
                branch: id.to_owned(),
                parent_branch: "main".into(),
                fork_lsn,
                no_pii: options.no_pii,
                proposal_id: id.to_owned(),
                audit: None,
            }),
            Record::Deployment(pb::Deployment {
                epoch: setup.epoch + 1,
                kinds: kinds.to_vec(),
                cause: pb::DeploymentCause::Deploy as i32,
                proposal_id: id.to_owned(),
                ..Default::default()
            }),
        ];
        // Not for an empty window: `continuous_for` starts a fork's store at
        // its fork point to answer requests, and may never build a diff.
        let rebuild = if index.to_lsn > fork_lsn {
            replay::production_store_meanwhile(self.node.env(), &index, options.mode)
        } else {
            None
        };
        let (trees, continuous) = replay::both(
            self.node.env(),
            setup.clone(),
            options,
            workers,
            Some(id),
            &head,
        )
        .await
        .map_err(replay_error)?;
        let prod = match rebuild {
            Some(r) => Some((
                index.clone(),
                r.await
                    .ok_or_else(|| internal("the rebuild of production's store was dropped"))?
                    .map_err(internal)?,
            )),
            None => None,
        };
        self.save_model_cache(&setup)?;
        let trees = trees.unwrap_or_default();
        Ok(Live {
            rebase,
            index,
            kinds: fc.kinds,
            before: fc.before,
            after: fc.after,
            trees,
            continuous,
            head: head.to_vec(),
            logged_to: 0,
            window_cut: None,
            diffed_to: 0,
            preview_dropped: 0,
            preview_requests: 0,
            erasure: 0,
            copies,
            foreign,
            prod: std::sync::Mutex::new(prod),
        })
    }

    /// Writes the fork's continuous history to `branches/<id>/log/`: its
    /// leading records at `fork_lsn + 1..`, then every turn not logged yet.
    /// A live state that has logged nothing replaces any older log.
    async fn write_log(&self, id: &str, live: &mut Live) -> Result<(), ApiError> {
        let records = self.unlogged_records(live);
        if records.is_empty() {
            return Ok(());
        }
        Self::append_log(&self.node, self.dir(id).join("log"), id, live, records).await
    }

    fn unlogged_records(&self, live: &Live) -> Vec<(Record, Born)> {
        let Some(c) = &live.continuous else {
            return Vec::new();
        };
        let mut records = Vec::new();
        if live.logged_to == 0 {
            // The fork's own leading records. They hold no turn values, so
            // the seal below leaves them as they are.
            let head_born = self.node.born_now();
            records.extend(live.head.iter().cloned().map(|r| (r, head_born)));
        }
        c.with_turns_after(live.logged_to, |turns| {
            records.extend(
                turns
                    .iter()
                    .map(|t| (Record::TurnRecord(shown_record(t)), self.fork_born(t))),
            );
        });
        records
    }

    async fn append_log(
        node: &Node,
        dir: PathBuf,
        id: &str,
        live: &mut Live,
        mut records: Vec<(Record, Born)>,
    ) -> Result<(), ApiError> {
        if live.logged_to == 0 && dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(internal)?;
        }
        let mut cfg = kronik_log::LogConfig::new(dir.clone(), id);
        cfg.group_commit_window = node.group_commit_window();
        cfg.first_lsn = live.index.fork_lsn + 1;
        let (committed, mut appended) = tokio::sync::mpsc::unbounded_channel();
        let (fatal, _) = tokio::sync::oneshot::channel();
        let (log, opened) = kronik_log::Log::open(node.env(), cfg, committed, fatal)
            .await
            .map_err(internal)?;
        let expect = if live.logged_to == 0 {
            live.index.fork_lsn + 1
        } else {
            live.logged_to + 1
        };
        if opened.next_lsn != expect {
            return Err(internal(format!(
                "fork log of {id} continues at {} instead of {expect}",
                opened.next_lsn
            )));
        }
        // Sealed like production's log: the fork holds revealed values. An
        // erased subject's values become tombstones, never a new key version.
        // The fence spans the seal and the append (ADR 0123 §7).
        let fence = node.fork_seal_fence().await;
        for (r, born) in &mut records {
            node.seal_fork_record_fenced(&fence, r, *born).await?;
        }
        let records: Vec<Record> = records.into_iter().map(|(r, _)| r).collect();
        if let Some(last) = log.append_all(records).await.map_err(internal)? {
            live.logged_to = last;
        }
        drop(fence);
        let mut written = Vec::new();
        while let Ok(c) = appended.try_recv() {
            written.push(c);
        }
        if let Err(e) = turn_index::add_log(&dir, live.index.fork_lsn + 1, &written) {
            tracing::warn!(fork = %id, error = %e, "the fork's turn index was not updated; its turns are read by scanning its log");
        }
        Ok(())
    }

    /// A turn of a fork's log (continuous replay and messages into the
    /// fork), for `GET /v1/turns/<fork>:<lsn>`.
    pub async fn fork_turn(
        &self,
        fork: &str,
        lsn: Lsn,
    ) -> Result<Option<pb::TurnRecord>, ApiError> {
        self.get_any(fork).await?;
        let dir = self.dir(fork).join("log");
        if !dir.exists() {
            return Ok(None);
        }
        if let Some(turn) = turn_index::turn(self.node.env(), &dir, fork, lsn).await {
            return Ok(turn);
        }
        let reader = kronik_log::LogReader::new(self.node.env().clone(), dir, fork);
        Ok(match reader.lookup(lsn).await.map_err(internal)? {
            Some(Record::TurnRecord(t)) => Some(t),
            _ => None,
        })
    }

    /// `kronik propose` that returns the finished proposal: the job of
    /// [`Proposals::propose_job`], waited for.
    pub async fn propose(
        self: &Arc<Self>,
        req: ProposeRequest,
        authority: AuthLease,
    ) -> Result<(Proposal, bool), ApiError> {
        self.propose_job(req, true, authority).await
    }

    /// `kronik propose` as a job (M10, ADR 0022): the checks run now, the
    /// replay on a task of its own that outlives the caller. With `wait`,
    /// returns when the job is done (the finished proposal, or its error);
    /// without, at once with the `running` proposal. A dry run keeps
    /// nothing, so it always waits.
    pub async fn propose_job(
        self: &Arc<Self>,
        req: ProposeRequest,
        wait: bool,
        authority: AuthLease,
    ) -> Result<(Proposal, bool), ApiError> {
        let dry_run = req.dry_run;
        let audit = req.audit.clone();
        let p = self.prepare(req, authority.clone()).await?;
        if dry_run {
            let this = self.clone();
            let meta = self
                .node
                .env()
                .spawn("propose-dry-run", async move {
                    this.execute(&p, None, true, authority).await
                })
                .await
                .ok_or_else(|| internal("the dry run was dropped"))??;
            return Ok((meta, true));
        }
        // Once validated, the intent and publication belong to the daemon:
        // dropping the request during the durable append must not lose the job.
        let this = self.clone();
        let running = self
            .node
            .env()
            .spawn("propose-start", async move {
                this.start_proposal(p, audit, authority).await
            })
            .await
            .ok_or_else(|| internal("the proposal start was dropped"))??;
        if !wait {
            return Ok((running, false));
        }
        Ok((self.wait(&running.id).await?, false))
    }

    async fn start_proposal(
        self: &Arc<Self>,
        p: Prepared,
        audit: pb::Audit,
        authority: AuthLease,
    ) -> Result<Proposal, ApiError> {
        let running = self.initial(&p);
        let details: BTreeMap<String, String> = [
            (
                "kinds".into(),
                p.kinds
                    .iter()
                    .map(|k| format!("{}=b3:{}", k.kind, kronik_core::ids::hex(&k.code_hash)))
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            ("fork_lsn".into(), p.fork_lsn.to_string()),
        ]
        .into();
        // Keep the publication lock across the durable intent.
        let mut entries = self.entries.lock().await;
        self.node
            .record_audit_event_authorized(
                "proposal.create",
                &p.id,
                details.clone(),
                audit.clone(),
                authority.clone(),
            )
            .await?;
        if let Err(e) = self.save(&running, None) {
            if let Err(audit_error) = audit_failed(
                &self.node,
                "proposal.create",
                &p.id,
                details,
                audit,
                &e,
                authority,
            )
            .await
            {
                tracing::warn!(proposal = %p.id, code = %audit_error.code.as_str(), "proposal failure audit denied or unavailable");
            }
            return Err(e);
        }
        entries.by_id.insert(
            p.id.clone(),
            Entry {
                meta: running.clone(),
                live: None,
            },
        );
        let progress = Arc::new(replay::Progress {
            gate: self.gate.clone(),
            ..Default::default()
        });
        let done = Arc::new(tokio::sync::Semaphore::new(0));
        lock(&self.jobs).insert(
            p.id.clone(),
            Job {
                progress: progress.clone(),
                done: done.clone(),
            },
        );
        let this = self.clone();
        let finished = done.clone();
        // The handle is dropped: the job runs to its end whoever waits.
        drop(self.node.env().spawn("propose-job", async move {
            let job = this.clone();
            let id = p.id.clone();
            let replay_authority = authority.clone();
            // An inner task, so a panic in the replay fails the proposal
            // instead of leaving it `running` and its waiters waiting.
            let result = this
                .node
                .env()
                .spawn("propose-replay", async move {
                    job.execute(&p, Some(progress), false, replay_authority).await
                })
                .await
                .unwrap_or_else(|| {
                    Err(internal(
                        "the proposal's replay stopped unexpectedly; see the daemon log",
                    ))
                });
            if let Err(e) = result {
                tracing::warn!(proposal = %id, error = %e, "proposal failed");
                if let Err(audit_error) =
                    audit_failed(&this.node, "proposal.create", &id, details, audit, &e, authority)
                        .await
                {
                    tracing::warn!(proposal = %id, code = %audit_error.code.as_str(), "proposal failure audit denied or unavailable");
                }
                let mut entries = this.entries.lock().await;
                if let Some(entry) = entries.by_id.get_mut(&id) {
                    entry.meta.status = "failed".into();
                    entry.meta.error = Some(e);
                    if let Err(e) = this.save(&entry.meta, None) {
                        tracing::error!(proposal = %id, error = %e, "saving the failed proposal");
                    }
                }
            }
            lock(&this.jobs).remove(&id);
            finished.close();
        }));
        drop(entries);
        Ok(running)
    }

    /// Waits for proposal `id`'s job to end (at once when none runs) and
    /// returns the finished proposal, or the job's error.
    pub async fn wait(&self, id: &str) -> Result<Proposal, ApiError> {
        let done = lock(&self.jobs).get(id).map(|j| j.done.clone());
        if let Some(done) = done {
            let _ = done.acquire().await;
        }
        let meta = self.get(id).await?;
        match (meta.status.as_str(), &meta.error) {
            ("failed", Some(e)) => Err(e.clone()),
            _ => Ok(meta),
        }
    }

    /// How far a running proposal's replay has come; `None` when it is not
    /// running.
    pub fn progress(&self, id: &str) -> Option<JobProgress> {
        use std::sync::atomic::Ordering::Relaxed;
        lock(&self.jobs).get(id).map(|j| JobProgress {
            isolated_done: j.progress.isolated_done.load(Relaxed),
            isolated_total: j.progress.isolated_total.load(Relaxed),
            continuous_done: j.progress.continuous_done.load(Relaxed),
            continuous_total: j.progress.continuous_total.load(Relaxed),
        })
    }

    /// The checks of `propose` and its choices: the fork point, the set,
    /// the proposal id.
    async fn prepare(
        &self,
        req: ProposeRequest,
        authority: AuthLease,
    ) -> Result<Prepared, ApiError> {
        diff::check_options(&req.options).map_err(|m| ApiError::new(ErrorCode::BadRequest, m))?;
        let options = if self.cluster.is_some() {
            req.options
        } else {
            self.with_allowlist(&req.options)
        };
        if req.wasm.is_empty() {
            return Err(ApiError::new(ErrorCode::BadRequest, "no components given"));
        }
        let cluster = if let Some(member) = self.cluster.as_deref() {
            let topology = member.topology()?;
            let start = req.at.map_or_else(
                || Start::Window(req.window_ms.unwrap_or(3_600_000)),
                |lsn| Start::At(Point::Lsn(lsn)),
            );
            let window = self
                .cluster_run(&topology, options.no_pii)?
                .capture(start, Point::Head)
                .await?;
            Some((topology, window.saved))
        } else {
            None
        };
        let (head, fork_lsn, window_cut) = if let Some((_, saved)) = &cluster {
            let (fork, end) = saved.zero();
            (end, fork, None)
        } else {
            let head = self.node.applied_lsn();
            let (fork, cut) = match req.at {
                Some(at) if at > head => {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        format!("at {at} is after HEAD ({head})"),
                    ));
                }
                Some(at) if at < self.fork_floor()? => {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "at {at} is before main's state rebase at lsn {}",
                            self.fork_floor()?
                        ),
                    ));
                }
                Some(at) => (at, None),
                None => {
                    let (lsn, cut) = self
                        .fork_point(head, req.window_ms.unwrap_or(3_600_000))
                        .await?;
                    (lsn.max(self.fork_floor()?), cut)
                }
            };
            crate::ensure_fork_retained(&self.node, &self.data, fork).await?;
            (head, fork, cut)
        };
        // One fork for every changed component. A component is skipped only
        // when main runs its code now and ran it at the fork point too (M9,
        // ADR 0012): the fork runs a kind outside the set with its code at
        // the fork point.
        let at_fork = self.code_at(fork_lsn)?;
        let mut kinds = Vec::with_capacity(req.wasm.len());
        let mut unchanged = Vec::new();
        let mut seen: Vec<(String, usize)> = Vec::new();
        for (i, bytes) in req.wasm.iter().enumerate() {
            let (hash, _, manifest) = self
                .node
                .prepare_code(bytes, !req.dry_run, authority.clone())
                .await?;
            if let Some((_, first)) = seen.iter().find(|(k, _)| *k == manifest.kind) {
                let name = |n: usize| {
                    req.names
                        .get(n)
                        .map_or_else(|| format!("component {}", n + 1), |s| s.clone())
                };
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "two components for kind {:?}: {} and {}",
                        manifest.kind,
                        name(*first),
                        name(i)
                    ),
                )
                .with_hint("Propose one component per actor kind; leave out the other build."));
            }
            seen.push((manifest.kind.clone(), i));
            let same = |code: Option<&[u8]>| code == Some(hash.0.as_slice());
            let version = pb::KindVersion {
                kind: manifest.kind.clone(),
                code_hash: hash.0.to_vec(),
                schema_version: manifest.schema_version,
                manifest: Some(manifest),
                code_size: bytes.len() as u64,
            };
            let running = self.node.deployed(&version.kind);
            if same(running.as_ref().map(|d| d.code_hash.as_slice()))
                && same(at_fork.get(&version.kind).map(Vec::as_slice))
            {
                unchanged.push(version);
            } else {
                kinds.push(version);
            }
        }
        if kinds.is_empty() {
            let names: Vec<String> = unchanged
                .iter()
                .map(|u| format!("{} {}", u.kind, short(&u.code_hash)))
                .collect();
            return Err(ApiError::new(
                ErrorCode::NothingToPropose,
                format!(
                    "nothing to propose: main already runs every component ({})",
                    names.join(", ")
                ),
            ));
        }
        self.node.check_set_routes(&kinds)?;
        let id = format!("p-{}", &random_id(self.node.env())?[..12]);
        let workers = self.replay_workers(req.workers);
        Ok(Prepared {
            id,
            cluster,
            fork_lsn,
            head,
            kinds,
            unchanged,
            options,
            workers,
            reason: req.audit.reason,
            window_cut,
        })
    }

    /// Replays, builds the diff, evaluates the policy and (unless a dry
    /// run) keeps the proposal.
    async fn execute(
        &self,
        p: &Prepared,
        progress: Option<Arc<replay::Progress>>,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<Proposal, ApiError> {
        let id = &p.id;
        if let Some((topology, saved)) = &p.cluster {
            return self
                .execute_cluster(p, topology, saved, progress, dry_run, authority)
                .await;
        }
        let dry = dry_run.then_some(copies::DRY_RUN);
        let mut live = self
            .replay(
                id, p.fork_lsn, p.head, &p.kinds, &p.options, p.workers, progress, dry_run, false,
                dry, authority,
            )
            .await?;
        live.window_cut = p.window_cut.clone();
        let (mut d, bytes, hash) = self.build(id, &live, &p.options)?;
        let policy = evaluate(&self.node, &bytes)?;
        let denied = policy["outcome"] == "deny";
        let meta = Proposal {
            status: if denied { "rejected" } else { "evaluated" }.into(),
            verified_through_lsn: d.summary.verified_through_lsn,
            diff_hash: hash,
            policy,
            summary: serde_json::to_value(&d.summary).map_err(internal)?,
            sampled: Some(live.sampled()),
            additional_effect_targets: std::mem::take(&mut d.effects.additional_targets),
            ..self.initial(p)
        };
        if dry_run {
            return Ok(meta);
        }
        self.save_evaluation(&meta, live, &bytes, &d).await?;
        Ok(meta)
    }

    async fn save_evaluation(
        &self,
        meta: &Proposal,
        mut live: Live,
        bytes: &[u8],
        diff: &diff::Diff,
    ) -> Result<(), ApiError> {
        let id = &meta.id;
        let rejected = meta.status == "rejected";
        if rejected && let Some(copies) = live.copies.take() {
            copies.stop().await;
        }
        self.write_log(id, &mut live).await?;
        self.save(meta, Some(bytes))?;
        self.save_samples(id, &live, diff).await?;
        let live = (!rejected).then_some(live);
        let mut entries = self.entries.lock().await;
        if live.is_some() {
            entries.reserve_replay(id).await;
        }
        entries.by_id.insert(
            id.clone(),
            Entry {
                meta: meta.clone(),
                live,
            },
        );
        Ok(())
    }

    /// What the reader of `p` must know about how it was verified: what its
    /// replay did not cover.
    pub fn warnings(&self, p: &Proposal) -> Vec<String> {
        let mut warnings = p.warnings();
        let shards = p.shards.clone();
        let shards = shards.unwrap_or_else(|| ShardCoverage::of(&self.node));
        warnings.extend(shards.partial().map(|s| s.note()));
        warnings
    }

    pub async fn list(&self) -> Vec<Proposal> {
        self.entries
            .lock()
            .await
            .by_id
            .values()
            .map(|e| e.meta.clone())
            .collect()
    }

    pub async fn get(&self, id: &str) -> Result<Proposal, ApiError> {
        let mut entries = self.entries.lock().await;
        match entries.by_id.get_mut(id) {
            Some(e) if !e.meta.plain_fork => {
                self.reconcile(&mut e.meta)?;
                Ok(e.meta.clone())
            }
            _ => Err(not_found(id)),
        }
    }

    /// A promote or an approval whose caller went away after its record
    /// was committed (the switch and the approval record finish on their
    /// own) left the proposal's metadata behind: it is brought up to date
    /// from main's deployments and approvals, so a proposal is never
    /// promoted twice and its approval counts. It describes its diff file
    /// first ([`Proposal::adopt_diff`]), so what is read, approved or
    /// promoted is that file. A running proposal's files are its job's: it
    /// writes the diff and the record before it publishes the record.
    fn reconcile(&self, meta: &mut Proposal) -> Result<(), ApiError> {
        if meta.plain_fork || meta.status == "promoted" || meta.status == "running" {
            return Ok(());
        }
        let saved = std::fs::read(self.dir(&meta.id).join("diff.json")).ok();
        let adopted = match &saved {
            Some(diff) => meta.adopt_diff(&self.node, diff)?,
            None => false,
        };
        let mut changed = adopted;
        // What the log recorded about the proposal, read under state.db's
        // guard, which goes before the policy is evaluated (the rules are
        // read from state.db too).
        let (deployments, approvals) = {
            let db = self.node.store().db();
            let deployments = db.deployments().map_err(internal)?;
            let after = meta.approved.as_ref().map_or(0, |a| a.lsn);
            let approvals = db.approvals_after(&meta.id, after).map_err(internal)?;
            (deployments, approvals)
        };
        let promoted = deployments.into_iter().find(|(_, d)| {
            // A rollback via replay's switch carries cause Rollback
            // (its StateRebase deployment), with the proposal's id.
            let cause = if meta.rebase.is_some() {
                pb::DeploymentCause::Rollback
            } else {
                pb::DeploymentCause::Promote
            };
            d.proposal_id == meta.id && d.cause == cause as i32
        });
        if let Some((lsn, d)) = promoted {
            meta.status = "promoted".into();
            meta.promoted = Some(Promoted {
                epoch: d.epoch,
                lsn,
            });
            // The switch verified through what its record says (#1608). A
            // process that stopped before it saved the diff it switched on
            // left an older diff file, which the warnings name.
            meta.verified_through_lsn = d.verified_through_lsn;
            if let Some(r) = meta.rebase.as_mut() {
                r.switch_lsn = Some(lsn);
                // The snapshot the cut-short promote did not take.
                let node = self.node.clone();
                drop(self.node.env().spawn("rebase-snapshot", async move {
                    node.snapshot_after_rebase().await;
                }));
            }
            changed = true;
        } else if !approvals.is_empty()
            && let Some(bytes) = &saved
        {
            let hash = blake3::hash(bytes);
            let approval = approvals
                .into_iter()
                .rfind(|(_, a)| !a.request && a.diff_hash.as_slice() == hash.as_bytes());
            if let Some((lsn, _)) = approval {
                let d: diff::Diff = serde_json::from_slice(bytes).map_err(internal)?;
                // As `approve` would have: under the policy in force, for
                // the file the log's approval names, with the proposal's
                // sample only when the proposal describes that file.
                if !adopted {
                    meta.policy = evaluate(&self.node, bytes)?;
                }
                let current = diff::diff_hash(bytes);
                let sampled = (meta.diff_hash == current)
                    .then(|| meta.sampled.clone())
                    .flatten();
                meta.approved = Some(Approved {
                    lsn,
                    targets: meta.changed_targets(&d, &current),
                    diff_hash: current,
                    outcome: meta.policy["outcome"].as_str().unwrap_or("deny").to_owned(),
                    sampled,
                    cluster: d.base.cluster,
                    cluster_sampled: meta.cluster_sampled.clone(),
                });
                if meta.status == "evaluated" {
                    meta.status = "approved".into();
                }
                changed = true;
            }
        }
        if changed {
            self.save(meta, None)?;
        }
        Ok(())
    }

    /// A fork or a proposal by name.
    pub async fn get_any(&self, name: &str) -> Result<Proposal, ApiError> {
        self.entries
            .lock()
            .await
            .by_id
            .get(name)
            .map(|e| e.meta.clone())
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ForkNotFound,
                    format!("no fork {name:?}; run: kronik fork list"),
                )
            })
    }

    /// A fork or proposal diff for an API reader. Credential header
    /// values are never disclosed, even with `pii:read`.
    pub async fn diff(
        &self,
        id: &str,
        markdown_format: bool,
        hide_pii: bool,
    ) -> Result<Vec<u8>, ApiError> {
        let (meta, bytes) = self.diff_bytes(id, markdown_format).await?;
        let mut d: diff::Diff = serde_json::from_slice(&bytes).map_err(internal)?;
        let redacted = d.redact_for_read(hide_pii);
        if !markdown_format {
            return Ok(if redacted { d.to_bytes() } else { bytes });
        }
        let policy = (!meta.policy.is_null()).then_some(&meta.policy);
        Ok(cluster::markdown(markdown::render(&d, policy), &d, &bytes))
    }

    /// The short Markdown summary of a fork's or proposal's diff, without
    /// bodies, state values or URL paths ([`markdown::summary`], M10); hosts
    /// show as the current `http:` grant patterns that match them.
    pub async fn diff_summary(&self, id: &str) -> Result<Vec<u8>, ApiError> {
        let (meta, bytes) = self.diff_bytes(id, true).await?;
        let d: diff::Diff = serde_json::from_slice(&bytes).map_err(internal)?;
        let policy = (!meta.policy.is_null()).then_some(&meta.policy);
        let config = self.node.config_now();
        let grants: Vec<&str> = config
            .grants()
            .filter_map(|g| g.capability.strip_prefix("http:"))
            .collect();
        Ok(cluster::markdown(
            markdown::summary(&d, policy, &grants),
            &d,
            &bytes,
        ))
    }

    async fn diff_bytes(
        &self,
        id: &str,
        with_policy: bool,
    ) -> Result<(Proposal, Vec<u8>), ApiError> {
        self.refresh_preview_diff(id).await?;
        let mut meta = self.get_any(id).await?;
        if let Some(e) = unfinished(&meta) {
            return Err(e);
        }
        let path = self.dir(id).join("diff.json");
        if !path.exists() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("{id} has no diff yet; run: kronik replay {id} --reason '...'"),
            ));
        }
        let bytes = std::fs::read(path).map_err(internal)?;
        // A direct diff read need not follow a proposal read. Catch-up can
        // also replace the file after get_any. Render the policy for these
        // bytes without writing back a possibly superseded record.
        if with_policy && !meta.plain_fork && meta.status != "promoted" {
            meta.adopt_diff(&self.node, &bytes)?;
        }
        Ok((meta, bytes))
    }

    /// `kronik approve`: an `Approval` for the current diff. With
    /// `diff_hash`, the diff the caller read: it is the current diff's or
    /// nothing is recorded (`APPROVAL_DIFF_MISMATCH`, a dry run too), so an
    /// approval cannot land on a diff nobody saw.
    pub async fn approve(
        &self,
        id: &str,
        audit: pb::Audit,
        dry_run: bool,
        diff_hash: Option<&str>,
        verified_identity: Option<pb::Sealable>,
        authority: AuthLease,
    ) -> Result<(Approved, Lsn), ApiError> {
        if audit.token_id.starts_with("oidc:") && verified_identity.is_none() {
            return Err(ApiError::new(
                ErrorCode::Unauthenticated,
                "OIDC approval requires protected historical identity",
            ));
        }
        let mut entries = self.entries.lock().await;
        let entry = entries
            .by_id
            .get_mut(id)
            .filter(|e| !e.meta.plain_fork)
            .ok_or_else(|| not_found(id))?;
        let meta = &mut entry.meta;
        if let Some(e) = unfinished(meta) {
            return Err(e);
        }
        // Also points the proposal at its diff file (#1708), which the save
        // below keeps with the approval.
        self.reconcile(meta)?;
        if meta.status == "promoted" {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("proposal {id} is already promoted"),
            ));
        }
        let bytes = std::fs::read(self.dir(id).join("diff.json")).map_err(internal)?;
        let current = diff::diff_hash(&bytes);
        if let Some(given) = diff_hash
            && given != current
        {
            return Err(ApiError::new(
                ErrorCode::ApprovalDiffMismatch,
                format!(
                    "the diff of proposal {id} changed: the request names {given}, \
                     but the proposal's current diff is {current}"
                ),
            ));
        }
        let d: diff::Diff = serde_json::from_slice(&bytes).map_err(internal)?;
        let targets = meta.changed_targets(&d, &current);
        let hash_bytes = blake3::hash(&bytes).as_bytes().to_vec();
        // The log record and the proposal name the file just read: its hash
        // and its verified LSN (#1607). Its sample is the proposal's only
        // when the proposal describes that file; otherwise it is unknown,
        // and the approval holds for this exact diff alone.
        let verified = d.summary.verified_through_lsn;
        let sampled = (meta.diff_hash == current)
            .then(|| meta.sampled.clone())
            .flatten();
        // The bar this approval answers is the policy in force now, not the
        // one the proposal was evaluated under: a policy set since then
        // (stricter, say) is what `promote` evaluates, and what the
        // approver saw (`kronik approve` after `kronik policy set`).
        let policy = evaluate(&self.node, &bytes)?;
        let mut approved = Approved {
            lsn: 0,
            cluster_sampled: (meta.diff_hash == current)
                .then(|| meta.cluster_sampled.clone())
                .flatten(),
            diff_hash: current,
            outcome: policy["outcome"].as_str().unwrap_or("deny").to_owned(),
            targets,
            sampled,
            cluster: d.base.cluster,
        };
        if dry_run {
            return Ok((approved, verified));
        }
        let lsn = self
            .node
            .record_approval(
                pb::Approval {
                    proposal_id: id.to_owned(),
                    diff_hash: hash_bytes,
                    verified_through_lsn: verified,
                    audit: Some(audit),
                    request: false,
                    command: String::new(),
                    verified_identity,
                },
                authority,
            )
            .await?;
        approved.lsn = lsn;
        meta.approved = Some(approved.clone());
        meta.policy = policy;
        if meta.status == "evaluated" {
            meta.status = "approved".into();
        }
        self.save(meta, None)?;
        Ok((approved, verified))
    }

    /// Builds the diff and runs the policy on it, stamps `meta` with what
    /// they saw, and saves and errors when the policy denies the proposal
    /// or the approval it needs is missing. A rebase (`rebase: true`)
    /// switches main's state, so every diff of it needs an approval; a
    /// promote only when the policy's outcome asks for one.
    async fn judge(
        &self,
        id: &str,
        live: &Live,
        options: &DiffOptions,
        meta: &mut Proposal,
        dry_run: bool,
        rebase: bool,
    ) -> Result<(diff::Diff, Vec<u8>, Value), ApiError> {
        let (mut d, bytes, hash) = self.build(id, live, options)?;
        let policy = evaluate(&self.node, &bytes)?;
        let outcome = policy["outcome"].as_str().unwrap_or("deny").to_owned();
        let sampled = live.sampled();
        meta.verified_through_lsn = d.summary.verified_through_lsn;
        meta.diff_hash = hash.clone();
        meta.policy = policy.clone();
        meta.summary = serde_json::to_value(&d.summary).map_err(internal)?;
        meta.update_rebase_effects(&d);
        meta.sampled = Some(sampled.clone());
        meta.additional_effect_targets = std::mem::take(&mut d.effects.additional_targets);
        meta.shards = Some(ShardCoverage::of(&self.node));
        if outcome == "deny" {
            if !dry_run {
                meta.status = "rejected".into();
                self.save(meta, Some(&bytes))?;
                self.save_samples(id, live, &d).await?;
            }
            return Err(ApiError::new(
                ErrorCode::PolicyDenied,
                format!("the policy denies proposal {id}: {}", fired_names(&policy)),
            ));
        }
        let needs_approval = rebase || outcome == "require_approval";
        let approved = !needs_approval
            || meta.approved.as_ref().is_some_and(|a| {
                approval_holds(
                    a,
                    &outcome,
                    &hash,
                    &sampled,
                    &meta.changed_targets(&d, &hash),
                )
            });
        if !approved {
            if !dry_run {
                meta.status = "evaluated".into();
                self.save(meta, Some(&bytes))?;
                self.save_samples(id, live, &d).await?;
            }
            return Err(meta.approval_required(dry_run));
        }
        Ok((d, bytes, policy))
    }

    /// `kronik promote`: catch-up, the policy again, then the switch.
    pub async fn promote(
        &self,
        id: &str,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<PromoteResult, ApiError> {
        let mut entries = self.entries.clone().lock_owned().await;
        let entry = entries
            .by_id
            .get_mut(id)
            .filter(|e| !e.meta.plain_fork)
            .ok_or_else(|| not_found(id))?;
        if let Some(e) = unfinished(&entry.meta) {
            return Err(e);
        }
        self.reconcile(&mut entry.meta)?;
        if entry.meta.status == "promoted" {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("proposal {id} is already promoted"),
            ));
        }
        // The roots an isolated sample skipped never ran through the new
        // code, and catch-up samples the grown window with the same share
        // (m3-fork §6, ADR 0184). Continuous replay runs every root.
        let o = &entry.meta.options;
        if !o.mode.continuous() && o.sample < 1.0 {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!(
                    "proposal {id} replayed a {}% sample of its root inputs in isolated mode \
                     only: the ones it skipped never ran through the new code, so it cannot \
                     be promoted",
                    diff::r6(o.sample * 100.0)
                ),
            )
            .with_hint(
                "propose again with --mode both (or continuous), or with --sample 100%: \
                 kronik propose <wasm> --mode both --reason \"...\"",
            ));
        }
        if entry.meta.cluster.is_some()
            || entry.meta.manifest.is_some()
            || self.node.cluster_shards().is_some()
            || entry.meta.shards.as_ref().is_some_and(|s| s.count > 1)
        {
            return self.promote_cluster(entry, audit, dry_run, authority).await;
        }
        let fork_lsn = entry.meta.fork_lsn;
        if let Err(e) = crate::ensure_fork_retained(&self.node, &self.data, fork_lsn).await {
            if e.code != ErrorCode::BadRequest {
                return Err(e);
            }
            if !dry_run {
                entry.meta.status = "stale".into();
                self.save(&entry.meta, None)?;
                copies::retire(entry.live.take()).await;
            }
            let cutoff = self.node.retention_cutoff().ok().flatten();
            let message = match cutoff {
                Some(c) => {
                    format!("fork point {fork_lsn} is outside retention (cutoff logical time {c})")
                }
                None => format!("fork point {fork_lsn} is outside retention: {}", e.message),
            };
            return Err(ApiError::new(ErrorCode::ProposalStale, message)
                .with_hint("kronik propose <wasm> --window 1h --reason \"...\""));
        }
        if let Err(e) = self.check_fork_floor(fork_lsn) {
            if !dry_run {
                entry.meta.status = "stale".into();
                self.save(&entry.meta, None)?;
                copies::retire(entry.live.take()).await;
            }
            return Err(e);
        }
        if !dry_run && entry.live.is_none() {
            entries.reserve_replay(id).await;
        }
        let mut entry = tokio::sync::OwnedMutexGuard::try_map(entries, |e| e.by_id.get_mut(id))
            .map_err(|_| not_found(id))?;
        if entry.meta.rebase.is_some() {
            return self
                .promote_rebase(&mut entry, id, audit, dry_run, authority)
                .await;
        }
        let kinds = entry.meta.kind_versions()?;
        let options = entry.meta.options.clone();
        // A dry run (I12) works on its own replay state and a copy of the
        // record: it writes nothing, calls no model and leaves the kept
        // state as it was.
        let mut live = if !dry_run && let Some(live) = entry.live.take() {
            live
        } else {
            let mut live = self
                .replay(
                    id,
                    entry.meta.fork_lsn,
                    entry.meta.verified_through_lsn,
                    &kinds,
                    &options,
                    self.workers,
                    None,
                    dry_run,
                    false,
                    dry_run.then_some(copies::DRY_RUN),
                    authority.clone(),
                )
                .await?;
            live.window_cut = entry.meta.window_cut.clone();
            live
        };
        // Skipped kinds keep their code; changed kinds must still run the code
        // main ran when the proposal was made (`created_lsn`; an empty hash:
        // absent then), or another promote replaced it since and this one
        // would overwrite that change. Not the fork point: a window often
        // reaches back before a promote the proposal was made after. Not the
        // verified point either: catch-up moves it, outside the deploy lock,
        // past a promote that would then pass the check. A kind main already
        // runs the proposed code for is pinned to that.
        let pinned = self.pins(&entry.meta, &kinds, &live.index)?;
        // The same check as the switch's, once before catch-up: a stale
        // proposal fails before it replays (the switch's check, under the
        // deploy lock, stays authoritative).
        if let Err(e) = self.node.check_pins(&pinned) {
            if !dry_run {
                entry.meta.status = "stale".into();
                self.save(&entry.meta, None)?;
                copies::retire(Some(live)).await;
            }
            return Err(e);
        }
        // 1. Catch-up.
        let converged = match self
            .catch_up_to_gap(id, &mut live, &options, dry_run, authority.clone())
            .await
        {
            Ok(converged) => converged,
            Err(e) => {
                copies::retire(Some(live)).await;
                return Err(e);
            }
        };
        if !converged {
            if !dry_run {
                entry.meta.status = "stale".into();
                self.save(&entry.meta, None)?;
                copies::retire(Some(live)).await;
            }
            return Err(ApiError::new(
                ErrorCode::ProposalStale,
                format!(
                    "catch-up did not converge within {:?}",
                    self.catch_up_timeout
                ),
            ));
        }
        let mut dry_entry;
        let entry = if dry_run {
            dry_entry = Entry {
                meta: entry.meta.clone(),
                live: Some(live),
            };
            &mut dry_entry
        } else {
            let records = self.unlogged_records(&live);
            if records.is_empty() {
                entry.live = Some(live);
            } else {
                let dir = self.dir(id).join("log");
                let node = self.node.clone();
                entry = self
                    .node
                    .env()
                    .spawn("promote-log", async move {
                        if let Err(e) =
                            Self::append_log(&node, dir, &entry.meta.id, &mut live, records).await
                        {
                            copies::retire(Some(live)).await;
                            return Err(e);
                        }
                        entry.live = Some(live);
                        Ok(entry)
                    })
                    .await
                    .ok_or_else(|| internal("the fork log writer was dropped"))??;
            }
            &mut *entry
        };
        // 2. The policy on the whole diff.
        let live = entry
            .live
            .as_ref()
            .ok_or_else(|| internal("replay state missing"))?;
        let meta = &mut entry.meta;
        let (d, bytes, policy) = match self.judge(id, live, &options, meta, dry_run, false).await {
            Ok(judged) => judged,
            Err(e) => {
                // A denied proposal is rejected for good: its replay state
                // goes with it.
                if e.code == ErrorCode::PolicyDenied && !dry_run {
                    copies::retire(entry.live.take()).await;
                }
                return Err(e);
            }
        };
        // What is approved and shown is the diff just judged, also when the
        // switch below gives up (a revoked request, a failed barrier) or the
        // process stops after the Deployment is appended (#1607).
        if !dry_run {
            self.save(meta, Some(&bytes))?;
            self.save_samples(id, live, &d).await?;
        }
        // 3. The switch. The node counts the root inputs in
        // `(verified, lsn]` under its gate: the ones that commit while the
        // switch waits are unverified too, and no earlier count sees them.
        let verified = d.summary.verified_through_lsn;
        let switched = self
            .node
            .switch_code(
                CodeSwitch {
                    kinds: kinds.clone(),
                    pinned,
                    cause: pb::DeploymentCause::Promote,
                    verified_through_lsn: verified,
                    proposal_id: id.to_owned(),
                    rollback_of_epoch: 0,
                },
                audit,
                dry_run,
                authority,
            )
            .await;
        let (epoch, lsn, unverified) = match switched {
            Ok(s) => s,
            Err(e) => {
                if e.code == ErrorCode::ProposalStale && !dry_run {
                    meta.status = "stale".into();
                    self.save(meta, None)?;
                    copies::retire(entry.live.take()).await;
                }
                return Err(e);
            }
        };
        if !dry_run {
            meta.status = "promoted".into();
            meta.promoted = Some(Promoted { epoch, lsn });
            self.save(meta, None)?;
            copies::retire(entry.live.take()).await;
        }
        let mut warnings = connection_warnings(&self.node, &kinds);
        warnings.extend(ShardCoverage::of(&self.node).partial().map(|s| s.note()));
        Ok(PromoteResult {
            epoch,
            lsn,
            cluster: None,
            diff_hash: meta.diff_hash.clone(),
            verified_through_lsn: verified,
            unverified_inputs: unverified,
            kinds,
            policy,
            rebase: None,
            warnings,
        })
    }

    /// Catch-up rounds until the gap is at most `promote.max_gap`; false
    /// when that did not happen within `promote.catch_up_timeout`.
    async fn catch_up_to_gap(
        &self,
        id: &str,
        live: &mut Live,
        options: &DiffOptions,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<bool, ApiError> {
        let env = self.node.env().clone();
        let started = env.clock.monotonic();
        loop {
            let head = self.node.applied_lsn();
            if head > live.index.to_lsn {
                self.catch_up(id, live, head, options, dry_run, authority.clone())
                    .await?;
            }
            let pending = self
                .pending_root_time(live.index.to_lsn, self.node.applied_lsn())
                .await?;
            let verified_time = live.index.roots.last().map_or(0, |r| r.logical_time_ms);
            let gap = pending.map_or(0, |time| time.saturating_sub(verified_time));
            if gap <= self.max_gap.as_millis() as u64 {
                return Ok(true);
            }
            if env.clock.monotonic().saturating_sub(started) > self.catch_up_timeout {
                return Ok(false);
            }
            if live.index.to_lsn < head {
                env.clock.sleep(Duration::from_millis(20)).await;
            }
        }
    }

    async fn pending_root_time(
        &self,
        verified: Lsn,
        mut through: Lsn,
    ) -> Result<Option<u64>, ApiError> {
        let mut log = self.node.reader().position_reader();
        while through > verified {
            let Some(turn) = self
                .node
                .store()
                .db()
                .latest_turn_at(through)
                .map_err(internal)?
                .filter(|t| t.lsn > verified)
            else {
                break;
            };
            let c = log.read(turn.lsn, turn.pos).await.map_err(internal)?;
            if c.lsn != turn.lsn {
                return Err(internal(format!(
                    "expected turn at lsn {}, read {}",
                    turn.lsn, c.lsn
                )));
            }
            if let Record::TurnRecord(t) = c.record
                && kronik_core::causal::is_root_input(&t)
            {
                return Ok(Some(t.logical_time_ms));
            }
            through = turn.lsn - 1;
        }
        Ok(None)
    }

    /// One catch-up round: replay new roots and isolated trees that grew,
    /// reading only main's records after `to_lsn`.
    async fn catch_up(
        &self,
        id: &str,
        live: &mut Live,
        head: Lsn,
        options: &DiffOptions,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(), ApiError> {
        let mut index = live
            .index
            .extended(self.node.reader(), head, &self.privacy(options.no_pii))
            .await
            .map_err(internal)?;
        index.close_calls();
        if index.to_lsn == live.index.to_lsn {
            return Ok(());
        }
        let index = Arc::new(index);
        let setup = self.setup(
            id,
            index.clone(),
            live.kinds.clone(),
            options,
            None,
            dry_run,
            live.rebase,
            live.copies.as_ref().map(copies::Copies::fork),
            authority,
        )?;
        if options.mode.isolated() {
            // §6 samples the window, not each round's new roots: the trees
            // that stay are the ones a replay of `(fork_lsn, head]` takes
            // (m3-fork §11), so a later promote after a restart compares the
            // same inputs the policy and the approval saw.
            let mut keep = BTreeSet::new();
            let mut missing = Vec::new();
            for root in sample::sample(&index.roots, id, options.sample) {
                let cached = live
                    .trees
                    .binary_search_by_key(&root.lsn, |t| t.root_lsn)
                    .is_ok();
                if cached
                    && index
                        .tree_lsns(&root.causal_key.root)
                        .and_then(|lsns| lsns.last())
                        .is_some_and(|&last| last <= live.index.to_lsn)
                {
                    keep.insert(root.lsn);
                } else {
                    missing.push(root);
                }
            }
            let mut trees = Vec::new();
            if !missing.is_empty() {
                trees = replay::isolated(self.node.env(), setup.clone(), missing, self.workers)
                    .await
                    .map_err(replay_error)?;
            }
            live.trees.retain(|t| keep.contains(&t.root_lsn));
            live.trees.append(&mut trees);
            live.trees.sort_by_key(|t| t.root_lsn);
        }
        if let Some(c) = live.continuous.as_mut() {
            c.extend(setup.clone()).await.map_err(replay_error)?;
        }
        self.save_model_cache(&setup)?;
        live.index = index;
        Ok(())
    }

    /// `kronik fork create`: a fork at `fork_lsn` (at most HEAD) without
    /// code changes yet.
    pub async fn create_fork(
        self: &Arc<Self>,
        name: Option<String>,
        fork_lsn: Lsn,
        no_pii: bool,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(Proposal, bool), ApiError> {
        self.create_fork_at(
            name,
            Point::Lsn(fork_lsn),
            no_pii,
            audit,
            dry_run,
            authority,
        )
        .await
    }

    pub async fn create_fork_at(
        self: &Arc<Self>,
        name: Option<String>,
        at: Point,
        no_pii: bool,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(Proposal, bool), ApiError> {
        let this = self.clone();
        self.node.authorized_effect(authority, move || async move {
            let head = this.node.applied_lsn();
            let (fork_lsn, manifest) = if let Some(member) = this.cluster.as_deref() {
                let topology = member.topology()?;
                let window = this.cluster_run(&topology, no_pii)?.capture(Start::At(at), at).await?;
                (window.start.positions[0], Some(window.saved))
            } else {
            let Point::Lsn(fork_lsn) = at else {
                return Err(ApiError::new(ErrorCode::BadRequest, "expected a local fork LSN"));
            };
            if fork_lsn > head {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!("fork point {fork_lsn} is after HEAD ({head})"),
                ));
            }
            let floor = this.fork_floor()?;
            if fork_lsn < floor {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!("fork point {fork_lsn} is before main's state rebase at lsn {floor}"),
                ));
            }
            // Before a name is allocated or a directory is written, including
            // dry-run: a point outside the window must write nothing.
            crate::ensure_fork_retained(&this.node, &this.data, fork_lsn).await?;
            (fork_lsn, None)
            };
            let name = match name {
                Some(n) => {
                    let ok = n.len() <= 63
                        && n.starts_with(|c: char| c.is_ascii_lowercase())
                        && n.chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                        && !n.starts_with("p-")
                        && !n.starts_with(preview::ID_PREFIX)
                        && n != "main";
                    if !ok {
                        return Err(ApiError::new(
                            ErrorCode::BadRequest,
                            format!(
                                "{n:?} is not a valid fork name ([a-z][a-z0-9-]*, not main, p-... or v-...)"
                            ),
                        ));
                    }
                    n
                }
                None => format!("f-{}", &random_id(this.node.env())?[..12]),
            };
            let mut entries = this.entries.lock().await;
            if entries.by_id.contains_key(&name) {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!("fork {name} exists"),
                ));
            }
            let meta = Proposal {
                id: name.clone(),
                fork: name.clone(),
                status: "fork".into(),
                fork_lsn,
                created_lsn: head,
                verified_through_lsn: fork_lsn,
                options: DiffOptions {
                    no_pii,
                    ..DiffOptions::default()
                },
                reason: audit.reason,
                plain_fork: true,
                cluster: manifest.as_ref().map(|s| s.coverage(false)),
                shards: manifest.as_ref().map(cluster::shards),
                manifest,
                ..Default::default()
            };
            if dry_run {
                return Ok((meta, true));
            }
            // `save` writes its blobs.roots (ADR 0120 §4) with its first record.
            this.save(&meta, None)?;
            entries.by_id.insert(
                name,
                Entry {
                    meta: meta.clone(),
                    live: None,
                },
            );
            Ok((meta, false))
        }).await
    }

    /// A plain fork that is not a preview (P-F9: a preview's code, options
    /// and log are its proposal's for its whole life).
    fn fork_entry<'a>(
        entries: &'a mut BTreeMap<String, Entry>,
        name: &str,
    ) -> Result<&'a mut Entry, ApiError> {
        let entry = entries
            .get_mut(name)
            .filter(|e| e.meta.plain_fork)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ForkNotFound,
                    format!("no fork {name:?}; run: kronik fork list"),
                )
            })?;
        if entry.meta.preview.is_some() {
            return Err(preview::not_a_fork(name));
        }
        Ok(entry)
    }

    /// `kronik deploy --fork`: code for one kind in the fork (allowed over
    /// history: forks never touch main).
    pub async fn fork_deploy(
        self: &Arc<Self>,
        name: &str,
        wasm: &[u8],
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<pb::KindVersion, ApiError> {
        let (hash, _, manifest) = self
            .node
            .prepare_code(wasm, !dry_run, authority.clone())
            .await?;
        let version = pb::KindVersion {
            kind: manifest.kind.clone(),
            code_hash: hash.0.to_vec(),
            schema_version: manifest.schema_version,
            manifest: Some(manifest),
            code_size: wasm.len() as u64,
        };
        let this = self.clone();
        let name = name.to_owned();
        self.node
            .authorized_effect(authority, move || async move {
                let mut entries = this.entries.lock().await;
                let entry = Self::fork_entry(&mut entries.by_id, &name)?;
                if dry_run {
                    return Ok(version);
                }
                let mut kinds = entry.meta.kind_versions()?;
                kinds.retain(|k| k.kind != version.kind);
                kinds.push(version.clone());
                entry.meta.kinds = kinds
                    .iter()
                    .map(|k| base64::engine::general_purpose::STANDARD.encode(k.encode_to_vec()))
                    .collect();
                copies::retire(entry.live.take()).await;
                this.save(&entry.meta, None)?;
                Ok(version)
            })
            .await
    }

    /// `kronik replay`: replays the fork's code over `(fork_lsn, to]`.
    pub async fn fork_replay(
        self: &Arc<Self>,
        name: &str,
        to: Option<Lsn>,
        options: DiffOptions,
        workers: Option<usize>,
        authority: AuthLease,
    ) -> Result<Proposal, ApiError> {
        let this = self.clone();
        let name = name.to_owned();
        self.node
            .authorized_effect(authority.clone(), move || async move {
                diff::check_options(&options)
                    .map_err(|m| ApiError::new(ErrorCode::BadRequest, m))?;
                let head = this.node.applied_lsn();
                let mut entries = this.entries.lock().await;
                let entry = Self::fork_entry(&mut entries.by_id, &name)?;
                let mut options = options;
                options.no_pii = entry.meta.options.no_pii;
                if entry.meta.manifest.is_some() {
                    return this
                        .replay_cluster_fork(entry, to, options, workers, authority)
                        .await;
                }
                let options = this.with_allowlist(&options);
                let to = to.unwrap_or(head);
                if to > head || to < entry.meta.fork_lsn {
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        format!("to_lsn must be within {}..={head}", entry.meta.fork_lsn),
                    ));
                }
                let kinds = entry.meta.kind_versions()?;
                let workers = this.replay_workers(workers);
                // The old copies stop before the new ones start (review H11).
                copies::retire(entry.live.take()).await;
                let mut live = this
                    .replay(
                        &name,
                        entry.meta.fork_lsn,
                        to,
                        &kinds,
                        &options,
                        workers,
                        None,
                        false,
                        false,
                        None,
                        authority,
                    )
                    .await?;
                this.write_log(&name, &mut live).await?;
                let (d, bytes, hash) = this.build(&name, &live, &options)?;
                entry.meta.verified_through_lsn = d.summary.verified_through_lsn;
                entry.meta.diff_hash = hash;
                entry.meta.summary = serde_json::to_value(&d.summary).map_err(internal)?;
                entry.meta.sampled = Some(live.sampled());
                entry.meta.options = options;
                this.save(&entry.meta, Some(&bytes))?;
                this.save_samples(&name, &live, &d).await?;
                entry.live = Some(live);
                Ok(entry.meta.clone())
            })
            .await
    }

    /// A message into an actor of a fork (MCP `send_to_fork`): run under
    /// the fork's code on its continuous store, with no live effects (I7).
    /// A proposal with continuous replay resumes at its verified position.
    pub async fn fork_send(
        self: &Arc<Self>,
        name: &str,
        actor: kronik_core::ids::ActorRef,
        msg: pb::Message,
        authority: AuthLease,
    ) -> Result<crate::ForkTurn, ApiError> {
        let this = self.clone();
        let name = name.to_owned();
        self.node
            .authorized_effect(authority.clone(), move || async move {
                let mut entries = this.entries.lock().await;
                let Entries { by_id, cached } = &mut *entries;
                let entry = by_id.get_mut(&name).ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::ForkNotFound,
                        format!("no fork {name:?}; run: kronik fork list"),
                    )
                })?;
                if let Some(e) = unfinished(&entry.meta) {
                    return Err(e);
                }
                // Its state is the preview's, behind the preview's own lock.
                if entry.meta.preview.is_some() {
                    return Err(preview::not_a_fork(&name));
                }
                if entry.meta.manifest.is_some() {
                    return Err(ApiError::new(
                        ErrorCode::NotImplemented,
                        "a replay across shards has no live fork for interactive messages",
                    ));
                }
                if entry.meta.rebase.is_some() {
                    // Its continuous turns become main's state when promoted.
                    return Err(ApiError::new(
                        ErrorCode::BadRequest,
                        format!(
                            "{name} is a rollback via replay; messages into it are not allowed"
                        ),
                    ));
                }
                let env = this.node.env();
                let root = random_id(env)?;
                let time = env.clock.wall_ms();
                let live = this
                    .continuous_for(&name, entry, &actor.kind, authority.clone())
                    .await?;
                let Some(c) = live.continuous.as_mut() else {
                    return Err(internal("fork state missing"));
                };
                cached.retain(|id| id != &name);
                let mut turn = c
                    .send(actor, msg, root, time, authority)
                    .await
                    .map_err(replay_error)?;
                this.save_model_cache(c.setup())?;
                // The reply leaves the fork: no real SQL rows in it (M5).
                turn.record = shown_record(&turn);
                this.write_log(&name, live).await?;
                Ok(turn)
            })
            .await
    }

    /// An interactive send continues a proposal's verified replay, even
    /// after eviction. A plain fork with no live state starts at its fork point.
    async fn continuous_for<'e>(
        &self,
        name: &str,
        entry: &'e mut Entry,
        kind: &str,
        authority: AuthLease,
    ) -> Result<&'e mut Live, ApiError> {
        let start = entry.live.as_ref().is_none_or(|l| l.continuous.is_none());
        if start {
            let kinds = entry.meta.kind_versions()?;
            let mut options = self.with_allowlist(&entry.meta.options);
            let fork_lsn = entry.meta.fork_lsn;
            let to = if !entry.meta.plain_fork && options.mode.continuous() {
                entry.meta.verified_through_lsn
            } else {
                options.mode = diff::Mode::Continuous;
                fork_lsn
            };
            // A preview's state built again (after a restart or an erasure)
            // starts no copies either, as at create (ADR 0025, #1349).
            let no_copies = entry.meta.preview.is_some().then_some(copies::PREVIEW);
            copies::retire(entry.live.take()).await;
            let mut live = self
                .replay(
                    name, fork_lsn, to, &kinds, &options, 1, None, false, false, no_copies,
                    authority,
                )
                .await?;
            live.window_cut = entry.meta.window_cut.clone();
            entry.live = Some(live);
        }
        if !entry
            .live
            .as_ref()
            .and_then(|l| l.continuous.as_ref())
            .is_some_and(|c| c.has_kind(kind))
        {
            if start {
                copies::retire(entry.live.take()).await;
            }
            return Err(ApiError::new(
                ErrorCode::ActorNotFound,
                format!("kind {kind:?} is not deployed in fork {name}"),
            ));
        }
        entry
            .live
            .as_mut()
            .ok_or_else(|| internal("fork state missing"))
    }

    /// MCP `request_approval`: an `Approval` record with `request` set and
    /// the exact command for the human. Returns (lsn, command).
    pub async fn request_approval(
        &self,
        id: &str,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(Lsn, String, Proposal), ApiError> {
        let mut meta = self.get(id).await?;
        if let Some(e) = unfinished(&meta) {
            return Err(e);
        }
        if meta.status == "promoted" {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("proposal {id} is already promoted"),
            ));
        }
        let bytes = std::fs::read(self.dir(id).join("diff.json")).map_err(internal)?;
        let d: diff::Diff = serde_json::from_slice(&bytes).map_err(internal)?;
        meta.diff_hash = diff::diff_hash(&bytes);
        meta.verified_through_lsn = d.summary.verified_through_lsn;
        meta.cluster = d.base.cluster;
        let mut command = format!(
            "kronik approve {id} --diff-hash {} --reason '...'",
            meta.diff_hash
        );
        let masked = ["pii_masked", "pii_unverified"]
            .iter()
            .map(|k| meta.summary[*k].as_u64().unwrap_or(0))
            .sum::<u64>();
        if masked > 0 {
            // A shell comment: the command still runs as given.
            command.push_str(&format!(
                "  # {masked} pii-masked turns were not verified: re-run the proposal with a pii:read token first"
            ));
        }
        if dry_run {
            return Ok((0, command, meta));
        }
        let lsn = self
            .node
            .record_approval(
                pb::Approval {
                    proposal_id: id.to_owned(),
                    diff_hash: blake3::hash(&bytes).as_bytes().to_vec(),
                    verified_through_lsn: d.summary.verified_through_lsn,
                    audit: Some(audit),
                    request: true,
                    command: command.clone(),
                    verified_identity: None,
                },
                authority,
            )
            .await?;
        Ok((lsn, command, meta))
    }

    /// Completed approvals, with their ordinary verified audit principal.
    pub fn approvals(&self, id: &str) -> Result<Vec<(Lsn, pb::Approval)>, ApiError> {
        Ok(self
            .node
            .store()
            .db()
            .approvals(id)
            .map_err(internal)?
            .into_iter()
            .filter(|(_, approval)| !approval.request)
            .collect())
    }

    /// The approval requests of a proposal, in log order.
    pub fn approval_requests(&self, id: &str) -> Result<Vec<ApprovalRequestRow>, ApiError> {
        let all = self.node.store().db().approvals(id).map_err(internal)?;
        let last_approval = all
            .iter()
            .filter(|(_, a)| !a.request)
            .map(|(l, _)| *l)
            .max()
            .unwrap_or(0);
        Ok(all
            .into_iter()
            .filter(|(_, a)| a.request)
            .map(|(lsn, a)| {
                let audit = a.audit.unwrap_or_default();
                ApprovalRequestRow {
                    lsn,
                    command: a.command,
                    token_id: audit.token_id,
                    reason: audit.reason,
                    pending: lsn > last_approval,
                }
            })
            .collect())
    }

    /// `kronik fork delete`.
    pub async fn delete_fork(
        self: &Arc<Self>,
        name: &str,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(), ApiError> {
        let this = self.clone();
        let name = name.to_owned();
        self.node
            .authorized_effect(authority, move || async move {
                let mut entries = this.entries.lock().await;
                Self::fork_entry(&mut entries.by_id, &name)?;
                if dry_run {
                    return Ok(());
                }
                copies::retire(entries.by_id.remove(&name).and_then(|e| e.live)).await;
                std::fs::remove_dir_all(this.dir(&name)).map_err(internal)
            })
            .await
    }

    /// `kronik rollback <epoch>`: the kinds in force before `epoch` again.
    pub async fn rollback(
        &self,
        epoch: u64,
        audit: pb::Audit,
        dry_run: bool,
        authority: AuthLease,
    ) -> Result<(u64, Lsn, Vec<pb::KindVersion>), ApiError> {
        let (_, kinds) = self.rollback_versions(epoch)?;
        let (new_epoch, lsn, _) = self
            .node
            .switch_code(
                CodeSwitch {
                    kinds: kinds.clone(),
                    pinned: Vec::new(),
                    cause: pb::DeploymentCause::Rollback,
                    verified_through_lsn: 0,
                    proposal_id: String::new(),
                    rollback_of_epoch: epoch,
                },
                audit,
                dry_run,
                authority,
            )
            .await?;
        Ok((new_epoch, lsn, kinds))
    }

    /// A watch's rollback of `epoch` returns `PROPOSAL_STALE` if, under the
    /// deploy lock, `epoch` is no longer the last deployment of a watched
    /// kind, even when a later one put the same code back.
    pub async fn rollback_watched(
        &self,
        epoch: u64,
        audit: pb::Audit,
    ) -> Result<(u64, Lsn, Vec<pb::KindVersion>), ApiError> {
        // Only the configured daemon guard may use the fixed-origin producer.
        let (target, kinds) = self.rollback_versions(epoch)?;
        let (new_epoch, lsn, _) = self
            .node
            .switch_code_from_guard(
                CodeSwitch {
                    kinds: kinds.clone(),
                    pinned: target,
                    cause: pb::DeploymentCause::Rollback,
                    verified_through_lsn: 0,
                    proposal_id: String::new(),
                    rollback_of_epoch: epoch,
                },
                audit,
            )
            .await?;
        Ok((new_epoch, lsn, kinds))
    }

    /// The kinds a rollback of `epoch` would deploy, from the deployments
    /// in the log; `ROLLBACK_SCHEMA_CHANGED` when one of them would move a
    /// schema version back.
    pub fn rollback_plan(&self, epoch: u64) -> Result<Vec<pb::KindVersion>, ApiError> {
        let (_, kinds) = self.rollback_versions(epoch)?;
        self.node.check_rollback_schemas(&kinds)?;
        Ok(kinds)
    }

    /// The kinds deployed at `epoch` and their versions just before it.
    fn rollback_versions(
        &self,
        epoch: u64,
    ) -> Result<(Vec<pb::KindVersion>, Vec<pb::KindVersion>), ApiError> {
        let deployments = self.node.store().db().deployments().map_err(internal)?;
        let Some((_, target)) = deployments.iter().find(|(_, d)| d.epoch == epoch) else {
            return Err(ApiError::new(
                ErrorCode::DeploymentNotFound,
                format!("no deployment with epoch {epoch}; run: kronik deployments list"),
            ));
        };
        let mut before = BTreeMap::new();
        for (_, d) in &deployments {
            if d.epoch >= epoch {
                break;
            }
            for k in &d.kinds {
                before.insert(k.kind.as_str(), k);
            }
        }
        let mut kinds = Vec::with_capacity(target.kinds.len());
        for k in &target.kinds {
            let Some(&prev) = before.get(k.kind.as_str()) else {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "kind {:?} did not exist before epoch {epoch}; nothing to roll back to, \
                         so no kind of the deployment is rolled back",
                        k.kind
                    ),
                )
                .with_hint(
                    "A deployment cannot remove a kind. Propose the earlier components of the \
                     other kinds together: kronik propose <earlier components> --reason \"...\"",
                ));
            };
            kinds.push(prev.clone());
        }
        Ok((target.kinds.clone(), kinds))
    }
}

/// A request for approval (an `Approval` record with `request` set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequestRow {
    pub lsn: Lsn,
    pub command: String,
    pub token_id: String,
    pub reason: String,
    /// No approval followed it yet.
    pub pending: bool,
}

/// A fork turn and its causal tree, for `kronik trace`.
#[derive(Debug, Clone)]
pub struct ForkTree {
    pub target: pb::TurnRecord,
    /// (turn id, lsn or 0 for isolated turns, record), in run order.
    pub turns: Vec<(String, Lsn, pb::TurnRecord)>,
}

/// A fork turn's record as it leaves the fork's memory (files, replies):
/// concealed when it may hold real SQL rows (`--no-pii`, M5).
pub(super) fn shown_record(t: &crate::ForkTurn) -> pb::TurnRecord {
    let mut r = t.record.clone();
    if t.sql {
        crate::privacy::conceal_turn(&mut r);
    }
    r
}

/// `<fork>:r<root>.<n>` -> (fork, root lsn, n).
pub fn isolated_id(id: &str) -> Option<(&str, Lsn, u64)> {
    let (fork, rest) = id.split_once(':')?;
    let (root, n) = rest.strip_prefix('r')?.split_once('.')?;
    Some((fork, root.parse().ok()?, n.parse().ok()?))
}

/// Every fork turn id the diff names.
fn sample_ids(d: &diff::Diff) -> BTreeSet<String> {
    let s = &d.samples;
    let mut ids: BTreeSet<String> = [
        &s.origins,
        &s.consequences,
        &s.responses_changed,
        &s.effects_changed,
        &s.errors_introduced,
        &s.synthetic,
        &s.pii_masked,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    for c in &d.causes {
        ids.extend(c.samples.iter().cloned());
    }
    ids.extend(d.responses.items.iter().filter_map(|r| r.turn_fork.clone()));
    ids.extend(d.effects.items.iter().filter_map(|e| e.turn_fork.clone()));
    ids.extend(d.errors.items.iter().filter_map(|e| e.turn_fork.clone()));
    ids
}

/// The result of a promotion.
#[derive(Debug, Clone)]
pub struct PromoteResult {
    pub epoch: u64,
    pub cluster: Option<ClusterCoverage>,
    pub diff_hash: String,
    pub lsn: Lsn,
    pub verified_through_lsn: Lsn,
    pub unverified_inputs: u64,
    pub kinds: Vec<pb::KindVersion>,
    pub policy: Value,
    /// A rollback via replay's switch (M13).
    pub rebase: Option<RebaseDone>,
    /// What the operator should know about the switch: a kind whose new
    /// code does not handle connections while it holds open ones (M24
    /// §2.6), and on a cluster of several shards what was not verified.
    pub warnings: Vec<String>,
}

/// M24 §2.6: a kind whose new code does not export `connection-handler`
/// while it holds open connections: their frames and closes will fail.
pub fn connection_warnings(node: &kronik_sched::Node, kinds: &[pb::KindVersion]) -> Vec<String> {
    kinds
        .iter()
        .filter_map(|v| {
            let hash = kronik_core::ids::CodeHash::from_slice(&v.code_hash)?;
            let program = node.code().get(&hash).ok()?;
            if program.handles_connections() {
                return None;
            }
            let open = node.store().db().open_connection_count(&v.kind).ok()?;
            // The hub holds those of the cluster's other shards too.
            let open = open.max(node.hub().open_of_kind(&v.kind));
            (open > 0).then(|| {
                format!(
                    "kind {} has {open} open {}; the new code does not handle connections, \
                     so their frames will fail",
                    v.kind,
                    if open == 1 {
                        "connection"
                    } else {
                        "connections"
                    }
                )
            })
        })
        .collect()
}

fn fired_names(policy: &Value) -> String {
    let names: Vec<&str> = policy["fired"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["name"].as_str())
        .collect();
    if names.is_empty() {
        "no rule fired".into()
    } else {
        format!("fired: {}", names.join(", "))
    }
}

pub(crate) fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), ApiError> {
    crate::write_atomic(path, bytes).map_err(internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval(sampled: Option<&[Lsn]>) -> Approved {
        Approved {
            lsn: 7,
            diff_hash: "b3:approved".into(),
            outcome: "require_approval".into(),
            targets: BTreeSet::from(["counter POST /counter/{key}/{op}".into()]),
            sampled: sampled.map(|roots| roots.iter().copied().collect()),
            cluster: None,
            cluster_sampled: None,
        }
    }

    /// Evidence may grow across catch-up, never shrink: a later diff may
    /// use an approval only if it sampled every root the approved diff did.
    /// An approval written before roots were recorded cannot prove that.
    #[test]
    fn an_approval_covers_a_later_diff_only_with_its_sampled_roots() {
        let a = approval(Some(&[1, 2]));
        let changed = &a.targets;
        let covered: BTreeSet<Lsn> = [1, 2, 3].into_iter().collect();
        let narrower: BTreeSet<Lsn> = [1, 3].into_iter().collect();
        assert!(!approval_holds(
            &a,
            "require_approval",
            "b3:new",
            &narrower,
            changed
        ));
        assert!(approval_holds(
            &a,
            "require_approval",
            "b3:approved",
            &BTreeSet::new(),
            &BTreeSet::new()
        ));
        assert!(approval_holds(
            &a,
            "require_approval",
            "b3:new",
            &covered,
            changed
        ));
        assert!(!approval_holds(
            &approval(None),
            "require_approval",
            "b3:new",
            &covered,
            changed
        ));
        assert!(!approval_holds(
            &a,
            "require_approval",
            "b3:new",
            &covered,
            &BTreeSet::from(["other".into()])
        ));
        assert!(!approval_holds(
            &a,
            "require_approval",
            &a.diff_hash,
            &covered,
            &BTreeSet::from(["other".into()])
        ));
        assert!(!approval_holds(&a, "deny", "b3:new", &covered, changed));
    }

    #[test]
    fn approval_distinguishes_the_same_lsn_on_two_shards_and_new_targets() {
        let mut d: diff::Diff = serde_json::from_slice(include_bytes!(
            "../../../docs/design/fixtures/diff-cluster.json"
        ))
        .unwrap();
        let mut a = approval(None);
        a.cluster = d.base.cluster.clone();
        a.cluster_sampled = Some(BTreeSet::from([(1, 1)]));
        let mut meta = Proposal {
            diff_hash: "b3:new".into(),
            ..Default::default()
        };
        a.targets = meta.changed_targets(&d, &meta.diff_hash);
        let both = BTreeSet::from([(1, 1), (2, 1)]);
        assert!(cluster::covers(&a, &d, &meta, &both));
        assert!(!cluster::covers(&a, &d, &meta, &BTreeSet::from([(2, 1)])));
        d.grounding.push(diff::GroundingRow {
            kind: "http".into(),
            method: "POST".into(),
            host: "another".into(),
            route: "/".into(),
            approximate: 1,
            exact: 0,
            synthetic: 0,
            synthetic_by: BTreeMap::new(),
            live: 0,
            forked: 0,
            confidence: 0.0,
        });
        assert!(!cluster::covers(&a, &d, &meta, &both));
        a.targets = meta.changed_targets(&d, &meta.diff_hash);
        assert!(cluster::covers(&a, &d, &meta, &both));
        meta.diff_hash.clone_from(&a.diff_hash);
        meta.additional_effect_targets
            .insert("http GET other/".into());
        assert!(!cluster::covers(&a, &d, &meta, &both));
        meta.additional_effect_targets.clear();
        a.outcome = "allow".into();
        assert!(!cluster::covers(&a, &d, &meta, &both));
        a.outcome = "require_approval".into();
        a.cluster = None;
        assert!(!cluster::covers(&a, &d, &meta, &both));
    }

    /// An answer from a foreign actor's copy is below exact (ADR 0020), so
    /// an approval must cover the target once catch-up adds one.
    #[test]
    fn a_forked_grounding_row_is_a_changed_target() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/design/fixtures/diff-forked-postgres.json"
        ))
        .unwrap();
        let d: diff::Diff = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            Proposal::default().changed_targets(&d, ""),
            BTreeSet::from(["foreign.http POST pg/sql".to_owned()])
        );
    }

    /// A replay that found the instance pool full could not run: the
    /// answer is `UNAVAILABLE`, which a client may retry, never a diff.
    #[test]
    fn a_replay_without_room_in_the_pool_is_unavailable() {
        let e = replay_error(replay::ReplayError::Unavailable(
            "maximum concurrent limit of 16 for component instances reached".into(),
        ));
        assert_eq!(e.code, ErrorCode::Unavailable);
        assert!(
            e.message.starts_with("replay could not run: "),
            "{}",
            e.message
        );
        assert!(e.hint.is_some_and(|h| h.contains("--threads")));
    }
}
