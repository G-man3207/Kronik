//! The M3 endpoints: forks, replay, diffs, proposals, approval, promote,
//! rollback and policy (docs/design/m3-fork.md §9).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::time::parse_rfc3339;
use kronik_fork::cluster::Point;
use kronik_fork::diff::{DiffOptions, Mode};
use kronik_fork::proposal::{Proposal, Proposals, ProposeRequest as Propose};
use kronik_fork::watch::{Watch, Watches};
use kronik_policy::{DEFAULT_RULES_TOML, RuleSet};
use kronik_proto::log::v1 as pb;
use prost::Message as _;

use crate::auth::{Caller, Scope};
use crate::types::*;
use crate::{Api, ApiResponse, AuthorizedRequest, Query, Result, bad, internal, json, ok, reason};

/// The descendants a trace shows at most.
const TRACE_DESCENDANTS: usize = 1000;
/// The turns of its causal tree a trace of a main turn reads at most besides
/// the turn itself: the nearest it in log order, half on each side when
/// both sides have more (#2052).
const TRACE_TURNS: usize = 2000;
/// The oldest turns of the root input's actor in the tree that such a trace
/// also reads when the tree has more than [`TRACE_TURNS`]: the root input,
/// after the migrate turn that may run first.
const TRACE_ROOT_TURNS: usize = 2;

fn project_approval_identity(
    sealer: &kronik_privacy::sealer::Sealer,
    identity: Option<&pb::Sealable>,
    token_id: &str,
    pii: bool,
) -> Result<Option<VerifiedApprovalIdentity>> {
    if !pii {
        return Ok(None);
    }
    let Some(identity) = identity else {
        return Ok(None);
    };
    Ok(Some(
        match crate::oidc::open_verified_identity(sealer, identity, token_id)? {
            Some((issuer, subject)) => VerifiedApprovalIdentity::Verified { issuer, subject },
            None => VerifiedApprovalIdentity::Erased,
        },
    ))
}

fn approval_token_id(value: String, pii: bool) -> String {
    let visible = if value.starts_with("oidc:") {
        value.len() == 69
            && value.as_bytes()[5..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    } else {
        pii
    };
    if visible { value } else { "[redacted]".into() }
}

/// Whether a fork is made without personal data: when asked, and always for
/// a caller without `pii:read` (brief: "Forks without PII").
fn no_pii(requested: bool, caller: &Caller) -> bool {
    requested || !caller.has(Scope::PiiRead)
}

fn mode(m: &str) -> Result<Mode> {
    match m {
        "isolated" => Ok(Mode::Isolated),
        "continuous" => Ok(Mode::Continuous),
        "both" => Ok(Mode::Both),
        other => Err(bad(format!(
            "mode must be isolated, continuous or both, not {other:?}"
        ))),
    }
}

fn diff_options(o: &ReplayOptions) -> Result<DiffOptions> {
    Ok(DiffOptions {
        mode: mode(&o.mode)?,
        sample: o.sample,
        ignore_headers: o.ignore_headers.clone(),
        ignore_json_paths: o.ignore_json_paths.clone(),
        fuel_threshold: 0.02,
        stubs: o.stubs.clone(),
        live_allowlist: Vec::new(),
        no_pii: o.no_pii,
        // Filled from the log when the diff is built (M12).
        simulators: Vec::new(),
        simulator_overrides: o.simulator_overrides.clone(),
        foreign: Vec::new(),
    })
}

fn kind_json(k: &pb::KindVersion) -> DeploymentKind {
    DeploymentKind {
        kind: k.kind.clone(),
        code_hash: kronik_core::ids::CodeHash::from_slice(&k.code_hash)
            .map_or_else(String::new, |h| h.short()),
        schema_version: k.schema_version,
    }
}

fn kinds_json(list: &[String]) -> Vec<DeploymentKind> {
    list.iter()
        .filter_map(|k| STANDARD.decode(k).ok())
        .filter_map(|b| pb::KindVersion::decode(b.as_slice()).ok())
        .map(|k| kind_json(&k))
        .collect()
}

/// The `kinds` detail of an `AuditEvent`: `kind=b3:<hex>` joined by commas.
fn kinds_detail<'a>(kinds: impl IntoIterator<Item = &'a pb::KindVersion>) -> String {
    kinds
        .into_iter()
        .map(|k| format!("{}=b3:{}", k.kind, kronik_core::ids::hex(&k.code_hash)))
        .collect::<Vec<_>>()
        .join(",")
}

fn proposal_info(p: Proposal, props: &Proposals) -> ProposalInfo {
    ProposalInfo {
        approval_requests: Vec::new(),
        approvals: Vec::new(),
        warnings: props.warnings(&p),
        progress: props.progress(&p.id).map(|g| ProposalProgress {
            isolated_done: g.isolated_done,
            isolated_total: g.isolated_total,
            continuous_done: g.continuous_done,
            continuous_total: g.continuous_total,
        }),
        id: p.id,
        fork: p.fork,
        status: p.status,
        fork_lsn: p.fork_lsn,
        verified_through_lsn: p.verified_through_lsn,
        cluster: p.cluster,
        diff_hash: p.diff_hash,
        policy: p.policy,
        summary: p.summary,
        kinds: kinds_json(&p.kinds),
        unchanged: kinds_json(&p.unchanged),
        error: p.error.as_ref().map(ApiError::to_json),
        rebase: p.rebase.as_ref().map(|r| RebaseView {
            rolled_back_epoch: r.rolled_back_epoch,
            base_lsn: r.base_lsn,
            irreversible_effects: r.irreversible_effects,
            switch_lsn: r.switch_lsn,
        }),
    }
}

/// The API's view of a watch: the same JSON as `watches/<id>.json`.
fn watch_info(w: &Watch) -> Result<WatchInfo> {
    serde_json::to_value(w)
        .and_then(serde_json::from_value)
        .map_err(internal)
}

impl Api {
    pub(crate) fn proposals(&self) -> Result<&std::sync::Arc<Proposals>> {
        self.proposals.as_ref().ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unavailable,
                "forks and proposals are not available in this process",
            )
        })
    }

    pub(crate) async fn route_m3(
        &self,
        req: &AuthorizedRequest,
        segs: &[&str],
        q: &Query,
        caller: &Caller,
    ) -> Option<Result<ApiResponse>> {
        // Forks and proposals write their own logs, databases and diffs, and
        // an approval request appends to the log: new work, refused below
        // `[log] disk_reserve` like production's. (Approve and promote are
        // what an operator needs in an incident and stay allowed.)
        let writes = matches!(
            (req.method.as_str(), segs),
            ("POST", ["v1", "forks"])
                | ("POST", ["v1", "forks", _, "deployments" | "replay"])
                | ("POST", ["v1", "forks", _, "actors", _, _, "messages"])
                | ("POST", ["v1", "proposals"])
                | ("POST", ["v1", "proposals", _, "request-approval"])
                // A rollback via replay replays a window and writes its own
                // log, diff and samples (M13).
                | ("POST", ["v1", "deployments", _, "rebase"])
        );
        if writes && let Err(e) = self.node.check_running() {
            return Some(Err(e));
        }
        Some(match (req.method.as_str(), segs) {
            ("POST", ["v1", "forks"]) => self.fork_create(req, caller).await,
            ("GET", ["v1", "forks"]) => self.forks().await,
            ("DELETE", ["v1", "forks", name]) => self.fork_delete(req, name).await,
            ("POST", ["v1", "forks", name, "deployments"]) => self.fork_deploy(req, name).await,
            ("POST", ["v1", "forks", name, "replay"]) => self.fork_replay(req, name).await,
            ("POST", ["v1", "forks", name, "actors", kind, key, "messages"]) => {
                self.fork_send(req, name, kind, key, caller).await
            }
            ("GET", ["v1", "turns", id, "trace"]) => self.trace(id, caller).await,
            ("POST", ["v1", "proposals", id, "request-approval"]) => {
                self.request_approval(req, id).await
            }
            ("GET", ["v1", "forks", name, "diff"]) => self.diff(name, q, caller).await,
            ("POST", ["v1", "proposals"]) => self.propose(req, caller).await,
            ("GET", ["v1", "proposals"]) => self.proposals_list().await,
            ("GET", ["v1", "proposals", id]) => self.proposal(id, caller).await,
            ("GET", ["v1", "proposals", id, "diff"]) => self.proposal_diff(id, q, caller).await,
            ("POST", ["v1", "proposals", id, "approve"]) => self.approve(req, id).await,
            ("POST", ["v1", "proposals", id, "promote"]) => self.promote(req, id).await,
            ("POST", ["v1", "deployments", epoch, "rollback"]) => self.rollback(req, epoch).await,
            ("POST", ["v1", "deployments", epoch, "watch"]) => self.watch(req, epoch).await,
            ("GET", ["v1", "watches"]) => self.watches_list(),
            ("GET", ["v1", "watches", id]) => self.watch_get(id),
            ("POST", ["v1", "watches", id, "stop"]) => self.watch_stop(req, id).await,
            ("POST", ["v1", "deployments", epoch, "rebase"]) => {
                self.rebase(req, epoch, caller).await
            }
            ("GET", ["v1", "policy"]) => self.policy(),
            ("PUT", ["v1", "policy"]) => self.policy_set(req).await,
            ("POST", ["v1", "policy", "test"]) => self.policy_test(req, caller).await,
            _ => return None,
        })
    }

    async fn fork_lsn(&self, at: Point) -> Result<u64> {
        let head = self.node.applied_lsn();
        match at {
            Point::Lsn(lsn) => Ok(lsn),
            Point::Head => Ok(head),
            Point::Time(ms) => {
                let segments = self.node.store().db().segments().map_err(internal)?;
                kronik_fork::window::last_lsn_at_or_before(self.node.reader(), &segments, head, ms)
                    .await
                    .map_err(internal)
            }
        }
    }

    async fn fork_create(&self, req: &AuthorizedRequest, caller: &Caller) -> Result<ApiResponse> {
        let r: ForkCreateRequest = json(&req.body)?;
        reason(&r.reason)?;
        let at = match r.at {
            ForkPoint::Lsn(lsn) => Point::Lsn(lsn),
            ForkPoint::Text(t) if t == "now" => Point::Head,
            ForkPoint::Text(t) => Point::Time(parse_rfc3339(&t).ok_or_else(|| {
                bad(format!(
                    "at must be an LSN, \"now\" or an RFC 3339 time, not {t:?}"
                ))
            })?),
        };
        let props = self.proposals()?;
        let masked = no_pii(r.no_pii, caller);
        let audit = self.audit(req, r.reason.clone()).await;
        let authority = req.authority.clone();
        let (p, dry_run) = if self.node.cluster_shards().is_some_and(|count| count > 1) {
            props
                .create_fork_at(r.name, at, masked, audit, r.dry_run, authority)
                .await?
        } else {
            let lsn = self.fork_lsn(at).await?;
            props
                .create_fork(r.name, lsn, masked, audit, r.dry_run, authority)
                .await?
        };
        if !dry_run {
            let details = [
                ("at", p.fork_lsn.to_string()),
                ("no_pii", p.options.no_pii.to_string()),
            ];
            self.audit_event(req, "fork.create", &p.id, &details, r.reason)
                .await?;
        }
        ok(&ForkCreateResponse {
            dry_run,
            fork: ForkInfo {
                name: p.id,
                fork_lsn: p.fork_lsn,
                cluster: p.cluster,
                no_pii: p.options.no_pii,
                proposal_id: None,
            },
        })
    }

    async fn forks(&self) -> Result<ApiResponse> {
        let head = self.node.applied_lsn();
        let forks = self
            .proposals()?
            .list()
            .await
            .into_iter()
            .map(|p| ForkEntry {
                name: p.fork,
                fork_lsn: p.fork_lsn,
                head_lsn: head,
                proposal_id: (!p.plain_fork).then_some(p.id),
                verified_through_lsn: p.verified_through_lsn,
                diff_hash: (p.cluster.is_some() && !p.diff_hash.is_empty()).then_some(p.diff_hash),
                cluster: p.cluster,
            })
            .collect();
        ok(&ForksResponse { forks })
    }

    async fn fork_delete(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: ResendRequest = json(&req.body)?;
        reason(&r.reason)?;
        self.proposals()?
            .delete_fork(name, r.dry_run, req.authority.clone())
            .await?;
        if !r.dry_run {
            self.audit_event(req, "fork.delete", name, &[], r.reason)
                .await?;
        }
        ok(&ForkDeleteResponse {
            dry_run: r.dry_run,
            deleted: name.to_owned(),
        })
    }

    async fn fork_deploy(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: DeployRequest = json(&req.body)?;
        reason(&r.reason)?;
        let wasm = STANDARD
            .decode(r.wasm_base64.trim())
            .map_err(|e| bad(format!("wasm_base64 is not valid base64: {e}")))?;
        let k = self
            .proposals()?
            .fork_deploy(name, &wasm, r.dry_run, req.authority.clone())
            .await?;
        if !r.dry_run {
            let details = [("kinds", kinds_detail([&k]))];
            self.audit_event(req, "fork.deploy", name, &details, r.reason)
                .await?;
        }
        ok(&ForkDeployResponse {
            dry_run: r.dry_run,
            fork: name.to_owned(),
            deployment: kind_json(&k),
        })
    }

    async fn fork_replay(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: ReplayRequest = json(&req.body)?;
        reason(&r.reason)?;
        let options = diff_options(&r.options)?;
        let p = self
            .proposals()?
            .fork_replay(
                name,
                r.to_lsn,
                options,
                r.options.threads,
                req.authority.clone(),
            )
            .await?;
        let details = [("mode", r.options.mode.clone())];
        self.audit_event(req, "fork.replay", name, &details, r.reason)
            .await?;
        ok(&ReplayResponse {
            fork: p.id,
            summary: p.summary,
            diff_hash: p.diff_hash,
            cluster: p.cluster,
        })
    }

    async fn diff(&self, name: &str, q: &Query, caller: &Caller) -> Result<ApiResponse> {
        let props = self.proposals()?;
        let hide_credentials = !caller.has(Scope::PiiRead);
        let (body, md) = match q.get("format") {
            None | Some("json") => (props.diff(name, false, hide_credentials).await?, false),
            Some("md") => (props.diff(name, true, hide_credentials).await?, true),
            Some("summary") => (props.diff_summary(name).await?, true),
            Some(other) => {
                return Err(bad(format!(
                    "format must be json, md or summary, not {other:?}"
                )));
            }
        };
        Ok(ApiResponse {
            status: 200,
            turn_id: None,
            content_type: if md {
                "text/markdown; charset=utf-8"
            } else {
                "application/json"
            },
            body,
        })
    }

    async fn proposal_diff(&self, id: &str, q: &Query, caller: &Caller) -> Result<ApiResponse> {
        self.proposals()?.get(id).await?;
        self.diff(id, q, caller).await
    }

    async fn propose(&self, req: &AuthorizedRequest, caller: &Caller) -> Result<ApiResponse> {
        let r: ProposeRequest = json(&req.body)?;
        reason(&r.reason)?;
        let mut options = diff_options(&r.options)?;
        options.no_pii = no_pii(options.no_pii, caller);
        let wasm = r
            .wasm_base64
            .iter()
            .map(|w| {
                STANDARD
                    .decode(w.trim())
                    .map_err(|e| bad(format!("wasm_base64 is not valid base64: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        if r.run_async && r.dry_run {
            return Err(bad(
                "async and dry_run do not go together: a dry run keeps nothing to follow",
            )
            .with_hint("Leave out --async for a dry run."));
        }
        let props = self.proposals()?;
        // The lifecycle owner audits before publishing or spawning the job.
        let (p, dry_run) = props
            .propose_job(
                Propose {
                    wasm,
                    names: r.names,
                    window_ms: r.window_ms,
                    at: r.at,
                    options,
                    workers: r.options.threads,
                    audit: self.audit(req, r.reason.clone()).await,
                    dry_run: r.dry_run,
                },
                false,
                req.authority.clone(),
            )
            .await?;
        if dry_run {
            return self.ok_scrubbed_committed(ProposeResponse {
                dry_run,
                proposal: proposal_info(p, props),
            });
        }
        let p = if r.run_async {
            p
        } else {
            props.wait(&p.id).await?
        };
        self.ok_scrubbed_committed(ProposeResponse {
            dry_run,
            proposal: proposal_info(p, props),
        })
    }

    async fn proposals_list(&self) -> Result<ApiResponse> {
        let props = self.proposals()?;
        let proposals = props
            .list()
            .await
            .into_iter()
            .filter(|p| !p.plain_fork)
            .map(|p| proposal_info(p, props))
            .collect();
        self.ok_scrubbed(ProposalsResponse { proposals })
    }

    async fn proposal(&self, id: &str, caller: &Caller) -> Result<ApiResponse> {
        let props = self.proposals()?;
        let mut p = props.get(id).await?;
        let mut approved = p.approved.take();
        let mut info = proposal_info(p, props);
        let token_id = |value: String| approval_token_id(value, caller.has(Scope::PiiRead));
        info.approval_requests = props
            .approval_requests(id)?
            .into_iter()
            .map(|r| ApprovalRequestInfo {
                lsn: r.lsn,
                command: r.command,
                token_id: token_id(r.token_id),
                reason: r.reason,
                pending: r.pending,
            })
            .collect();
        info.approvals = props
            .approvals(id)?
            .into_iter()
            .map(|(lsn, approval)| {
                let audit = approval.audit.unwrap_or_default();
                let verified_identity = project_approval_identity(
                    self.node.sealer(),
                    approval.verified_identity.as_ref(),
                    &audit.token_id,
                    caller.has(Scope::PiiRead),
                )?;
                let diff_hash = format!("b3:{}", kronik_core::ids::hex(&approval.diff_hash));
                let cluster = approved
                    .as_mut()
                    .filter(|a| a.lsn == lsn && a.diff_hash == diff_hash)
                    .and_then(|a| a.cluster.take());
                Ok(ReviewedApproval {
                    lsn,
                    diff_hash,
                    cluster,
                    verified_through_lsn: approval.verified_through_lsn,
                    token_id: token_id(audit.token_id),
                    reason: audit.reason,
                    wall_time_ms: audit.wall_time_ms,
                    verified_identity,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.ok_scrubbed(info)
    }

    async fn request_approval(&self, req: &AuthorizedRequest, id: &str) -> Result<ApiResponse> {
        let r: ResendRequest = json(&req.body)?;
        reason(&r.reason)?;
        let (lsn, command, p) = self
            .proposals()?
            .request_approval(
                id,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&RequestApprovalResponse {
            dry_run: r.dry_run,
            request: ApprovalRequest {
                proposal_id: id.to_owned(),
                diff_hash: p.diff_hash,
                verified_through_lsn: p.verified_through_lsn,
                cluster: p.cluster,
                lsn,
                command,
            },
        })
    }

    /// H7: an ordinary fork holds production's values in plain, so only a
    /// caller with `pii:read` may send into it or read its turns; a
    /// `--no-pii` fork is open to every caller with the route's scope. An
    /// unknown fork passes: the route answers not found.
    async fn require_fork_pii(&self, fork: &str, caller: &Caller) -> Result<()> {
        if caller.has(Scope::PiiRead) {
            return Ok(());
        }
        match self.proposals()?.get_any(fork).await {
            Ok(p) if !p.options.no_pii => caller.require(Scope::PiiRead),
            _ => Ok(()),
        }
    }

    async fn fork_send(
        &self,
        req: &AuthorizedRequest,
        name: &str,
        kind: &str,
        key: &str,
        caller: &Caller,
    ) -> Result<ApiResponse> {
        self.require_fork_pii(name, caller).await?;
        let actor = Self::actor_ref(kind, key)?;
        let r: SendRequest = json(&req.body)?;
        reason(&r.reason)?;
        if r.name.is_empty() {
            return Err(bad("the message needs a name"));
        }
        if r.dry_run {
            return Err(bad(
                "dry_run is not supported for fork messages (forks have no live effects)",
            ));
        }
        let body = r.body.to_bytes().map_err(bad)?;
        let msg = crate::send_message(r.name, r.content_type, r.subject, body);
        // The actor is plain here; the audit export hashes it (M28 §3.5).
        let details = [
            ("actor", format!("{}/{}", actor.kind, actor.key)),
            ("message", msg.name.clone()),
        ];
        let before = self.inventory_before_change().await?;
        let t = self
            .proposals()?
            .fork_send(name, actor, msg, req.authority.clone())
            .await?;
        self.audit_event(req, "fork.send", name, &details, r.reason)
            .await?;
        let o = t.record.outcome.clone().ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unavailable,
                "the fork turn has no recorded outcome",
            )
        })?;
        let tr = crate::turn_response(Some(&kronik_sched::TurnResult {
            turn_id: kronik_core::ids::TurnId::new(name.to_owned(), t.lsn),
            outcome: o.clone(),
            scrubbed_with: None,
        }))?;
        self.ok_scrubbed_after(
            ForkTurnResponse {
                fork: name.to_owned(),
                turn_id: t.id,
                outcome: crate::outcome(&o),
                reply: tr.reply,
                effects: crate::effect_summaries(&t.record),
            },
            before,
        )
    }

    /// A fork turn (`<fork>:<lsn>` or `<fork>:r<root>.<n>`) as turn JSON,
    /// redacted for the caller like a production turn; an ordinary fork's
    /// turns need `pii:read` (H7).
    pub(crate) async fn fork_turn_json(
        &self,
        id: &str,
        caller: &Caller,
    ) -> Result<Option<ApiResponse>> {
        let Some(props) = &self.proposals else {
            return Ok(None);
        };
        let Some(branch) = id.split_once(':').map(|(b, _)| b) else {
            return Ok(None);
        };
        if branch == self.node.branch() {
            return Ok(None);
        }
        let not_found = || ApiError::new(ErrorCode::TurnNotFound, format!("no turn {id}"));
        let mut tree = props.fork_tree(id).await?.ok_or_else(not_found)?;
        self.require_fork_pii(branch, caller).await?;
        let pii = caller.has(Scope::PiiRead);
        let hide = !pii && crate::input_has_sealed(tree.target.input.as_ref());
        crate::redact::redact_turn(&mut tree.target, self.node.sealer(), pii);
        crate::redact_credentials(&mut tree.target, pii);
        let lsn = tree
            .turns
            .iter()
            .find(|(i, _, _)| i == id)
            .map_or(0, |t| t.1);
        let mut v = crate::turn_json(branch, lsn, &tree.target);
        crate::accept_subprotocol(&mut v.0, &tree.target, pii);
        if hide {
            crate::hide_http_identity(&mut v);
        }
        v["turn_id"] = serde_json::Value::String(id.to_owned());
        Ok(Some(self.ok_scrubbed(v)?))
    }

    async fn trace(&self, id: &str, caller: &Caller) -> Result<ApiResponse> {
        let pii = caller.has(Scope::PiiRead);
        let branch = id.split_once(':').map_or("", |(b, _)| b);
        if branch != self.node.branch()
            && let Some(props) = &self.proposals
        {
            self.require_fork_pii(branch, caller).await?;
            let tree = props
                .fork_tree(id)
                .await?
                .ok_or_else(|| ApiError::new(ErrorCode::TurnNotFound, format!("no turn {id}")))?;
            let lsn = tree
                .turns
                .iter()
                .find(|(i, _, _)| i == id)
                .map_or(0, |t| t.1);
            return self.trace_response(id.to_owned(), lsn, tree.target, tree.turns, pii, false);
        }
        self.main_trace(id, pii).await
    }

    /// The part of the causal tree held in this shard's log and index, at
    /// most [`TRACE_TURNS`] turns of it nearest the turn and the root input,
    /// so a tree of any size costs the same (#2052). One reader reads the
    /// turn, then the other turns in the segment it holds and the rest in
    /// log order, so it opens each segment once (#1947).
    pub(super) async fn main_trace(&self, id: &str, pii: bool) -> Result<ApiResponse> {
        let lsn = self.turn_id(id)?;
        let mut log = self.node.reader().position_reader();
        let c = match self.node.read_record_in(&mut log, lsn).await? {
            Some(c) => c,
            None => return Err(self.missing_turn(id, lsn).await),
        };
        let kronik_proto::Record::TurnRecord(target) = c.record else {
            return Err(ApiError::new(
                ErrorCode::TurnNotFound,
                format!("no turn {id}"),
            ));
        };
        let key = target
            .causal_key
            .as_ref()
            .ok_or_else(|| internal("turn without causal key"))?;
        let (mut refs, cut) = {
            let db = self.node.store().db();
            let mut below = db
                .tree_beside(&key.root, c.lsn, false, TRACE_TURNS + 1)
                .map_err(internal)?;
            let mut above = db
                .tree_beside(&key.root, c.lsn, true, TRACE_TURNS + 1)
                .map_err(internal)?;
            let keep = below
                .len()
                .min(TRACE_TURNS - above.len().min(TRACE_TURNS / 2));
            let cut = below.len() > keep || above.len() > TRACE_TURNS - keep;
            below.truncate(keep);
            above.truncate(TRACE_TURNS - keep);
            below.append(&mut above);
            let first = key.path.first().and_then(|s| s.actor.as_ref());
            if cut && let Some(a) = first.or(target.actor.as_ref()) {
                below.extend(
                    db.tree_first_of(&key.root, &a.kind, &a.key, TRACE_ROOT_TURNS)
                        .map_err(internal)?,
                );
            }
            (below, cut)
        };
        refs.retain(|r| r.lsn != c.lsn);
        refs.sort_by_key(|r| (r.pos.segment != c.pos.segment, r.lsn));
        refs.dedup_by_key(|r| r.lsn);
        let selected = self.node.turn_id(c.lsn);
        let mut turns = Vec::with_capacity(refs.len() + 1);
        turns.push((selected.to_string(), c.lsn, target.clone()));
        for r in refs {
            let read = log
                .read(r.lsn, r.pos)
                .await
                .map_err(kronik_sched::log_err)?;
            if let kronik_proto::Record::TurnRecord(t) = read.record {
                turns.push((self.node.turn_id(read.lsn).to_string(), read.lsn, t));
            }
        }
        turns.sort_by_key(|(_, lsn, _)| *lsn);
        self.trace_response(selected.to_string(), selected.lsn, target, turns, pii, cut)
    }

    /// `cut`: `turns` are not all of the tree's ([`TraceBound::Turns`]).
    fn trace_response(
        &self,
        id: String,
        lsn: u64,
        mut target: pb::TurnRecord,
        mut turns: Vec<(String, u64, pb::TurnRecord)>,
        pii: bool,
        cut: bool,
    ) -> Result<ApiResponse> {
        use std::collections::BTreeMap;
        // Summaries show a sealed request's route pattern, not its path, to
        // a caller without pii:read (decided before redaction drops the
        // seal; also for records from before path became sealable).
        for t in std::iter::once(&mut target).chain(turns.iter_mut().map(|(_, _, t)| t)) {
            if !pii && crate::input_has_sealed(t.input.as_ref()) {
                crate::hide_request_line(t);
            }
            crate::redact::redact_turn(t, self.node.sealer(), pii);
        }
        let key = target
            .causal_key
            .clone()
            .ok_or_else(|| internal("turn without causal key"))?;
        let enc = |k: &pb::CausalKey| kronik_core::causal::encode(k);
        let parent = |k: &pb::CausalKey| {
            (!k.path.is_empty()).then(|| {
                enc(&pb::CausalKey {
                    root: k.root.clone(),
                    path: k.path[..k.path.len() - 1].to_vec(),
                })
            })
        };
        let mut by_key: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut children: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
        for (i, (_, _, t)) in turns.iter().enumerate() {
            let Some(k) = &t.causal_key else { continue };
            by_key.insert(enc(k), i);
            if let Some(p) = parent(k) {
                children.entry(p).or_default().push(i);
            }
        }
        let actor = |t: &pb::TurnRecord| {
            t.actor
                .as_ref()
                .map(|a| format!("{}/{}", a.kind, a.key))
                .unwrap_or_default()
        };
        let mut ancestors = Vec::new();
        let mut cur = parent(&key);
        while let Some(p) = cur {
            let Some(&i) = by_key.get(&p) else { break };
            let (tid, l, t) = &turns[i];
            ancestors.push(crate::turn_summary(tid.clone(), *l, t, pii));
            cur = t.causal_key.as_ref().and_then(parent);
        }
        ancestors.reverse();
        let root = turns
            .iter()
            .find(|(_, _, t)| t.causal_key.as_ref().is_some_and(|k| k.path.is_empty()))
            .map(|(_, l, t)| TraceRoot {
                lsn: *l,
                root_id: key.root.clone(),
                input: crate::input_summary(t.input.as_ref(), pii),
                blobs: crate::blob_references(t),
            });
        let mut budget = TRACE_DESCENDANTS;
        let mut truncated = false;
        fn build(
            k: &[u8],
            turns: &[(String, u64, pb::TurnRecord)],
            children: &BTreeMap<Vec<u8>, Vec<usize>>,
            budget: &mut usize,
            truncated: &mut bool,
        ) -> Vec<TraceNode> {
            let mut out = Vec::new();
            for &i in children.get(k).map(Vec::as_slice).unwrap_or_default() {
                if *budget == 0 {
                    *truncated = true;
                    break;
                }
                *budget -= 1;
                let (tid, _, t) = &turns[i];
                let ck = t
                    .causal_key
                    .as_ref()
                    .map(kronik_core::causal::encode)
                    .unwrap_or_default();
                out.push(TraceNode {
                    turn_id: tid.clone(),
                    actor: t
                        .actor
                        .as_ref()
                        .map(|a| format!("{}/{}", a.kind, a.key))
                        .unwrap_or_default(),
                    // The turns were prepared for the caller above.
                    input: crate::input_summary(t.input.as_ref(), true),
                    outcome: crate::outcome(&t.outcome.clone().unwrap_or_default()),
                    blobs: crate::blob_references(t),
                    children: build(&ck, turns, children, budget, truncated),
                });
            }
            out
        }
        let descendants = build(&enc(&key), &turns, &children, &mut budget, &mut truncated);
        let truncated_by: Vec<TraceBound> = [
            (truncated, TraceBound::Descendants),
            (cut, TraceBound::Turns),
        ]
        .into_iter()
        .filter_map(|(hit, bound)| hit.then_some(bound))
        .collect();
        self.ok_scrubbed(TraceResponse {
            turn: crate::turn_summary(id, lsn, &target, pii),
            actor: actor(&target),
            root,
            ancestors,
            descendants,
            truncated: !truncated_by.is_empty(),
            truncated_by,
        })
    }

    async fn approve(&self, req: &AuthorizedRequest, id: &str) -> Result<ApiResponse> {
        let r: ApproveRequest = json(&req.body)?;
        reason(&r.reason)?;
        let (a, verified) = self
            .proposals()?
            .approve(
                id,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                r.diff_hash.as_deref(),
                req.verified_identity.as_deref().cloned(),
                req.authority.clone(),
            )
            .await?;
        ok(&ApproveResponse {
            dry_run: r.dry_run,
            approval: ApprovalInfo {
                proposal_id: id.to_owned(),
                diff_hash: a.diff_hash,
                verified_through_lsn: verified,
                cluster: a.cluster,
                lsn: a.lsn,
            },
        })
    }

    async fn promote(&self, req: &AuthorizedRequest, id: &str) -> Result<ApiResponse> {
        let r: ResendRequest = json(&req.body)?;
        reason(&r.reason)?;
        let p = self
            .proposals()?
            .promote(
                id,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&PromoteResponse {
            dry_run: r.dry_run,
            deployment: SwitchInfo {
                epoch: p.epoch,
                lsn: p.lsn,
                effective_lsn: 0,
                verified_through_lsn: p.verified_through_lsn,
                unverified_inputs: p.unverified_inputs,
                diff_hash: p.cluster.is_some().then_some(p.diff_hash),
                cluster: p.cluster,
                kinds: p.kinds.iter().map(kind_json).collect(),
            },
            policy: p.policy,
            rebase: p.rebase.map(|r| RebaseSwitchInfo {
                lsn: r.lsn,
                base_lsn: r.base_lsn,
                turns: r.turns,
                irreversible_effects: r.irreversible_effects,
            }),
            warnings: p.warnings,
        })
    }

    /// `kronik rollback <epoch> --by-replay` (M13): a rebase proposal.
    async fn rebase(
        &self,
        req: &AuthorizedRequest,
        epoch: &str,
        caller: &Caller,
    ) -> Result<ApiResponse> {
        // A rebase runs on full data (its turns become main's state), so it
        // cannot be the --no-pii fork a token without pii:read gets: such a
        // token may not create one (ADR 0018).
        caller.require(Scope::PiiRead)?;
        let r: RebaseRequest = json(&req.body)?;
        reason(&r.reason)?;
        let epoch: u64 = epoch
            .parse()
            .map_err(|_| bad(format!("{epoch:?} is not an epoch")))?;
        let options = DiffOptions {
            mode: mode(r.mode.as_deref().unwrap_or("continuous"))?,
            ..DiffOptions::default()
        };
        let props = self.proposals()?;
        let (p, dry_run) = props
            .rebase(
                kronik_fork::proposal::RebaseRequest {
                    epoch,
                    options,
                    workers: r.threads,
                    audit: self.audit(req, r.reason.clone()).await,
                    dry_run: r.dry_run,
                },
                req.authority.clone(),
            )
            .await?;
        if let (false, Some(info)) = (dry_run, &p.rebase) {
            let details = [
                ("rolled_back_epoch", info.rolled_back_epoch.to_string()),
                ("base_lsn", info.base_lsn.to_string()),
            ];
            self.audit_event(req, "rebase.create", &p.id, &details, r.reason)
                .await?;
        }
        self.ok_scrubbed_committed(ProposeResponse {
            dry_run,
            proposal: proposal_info(p, props),
        })
    }

    async fn rollback(&self, req: &AuthorizedRequest, epoch: &str) -> Result<ApiResponse> {
        let r: ResendRequest = json(&req.body)?;
        reason(&r.reason)?;
        let epoch: u64 = epoch
            .parse()
            .map_err(|_| bad(format!("{epoch:?} is not an epoch")))?;
        let (new_epoch, lsn, kinds) = self
            .proposals()?
            .rollback(
                epoch,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&RollbackResponse {
            dry_run: r.dry_run,
            deployment: SwitchInfo {
                epoch: new_epoch,
                lsn,
                effective_lsn: 0,
                verified_through_lsn: 0,
                unverified_inputs: 0,
                diff_hash: None,
                cluster: None,
                kinds: kinds.iter().map(kind_json).collect(),
            },
        })
    }

    fn watches(&self) -> Result<&std::sync::Arc<Watches>> {
        self.watches.as_ref().ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unavailable,
                "watches are not available in this process",
            )
        })
    }

    async fn watch(&self, req: &AuthorizedRequest, epoch: &str) -> Result<ApiResponse> {
        let r: WatchRequest = json(&req.body)?;
        reason(&r.reason)?;
        let epoch: u64 = epoch
            .parse()
            .map_err(|_| bad(format!("{epoch:?} is not an epoch")))?;
        if r.run_async && r.dry_run {
            return Err(bad(
                "async and dry_run do not go together: a dry run keeps nothing to follow",
            )
            .with_hint("Leave out --async for a dry run."));
        }
        // `Watches::watch` writes `watch.start` (M28) before it waits.
        let w = self
            .watches()?
            .watch(
                epoch,
                r.for_ms,
                self.audit(req, r.reason).await,
                r.dry_run,
                !r.run_async,
                req.authority.clone(),
            )
            .await?;
        self.ok_scrubbed_committed(WatchResponse {
            dry_run: r.dry_run,
            watch: watch_info(&w)?,
        })
    }

    fn watches_list(&self) -> Result<ApiResponse> {
        let watches = self
            .watches()?
            .list()
            .iter()
            .map(watch_info)
            .collect::<Result<_>>()?;
        self.ok_scrubbed(WatchesResponse { watches })
    }

    fn watch_get(&self, id: &str) -> Result<ApiResponse> {
        self.ok_scrubbed(watch_info(&self.watches()?.get(id)?)?)
    }

    async fn watch_stop(&self, req: &AuthorizedRequest, id: &str) -> Result<ApiResponse> {
        let r: ResendRequest = json(&req.body)?;
        reason(&r.reason)?;
        let w = self
            .watches()?
            .stop(
                id,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        self.ok_scrubbed_committed(WatchResponse {
            dry_run: r.dry_run,
            watch: watch_info(&w)?,
        })
    }

    fn policy(&self) -> Result<ApiResponse> {
        let policy = self.node.store().db().policy().map_err(internal)?;
        let (rules_toml, epoch, default) = match policy {
            Some((_, p)) => (p.rules_toml, p.epoch, false),
            None => (DEFAULT_RULES_TOML.to_owned(), 0, true),
        };
        let rules = if default {
            RuleSet::defaults()
        } else {
            RuleSet::parse_toml(&rules_toml)
                .map_err(|e| internal(format!("the recorded policy no longer parses: {e}")))?
        };
        let guards = rules
            .effective_guards()
            .iter()
            .map(|g| PolicyGuard {
                name: g.name.clone(),
                when: g.when.clone(),
                action: g.action.as_str().to_owned(),
            })
            .collect();
        ok(&PolicyResponse {
            rules_toml,
            epoch,
            default,
            guards,
            default_guards: !rules.has_guard_key,
        })
    }

    async fn policy_set(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
        let r: PolicySetRequest = json(&req.body)?;
        reason(&r.reason)?;
        RuleSet::parse_toml(&r.rules_toml).map_err(|e| bad(e.to_string()))?;
        let (epoch, lsn) = self
            .node
            .set_policy(
                &r.rules_toml,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&PolicySetResponse {
            dry_run: r.dry_run,
            epoch,
            lsn,
        })
    }

    async fn policy_test(&self, req: &AuthorizedRequest, caller: &Caller) -> Result<ApiResponse> {
        let r: PolicyTestRequest = json(&req.body)?;
        let rules = match &r.rules_toml {
            Some(t) => RuleSet::parse_toml(t).map_err(|e| bad(e.to_string()))?,
            None => self.proposals()?.rules()?.0,
        };
        // The diff the caller may read: rules of its own would otherwise
        // guess hidden credentials value by value.
        let hide_credentials = !caller.has(Scope::PiiRead);
        let bytes = self
            .proposals()?
            .diff(&r.proposal, false, hide_credentials)
            .await?;
        let diff: serde_json::Value = serde_json::from_slice(&bytes).map_err(internal)?;
        ok(&rules.evaluate(&diff))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn historical_approval_identity_is_authenticated_and_permission_gated() {
        use super::*;
        use kronik_privacy::{
            MasterKey,
            keystore::{Keystore, Pseudonyms},
            sealer::Sealer,
        };
        use std::sync::Arc;
        let master = MasterKey::from_bytes([7; 32]).unwrap();
        let keys = Arc::new(Keystore::open_memory(&master).unwrap());
        let sealer = Sealer::new(keys).with_pseudonyms(Pseudonyms::new(&master).unwrap());
        let issuer = "https://historical.example/tenant";
        let subject = "reviewer";
        let hash = sealer
            .keyed_hash(
                "kronik oidc binding v1",
                &[issuer.as_bytes(), subject.as_bytes()],
            )
            .unwrap();
        let owner = format!("oidc:{}", kronik_core::ids::hex(&hash));
        let plain = pb::Sealable::new_plain(
            Some(owner.clone()),
            serde_json::to_vec(&serde_json::json!({"issuer":issuer,"subject":subject})).unwrap(),
        );
        let mut sealed = plain.clone();
        sealer
            .reseal_value(
                &mut sealed,
                None,
                &|b| {
                    b.fill(11);
                    Ok(())
                },
                1,
            )
            .unwrap();
        assert!(!sealer.is_on());
        assert!(matches!(sealed.value, Some(pb::sealable::Value::Sealed(_))));
        let stored = pb::Approval {
            verified_identity: Some(sealed),
            ..Default::default()
        }
        .encode_to_vec();
        assert!(
            !stored
                .windows(issuer.len())
                .any(|bytes| bytes == issuer.as_bytes())
        );
        assert!(
            !stored
                .windows(subject.len())
                .any(|bytes| bytes == subject.as_bytes())
        );
        let sealed = pb::Approval::decode(stored.as_slice())
            .unwrap()
            .verified_identity
            .unwrap();
        let expected = Some(VerifiedApprovalIdentity::Verified {
            issuer: issuer.into(),
            subject: subject.into(),
        });
        assert_eq!(
            project_approval_identity(&sealer, Some(&sealed), &owner, true).unwrap(),
            expected
        );
        assert_eq!(
            project_approval_identity(&Sealer::plain(), Some(&sealed), &owner, false).unwrap(),
            None
        );
        assert_eq!(
            project_approval_identity(&sealer, None, "unix:uid=0", true).unwrap(),
            None
        );
        assert!(project_approval_identity(&sealer, Some(&plain), &owner, true).is_err());
        let mut wrong_owner = sealed.clone();
        wrong_owner.subject = Some(format!("oidc:{}", "0".repeat(64)));
        assert!(project_approval_identity(&sealer, Some(&wrong_owner), &owner, true).is_err());
        assert!(project_approval_identity(&Sealer::plain(), Some(&sealed), &owner, true).is_err());
        let mut corrupt = sealed.clone();
        if let Some(pb::sealable::Value::Sealed(value)) = &mut corrupt.value {
            value.ciphertext[0] ^= 1;
        }
        assert!(project_approval_identity(&sealer, Some(&corrupt), &owner, true).is_err());
        let mut spoof = pb::Sealable::new_plain(
            Some(owner.clone()),
            br#"{"issuer":"https://attacker.example","subject":"reviewer"}"#,
        );
        sealer
            .reseal_value(
                &mut spoof,
                None,
                &|b| {
                    b.fill(12);
                    Ok(())
                },
                2,
            )
            .unwrap();
        assert!(project_approval_identity(&sealer, Some(&spoof), &owner, true).is_err());
        let public = ReviewedApproval {
            lsn: 1,
            diff_hash: "b3:00".into(),
            verified_through_lsn: 1,
            cluster: None,
            token_id: approval_token_id(owner.clone(), false),
            reason: "reviewed".into(),
            wall_time_ms: 1,
            verified_identity: project_approval_identity(&sealer, Some(&sealed), &owner, false)
                .unwrap(),
        };
        let public = serde_json::to_value(public).unwrap();
        assert!(public.get("verified_identity").is_none());
        assert!(!public.to_string().contains(issuer));
        assert!(!public.to_string().contains(subject));
        sealer.erase(&owner, 3).unwrap();
        assert_eq!(
            project_approval_identity(&sealer, Some(&sealed), &owner, true).unwrap(),
            Some(VerifiedApprovalIdentity::Erased)
        );
        for field in [
            "verified_identity",
            "protected_payload",
            "identity",
            "token_id",
            "issuer",
            "subject",
            "authority",
        ] {
            let mut request = serde_json::json!({"reason":"reviewed"});
            request[field] = serde_json::json!("spoof");
            assert!(crate::json::<ApproveRequest>(&serde_json::to_vec(&request).unwrap()).is_err());
        }
        assert!(
            crate::json::<ApproveRequest>(br#"{"reason":"reviewed","dry_run":true}"#)
                .unwrap()
                .dry_run
        );
        // The diff the caller read, when it names one (#1187): a released
        // client names none, and the field is never sent as `null`.
        let named: ApproveRequest =
            crate::json(br#"{"reason":"reviewed","diff_hash":"b3:00"}"#).unwrap();
        assert_eq!(named.diff_hash.as_deref(), Some("b3:00"));
        let unnamed: ApproveRequest = crate::json(br#"{"reason":"reviewed"}"#).unwrap();
        assert_eq!(unnamed.diff_hash, None);
        assert_eq!(
            serde_json::to_value(&unnamed).unwrap(),
            serde_json::json!({"reason": "reviewed", "dry_run": false})
        );
        assert_eq!(
            serde_json::to_value(VerifiedApprovalIdentity::Erased).unwrap(),
            serde_json::json!({"state":"ERASED"})
        );
        assert_eq!(approval_token_id(owner.clone(), false), owner);
        assert_eq!(
            approval_token_id("oidc:legacy:unsealed-pair".into(), true),
            "[redacted]"
        );
        assert_eq!(approval_token_id("unix:uid=0".into(), false), "[redacted]");
        assert_eq!(approval_token_id("unix:uid=0".into(), true), "unix:uid=0");
    }
}
