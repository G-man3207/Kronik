//! The JSON API, versioned under `/v1`, served over the Unix socket
//! (docs/design/m1-core.md §4). [`Api::handle`] is the service function;
//! [`server`] binds it to hyper on a Unix socket. Every mutation requires a
//! `reason` and supports `dry_run` (I12); errors use the stable error JSON.

mod audit;
pub mod auth;
pub mod auth_config;
mod blobs;
mod connections;
mod effect_secrets;
#[cfg(feature = "server")]
pub mod event_stream;
pub mod events;
pub mod fleet;
pub use fleet::Fleet;
mod export;
mod keys;
pub mod m12;
mod m3;
mod m6;
pub mod m7;
pub mod oidc;
mod oidc_crypto;
pub mod openapi;
mod output_scrub;
mod preview;
pub mod privacy;
pub mod redact;
#[cfg(feature = "server")]
pub mod server;
pub mod tokens;
pub mod types;

use std::sync::Arc;

use base64::Engine as _;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{ActorRef, CodeHash, TurnId};
use kronik_core::sync::lock;
use kronik_proto::log::v1 as pb;
use kronik_sched::{Node, TurnResult, secrets::CertifiedSecretSnapshot};
use serde::Serialize;
use serde::de::DeserializeOwned;

use output_scrub::{ScrubbedOutput, TurnJson};
use types::*;

/// A blob's index row and a reader of its bytes, for [`ApiShards::blob`].
pub use kronik_sched::blob_gc::BlobReader;
pub use kronik_store::db::BlobRow;

/// A request as the service function sees it.
#[derive(Clone)]
pub struct ApiRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub body: Vec<u8>,
    /// The listener's identity of the connection: `unix:uid=<n>` on the
    /// local socket, `tcp:<peer>` over TCP. [`Api::handle`] replaces it with
    /// the authenticated caller's id before routing, so that audit records
    /// carry `token:<name>` for a token.
    pub token_id: String,
    /// The token from `Authorization: Bearer`, if any. It is never logged
    /// or recorded; `Debug` hides it.
    pub bearer: Option<String>,
}

impl std::fmt::Debug for ApiRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiRequest")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("body_len", &self.body.len())
            .field("token_id", &self.token_id)
            .field("bearer", &self.bearer.as_ref().map(|_| "[hidden]"))
            .finish()
    }
}

/// One original identity and lease, captured before reading the request body.
#[derive(Clone)]
pub struct CapturedRequest {
    pub(crate) caller: auth::Caller,
    pub(crate) authority: kronik_core::authority::AuthLease,
    pub(crate) verified_identity: Option<Arc<pb::Sealable>>,
    pub(crate) session: Option<kronik_core::authority::SessionLease>,
}
impl CapturedRequest {
    pub fn authority(&self) -> &kronik_core::authority::AuthLease {
        &self.authority
    }
    pub fn session(&self) -> Option<&kronik_core::authority::SessionLease> {
        self.session.as_ref()
    }
    pub fn require_scope(&self, scope: auth::Scope) -> Result<()> {
        self.authority.check()?;
        self.caller.require(scope)
    }
}

pub(crate) struct AuthorizedRequest {
    request: ApiRequest,
    pub(crate) caller: auth::Caller,
    pub(crate) authority: kronik_core::authority::AuthLease,
    pub(crate) verified_identity: Option<Arc<pb::Sealable>>,
}
impl std::ops::Deref for AuthorizedRequest {
    type Target = ApiRequest;
    fn deref(&self) -> &Self::Target {
        &self.request
    }
}

/// What the API reaches of a cluster's other shards (M16). The API runs on
/// the leader of shard 0: `GET /v1/actors/{kind}/{key}[/…]` and
/// `GET /v1/turns/{id}[/trace]` for another shard go to the node that leads it,
/// which answers with [`Api::read_shard`]; the lists of actors and dead
/// letters ask every shard's node the same way and merge the answers, a
/// resend goes to the dead letter's shard ([`Api::resend_shard`]), and the
/// events of a shard's source are made here from the records its node reads
/// ([`events::shard_records`]).
pub trait ApiShards: Send + Sync + 'static {
    /// How many shards the cluster has.
    fn count(&self) -> u32;
    /// The shard of `actor` when it is not this node's.
    fn remote(&self, actor: &ActorRef) -> Option<u32>;
    /// `GET path?query`, answered by `shard`'s node with or without the
    /// caller's PII scope, its output scrubbed of `secrets`: shard 0's, the
    /// cluster's only secret store.
    fn read(
        &self,
        shard: u32,
        path: String,
        query: String,
        pii: bool,
        secrets: SecretInventory,
    ) -> kronik_core::env::BoxFuture<'static, ApiResponse>;
    /// `POST /v1/dead-letters/{id}/resend` of a dead letter of `shard`,
    /// authorized and audited here, answered by its node, which runs it
    /// for the caller `token` names ([`kronik_sched::forwarded_token`]).
    fn resend(
        &self,
        shard: u32,
        id: String,
        audit: pb::Audit,
        dry_run: bool,
        token: String,
    ) -> kronik_core::env::BoxFuture<'static, ApiResponse>;
    /// The committed records of `shard`'s log from LSN `next` on (from the
    /// start of its retention without one), read by its node.
    fn records(
        &self,
        shard: u32,
        next: Option<u64>,
    ) -> kronik_core::env::BoxFuture<'static, Result<events::ShardRecords>>;
    /// The last LSN this member knows `shard`'s group committed: a source
    /// read up to it has nothing new to read until it moves.
    fn committed(&self, shard: u32) -> Option<u64>;
    /// A reader of the blob that `row`, `shard`'s index row, names, with
    /// that row: `kronik blobs get` of a blob shard 0's node does not know
    /// (#1622). Errors as [`Node::blob_content`]'s.
    fn blob(
        &self,
        shard: u32,
        row: BlobRow,
    ) -> kronik_core::env::BoxFuture<'static, Result<(BlobRow, BlobReader)>>;
}

/// Secret names and values, to scrub output of.
pub type SecretInventory = Vec<(String, Arc<zeroize::Zeroizing<Vec<u8>>>)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse {
    pub status: u16,
    /// `application/json`, or `text/markdown` for Markdown diffs.
    pub content_type: &'static str,
    /// The recorded turn of a resend whose reply could not be returned.
    pub turn_id: Option<String>,
    pub body: Vec<u8>,
}

/// A cluster member's `GET /v1/cluster/status` report.
pub type ClusterStatus = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

pub struct Api {
    /// The cluster member this node belongs to, if any (M16).
    cluster: Option<ClusterStatus>,
    shards: Option<Arc<dyn ApiShards>>,
    /// The secrets to scrub output of, when the node has no secret store of
    /// its own (a shard above 0's, M16).
    inventory: Option<SecretInventory>,
    node: Arc<Node>,
    http_listen: Option<String>,
    gateway_url: Option<String>,
    /// `[gateway] preview_domain` (M11).
    preview_domain: Option<String>,
    /// The gateway serves TLS: preview URLs are `https`.
    gateway_tls: bool,
    /// The gateway's public host (and port) for prefix preview URLs.
    preview_host: Option<String>,
    proposals: Option<Arc<kronik_fork::proposal::Proposals>>,
    watches: Option<Arc<kronik_fork::watch::Watches>>,
    auth: Arc<dyn auth::Authenticator>,
    tokens: Option<Arc<tokens::TokenStore>>,
    fleet: Option<Arc<Fleet>>,
    events: Option<Arc<events::Events>>,
    /// The foreign actors (M7), when this daemon runs them.
    foreign: Option<Arc<kronik_foreign::Foreign>>,
    /// How `GET /v1/audit` builds lines (`[otel] actor_keys`); without it,
    /// actor keys are left out.
    audit_mapper: Option<Arc<kronik_otel::audit::Mapper>>,
    /// Where recent `GET /v1/audit` pages stopped (#1948).
    audit_resumes: audit::Resumes,
    /// The export streams (M28) `GET /v1/export` shows.
    exports: Vec<Arc<kronik_otel::follow::Stream>>,
    browser: Option<Arc<oidc::BrowserAuth>>,
    /// Log hash resumed across `GET /v1/integrity` calls (ADR 0153).
    integrity_log: m6::IntegrityLog,
}

type Result<T, E = ApiError> = std::result::Result<T, E>;

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::BadRequest, msg)
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Internal, e.to_string())
}

fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| bad(format!("invalid request body: {e}")))
}

fn ok<T: Serialize>(v: &T) -> Result<ApiResponse> {
    Ok(ApiResponse {
        status: 200,
        content_type: "application/json",
        turn_id: None,
        body: output_scrub::bounded_json(v)?,
    })
}

/// Percent-decodes a path segment. `+` is a literal character in a path
/// (RFC 3986 §3.3): an actor key `a+b` arrives as `a+b`, as at the gateway.
fn decode_path(s: &str) -> Option<String> {
    kronik_core::http::percent_decode(s, false)
}

/// Browsers remove `.` and `..` path segments even when percent-encoded.
/// History accepts `%2F.` and `%2F..` instead: `/` cannot occur in a key.
/// Resolve these after the single percent decode, both before choosing a
/// shard and when the owning shard reads the original path (#1723).
fn route_segments(decoded: &[String]) -> Vec<&str> {
    let mut segments: Vec<_> = decoded.iter().map(String::as_str).collect();
    if let ["v1", "actors", _, key, "history"] = segments.as_mut_slice() {
        *key = match *key {
            "/." => ".",
            "/.." => "..",
            other => other,
        };
    }
    segments
}

/// Percent-decodes a query name or value, where `+` stands for a space
/// (`application/x-www-form-urlencoded`).
fn decode_query(s: &str) -> Option<String> {
    kronik_core::http::percent_decode(s, true)
}

struct Query(Vec<(String, String)>);

impl Query {
    fn parse(q: &str) -> Result<Query> {
        let mut out = Vec::new();
        for part in q.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            let k = decode_query(k).ok_or_else(|| bad(format!("invalid query {part:?}")))?;
            let v = decode_query(v).ok_or_else(|| bad(format!("invalid query {part:?}")))?;
            out.push((k, v));
        }
        Ok(Query(out))
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    fn num(&self, k: &str) -> Result<Option<u64>> {
        self.get(k)
            .map(|v| v.parse().map_err(|_| bad(format!("{k} must be a number"))))
            .transpose()
    }

    fn limit(&self) -> Result<usize> {
        Ok(self.num("limit")?.unwrap_or(100).clamp(1, 1000) as usize)
    }

    /// The query string that [`Query::parse`] reads back as this one.
    fn encode(&self) -> String {
        use kronik_core::http::percent_encode;
        self.0
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

fn reason(r: &str) -> Result<()> {
    if r.trim().is_empty() {
        return Err(ApiError::new(
            ErrorCode::ReasonRequired,
            "every mutation needs a non-empty reason",
        ));
    }
    // The audit export carries the reason in every line (M28 §4.3).
    if r.len() > MAX_REASON_BYTES {
        return Err(bad(format!(
            "the reason is {} bytes; at most {MAX_REASON_BYTES} are allowed",
            r.len()
        ))
        .with_hint("Shorten the reason and link to the details (a ticket or PR) instead."));
    }
    Ok(())
}

/// The longest `reason` a mutation accepts, in bytes.
pub const MAX_REASON_BYTES: usize = 4096;

#[cfg(test)]
mod reason_tests {
    #[test]
    fn a_reason_over_4_kib_is_a_bad_request() {
        assert!(super::reason(&"r".repeat(4096)).is_ok());
        let err = super::reason(&"r".repeat(4097)).unwrap_err();
        assert_eq!(err.code, kronik_core::error::ErrorCode::BadRequest);
        assert!(err.hint.unwrap().starts_with("Shorten the reason"));
    }
}

/// The message a send names: its body plain, tagged with its subject;
/// `application/octet-stream` when it names no content type.
fn send_message(
    name: String,
    content_type: String,
    subject: Option<String>,
    body: Vec<u8>,
) -> pb::Message {
    pb::Message {
        name,
        content_type: if content_type.is_empty() {
            "application/octet-stream".into()
        } else {
            content_type
        },
        body: Some(pb::Sealable::new_plain(subject, body)),
        blobs: Vec::new(),
        retained_compensation_source: None,
    }
}

fn outcome_kind(k: i32) -> &'static str {
    match pb::OutcomeKind::try_from(k) {
        Ok(pb::OutcomeKind::Committed) => "committed",
        Ok(pb::OutcomeKind::Rejected) => "rejected",
        Ok(pb::OutcomeKind::Failed) => "failed",
        Ok(pb::OutcomeKind::Trap) => "trap",
        Ok(pb::OutcomeKind::FuelExhausted) => "fuel_exhausted",
        Ok(pb::OutcomeKind::MemoryLimit) => "memory_limit",
        Ok(pb::OutcomeKind::EffectOutcomeUnknown) => "effect_outcome_unknown",
        _ => "unspecified",
    }
}

fn outcome(o: &pb::Outcome) -> Outcome {
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    Outcome {
        kind: outcome_kind(o.kind).into(),
        error_code: opt(&o.error_code),
        message: opt(&o.message),
    }
}

fn output_bytes<'a>(value: Option<&'a pb::Sealable>, turn: &TurnId) -> Result<&'a [u8]> {
    match value.and_then(|value| value.value.as_ref()) {
        Some(pb::sealable::Value::Plain(bytes)) => Ok(bytes),
        // The turn ran across its subject's erasure: its answer holds the
        // erasure's tombstone (ADR 0123).
        _ if value.is_some_and(kronik_privacy::sealer::is_erased) => Err(ApiError::new(
            ErrorCode::SubjectErased,
            format!(
                "the reply of turn {turn} held values of a data subject who was erased while it ran"
            ),
        )),
        _ => Err(ApiError::new(
            ErrorCode::Unavailable,
            "the reply bytes are unavailable in this source projection",
        )),
    }
}

/// The answer of a send or resend whose turn has run but whose answer is
/// over the JSON output limit (#1716). Not `PAYLOAD_TOO_LARGE`, which says
/// that the request was refused before any turn ran: sent again, the
/// message runs again. `GET /v1/turns/{id}` meets the same limit, and the
/// turn's summary in `kronik history` does not hold the reply.
fn answer_too_large(turn: &str) -> ApiError {
    ApiError::new(
        ErrorCode::Internal,
        format!(
            "turn {turn} has run, but its answer is over the {} MiB that a JSON response holds",
            kronik_sched::scrub::MAX_JSON_OUTPUT_BYTES >> 20
        ),
    )
    .with_hint(format!(
        "Do not send it again. `kronik history` shows the turn; its reply is too large for \
         `GET /v1/turns/{turn}` as well."
    ))
}

fn turn_response(r: Option<&TurnResult>) -> Result<TurnResponse> {
    let Some(r) = r else {
        return Ok(TurnResponse {
            dry_run: true,
            turn_id: None,
            outcome: None,
            reply: None,
        });
    };
    // A reply's blobs (M25, M26) are shown as references, never their
    // bytes: `kronik blobs get` reads one, with its own permissions.
    let reply = match &r.outcome.output {
        Some(pb::outcome::Output::Reply(message)) => Some(Reply::inline(
            message.name.clone(),
            message.content_type.clone(),
            Payload::from_bytes(output_bytes(message.body.as_ref(), &r.turn_id)?),
            message.blobs.iter().map(BlobReference::from).collect(),
        )),
        Some(pb::outcome::Output::Http(http)) => {
            match http.body.as_ref().and_then(|body| body.value.as_ref()) {
                Some(pb::body::Value::Inline(value)) => Some(Reply::inline(
                    format!("http {}", http.status),
                    String::new(),
                    Payload::from_bytes(output_bytes(Some(value), &r.turn_id)?),
                    Vec::new(),
                )),
                Some(pb::body::Value::Blob(blob)) => Some(Reply::blob(
                    format!("http {}", http.status),
                    String::new(),
                    BlobReference::from(blob),
                )),
                // A committed HTTP answer always has a body: a bug, not a
                // condition to retry.
                None => {
                    return Err(ApiError::new(
                        ErrorCode::Internal,
                        "the turn's HTTP answer has no body",
                    ));
                }
            }
        }
        // Only an open turn accepts (M24); it has no reply.
        Some(pb::outcome::Output::Accept(_)) | None => None,
    };
    Ok(TurnResponse {
        dry_run: false,
        turn_id: Some(r.turn_id.to_string()),
        outcome: Some(outcome(&r.outcome)),
        reply,
    })
}

/// A one-line input summary. For HTTP: the method and the path, but the
/// route pattern instead of the path for a caller without `pii:read` when
/// the request has a sealed value (v0.1 re-review R4); a caller with
/// `pii:read` passes the input unsealed.
fn input_summary(i: Option<&pb::Input>, pii: bool) -> InputSummary {
    use pb::input::Kind;
    let (kind, summary) = match i.and_then(|i| i.kind.as_ref()) {
        Some(Kind::Http(h)) => {
            let path = h.path_text();
            let hidden = (!pii && input_has_sealed(i))
                || path.is_empty()
                || path == kronik_proto::http::SEALED;
            let line = if !hidden {
                path.as_str()
            } else if h.route.is_empty() {
                "(no route)"
            } else {
                h.route.as_str()
            };
            ("http", format!("{} {line}", h.method))
        }
        Some(Kind::Message(m)) => {
            let name = m.msg.as_ref().map_or("", |m| m.name.as_str());
            let from = match (&m.sender, pb::MessageSource::try_from(m.source)) {
                (Some(s), _) => format!("{}/{}", s.kind, s.key),
                (None, Ok(pb::MessageSource::Operator)) => "operator".into(),
                (None, Ok(pb::MessageSource::DeadLetterResend)) => {
                    format!("resend of {}", m.resend_of)
                }
                _ => "-".into(),
            };
            ("message", format!("{name} from {from}"))
        }
        Some(Kind::Timer(t)) => (
            "timer",
            format!(
                "timer {} {}",
                t.timer_id,
                t.msg.as_ref().map_or("", |m| m.name.as_str())
            ),
        ),
        Some(Kind::Migrate(m)) => (
            "migrate",
            format!(
                "migrate {} -> {}",
                m.from_schema_version, m.to_schema_version
            ),
        ),
        Some(Kind::Connection(c)) => ("connection", connection_summary(c)),
        None => ("unknown", String::new()),
    };
    InputSummary {
        kind: kind.into(),
        summary,
    }
}

/// `open <id> WEBSOCKET /chat/{key}/ws`, `frame <id> #12 text 42 B` or
/// `close <id> client 1000` (M24): never a frame's data or a reason.
fn connection_summary(c: &pb::ConnectionInput) -> String {
    use kronik_proto::connection;
    match &c.event {
        Some(pb::connection_input::Event::Open(_)) => format!(
            "open {} {} {}",
            c.connection,
            connection::protocol_method(c.protocol),
            c.route
        ),
        Some(pb::connection_input::Event::Frame(f)) => {
            let (kind, bytes) = f.frame.as_ref().map_or(("unspecified", 0), |frame| {
                (
                    connection::frame_kind_name(frame.kind),
                    connection::frame_bytes(frame),
                )
            });
            format!("frame {} #{} {kind} {bytes} B", c.connection, f.seq)
        }
        Some(pb::connection_input::Event::Close(close)) => format!(
            "close {} {} {}",
            c.connection,
            connection::cause_name(close.cause),
            close.code
        ),
        None => format!("{} (no event)", c.connection),
    }
}

fn short_hash(b: &[u8]) -> String {
    CodeHash::from_slice(b).map_or_else(|| "-".into(), |h| h.short())
}

/// The distinct blob references a turn carries, in walk order (M25/M26).
fn blob_references(t: &pb::TurnRecord) -> Vec<BlobReference> {
    let mut refs = Vec::new();
    kronik_proto::blobs::turn(t, &mut refs);
    let mut seen = std::collections::HashSet::new();
    refs.into_iter()
        .filter(|r| seen.insert(r.hash.as_str()))
        .map(BlobReference::from)
        .collect()
}

fn turn_summary_at(id: &TurnId, t: &pb::TurnRecord, pii: bool) -> TurnSummary {
    turn_summary(id.to_string(), id.lsn, t, pii)
}

/// A trace can also name an isolated fork turn, whose id is not a [`TurnId`].
fn turn_summary(turn_id: String, lsn: u64, t: &pb::TurnRecord, pii: bool) -> TurnSummary {
    TurnSummary {
        turn_id,
        lsn,
        logical_time_ms: t.logical_time_ms,
        code_hash: short_hash(&t.code_hash),
        input: input_summary(t.input.as_ref(), pii),
        outcome: t.outcome.as_ref().map_or(
            Outcome {
                kind: "unspecified".into(),
                error_code: None,
                message: None,
            },
            outcome,
        ),
        writes: t
            .writes
            .iter()
            .map(|w| WriteSummary {
                op: if w.op == pb::StateOp::Set as i32 {
                    "set"
                } else {
                    "delete"
                }
                .into(),
                key: w.key.clone(),
                subject: w.value.as_ref().and_then(|v| v.subject.clone()),
                erased: false,
            })
            .collect(),
        messages: t
            .messages
            .iter()
            .map(|m| MessageSummary {
                to: m
                    .to
                    .as_ref()
                    .map_or_else(String::new, |a| format!("{}/{}", a.kind, a.key)),
                name: m.msg.as_ref().map_or_else(String::new, |m| m.name.clone()),
            })
            .collect(),
        sql_changes: t.sql_changes.len() as u64,
        fuel_used: t.fuel_used,
        // History names an HTTP effect's request; the turn JSON has its own schema.
        effects: effect_summaries(t)
            .into_iter()
            .zip(&t.effects)
            .map(|(s, e)| EffectSummary {
                request: request_line(e),
                ..s
            })
            .collect(),
        blobs: blob_references(t),
        connection_ops: connections::op_summaries(t),
    }
}

fn effect_status(s: i32) -> &'static str {
    match pb::EffectStatus::try_from(s) {
        Ok(pb::EffectStatus::Ok) => "ok",
        Ok(pb::EffectStatus::Denied) => "denied",
        Ok(pb::EffectStatus::Network) => "network",
        Ok(pb::EffectStatus::Timeout) => "timeout",
        Ok(pb::EffectStatus::TooLarge) => "too_large",
        Ok(pb::EffectStatus::OutcomeUnknown) => "outcome_unknown",
        Ok(pb::EffectStatus::NotFound) => "not_found",
        Ok(pb::EffectStatus::Rejected) => "rejected",
        Ok(pb::EffectStatus::Failed) => "failed",
        Ok(pb::EffectStatus::Reentrant) => "reentrant",
        Ok(pb::EffectStatus::Closed) => "closed",
        _ => "unspecified",
    }
}

/// `METHOD host/path` of an HTTP effect's recorded request, without
/// credentials or the query; `None` for other effects, and for a request
/// sealed for a data subject (only a plain one can be read here).
fn request_line(e: &pb::EffectRecord) -> Option<String> {
    use prost::Message as _;
    if !matches!(e.kind.as_str(), "http.fetch" | "foreign.http") {
        return None;
    }
    let bytes = e.request.as_ref()?.plain()?;
    let r = pb::HttpEffectRequest::decode(bytes).ok()?;
    let rest = r
        .url
        .split_once("://")
        .map_or(r.url.as_str(), |(_, rest)| rest);
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let rest = &rest[..end];
    let host = rest.find('/').unwrap_or(rest.len());
    let rest = rest[..host].rfind('@').map_or(rest, |at| &rest[at + 1..]);
    Some(format!("{} {rest}", r.method))
}

/// How a fork effect was answered (`exact`, `approximate`, `synthetic`);
/// `None` for live effects, which production's look the same as.
fn grounding_label(e: &pb::EffectRecord) -> Option<String> {
    match pb::Grounding::try_from(e.grounding) {
        Ok(pb::Grounding::Exact) => Some("exact".into()),
        Ok(pb::Grounding::Approximate) => Some("approximate".into()),
        Ok(pb::Grounding::Synthetic) => Some("synthetic".into()),
        Ok(pb::Grounding::Forked) => Some("forked".into()),
        _ => None,
    }
}

/// The effects of a turn; a denied effect carries the exact grant command.
fn effect_summaries(t: &pb::TurnRecord) -> Vec<EffectSummary> {
    let kind = t.actor.as_ref().map_or("<kind>", |a| a.kind.as_str());
    t.effects
        .iter()
        .map(|e| {
            let opt = |s: &str| (!s.is_empty()).then(|| s.to_owned());
            let hint = kronik_sched::effects::not_granted_capability(&e.error)
                .map(|cap| format!("kronik grant {kind} {cap} --reason '...'"));
            EffectSummary {
                ordinal: e.ordinal,
                kind: e.kind.clone(),
                target: e.target.clone(),
                status: effect_status(e.status).into(),
                delivery: opt(&e.delivery),
                error: opt(&e.error),
                hint,
                request: None,
                secrets: effect_secrets::of(e),
                grounding: grounding_label(e),
                // Empty for a record written before M12: unknown, not fail-closed.
                simulator: (e.grounding == pb::Grounding::Synthetic as i32)
                    .then(|| opt(&e.simulator))
                    .flatten(),
            }
        })
        .collect()
}

fn payload_json(b: &[u8]) -> serde_json::Value {
    serde_json::to_value(Payload::from_bytes(b)).unwrap_or(serde_json::Value::Null)
}

fn sealable_json(s: Option<&pb::Sealable>) -> serde_json::Value {
    serde_json::json!({
        "subject": s.and_then(|s| s.subject.clone()),
        "value": payload_json(s.and_then(pb::Sealable::plain).unwrap_or_default()),
    })
}

fn message_json(m: Option<&pb::Message>) -> serde_json::Value {
    match m {
        Some(m) => {
            let mut v = serde_json::json!({
                "name": m.name,
                "content_type": m.content_type,
                "body": sealable_json(m.body.as_ref()),
            });
            if !m.blobs.is_empty() {
                v["blobs"] = m.blobs.iter().map(blob_ref_json).collect();
            }
            v
        }
        None => serde_json::Value::Null,
    }
}

/// A blob reference (M25, M26): its identity, size and subject, never its
/// bytes. `redact::redact_turn` has dropped the subject for a caller
/// without `pii:read`.
fn blob_ref_json(b: &pb::BlobRef) -> serde_json::Value {
    serde_json::json!({"hash": b.hash, "size": b.size, "subject": b.subject})
}

/// An HTTP body as the turn view shows it: inline as a sealable value, a
/// blob (M25) as its reference.
fn body_json(body: Option<&pb::Body>) -> serde_json::Value {
    match body.and_then(|b| b.value.as_ref()) {
        Some(pb::body::Value::Inline(s)) => sealable_json(Some(s)),
        Some(pb::body::Value::Blob(b)) => serde_json::json!({"blob": blob_ref_json(b)}),
        None => serde_json::Value::Null,
    }
}

fn actor_json(a: Option<&pb::ActorRef>) -> serde_json::Value {
    a.map_or(serde_json::Value::Null, |a| {
        serde_json::Value::String(format!("{}/{}", a.kind, a.key))
    })
}

/// Without `pii:read`, the credentials of a turn's HTTP input and output
/// read `[redacted]`. The log keeps them as they came (security guide).
pub(crate) fn redact_credentials(t: &mut pb::TurnRecord, pii: bool) {
    if pii {
        return;
    }
    let redact = |headers: &mut Vec<pb::Header>| {
        for h in headers
            .iter_mut()
            .filter(|h| kronik_core::http::credential_header(&h.name))
        {
            if let Some(v) = h.value.as_mut() {
                v.value = Some(pb::sealable::Value::Plain(b"[redacted]".to_vec()));
            }
        }
    };
    match t.input.as_mut().and_then(|i| i.kind.as_mut()) {
        Some(pb::input::Kind::Http(h)) => redact(&mut h.headers),
        Some(pb::input::Kind::Connection(pb::ConnectionInput {
            event: Some(pb::connection_input::Event::Open(o)),
            ..
        })) => {
            if let Some(h) = o.request.as_mut() {
                redact(&mut h.headers);
            }
        }
        _ => {}
    }
    match t.outcome.as_mut().and_then(|o| o.output.as_mut()) {
        Some(pb::outcome::Output::Http(h)) => redact(&mut h.headers),
        Some(pb::outcome::Output::Accept(a)) => redact(&mut a.headers),
        _ => {}
    }
}

/// A frame as JSON (M24): its kind, its data as a sealable, and an SSE
/// event's `event` and `id`.
fn frame_json(f: Option<&pb::Frame>) -> serde_json::Value {
    match f {
        Some(f) => serde_json::json!({
            "kind": kronik_proto::connection::frame_kind_name(f.kind),
            "data": sealable_json(f.data.as_ref()),
            "event": f.event,
            "id": f.id,
        }),
        None => serde_json::Value::Null,
    }
}

fn headers_json(headers: &[pb::Header]) -> Vec<serde_json::Value> {
    headers
        .iter()
        .map(|hd| {
            serde_json::json!({
                "name": hd.name, "value": sealable_json(hd.value.as_ref()),
            })
        })
        .collect()
}

/// An HTTP request's fields as JSON: an HTTP input, or a connection open's
/// request (M24).
fn http_request_json(h: &pb::HttpInput) -> serde_json::Map<String, serde_json::Value> {
    let v = serde_json::json!({
        "method": h.method, "path": h.path_text(), "query": h.query_text(),
        "route": h.route,
        "params": h.param_values(),
        "headers": headers_json(&h.headers),
        "body": body_json(h.body.as_ref()),
        "idempotency_key": h.idempotency_key_text(),
    });
    match v {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    }
}

/// A connection input as JSON (M24): the event and its facts.
fn connection_input_json(c: &pb::ConnectionInput) -> serde_json::Value {
    use kronik_proto::connection;
    use pb::connection_input::Event;
    let event = match &c.event {
        Some(Event::Open(_)) => "open",
        Some(Event::Frame(_)) => "frame",
        Some(Event::Close(_)) => "close",
        None => "unspecified",
    };
    let request = match &c.event {
        Some(Event::Open(o)) => o.request.as_ref().map_or(serde_json::Value::Null, |h| {
            serde_json::Value::Object(http_request_json(h))
        }),
        _ => serde_json::Value::Null,
    };
    let (seq, frame) = match &c.event {
        Some(Event::Frame(f)) => (serde_json::json!(f.seq), frame_json(f.frame.as_ref())),
        _ => (serde_json::Value::Null, serde_json::Value::Null),
    };
    let close = match &c.event {
        Some(Event::Close(close)) => serde_json::json!({
            "initiator": connection::initiator(close.cause),
            "cause": connection::cause_name(close.cause),
            "code": close.code,
            "reason": close.reason.as_ref().map(|r| sealable_json(Some(r))),
            "frames_written": close.frames_written_known.then_some(close.frames_written),
            "frames_received": close.frames_received,
            "restart_after_lsn": (close.restart_after_lsn > 0).then_some(close.restart_after_lsn),
        }),
        _ => serde_json::Value::Null,
    };
    serde_json::json!({
        "type": "connection",
        "event": event,
        "connection": c.connection,
        "protocol": connection::protocol_name(c.protocol),
        "route": c.route,
        "request": request,
        "seq": seq,
        "frame": frame,
        "close": close,
        "resend_of": c.resend_of,
        "reason": c.audit.as_ref().map(|a| a.reason.clone()),
        "token_id": c.audit.as_ref().map(|a| a.token_id.clone()),
    })
}

/// Fills in `output.accept.subprotocol` of an open turn's JSON for a caller
/// with `pii:read` (M24 §8): the value at the recorded position among the
/// subprotocols the open's request offered in `Sec-WebSocket-Protocol`, a
/// credential header, split by [`kronik_proto::connection::offered_subprotocols`].
/// Without `pii:read` it stays null.
pub(crate) fn accept_subprotocol(v: &mut serde_json::Value, t: &pb::TurnRecord, pii: bool) {
    let Some(pb::outcome::Output::Accept(a)) = t.outcome.as_ref().and_then(|o| o.output.as_ref())
    else {
        return;
    };
    let (Some(index), true) = (a.subprotocol_index, pii) else {
        return;
    };
    let Some(pb::input::Kind::Connection(pb::ConnectionInput {
        event: Some(pb::connection_input::Event::Open(open)),
        ..
    })) = t.input.as_ref().and_then(|i| i.kind.as_ref())
    else {
        return;
    };
    let Some(request) = &open.request else {
        return;
    };
    // Sealable bytes first; the split is the one the guest and the 101 use.
    let decoded: Vec<String> = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("sec-websocket-protocol"))
        .filter_map(|h| {
            h.value
                .as_ref()
                .and_then(pb::Sealable::plain)
                .map(|b| String::from_utf8_lossy(b).into_owned())
        })
        .collect();
    let offered =
        kronik_proto::connection::offered_subprotocols(decoded.iter().map(String::as_str));
    if let Some(p) = usize::try_from(index).ok().and_then(|i| offered.get(i)) {
        v["output"]["accept"]["subprotocol"] = serde_json::Value::String(p.clone());
    }
}

/// A turn's buffered connection operations as JSON (M24).
fn connection_ops_json(t: &pb::TurnRecord) -> Vec<serde_json::Value> {
    t.connection_ops
        .iter()
        .map(|op| match &op.op {
            Some(pb::connection_op::Op::Send(f)) => serde_json::json!({
                "op": "send", "connections": op.connections, "seqs": op.seqs,
                "dropped": op.dropped,
                "frame": frame_json(Some(f)), "code": null, "reason": null,
            }),
            Some(pb::connection_op::Op::Close(c)) => serde_json::json!({
                "op": "close", "connections": op.connections, "seqs": op.seqs,
                "dropped": op.dropped,
                "frame": null, "code": c.code,
                "reason": c.reason.as_ref().map(|r| sealable_json(Some(r))),
            }),
            None => serde_json::json!({
                "op": "unspecified", "connections": op.connections, "seqs": op.seqs,
                "dropped": op.dropped,
                "frame": null, "code": null, "reason": null,
            }),
        })
        .collect()
}

/// The full turn record as JSON.
fn turn_json(branch: &str, lsn: u64, t: &pb::TurnRecord) -> TurnJson {
    turn_json_at(&TurnId::new(branch, lsn), t)
}

/// [`turn_json`] of a turn on any shard.
fn turn_json_at(id: &TurnId, t: &pb::TurnRecord) -> TurnJson {
    let lsn = id.lsn;
    use pb::input::Kind;
    let input = match t.input.as_ref().and_then(|i| i.kind.as_ref()) {
        Some(Kind::Http(h)) => {
            let mut m = serde_json::Map::new();
            m.insert("type".into(), "http".into());
            m.extend(http_request_json(h));
            serde_json::Value::Object(m)
        }
        Some(Kind::Message(m)) => serde_json::json!({
            "type": "message",
            "source": pb::MessageSource::try_from(m.source).map_or("unspecified", |s| s.as_str_name()),
            "sender": actor_json(m.sender.as_ref()),
            "message_id": m.message_id,
            "sent_logical_time_ms": m.sent_logical_time_ms,
            "resend_of": m.resend_of,
            "msg": message_json(m.msg.as_ref()),
            "reason": m.audit.as_ref().map(|a| a.reason.clone()),
            "token_id": m.audit.as_ref().map(|a| a.token_id.clone()),
        }),
        Some(Kind::Timer(tm)) => serde_json::json!({
            "type": "timer", "timer_id": tm.timer_id, "due_ms": tm.due_ms,
            "msg": message_json(tm.msg.as_ref()),
        }),
        Some(Kind::Migrate(m)) => serde_json::json!({
            "type": "migrate", "from": m.from_schema_version, "to": m.to_schema_version,
        }),
        Some(Kind::Connection(c)) => connection_input_json(c),
        None => serde_json::Value::Null,
    };
    let output = match t.outcome.as_ref().and_then(|o| o.output.as_ref()) {
        Some(pb::outcome::Output::Reply(m)) => {
            serde_json::json!({"reply": message_json(Some(m))})
        }
        Some(pb::outcome::Output::Http(h)) => serde_json::json!({"http": {
            "status": h.status,
            "headers": headers_json(&h.headers),
            "body": body_json(h.body.as_ref()),
        }}),
        // The selected subprotocol's value is filled in for callers with
        // pii:read only ([`accept_subprotocol`]).
        Some(pb::outcome::Output::Accept(a)) => serde_json::json!({"accept": {
            "subprotocol_index": a.subprotocol_index,
            "subprotocol": null,
            "headers": headers_json(&a.headers),
            "subject": a.subject,
        }}),
        None => serde_json::Value::Null,
    };
    let key = t.causal_key.as_ref();
    TurnJson(serde_json::json!({
        "turn_id": id.to_string(),
        "lsn": lsn,
        "actor": actor_json(t.actor.as_ref()),
        "code_hash": short_hash(&t.code_hash),
        "engine_version": t.engine_version,
        "causal_id": key.map(kronik_core::causal::causal_id),
        "causal_key": key.map(|k| serde_json::json!({
            "root": k.root,
            "path": k.path.iter().map(|s| serde_json::json!({
                "actor": actor_json(s.actor.as_ref()), "ordinal": s.ordinal,
            })).collect::<Vec<_>>(),
        })),
        "logical_time_ms": t.logical_time_ms,
        "config_epoch": t.config_epoch,
        "input": input,
        "outcome": t.outcome.as_ref().map(outcome),
        "output": output,
        "writes": t.writes.iter().map(|w| serde_json::json!({
            "op": if w.op == pb::StateOp::Set as i32 { "set" } else { "delete" },
            "key": w.key,
            "value": w.value.as_ref().map(|v| sealable_json(Some(v))),
        })).collect::<Vec<_>>(),
        "messages": t.messages.iter().map(|m| serde_json::json!({
            "to": actor_json(m.to.as_ref()), "ordinal": m.ordinal, "message_id": m.message_id,
            "msg": message_json(m.msg.as_ref()),
        })).collect::<Vec<_>>(),
        "sql_schema": t.sql_schema.iter().map(|s| s.statement.clone()).collect::<Vec<_>>(),
        "sql_changes": t.sql_changes.iter().map(|c| serde_json::json!({
            "subject": c.changeset.as_ref().and_then(|s| s.subject.clone()),
            "bytes": c.changeset.as_ref().and_then(pb::Sealable::plain).map_or(0, <[u8]>::len),
        })).collect::<Vec<_>>(),
        "fuel_used": t.fuel_used,
        "memory_peak_bytes": t.memory_peak_bytes,
        "schema_version": t.schema_version,
        "effects": effect_summaries(t),
        "timers": t.timers.iter().map(|op| serde_json::json!({
            "op": if op.kind == pb::TimerOpKind::Schedule as i32 { "schedule" } else { "cancel" },
            "id": op.timer_id.to_string(),
            "due_ms": op.due_ms,
            "name": op.msg.as_ref().map(|m| m.name.clone()),
        })).collect::<Vec<_>>(),
        "compensations": t.compensations.iter().map(|m| serde_json::json!({
            "to": actor_json(m.to.as_ref()), "message_id": m.message_id,
            "msg": message_json(m.msg.as_ref()),
        })).collect::<Vec<_>>(),
        "connection_ops": connection_ops_json(t),
    }))
}

impl Api {
    pub fn new(node: Arc<Node>) -> Api {
        let auth = Arc::new(auth::LocalAuthenticator::new(node.clone()));
        Api {
            node,
            http_listen: None,
            gateway_url: None,
            preview_domain: None,
            gateway_tls: false,
            preview_host: None,
            proposals: None,
            watches: None,
            auth,
            tokens: None,
            fleet: None,
            events: None,
            foreign: None,
            audit_mapper: None,
            audit_resumes: audit::Resumes::default(),
            exports: Vec::new(),
            browser: None,
            integrity_log: m6::IntegrityLog::new(),
            cluster: None,
            shards: None,
            inventory: None,
        }
    }

    /// Sends the reads of other shards' actors and turns, and the resends
    /// of their dead letters, to `shards`, and lists every shard's actors
    /// and dead letters (M16).
    pub fn with_shards(mut self, shards: Arc<dyn ApiShards>) -> Api {
        self.shards = Some(shards);
        self
    }

    /// A read shard 0's API sent to `node`, a shard above 0's
    /// ([`ApiShards::read`]), already authorized there: an actor's state,
    /// history, timers or blob holds, a turn or its trace, a blob, a connection,
    /// or a page of the shard's actors, dead letters or connections, scrubbed of
    /// `secrets`.
    pub async fn read_shard(
        node: Arc<Node>,
        path: &str,
        query: &str,
        pii: bool,
        secrets: SecretInventory,
    ) -> ApiResponse {
        let mut api = Api::new(node);
        api.inventory = Some(secrets);
        api.shard_read(path, query, pii).await
    }

    async fn shard_read(&self, path: &str, query: &str, pii: bool) -> ApiResponse {
        let result = async {
            let segs: Vec<String> = path
                .split('/')
                .skip(1)
                .map(|s| decode_path(s).ok_or_else(|| bad(format!("invalid path segment {s:?}"))))
                .collect::<Result<_>>()?;
            let segs = route_segments(&segs);
            let q = Query::parse(query)?;
            match segs.as_slice() {
                ["v1", "actors", kind, key] => self.inspect(kind, key, pii),
                ["v1", "actors", kind, key, "history"] => self.history(kind, key, &q, pii).await,
                ["v1", "actors", kind, key, "timers"] => self.timers(kind, key),
                ["v1", "actors", kind, key, "blobs"] => self.actor_blobs(kind, key, &q, pii),
                ["v1", "blobs", hash] => self.blob_inspect(hash, &q, pii).await,
                ["v1", "turns", id] => self.main_turn(id, pii).await,
                ["v1", "turns", id, "trace"] => self.main_trace(id, pii).await,
                ["v1", "actors"] => self.actors(&q),
                ["v1", "orphans"] => ok(&self.orphans(&q)?),
                ["v1", "dead-letters"] => self.dead_letters(&q, pii),
                ["v1", "connections"] => self.connections(&q, pii).await,
                ["v1", "connections", id] => self.connection(id, pii).await,
                _ => Err(ApiError::new(
                    ErrorCode::NotImplemented,
                    format!("{path} is not served for an actor of another shard in this version"),
                )),
            }
        }
        .await
        .map_err(|e| self.node.stopped_read_error(e));
        Self::answer(result)
    }

    /// A resend shard 0's API sent to `node`, a shard above 0's
    /// ([`ApiShards::resend`]), authorized and audited there: the node
    /// runs it for the caller `token` names, whose token it checks again
    /// before it queues the turn ([`Node::forwarded_operator`], #1717). The
    /// answer is not scrubbed: shard 0's API scrubs it before the caller
    /// sees it. One over the JSON output limit says that the turn has run
    /// ([`answer_too_large`]).
    pub async fn resend_shard(
        node: Arc<Node>,
        id: &str,
        audit: pb::Audit,
        dry_run: bool,
        token: &str,
    ) -> ApiResponse {
        let api = Api::new(node);
        let result = async {
            let lsn = api.turn_id(id)?;
            let authority = api.node.forwarded_operator(token)?;
            let t = api.node.resend(lsn, audit, dry_run, authority).await?;
            let response = match Self::resend_response(t) {
                Ok(response) => response,
                Err(answer) => return Ok(answer),
            };
            let answer = ok(&response).unwrap_or_else(|e| {
                let error = match (e.code, &response.turn_id) {
                    (ErrorCode::PayloadTooLarge, Some(turn)) => answer_too_large(turn),
                    _ => e,
                };
                Self::reply_error(error, response.turn_id)
            });
            Ok(answer)
        }
        .await;
        Self::answer(result)
    }

    /// Answers `GET /v1/cluster/status` with `status`'s report (M16).
    pub fn with_cluster(mut self, status: ClusterStatus) -> Api {
        self.cluster = Some(status);
        self
    }

    pub fn with_fleet(mut self, fleet: Arc<Fleet>) -> Self {
        self.fleet = Some(fleet);
        self
    }

    fn fleet_service(&self) -> Result<&Arc<Fleet>> {
        let fleet = self.fleet.as_ref().ok_or_else(|| {
            ApiError::new(ErrorCode::Unavailable, "fleet controller is not configured")
        })?;
        fleet.validate_attachment(self)?;
        Ok(fleet)
    }

    /// The export streams of this daemon (M28), enabled or not.
    pub fn with_exports(mut self, exports: Vec<Arc<kronik_otel::follow::Stream>>) -> Api {
        self.exports = exports;
        self
    }

    /// Serves `/v1/foreign` (M7) from `foreign`.
    pub fn with_foreign(mut self, foreign: Arc<kronik_foreign::Foreign>) -> Api {
        self.foreign = Some(foreign);
        self
    }

    /// Builds `GET /v1/audit`'s lines as the audit export does.
    pub fn with_audit_mapper(mut self, mapper: Arc<kronik_otel::audit::Mapper>) -> Api {
        self.audit_mapper = Some(mapper);
        self
    }

    /// Serves `/v1/tokens` from `store` and authenticates bearer tokens
    /// with it ([`tokens::TokenAuthenticator`]).
    pub fn with_tokens(mut self, store: Arc<tokens::TokenStore>) -> Result<Api> {
        store.bind_execution_before_any_issuer(
            &self.node.publication_domain(),
            self.node.local_operator_authority()?,
        )?;
        self.auth = Arc::new(tokens::TokenAuthenticator::new(store.clone()));
        self.tokens = Some(store);
        Ok(self)
    }
    pub fn with_browser(mut self, browser: Arc<oidc::BrowserAuth>) -> Self {
        self.auth = browser.clone();
        self.browser = Some(browser);
        self
    }

    /// Resolves callers with `auth` (M5 tokens) instead of the local
    /// socket's all-scopes caller.
    pub fn with_authenticator(mut self, auth: Arc<dyn auth::Authenticator>) -> Api {
        self.auth = auth;
        self
    }

    fn request_scope(req: &ApiRequest) -> Result<auth::Scope> {
        let segments = req
            .path
            .split('/')
            .skip(1)
            .map(|segment| decode_path(segment).ok_or_else(|| bad("invalid API path")))
            .collect::<Result<Vec<_>>>()?;
        let segments = route_segments(&segments);
        Ok(auth::required_scope(&req.method, &segments))
    }

    /// Capture the original authority before the transport awaits a body.
    pub fn capture(&self, req: &ApiRequest) -> Result<CapturedRequest> {
        self.capture_for_scope(req, Self::request_scope(req)?)
    }

    /// Only the hyper transport reaches this: the service function authorizes
    /// through [`Api::capture`] before calling [`Api::handle`].
    #[cfg(feature = "server")]
    pub(crate) fn authorize_captured_request(
        &self,
        req: &ApiRequest,
        captured: &CapturedRequest,
    ) -> Result<()> {
        captured.require_scope(Self::request_scope(req)?)
    }
    pub fn capture_for_scope(
        &self,
        req: &ApiRequest,
        scope: auth::Scope,
    ) -> Result<CapturedRequest> {
        self.capture_context(self.auth.capture(req, scope)?, None)
    }

    /// Ordinary bearer, named and OIDC identities share the actual live fleet policy.
    pub(crate) fn capture_context(
        &self,
        mut captured: CapturedRequest,
        fleet_guard: Option<kronik_fleet::transport::EpochGuard>,
    ) -> Result<CapturedRequest> {
        let session_source = captured
            .session
            .as_ref()
            .map(|session| tokens::token_id(&session.revocation().token_name));
        if session_source.is_some() && self.tokens.is_none() {
            return Err(ApiError::new(
                ErrorCode::Unauthenticated,
                "Original session token authority is unavailable",
            ));
        }
        let source = session_source
            .as_deref()
            .unwrap_or(&captured.caller.token_id);
        let managed = self
            .tokens
            .as_ref()
            .and_then(|tokens| tokens.fleet_token(source));
        if let Some(guard) = &fleet_guard {
            let receipt = managed.as_ref().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Unauthenticated,
                    "Fleet connections require the original managed token authority",
                )
            })?;
            if guard.epoch() != receipt.epoch
                || guard.request_id() != Some(receipt.request_id.as_str())
            {
                return Err(ApiError::new(
                    ErrorCode::Unauthenticated,
                    "Fleet connection binding differs from original token authority",
                ));
            }
            guard.check().map_err(|_| {
                ApiError::new(
                    ErrorCode::Unauthenticated,
                    "Fleet connection binding revoked",
                )
            })?;
        }
        if let Some(receipt) = managed {
            let fleet = self.fleet_service().map_err(|_| {
                ApiError::new(
                    ErrorCode::Unauthenticated,
                    "Managed fleet credentials require the active fleet authority",
                )
            })?;
            if !fleet.allows_token_id(source) {
                return Err(ApiError::new(
                    ErrorCode::Unauthenticated,
                    "fleet authority is not active",
                ));
            }
            captured.authority = fleet.lease(captured.authority.clone(), fleet_guard, receipt);
            if let Some(session) = captured.session.take() {
                let session =
                    kronik_core::authority::guard_session(session, captured.authority.clone());
                captured.authority = session.clone();
                captured.session = Some(session);
            }
        }
        captured.authority.check()?;
        Ok(captured)
    }
    pub fn capture_binding(&self, req: &ApiRequest) -> Result<CapturedRequest> {
        let selector = self.auth.caller(req)?;
        let scope = selector.scopes.iter().next().copied().ok_or_else(|| {
            ApiError::new(ErrorCode::ScopeMissing, "The caller has no API scopes")
        })?;
        self.capture_for_scope(req, scope)
    }

    /// Bind once before opening the outbound connection; remote frames cannot choose credentials.
    pub fn capture_fleet_binding(
        &self,
        req: &ApiRequest,
        guard: kronik_fleet::transport::EpochGuard,
    ) -> Result<CapturedRequest> {
        let selector = self.auth.caller(req)?;
        let scope = selector.scopes.iter().next().copied().ok_or_else(|| {
            ApiError::new(ErrorCode::ScopeMissing, "The caller has no API scopes")
        })?;
        self.capture_context(self.auth.capture(req, scope)?, Some(guard))
    }
    /// Native custody stays local; this tuple is never a forwarding payload.
    pub(crate) fn record_native_oidc_login(
        &self,
        audit: pb::Audit,
        session: kronik_core::authority::SessionLease,
    ) -> kronik_core::env::BoxFuture<
        'static,
        Result<(kronik_core::ids::SourcePos, kronik_sched::SubjectKeyPlan)>,
    > {
        let node = self.node.clone();
        Box::pin(async move { node.record_oidc_login(audit, session).await })
    }

    pub(crate) fn seal_native_oidc_identity<F>(
        &self,
        sealer: Arc<kronik_privacy::sealer::Sealer>,
        value: pb::Sealable,
        plan: kronik_sched::SubjectKeyPlan,
        original: kronik_core::authority::SessionLease,
        publish: F,
    ) -> kronik_core::env::BoxFuture<'static, Result<()>>
    where
        F: FnOnce(pb::Sealable) -> Result<()> + Send + 'static,
    {
        let node = self.node.clone();
        let env = node.env().clone();
        Box::pin(async move {
            env.blocking("oidc-identity", move || {
                let refined =
                    node.seal_native_identity_at(sealer, value, plan, original.clone(), publish)?;
                refined.check()?;
                original.check()
            })
            .await
            .ok_or_else(|| {
                ApiError::new(ErrorCode::Unavailable, "verified identity worker stopped")
            })?
        })
    }

    pub(crate) async fn complete_browser_response(
        &self,
        response: oidc::Response,
        original: CapturedRequest,
    ) -> Result<oidc::Response> {
        self.node
            .authorized_effect(
                original.authority().clone(),
                move || async move { Ok(response) },
            )
            .await
    }

    /// Serves the M3 endpoints (forks, proposals, policy) from `proposals`.
    pub fn with_proposals(mut self, proposals: Arc<kronik_fork::proposal::Proposals>) -> Api {
        self.proposals = Some(proposals);
        self
    }

    /// Serves `kronik watch` (M11) from `watches`.
    pub fn with_watches(mut self, watches: Arc<kronik_fork::watch::Watches>) -> Api {
        self.watches = Some(watches);
        self
    }

    /// Reports the gateway's bound address and known origin in `/v1/health`.
    pub fn with_http_listen(mut self, addr: String, gateway_url: Option<String>) -> Api {
        self.http_listen = Some(addr);
        self.gateway_url = gateway_url;
        self
    }

    /// How preview URLs look (M11): `<scheme>://<id>.<domain>/` with
    /// `[gateway] preview_domain`, else `<scheme>://<host>/__preview/<id>/`;
    /// `https` when the gateway serves TLS. `host` is the gateway's public
    /// name and port, never an unspecified bind address (P-F5).
    pub fn with_preview_urls(mut self, domain: Option<String>, tls: bool, host: String) -> Api {
        self.preview_domain = domain;
        self.gateway_tls = tls;
        self.preview_host = Some(host);
        self
    }

    /// Scrub producer-defined free fields against the complete retained inventory.
    /// A committed mutation's answer: under an uncertified scrub inventory
    /// the response's reason fields become the WITHHELD marker (the same
    /// field `audit()` already withholds) and the mutation still answers;
    /// any other free text keeps the hard stall. Reads answer 503 as before
    /// ([`Self::ok_scrubbed`]).
    fn ok_scrubbed_committed<T: ScrubbedOutput>(&self, mut value: T) -> Result<ApiResponse> {
        match self.node.native_secret_snapshot() {
            Ok(snapshot) => self.scrub_certified(&snapshot, &mut value)?,
            Err(_) => value.scrub_free_withheld()?,
        }
        ok(&value)
    }

    /// Scrubs `value` with the output matcher the node keeps for its
    /// certified inventory, which is built once per secrets publication and
    /// not once per response (#1914).
    fn scrub_certified<T: ScrubbedOutput>(
        &self,
        snapshot: &CertifiedSecretSnapshot,
        value: &mut T,
    ) -> Result<()> {
        value.scrub_certified(self.node.certified_scrubber(snapshot))
    }

    /// A read's answer. A read shard 0's API sent ([`Self::read_shard`]) is
    /// scrubbed with the matcher the node keeps for the inventory sent with
    /// it, which is built once per inventory and not once per read (#2150).
    fn ok_scrubbed<T: ScrubbedOutput>(&self, mut value: T) -> Result<ApiResponse> {
        match &self.inventory {
            Some(secrets) => value.scrub_certified(self.node.sent_scrubber(secrets))?,
            None => self.scrub_certified(&self.node.native_secret_snapshot()?, &mut value)?,
        }
        ok(&value)
    }

    /// The inventory that will scrub the answer of a change whose answer has
    /// free text the withheld marker cannot replace (a fork turn's reply, a
    /// foreign add's warnings), taken before the change. It waits like a
    /// mutation's reason ([`Self::audit`]); without it the change is refused
    /// with 503 and nothing is committed, so a retry is the first attempt
    /// (#1360). Pass it to [`Self::ok_scrubbed_after`].
    async fn inventory_before_change(&self) -> Result<SecretInventory> {
        match self.node.secret_values() {
            Ok(values) => Ok(values),
            Err(error) => self.node.certified_secret_values().await.ok_or(error),
        }
    }

    /// The answer of a committed change, scrubbed with the inventory now,
    /// or with `before` ([`Self::inventory_before_change`]) when the
    /// inventory is not certified now: the change has happened, so it does
    /// not answer 503.
    fn ok_scrubbed_after<T: ScrubbedOutput>(
        &self,
        mut value: T,
        before: SecretInventory,
    ) -> Result<ApiResponse> {
        match self.node.native_secret_snapshot() {
            Ok(snapshot) => self.scrub_certified(&snapshot, &mut value)?,
            Err(_) => value.scrub_free(&kronik_sched::effects::secret_patterns(&before))?,
        }
        ok(&value)
    }

    /// A send's or resend's answer. Its reply and outcome message are
    /// scrubbed as `GET /v1/turns/{id}` scrubs them, because a turn can
    /// echo a secret value that it read from its state (#1358).
    ///
    /// The scrub uses the inventory now. If the turn retired it, as its own
    /// first fetch of a secret version does, the scrub uses `before`, the
    /// inventory from just before the turn; the record has already scrubbed
    /// the turn's own secrets. If neither is available, it waits like a
    /// mutation's reason ([`Self::audit`]). Without the inventory it answers
    /// 503 after the turn has run, never the reply in the clear, and says
    /// so: a retry would send it again. An answer over the JSON output limit
    /// says so too ([`answer_too_large`]). A dry run has neither field to
    /// scrub.
    async fn turn_answer(
        &self,
        response: &mut TurnResponse,
        before: Option<SecretInventory>,
    ) -> Result<ApiResponse> {
        let Some(turn) = response.turn_id.clone().filter(|_| !response.dry_run) else {
            return ok(response);
        };
        let has_run = || {
            ApiError::new(
                ErrorCode::SecretUnavailable,
                format!("turn {turn} has run, but its answer cannot be scrubbed of secret values now"),
            )
            .with_hint(format!(
                "Do not send it again. `kronik history` shows the turn, and `GET /v1/turns/{turn}` its reply once the secret values load."
            ))
        };
        let scrub = match (self.node.native_secret_snapshot(), before) {
            (Ok(snapshot), _) => self.scrub_certified(&snapshot, response),
            (Err(_), Some(values)) => {
                response.scrub_free(&kronik_sched::effects::secret_patterns(&values))
            }
            (Err(_), None) => match self.node.certified_secret_values().await {
                Some(values) => {
                    response.scrub_free(&kronik_sched::effects::secret_patterns(&values))
                }
                None => return Err(has_run()),
            },
        };
        scrub.and_then(|()| ok(response)).map_err(|e| match e.code {
            ErrorCode::SecretUnavailable => has_run(),
            ErrorCode::PayloadTooLarge => answer_too_large(&turn),
            _ => e,
        })
    }

    /// The caller's `Audit`, its reason scrubbed of every stored secret
    /// value and token now (review M5): a secret deleted before the export
    /// reads the record would otherwise leave its value in the log for
    /// good. While a rebuild has retired the certificate this waits for it,
    /// as an audit event does (`Node::certified_secret_values`), so that the
    /// operator's reason is recorded and not the placeholder; the reason is
    /// withheld only when the secrets cannot be loaded within that wait.
    /// Reads do not wait. Called at the start of a request, with no lock
    /// held. The node's matcher of that inventory scrubs it, not one built
    /// for each mutation (#1938).
    async fn audit(&self, req: &ApiRequest, reason: String) -> pb::Audit {
        let scrubber = self.node.certified_secret_scrubber().await;
        pb::Audit {
            token_id: req.token_id.clone(),
            reason: kronik_sched::scrub::for_log_with(&reason, scrubber.as_ref()),
            wall_time_ms: self.node.env().clock.wall_ms(),
        }
    }

    /// The caller's `Audit` with the reason as given: the node scrubs it
    /// when it writes the record (unlike [`Self::audit`]).
    fn node_scrubbed_audit(&self, req: &AuthorizedRequest, reason: String) -> pb::Audit {
        pb::Audit {
            token_id: req.token_id.clone(),
            reason,
            wall_time_ms: self.node.env().clock.wall_ms(),
        }
    }

    /// Writes a mutation event or intent, canonically scrubbed by Node.
    /// Never for a dry run: callers return before it.
    async fn audit_event(
        &self,
        req: &AuthorizedRequest,
        action: &str,
        target: &str,
        details: &[(&str, String)],
        reason: String,
    ) -> Result<()> {
        let details = details
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        let audit = self.node_scrubbed_audit(req, reason);
        self.node
            .record_audit_event_authorized(action, target, details, audit, req.authority.clone())
            .await?;
        Ok(())
    }

    /// For tokens the `AuditEvent` is the intent, written before the change
    /// (M28 review M3); a failed change adds `<action>.failed` with the
    /// error code. A secret write's intent is its reserved `SecretVersion`
    /// ledger row instead (M23), audited through the `secret.version*`
    /// export lines. A crash in between leaves an intent without a change:
    /// it over-reports, the safe direction.
    async fn intent<T: Send + 'static>(
        &self,
        req: &AuthorizedRequest,
        action: &str,
        target: &str,
        details: &[(&str, String)],
        reason: &str,
        change: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.audit_event(req, action, target, details, reason.to_owned())
            .await?;
        let env = self.node.env().clone();
        let e = match self
            .node
            .authorized_effect(req.authority.clone(), move || async move {
                env.blocking("token-change", change).await.ok_or_else(|| {
                    ApiError::new(ErrorCode::Unavailable, "token change worker stopped")
                })?
            })
            .await
        {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        let mut failed = details.to_vec();
        failed.push(("code", e.code.as_str().to_owned()));
        let failed_action = format!("{action}.failed");
        // The change's error is the answer; the event's own error only
        // stops the node (Node::commit sets it fatal on a log failure).
        let _ = self
            .audit_event(req, &failed_action, target, &failed, reason.to_owned())
            .await;
        Err(e)
    }

    /// Serves one request; errors become the stable error JSON. The caller
    /// is resolved first, and handlers see its id in `req.token_id`, never
    /// the bearer token.
    pub async fn handle(&self, req: ApiRequest) -> ApiResponse {
        let result = match self.capture(&req) {
            Ok(captured) => self.handle_captured(req, captured).await,
            Err(error) => Err(error),
        };
        Self::answer(result)
    }
    /// The listener supplies the same capture it made before awaiting the body.
    pub async fn handle_admitted(&self, req: ApiRequest, captured: CapturedRequest) -> ApiResponse {
        Self::answer(self.handle_captured(req, captured).await)
    }
    async fn handle_captured(
        &self,
        mut request: ApiRequest,
        captured: CapturedRequest,
    ) -> Result<ApiResponse> {
        captured.authority.check()?;
        request.token_id = captured.caller.token_id.clone();
        request.bearer = None;
        let CapturedRequest {
            caller,
            authority,
            verified_identity,
            session: _,
        } = captured;
        let request = AuthorizedRequest {
            request,
            caller,
            authority,
            verified_identity,
        };
        // Box the dispatch future: the route match embeds every endpoint body, and
        // an unboxed chain overflows a bounded worker/test stack in debug builds.
        if matches!(request.method.as_str(), "GET" | "HEAD") {
            let result = tokio::select! {
                biased;
                () = request.authority.cancelled() => Err(ApiError::new(ErrorCode::Unauthenticated, "The request authority was revoked")),
                response = Box::pin(self.route(&request, &request.caller)) => response,
            };
            let response = Self::answer(result);
            self.node
                .authorized_effect(
                    request.authority.clone(),
                    move || async move { Ok(response) },
                )
                .await
        } else {
            let response = Box::pin(self.route(&request, &request.caller)).await;
            // A configuration change answers once every shard has its epoch
            // (M16); on one node this returns at once.
            if response.is_ok() {
                self.node.settle_epoch().await;
            }
            response
        }
    }
    fn answer(result: Result<ApiResponse>) -> ApiResponse {
        match result {
            Ok(response) => response,
            Err(error) => ApiResponse {
                status: error.code.http_status(),
                content_type: "application/json",
                turn_id: None,
                body: error.to_json().to_string().into_bytes(),
            },
        }
    }

    async fn route(&self, req: &AuthorizedRequest, caller: &auth::Caller) -> Result<ApiResponse> {
        let segs: Vec<String> = req
            .path
            .split('/')
            .skip(1)
            .map(|s| decode_path(s).ok_or_else(|| bad(format!("invalid path segment {s:?}"))))
            .collect::<Result<_>>()?;
        let segs = route_segments(&segs);
        caller.require(auth::required_scope(&req.method, &segs))?;
        if let Some(shards) = &self.shards
            && req.method == "GET"
        {
            let remote = match segs.as_slice() {
                ["v1", "actors", kind, key, ..] => Self::actor_ref(kind, key)
                    .ok()
                    .and_then(|a| shards.remote(&a)),
                ["v1", "turns", id] | ["v1", "turns", id, "trace"] => TurnId::parse(id)
                    .map(|t| t.shard)
                    .filter(|s| *s != self.node.shard()),
                _ => None,
            };
            if let Some(shard) = remote {
                let pii = caller.has(auth::Scope::PiiRead);
                let secrets = self.node.secret_values()?;
                return Ok(shards
                    .read(shard, req.path.clone(), req.query.clone(), pii, secrets)
                    .await);
            }
        }
        let q = Query::parse(&req.query)?;
        match (req.method.as_str(), segs.as_slice()) {
            ("GET", ["v1", "health"]) => self.health(),
            ("GET", ["v1", "openapi.json"]) => self.openapi(),
            ("GET", ["v1", "cluster", "status"]) => match &self.cluster {
                Some(status) => ok(&status()),
                None => ok(&serde_json::json!({"member": false})),
            },
            ("GET", ["v1", "auth", "config"]) => self.auth_config_status(req),
            ("PUT", ["v1", "auth", "config"]) => self.auth_config_change(req).await,
            ("GET", ["v1", "events"]) => self.event_page(req, &q).await,
            ("GET", ["v1", "events", "schemas"]) => self.event_schemas(),
            ("GET", ["v1", "events", "webhooks"]) => self.event_webhooks(),
            ("POST", ["v1", "events", "webhooks", name, "replay"]) => {
                self.event_replay(req, name).await
            }
            ("GET", ["v1", "fleet"]) => self.fleet_status(),
            ("POST", ["v1", "fleet", "enroll"]) => self.fleet_enroll(req).await,
            ("POST", ["v1", "fleet", "revoke"]) => self.fleet_revoke(req).await,
            ("POST", ["v1", "deployments"]) => self.deploy(req).await,
            ("GET", ["v1", "deployments"]) => self.deployments(),
            ("POST", ["v1", "actors", kind, key, "messages"]) => self.send(req, kind, key).await,
            ("GET", ["v1", "actors"]) => match self.sharded() {
                Some(shards) => self.cluster_actors(shards, &q).await,
                None => self.actors(&q),
            },
            ("GET", ["v1", "actors", kind, key]) => {
                self.inspect(kind, key, caller.has(auth::Scope::PiiRead))
            }
            ("GET", ["v1", "actors", kind, key, "history"]) => {
                self.history(kind, key, &q, caller.has(auth::Scope::PiiRead))
                    .await
            }
            ("GET", ["v1", "turns", id]) => self.turn(id, caller).await,
            ("GET", ["v1", "dead-letters"]) => {
                let pii = caller.has(auth::Scope::PiiRead);
                match self.sharded() {
                    Some(shards) => self.cluster_dead_letters(shards, &q, pii).await,
                    None => self.dead_letters(&q, pii),
                }
            }
            ("POST", ["v1", "dead-letters", id, "resend"]) => self.resend(req, id).await,
            ("GET", ["v1", "connections"]) => {
                self.connections(&q, caller.has(auth::Scope::PiiRead)).await
            }
            ("GET", ["v1", "connections", id]) => {
                self.connection(id, caller.has(auth::Scope::PiiRead)).await
            }
            ("POST", ["v1", "connections", id, "close"]) => {
                self.close_connection(req, id, caller.has(auth::Scope::PiiRead))
                    .await
            }
            ("POST", ["v1", "grants"]) => self.grant(req).await,
            ("POST", ["v1", "grants", "revoke"]) => self.revoke(req).await,
            ("GET", ["v1", "grants"]) => self.grants(&q),
            ("POST", ["v1", "limits"]) => self.set_limits(req).await,
            ("GET", ["v1", "limits"]) => self.limits(&q),
            ("GET", ["v1", "keys"]) => self.keys_status(),
            ("POST", ["v1", "keys", "rewrap"]) => self.keys_rewrap(req).await,
            ("PUT", ["v1", "secrets", name]) => self.secret_set(req, name).await,
            ("GET", ["v1", "secrets"]) => self.secrets().await,
            ("DELETE", ["v1", "secrets", name]) => self.secret_delete(req, name).await,
            ("GET", ["v1", "secrets", "backends"]) => self.secret_backends(),
            ("PUT", ["v1", "secrets", name, "link"]) => self.secret_link(req, name).await,
            ("DELETE", ["v1", "secrets", name, "link"]) => self.secret_unlink(req, name).await,
            ("POST", ["v1", "secrets", name, "refresh"]) => self.secret_refresh(req, name).await,
            ("POST", ["v1", "secrets", name, "restore"]) => self.secret_restore(req, name).await,
            ("GET", ["v1", "secrets", name, "history"]) => self.secret_history(name).await,
            ("GET", ["v1", "orphans"]) => {
                let mut result = self.orphans(&q)?;
                if let Some(shards) = self.sharded() {
                    for answer in self.ask_shards(shards, "/v1/orphans", &q, false).await? {
                        match Self::shard_page::<OrphansResponse>(answer) {
                            Ok(page) => result.orphans.extend(page.orphans),
                            Err(failed) => return Ok(failed),
                        }
                    }
                }
                ok(&result)
            }
            ("GET", ["v1", "actors", kind, key, "timers"]) => self.timers(kind, key),
            ("GET", ["v1", "actors", kind, key, "blobs"]) => {
                self.actor_blobs(kind, key, &q, caller.has(auth::Scope::PiiRead))
            }
            ("POST", ["v1", "tokens"]) => self.token_create(req).await,
            ("GET", ["v1", "tokens"]) => self.tokens(),
            ("POST", ["v1", "tokens", name, "revoke"]) => self.token_revoke(req, name).await,
            ("GET", ["v1", "audit"]) => self.audit_lines(&q).await,
            _ => {
                if let Some(r) = self.route_m3(req, segs.as_slice(), &q, caller).await {
                    return r;
                }
                if let Some(r) = self.route_m7(req, segs.as_slice(), &q).await {
                    return r;
                }
                if let Some(r) = self.route_m12(req, segs.as_slice()).await {
                    return r;
                }
                if let Some(r) = self.route_privacy(req, segs.as_slice()).await {
                    return r;
                }
                if let Some(r) = self.route_m6(req, segs.as_slice()).await {
                    return r;
                }
                if let Some(r) = self.route_blobs(req, segs.as_slice(), &q, caller).await {
                    return r;
                }
                if let Some(r) = self.route_preview(req, segs.as_slice(), caller).await {
                    return r;
                }
                if let Some(r) = self.route_export(req, segs.as_slice()).await {
                    return r;
                }
                Err(ApiError::new(
                    ErrorCode::NotImplemented,
                    format!("no endpoint {} {}", req.method, req.path),
                ))
            }
        }
    }

    /// `GET /v1/openapi.json`: the document, generated once.
    fn openapi(&self) -> Result<ApiResponse> {
        static DOCUMENT: std::sync::LazyLock<Vec<u8>> =
            std::sync::LazyLock::new(openapi::document_bytes);
        Ok(ApiResponse {
            status: 200,
            content_type: "application/json",
            turn_id: None,
            body: DOCUMENT.clone(),
        })
    }

    fn health(&self) -> Result<ApiResponse> {
        if let Some(f) = self.node.fatal() {
            return Err(ApiError::new(ErrorCode::Unavailable, f));
        }
        ok(&HealthResponse {
            status: "ok".into(),
            version: kronik_runtime::KRONIK_VERSION.into(),
            engine: kronik_runtime::ENGINE_VERSION.into(),
            applied_lsn: self.node.applied_lsn(),
            branch: self.node.branch().into(),
            http_listen: self.http_listen.clone(),
            gateway_url: self.gateway_url.clone(),
            disk_free_bytes: self.node.disk_free(),
            low_disk: self.node.disk_below_reserve().is_some(),
            ship: {
                let hold = self.node.ship_hold();
                let behind = hold.age_ms(self.node.env().clock.wall_ms());
                behind
                    .zip(hold.floor())
                    .map(|(behind_ms, through_lsn)| ShipView {
                        behind_ms,
                        through_lsn,
                    })
            },
            retention_pin: self.node.retention_pin().map(|held| RetentionPinView {
                source: if held.pin.snapshot.is_some() {
                    "snapshot"
                } else {
                    "live"
                }
                .into(),
                execution_id: held.pin.execution_id,
                actor: held.pin.actor,
                begin_lsn: held.pin.lsn,
                snapshot: held.pin.snapshot,
                segment: held.pin.segment,
                held_segments: held.held_segments,
                held_bytes: held.held_bytes,
                since_ms: held.since_ms,
            }),
            blobs_low_disk: self.node.blobs_below_reserve().is_some(),
        })
    }

    async fn deploy(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
        let r: DeployRequest = json(&req.body)?;
        reason(&r.reason)?;
        let wasm = base64::engine::general_purpose::STANDARD
            .decode(r.wasm_base64.trim())
            .map_err(|e| bad(format!("wasm_base64 is not valid base64: {e}")))?;
        let d = self
            .node
            .deploy(
                &wasm,
                self.audit(req, r.reason).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&DeployResponse {
            dry_run: d.dry_run,
            unchanged: d.unchanged,
            deployment: Deployment {
                epoch: d.epoch,
                lsn: d.lsn,
                kind: d.manifest.kind.clone(),
                code_hash: d.code_hash.short(),
                schema_version: d.manifest.schema_version,
                routes: d
                    .manifest
                    .routes
                    .iter()
                    .map(|r| Route {
                        method: r.method.clone(),
                        pattern: r.pattern.clone(),
                    })
                    .collect(),
                capabilities: d.manifest.capabilities.clone(),
            },
            warnings: d.warnings,
        })
    }

    fn deployments(&self) -> Result<ApiResponse> {
        let rows = self.node.store().db().deployments().map_err(internal)?;
        self.ok_scrubbed_committed(DeploymentsResponse {
            deployments: rows
                .into_iter()
                .map(|(lsn, d)| DeploymentEntry {
                    epoch: d.epoch,
                    lsn,
                    cause: pb::DeploymentCause::try_from(d.cause)
                        .map_or("unspecified", |c| c.as_str_name())
                        .trim_start_matches("DEPLOYMENT_CAUSE_")
                        .to_ascii_lowercase(),
                    kinds: d
                        .kinds
                        .iter()
                        .map(|k| DeploymentKind {
                            kind: k.kind.clone(),
                            code_hash: short_hash(&k.code_hash),
                            schema_version: k.schema_version,
                        })
                        .collect(),
                    reason: d
                        .audit
                        .as_ref()
                        .map(|a| a.reason.clone())
                        .unwrap_or_default(),
                    token_id: d.audit.map(|a| a.token_id).unwrap_or_default(),
                })
                .collect(),
        })
    }

    fn actor_ref(kind: &str, key: &str) -> Result<ActorRef> {
        ActorRef::new(kind, key).map_err(|e| bad(e.to_string()))
    }

    async fn send(&self, req: &AuthorizedRequest, kind: &str, key: &str) -> Result<ApiResponse> {
        let actor = Self::actor_ref(kind, key)?;
        let r: SendRequest = json(&req.body)?;
        reason(&r.reason)?;
        if r.name.is_empty() {
            return Err(bad("the message needs a name"));
        }
        let body = r.body.to_bytes().map_err(bad)?;
        let msg = send_message(r.name, r.content_type, r.subject, body);
        let audit = self.audit(req, r.reason).await;
        let before = self.node.secret_values().ok();
        let mut response = turn_response(
            self.node
                .send(actor, msg, audit, r.dry_run, req.authority.clone())
                .await?
                .as_ref(),
        )?;
        self.turn_answer(&mut response, before).await
    }

    fn actor_view(&self, a: &kronik_store::db::ActorRow) -> Actor {
        Actor {
            kind: a.kind.clone(),
            key: a.key.clone(),
            schema_version: a.schema_version,
            turns: a.turns,
            last_turn_id: self.node.turn_id(a.last_lsn).to_string(),
            sql: a.sql,
        }
    }

    fn actors(&self, q: &Query) -> Result<ApiResponse> {
        ok(&self.actors_page(q)?)
    }

    fn actors_page(&self, q: &Query) -> Result<ActorsResponse> {
        let limit = q.limit()?;
        let after = q
            .get("after")
            .map(|a| {
                a.split_once('/')
                    .ok_or_else(|| bad("after must be kind/key"))
            })
            .transpose()?;
        // One row past the page says whether another page exists: the
        // cursor is exclusive, so a full last page would lead to an empty
        // one (#1362).
        let mut rows = self
            .node
            .store()
            .db()
            .actors(q.get("kind"), after, limit + 1)
            .map_err(internal)?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = more
            .then(|| rows.last().map(|a| format!("{}/{}", a.kind, a.key)))
            .flatten();
        Ok(ActorsResponse {
            actors: rows.iter().map(|a| self.actor_view(a)).collect(),
            next,
        })
    }

    /// The cluster's shards, when it has several (M16).
    fn sharded(&self) -> Option<&Arc<dyn ApiShards>> {
        self.shards.as_ref().filter(|s| s.count() > 1)
    }

    /// `GET /v1/actors` on a cluster of several shards (M16): every
    /// shard's page after the same `kind/key`, merged. An actor lives on one
    /// shard, so `kind/key` orders the cluster's actors as it orders a
    /// node's, and `next` stays the one cursor for all of them.
    async fn cluster_actors(&self, shards: &Arc<dyn ApiShards>, q: &Query) -> Result<ApiResponse> {
        let limit = q.limit()?;
        let ActorsResponse { mut actors, next } = self.actors_page(q)?;
        let mut more = next.is_some();
        for answer in self.ask_shards(shards, "/v1/actors", q, false).await? {
            match Self::shard_page::<ActorsResponse>(answer) {
                Ok(page) => {
                    more |= page.next.is_some();
                    actors.extend(page.actors);
                }
                Err(failed) => return Ok(failed),
            }
        }
        actors.sort_by(|a, b| (&a.kind, &a.key).cmp(&(&b.kind, &b.key)));
        // Another actor follows when the merge leaves one out or a shard
        // has more than its page (#1362).
        more |= actors.len() > limit;
        actors.truncate(limit);
        let next = more
            .then(|| actors.last().map(|a| format!("{}/{}", a.kind, a.key)))
            .flatten();
        ok(&ActorsResponse { actors, next })
    }

    fn dead_letter_cursor(&self, q: &Query) -> Result<(u32, u64)> {
        let (id, inclusive) = match (q.get("after"), q.get("from")) {
            (Some(_), Some(_)) => return Err(bad("give after or from, not both")),
            (Some(id), None) => (id, false),
            (None, Some(id)) => (id, true),
            (None, None) => return Ok((0, 0)),
        };
        let (shard, lsn) = match self.sharded() {
            Some(shards) => {
                let turn = self.cluster_turn_id(shards.count(), id)?;
                (turn.shard, turn.lsn)
            }
            None => (self.node.shard(), self.turn_id(id)?),
        };
        let after = if inclusive {
            lsn.saturating_sub(1)
        } else {
            lsn
        };
        Ok((shard, after.min(i64::MAX as u64)))
    }

    /// `GET /v1/dead-letters` starts at `from` or after `after` on the
    /// named shard, then continues from the start of each later shard.
    async fn cluster_dead_letters(
        &self,
        shards: &Arc<dyn ApiShards>,
        q: &Query,
        pii: bool,
    ) -> Result<ApiResponse> {
        let limit = q.limit()?;
        let (first, after) = self.dead_letter_cursor(q)?;
        let secrets = self.node.secret_values()?;
        let mut dead_letters = Vec::new();
        let mut more = false;
        for shard in first..shards.count() {
            let want = limit + 1 - dead_letters.len();
            let start = if shard == first { after } else { 0 };
            let page = if shard == self.node.shard() {
                self.dead_letters_page(start, want, pii)?
            } else {
                let mut page = Query(vec![("limit".into(), want.to_string())]);
                if start > 0 {
                    let id = TurnId::on(self.node.branch(), shard, start);
                    page.0.push(("after".into(), id.to_string()));
                }
                let read = shards.read(
                    shard,
                    "/v1/dead-letters".into(),
                    page.encode(),
                    pii,
                    secrets.clone(),
                );
                match Self::shard_page::<DeadLettersResponse>(read.await) {
                    Ok(page) => page,
                    Err(failed) => return Ok(failed),
                }
            };
            // A shard's `next` says it has more than it sent: the page ends
            // on it.
            more = page.next.is_some();
            dead_letters.extend(page.dead_letters);
            if more || dead_letters.len() > limit {
                break;
            }
        }
        more |= dead_letters.len() > limit;
        dead_letters.truncate(limit);
        let next = more
            .then(|| dead_letters.last().map(|d| d.id.clone()))
            .flatten();
        self.ok_scrubbed(DeadLettersResponse { dead_letters, next })
    }

    /// A shard's page of a list, or its answer as it is when that is an
    /// error (`NOT_LEADER` while the shard has no leader, say).
    fn shard_page<T: DeserializeOwned>(answer: ApiResponse) -> std::result::Result<T, ApiResponse> {
        if answer.status != 200 {
            return Err(answer);
        }
        serde_json::from_slice(&answer.body)
            .map_err(|e| Self::answer(Err(internal(format!("a shard's page: {e}")))))
    }

    fn stopping() -> ApiError {
        ApiError::new(ErrorCode::Unavailable, "the node is stopping")
    }

    /// A turn id of this node's branch and of one of the cluster's `count`
    /// shards.
    fn cluster_turn_id(&self, count: u32, id: &str) -> Result<TurnId> {
        let t = TurnId::parse(id)
            .ok_or_else(|| bad(format!("{id:?} is not a turn id (<branch>:<lsn>)")))?;
        if t.branch != self.node.branch() {
            return Err(ApiError::new(
                ErrorCode::TurnNotFound,
                format!("branch {:?} is not served here", t.branch),
            ));
        }
        if t.shard >= count {
            return Err(ApiError::new(
                ErrorCode::TurnNotFound,
                format!("{id} names shard {}; the cluster has {count}", t.shard),
            ));
        }
        Ok(t)
    }

    fn not_found(kind: &str, key: &str) -> ApiError {
        ApiError::new(
            ErrorCode::ActorNotFound,
            format!("actor {kind}/{key} has no turns"),
        )
    }

    /// `pii`: the caller has `pii:read`, so sealed values are shown
    /// (docs/design/m8-privacy.md §5).
    fn inspect(&self, kind: &str, key: &str, pii: bool) -> Result<ApiResponse> {
        let actor = Self::actor_ref(kind, key)?;
        let (row, kv) = {
            let db = self.node.store().db();
            let row = db
                .actor(&actor.kind, &actor.key)
                .map_err(internal)?
                .ok_or_else(|| Self::not_found(kind, key))?;
            (row, db.kv_list(&actor.kind, &actor.key).map_err(internal)?)
        };
        let blobs = match self.node.blob_store() {
            Some(_) => {
                let (held, bytes) = self
                    .node
                    .store()
                    .db()
                    .held_summary(&actor.kind, &actor.key)
                    .map_err(internal)?;
                Some(ActorBlobsSummary { held, bytes })
            }
            None => None,
        };
        let sql = if row.sql {
            let db = self
                .node
                .store()
                .sql
                .get(&actor.to_string())
                .map_err(internal)?;
            let rows = lock(&db).table_rows().map_err(internal)?;
            Some(SqlSummary {
                tables: rows
                    .into_iter()
                    .map(|(name, rows)| SqlTable { name, rows })
                    .collect(),
            })
        } else {
            None
        };
        self.ok_scrubbed(InspectResponse {
            actor: self.actor_view(&row),
            state: kv
                .into_iter()
                .map(|r| {
                    let shown = match r.sealable() {
                        Ok(v) => redact::render_sealable(&v, self.node.sealer(), pii).into_bytes(),
                        Err(_) => b"[unreadable]".to_vec(),
                    };
                    StateEntry {
                        key: r.k,
                        value: Payload::from_bytes(&shown),
                        // M3: no subject ids for callers without pii:read.
                        subject: r.subject.filter(|_| pii),
                        lsn: r.lsn,
                    }
                })
                .collect(),
            sql,
            blobs,
        })
    }

    async fn history(&self, kind: &str, key: &str, q: &Query, pii: bool) -> Result<ApiResponse> {
        let actor = Self::actor_ref(kind, key)?;
        let limit = q.limit()?;
        let connection = q
            .get("connection")
            .map(connections::connection_id)
            .transpose()?;
        if self
            .node
            .store()
            .db()
            .actor(&actor.kind, &actor.key)
            .map_err(internal)?
            .is_none()
        {
            return Err(Self::not_found(kind, key));
        }
        // A connection's turns are a sparse part of its owner's history
        // (M24 §12): pages are read until `limit` turns match, at most
        // `HISTORY_SCAN` records per request, and `next` continues where the
        // scan stopped. Without a connection it is one page of `limit`.
        let page = if connection.is_some() {
            connections::HISTORY_SCAN_PAGE
        } else {
            limit
        };
        let mut before = q.num("before")?;
        let mut turns = Vec::new();
        let mut fates = connections::FateCache::new();
        let mut scanned = 0usize;
        let mut log = self.node.reader().position_reader();
        let next = 'pages: loop {
            let refs = self
                .node
                .store()
                .db()
                .history(&actor.kind, &actor.key, before, page)
                .map_err(internal)?;
            for r in &refs {
                scanned += 1;
                before = Some(r.lsn);
                let c = log
                    .read(r.lsn, r.pos)
                    .await
                    .map_err(kronik_sched::log_err)?;
                // A rebased turn (M13) is a turn of the history too.
                let Some(t) = c.record.turn() else {
                    continue;
                };
                if connection.is_some_and(|id| !connections::touches(t, id)) {
                    continue;
                }
                // With pii:read the summary shows the path: unsealed first.
                let mut s = if pii && input_has_sealed(t.input.as_ref()) {
                    let mut u = t.clone();
                    if let Some(i) = u.input.as_mut() {
                        redact::redact_input(i, self.node.sealer(), true);
                    }
                    turn_summary_at(&self.node.turn_id(c.lsn), &u, pii)
                } else {
                    turn_summary_at(&self.node.turn_id(c.lsn), t, pii)
                };
                if !pii {
                    s.writes.iter_mut().for_each(|w| w.subject = None);
                }
                for (w, r) in s.writes.iter_mut().zip(&t.writes) {
                    w.erased = r
                        .value
                        .as_ref()
                        .is_some_and(|v| redact::is_erased(v, self.node.sealer()));
                }
                self.fill_fates(&mut s, t, c.lsn, &mut fates).await;
                turns.push(s);
                if turns.len() == limit {
                    // `next` only when an older turn exists: the cursor is
                    // exclusive, so a full last page would lead to an empty
                    // one (#1362).
                    let older = self
                        .node
                        .store()
                        .db()
                        .history(&actor.kind, &actor.key, Some(c.lsn), 1)
                        .map_err(internal)?;
                    break 'pages (!older.is_empty()).then_some(c.lsn);
                }
            }
            if refs.len() < page {
                break None;
            }
            if connection.is_none() || scanned >= connections::HISTORY_SCAN {
                break before;
            }
        };
        self.ok_scrubbed(HistoryResponse { turns, next })
    }

    fn grant_view(g: &kronik_effects::Grant, lsn: u64) -> GrantView {
        GrantView {
            kind: g.kind.clone(),
            capability: g.capability.clone(),
            delivery: g.delivery.map(|d| d.as_str().to_owned()),
            rate: g.rate.map(|r| r.render()),
            epoch: g.epoch,
            lsn,
            in_forks: g.in_forks.as_str().to_owned(),
            reason: g.reason.clone(),
        }
    }

    async fn grant(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
        let r: GrantRequest = json(&req.body)?;
        reason(&r.reason)?;
        let delivery = r
            .delivery
            .as_deref()
            .map(|d| {
                kronik_effects::Delivery::parse(d).ok_or_else(|| {
                    bad(format!(
                        "delivery must be replay-safe, idempotency-keyed or unsafe, got {d:?}"
                    ))
                })
            })
            .transpose()?;
        let rate = r
            .rate
            .as_deref()
            .map(|v| {
                kronik_effects::Rate::parse(v).ok_or_else(|| {
                    bad(format!(
                        "rate must look like 2/s, 10/m or 100/h, with N from 1 to {}, got {v:?}",
                        kronik_effects::Rate::MAX_COUNT
                    ))
                })
            })
            .transpose()?;
        // Absent is not an explicit compute choice: a new grant is recorded.
        let in_forks = match r.in_forks.as_deref() {
            None | Some("") => kronik_effects::InForks::Recorded,
            Some(mode) => kronik_effects::InForks::parse(mode).ok_or_else(|| {
                bad(format!(
                    "in_forks must be compute or recorded, got {mode:?}"
                ))
            })?,
        };
        let (epoch, lsn) = self
            .node
            .grant(
                &r.kind,
                &r.capability,
                delivery,
                rate,
                in_forks,
                self.audit(req, r.reason.clone()).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        let capability = kronik_effects::Capability::parse(&r.capability)
            .map_or(r.capability.clone(), |c| c.render());
        self.ok_scrubbed_committed(GrantResponse {
            dry_run: r.dry_run,
            grant: GrantView {
                kind: r.kind,
                capability,
                delivery: delivery.map(|d| d.as_str().to_owned()),
                rate: rate.map(|x| x.render()),
                epoch,
                lsn,
                in_forks: in_forks.as_str().to_owned(),
                reason: r.reason,
            },
        })
    }

    async fn revoke(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
        let r: RevokeRequest = json(&req.body)?;
        reason(&r.reason)?;
        let (epoch, lsn) = self
            .node
            .revoke(
                &r.kind,
                &r.capability,
                self.audit(req, r.reason).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&RevokeResponse {
            dry_run: r.dry_run,
            revoked: Revoked {
                kind: r.kind,
                capability: kronik_effects::Capability::parse(&r.capability)
                    .map_or(r.capability.clone(), |c| c.render()),
                epoch,
                lsn,
            },
        })
    }

    fn grants(&self, q: &Query) -> Result<ApiResponse> {
        let config = self.node.config_now();
        let lsns = self.config_lsns();
        self.ok_scrubbed(GrantsResponse {
            grants: config
                .grants()
                .filter(|g| q.get("kind").is_none_or(|k| k == g.kind))
                .map(|g| Self::grant_view(g, lsns.get(&g.epoch).copied().unwrap_or(0)))
                .collect(),
        })
    }

    /// epoch -> lsn of the configuration records.
    fn config_lsns(&self) -> std::collections::BTreeMap<u64, u64> {
        let mut out = std::collections::BTreeMap::new();
        let db = self.node.store().db();
        if let Ok(rows) = db.config_record_lsns() {
            out.extend(rows);
        }
        out
    }

    fn limits_view(
        kind: &str,
        l: &kronik_effects::KindLimits,
        rules: &kronik_effects::http::FingerprintRules,
    ) -> LimitsView {
        LimitsView {
            fingerprint_exclude_headers: rules.headers().to_vec(),
            fingerprint_exclude_query: rules.query().to_vec(),
            kind: kind.to_owned(),
            fuel: l.fuel,
            memory_bytes: l.memory_bytes,
            message_bytes: l.message_bytes,
            state_value_bytes: l.state_value_bytes,
            sql_bytes_per_actor: l.sql_bytes_per_actor,
            effect_timeout_ms: l.effect_timeout.as_millis() as u64,
            effect_response_bytes: l.effect_response_bytes,
            blob_threshold_bytes: l.blob_threshold_bytes,
            upload_bytes: l.upload_bytes,
            blob_bytes_per_actor: l.blob_bytes_per_actor,
            effect_bytes_per_turn: l.effect_bytes_per_turn,
            epoch: None,
            lsn: None,
        }
    }

    async fn set_limits(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
        let r: LimitsRequest = json(&req.body)?;
        reason(&r.reason)?;
        let limits = pb::Limits {
            epoch: 0,
            kind: r.kind.clone(),
            fuel: r.fuel,
            memory_bytes: r.memory_bytes,
            message_bytes: r.message_bytes,
            state_value_bytes: r.state_value_bytes,
            sql_bytes_per_actor: r.sql_bytes_per_actor,
            effect_timeout_ms: r.effect_timeout_ms,
            effect_response_bytes: r.effect_response_bytes,
            audit: None,
            fingerprint_exclude_headers: r
                .fingerprint_exclude_headers
                .clone()
                .map(|names| pb::NameList { names }),
            fingerprint_exclude_query: r
                .fingerprint_exclude_query
                .clone()
                .map(|names| pb::NameList { names }),
            blob_bytes_per_actor: r.blob_bytes_per_actor,
            blob_threshold_bytes: r.blob_threshold_bytes,
            upload_bytes: r.upload_bytes,
            effect_bytes_per_turn: r.effect_bytes_per_turn,
        };
        let (epoch, lsn, effective, rules) = self
            .node
            .set_limits(
                limits,
                self.audit(req, r.reason).await,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        let mut view = Self::limits_view(&r.kind, &effective, &rules);
        view.epoch = Some(epoch);
        view.lsn = Some(lsn);
        ok(&LimitsResponse {
            dry_run: r.dry_run,
            limits: view,
        })
    }

    fn limits(&self, q: &Query) -> Result<ApiResponse> {
        let config = self.node.config_now();
        let kinds: Vec<String> = match q.get("kind") {
            Some(k) => vec![k.to_owned()],
            None => self
                .node
                .store()
                .db()
                .kinds()
                .map_err(internal)?
                .into_iter()
                .map(|k| k.version.kind)
                .collect(),
        };
        ok(&LimitsListResponse {
            limits: kinds
                .iter()
                .map(|k| Self::limits_view(k, &config.limits(k), &config.fingerprint_rules(k)))
                .collect(),
        })
    }

    fn secret_view(m: &kronik_privacy::SecretMeta) -> SecretView {
        SecretView {
            name: m.name.clone(),
            version: m.version,
            version_hash: kronik_core::ids::hex(&m.version_hash),
            created_wall_ms: m.created_wall_ms,
        }
    }

    async fn secret_set(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: SecretSetRequest = json(&req.body)?;
        reason(&r.reason)?;
        let value = r.value.to_bytes().map_err(bad)?;
        if value.is_empty() {
            return Err(bad("The secret value is empty"));
        }
        // The secret producer scrubs once with both the candidate and retained values.
        let audit = self.node_scrubbed_audit(req, r.reason);
        let metadata = self
            .node
            .secret_set(name, value, &audit, r.dry_run, req.authority.clone())
            .await?;
        ok(&SecretResponse {
            dry_run: r.dry_run,
            secret: metadata.as_ref().map(Self::secret_view),
        })
    }

    async fn secrets(&self) -> Result<ApiResponse> {
        let (secrets, links) = self.node.secret_list().await?;
        ok(&SecretsResponse {
            secrets: secrets.iter().map(Self::secret_view).collect(),
            links: links.iter().map(Self::secret_link_view).collect(),
        })
    }

    async fn secret_delete(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: SecretDeleteRequest = json(&req.body)?;
        reason(&r.reason)?;
        let audit = self.node_scrubbed_audit(req, r.reason);
        let versions = self
            .node
            .secret_delete(name, &audit, r.dry_run, req.authority.clone())
            .await?;
        ok(&SecretDeleteResponse {
            dry_run: r.dry_run,
            deleted: SecretDeleted {
                name: name.to_owned(),
                versions,
            },
        })
    }

    fn secret_link_view(link: &pb::SecretLink) -> SecretLinkView {
        SecretLinkView {
            name: link.name.clone(),
            backend: link.backend.clone(),
            r#ref: link.r#ref.clone(),
            binding: link.binding.clone(),
            canonical_ref: link.canonical_ref.clone(),
            generation: link.generation,
            epoch: link.epoch,
        }
    }
    async fn secret_link(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: SecretLinkRequest = json(&req.body)?;
        reason(&r.reason)?;
        let audit = self.node_scrubbed_audit(req, r.reason);
        let (link, lsn) = self
            .node
            .secret_link(
                name,
                &r.backend,
                &r.r#ref,
                &audit,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&SecretLinkResponse {
            dry_run: r.dry_run,
            link: Self::secret_link_view(&link),
            lsn,
        })
    }
    async fn secret_unlink(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: SecretDeleteRequest = json(&req.body)?;
        reason(&r.reason)?;
        let audit = self.node_scrubbed_audit(req, r.reason);
        let (link, lsn) = self
            .node
            .secret_unlink(name, &audit, r.dry_run, req.authority.clone())
            .await?;
        ok(&SecretLinkResponse {
            dry_run: r.dry_run,
            link: Self::secret_link_view(&link),
            lsn,
        })
    }
    async fn secret_refresh(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: SecretRefreshRequest = json(&req.body)?;
        reason(&r.reason)?;
        let audit = self.node_scrubbed_audit(req, r.reason);
        let metadata = self
            .node
            .secret_refresh(name, &audit, r.dry_run, req.authority.clone())
            .await?;
        ok(&SecretResponse {
            dry_run: r.dry_run,
            secret: metadata.as_ref().map(Self::secret_view),
        })
    }
    async fn secret_restore(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: SecretRestoreRequest = json(&req.body)?;
        reason(&r.reason)?;
        let value = r.value.to_bytes().map_err(bad)?;
        if value.is_empty() && !r.dry_run {
            return Err(bad("The secret value is empty"));
        }
        // The node scrubs the reason with the candidate and retained values.
        let audit = self.node_scrubbed_audit(req, r.reason);
        let (metadata, inventory_complete) = self
            .node
            .secret_restore(
                name,
                r.version,
                value,
                &audit,
                r.dry_run,
                req.authority.clone(),
            )
            .await?;
        ok(&SecretRestoreResponse {
            dry_run: r.dry_run,
            secret: Self::secret_view(&metadata),
            inventory_complete,
        })
    }
    async fn secret_history(&self, name: &str) -> Result<ApiResponse> {
        let rows = self.node.secret_history(name).await?;
        let versions = rows
            .into_iter()
            .map(|row| {
                let phase = match pb::secret_version::Phase::try_from(row.phase) {
                    Ok(pb::secret_version::Phase::Reserved) => SecretVersionPhase::Reserved,
                    Ok(pb::secret_version::Phase::Active) => SecretVersionPhase::Active,
                    Ok(pb::secret_version::Phase::Failed) => SecretVersionPhase::Failed,
                    _ => {
                        return Err(ApiError::new(
                            ErrorCode::StorageCorrupt,
                            "Invalid secret history phase",
                        ));
                    }
                };
                let audit = row.audit.ok_or_else(|| {
                    ApiError::new(ErrorCode::StorageCorrupt, "Missing secret history audit")
                })?;
                Ok(SecretVersionView {
                    name: row.name,
                    version: row.version,
                    version_hash: kronik_core::ids::hex(&row.version_hash),
                    hash_revision: row.hash_revision,
                    backend: row.backend,
                    source_version: row.source_version,
                    r#ref: row.r#ref,
                    binding: row.binding,
                    canonical_ref: row.canonical_ref,
                    link_generation: row.link_generation,
                    phase,
                    deleted: row.deleted,
                    created_wall_ms: audit.wall_time_ms,
                    token_id: audit.token_id,
                    reason: audit.reason,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.ok_scrubbed(SecretHistoryResponse {
            name: name.to_owned(),
            versions,
        })
    }
    fn secret_backends(&self) -> Result<ApiResponse> {
        ok(&SecretBackendsResponse {
            backends: self
                .node
                .secret_backends()
                .into_iter()
                .map(|source| SecretBackendView {
                    id: source.id,
                    kind: source.kind,
                    binding: source.binding,
                    configured: source.configured,
                    inventory_complete: source.inventory_complete,
                    last_success_ms: source.last_success_ms,
                    last_error_ms: source.last_error_ms,
                    last_error: source.last_error,
                    uncached: source.uncached,
                })
                .collect(),
        })
    }

    fn token_store(&self) -> Result<&Arc<tokens::TokenStore>> {
        self.tokens
            .as_ref()
            .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "this daemon has no token store"))
    }

    fn token_view(m: &tokens::TokenMeta) -> TokenView {
        TokenView {
            name: m.name.clone(),
            token_id: m.token_id(),
            scopes: m.scopes.iter().map(|s| s.as_str().to_owned()).collect(),
            created_wall_ms: m.created_wall_ms,
            created_by: m.created_by.clone(),
            reason: m.reason.clone(),
            revoked: m.revoked.is_some(),
            revoked_wall_ms: m.revoked.as_ref().map(|r| r.wall_ms),
            revoked_by: m.revoked.as_ref().map(|r| r.by.clone()),
            revoke_reason: m.revoked.as_ref().map(|r| r.reason.clone()),
        }
    }

    /// `kronik token create`: the token is in the answer once, and only its
    /// hash is stored.
    async fn token_create(&self, req: &AuthorizedRequest) -> Result<ApiResponse> {
        let r: TokenCreateRequest = json(&req.body)?;
        reason(&r.reason)?;
        let scopes = match &r.scopes {
            Some(list) => tokens::parse_scopes(list)?,
            None => tokens::DEFAULT_SCOPES.into_iter().collect(),
        };
        let safe_reason = self.audit(req, r.reason.clone()).await.reason;
        let change = tokens::Change {
            wall_ms: self.node.env().clock.wall_ms(),
            by: &req.token_id,
            reason: &safe_reason,
        };
        let store = self.token_store()?;
        let random = self.node.env().random_bytes::<32>();
        let (meta, secret) = if r.dry_run {
            store.create(&r.name, scopes, random, &change, true)?
        } else {
            // Validates first, so that a bad request writes no intent; never
            // the token itself in the log, only its name, scopes and id.
            store.create(&r.name, scopes.clone(), random, &change, true)?;
            let names = scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>();
            let details = [
                ("scopes", names.join(",")),
                ("token_id", tokens::token_id(&r.name)),
            ];
            let store = store.clone();
            let name = r.name.clone();
            let by = req.token_id.clone();
            let wall_ms = change.wall_ms;
            self.intent(
                req,
                "token.create",
                &r.name,
                &details,
                &r.reason,
                move || {
                    store.create(
                        &name,
                        scopes,
                        random,
                        &tokens::Change {
                            wall_ms,
                            by: &by,
                            reason: &safe_reason,
                        },
                        false,
                    )
                },
            )
            .await?
        };
        if !r.dry_run {
            self.token_store()?.settle().await?;
        }
        self.ok_scrubbed_committed(TokenCreateResponse {
            dry_run: r.dry_run,
            token: Self::token_view(&meta),
            secret,
        })
    }

    fn tokens(&self) -> Result<ApiResponse> {
        self.ok_scrubbed(TokensResponse {
            tokens: self
                .token_store()?
                .list()?
                .iter()
                .map(Self::token_view)
                .collect(),
        })
    }

    async fn token_revoke(&self, req: &AuthorizedRequest, name: &str) -> Result<ApiResponse> {
        let r: TokenRevokeRequest = json(&req.body)?;
        reason(&r.reason)?;
        let safe_reason = self.audit(req, r.reason.clone()).await.reason;
        let change = tokens::Change {
            wall_ms: self.node.env().clock.wall_ms(),
            by: &req.token_id,
            reason: &safe_reason,
        };
        let store = self.token_store()?;
        let mut meta = store.revoke(name, &change, true)?;
        if !r.dry_run {
            let details = [("token_id", tokens::token_id(name))];
            let store = store.clone();
            let revoke_name = name.to_owned();
            let by = req.token_id.clone();
            let wall_ms = change.wall_ms;
            meta = self
                .intent(req, "token.revoke", name, &details, &r.reason, move || {
                    store.revoke(
                        &revoke_name,
                        &tokens::Change {
                            wall_ms,
                            by: &by,
                            reason: &safe_reason,
                        },
                        false,
                    )
                })
                .await?;
            self.token_store()?.settle().await?;
        }
        self.ok_scrubbed_committed(TokenRevokeResponse {
            dry_run: r.dry_run,
            token: Self::token_view(&meta),
        })
    }

    fn orphans(&self, q: &Query) -> Result<OrphansResponse> {
        let all = matches!(q.get("all"), Some("true" | "1"));
        let branch = self.node.branch().to_owned();
        let id = |lsn| TurnId::on(branch.clone(), self.node.shard(), lsn).to_string();
        let db = self.node.store().db();
        let rows = db.orphans(all).map_err(internal)?;
        let mut orphans = Vec::with_capacity(rows.len());
        for o in rows {
            let compensation = match &o.compensation_id {
                Some(m) => {
                    let state = if o.resolved_lsn.is_some() {
                        "done"
                    } else if o.remote_attempt.is_some()
                        || db.delivery(m).map_err(internal)?.is_some()
                    {
                        "dead_letter"
                    } else {
                        "pending"
                    };
                    Some(Compensation {
                        message_id: m.clone(),
                        state: state.into(),
                    })
                }
                None => None,
            };
            orphans.push(Orphan {
                actor: o.callee.to_string(),
                // A sealed reply hides the callee's turn id in the record; the
                // callee's delivery gives it without reading user data.
                turn_id: if o.callee_turn.is_empty() {
                    db.call_outcome(&o.call_message_id)
                        .ok()
                        .flatten()
                        .map(|(lsn, _)| id(lsn))
                        .unwrap_or_default()
                } else {
                    o.callee_turn.clone()
                },
                caller: o.caller.to_string(),
                caller_turn_id: id(o.caller_lsn),
                call_message_id: o.call_message_id.clone(),
                compensation,
                resolved_turn_id: o
                    .resolved_lsn
                    .map(|lsn| o.remote_attempt.unwrap_or_else(|| id(lsn))),
            });
        }
        Ok(OrphansResponse { orphans })
    }

    fn timers(&self, kind: &str, key: &str) -> Result<ApiResponse> {
        let actor = Self::actor_ref(kind, key)?;
        let rows = self
            .node
            .store()
            .db()
            .timers(Some((&actor.kind, &actor.key)))
            .map_err(internal)?;
        // A name is the guest's text: scrubbed like the turn views, and
        // 503 rather than unscrubbed while the inventory is not held (#44).
        self.ok_scrubbed(TimersResponse {
            timers: rows
                .into_iter()
                .map(|t| Timer {
                    id: t.timer_id.to_string(),
                    due_ms: t.due_ms,
                    name: t.msg.name,
                })
                .collect(),
        })
    }

    fn turn_id(&self, id: &str) -> Result<u64> {
        let t = TurnId::parse(id)
            .ok_or_else(|| bad(format!("{id:?} is not a turn id (<branch>:<lsn>)")))?;
        if t.branch != self.node.branch() {
            return Err(ApiError::new(
                ErrorCode::TurnNotFound,
                format!("branch {:?} is not served here", t.branch),
            ));
        }
        if t.shard != self.node.shard() {
            return Err(ApiError::new(
                ErrorCode::TurnNotFound,
                format!("{id} is a turn of shard {}, not served here", t.shard),
            ));
        }
        Ok(t.lsn)
    }

    /// `TURN_NOT_FOUND` for a missing main-branch turn. A LSN below the
    /// log's first LSN was deleted by retention.
    async fn missing_turn(&self, id: &str, lsn: u64) -> ApiError {
        let first = match self.node.reader().starts().await {
            Ok(starts) => starts.first().copied().unwrap_or(1),
            Err(e) => return internal(e),
        };
        if lsn < first {
            ApiError::new(
                ErrorCode::TurnNotFound,
                format!("turn {id} is outside retention (log_first_lsn {first})"),
            )
        } else {
            ApiError::new(ErrorCode::TurnNotFound, format!("no turn {id}"))
        }
    }

    async fn turn(&self, id: &str, caller: &auth::Caller) -> Result<ApiResponse> {
        let pii = caller.has(auth::Scope::PiiRead);
        // A fork's turn: from the fork's log, or a persisted isolated tree.
        if let Some(r) = self.fork_turn_json(id, caller).await? {
            return Ok(r);
        }
        self.main_turn(id, pii).await
    }

    /// A turn of this node's log.
    async fn main_turn(&self, id: &str, pii: bool) -> Result<ApiResponse> {
        let lsn = self.turn_id(id)?;
        let c = match self.node.read_record(lsn).await? {
            Some(c) => c,
            None => return Err(self.missing_turn(id, lsn).await),
        };
        match c.record.turn() {
            Some(t) => {
                let hide = !pii && input_has_sealed(t.input.as_ref());
                let mut t = t.clone();
                redact::redact_turn(&mut t, self.node.sealer(), pii);
                redact_credentials(&mut t, pii);
                let mut v = turn_json_at(&self.node.turn_id(c.lsn), &t);
                accept_subprotocol(&mut v.0, &t, pii);
                if hide {
                    hide_http_identity(&mut v);
                }
                self.ok_scrubbed(v)
            }
            _ => Err(ApiError::new(
                ErrorCode::TurnNotFound,
                format!("{id} is not a turn"),
            )),
        }
    }

    fn dead_letters(&self, q: &Query, pii: bool) -> Result<ApiResponse> {
        let (_, after) = self.dead_letter_cursor(q)?;
        self.ok_scrubbed(self.dead_letters_page(after, q.limit()?, pii)?)
    }

    fn dead_letters_page(
        &self,
        after: u64,
        limit: usize,
        pii: bool,
    ) -> Result<DeadLettersResponse> {
        let mut rows = self
            .node
            .store()
            .db()
            .dead_letters(after, limit + 1)
            .map_err(internal)?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let branch = self.node.branch();
        let id = |lsn| TurnId::on(branch, self.node.shard(), lsn).to_string();
        Ok(DeadLettersResponse {
            next: more.then(|| rows.last().map(|d| id(d.lsn))).flatten(),
            dead_letters: rows
                .into_iter()
                .map(|mut d| {
                    if pii {
                        redact::redact_input(&mut d.input, self.node.sealer(), true);
                    }
                    DeadLetter {
                        id: id(d.lsn),
                        actor: d.actor.to_string(),
                        input: input_summary(Some(&d.input), pii),
                        error_code: d.error_code,
                        message: d.message,
                        resent_as: d.resent_as.map(id),
                    }
                })
                .collect(),
        })
    }

    fn reply_error(error: ApiError, turn_id: Option<String>) -> ApiResponse {
        let mut answer = Self::answer(Err(error));
        answer.turn_id = turn_id;
        answer
    }

    fn resend_response(t: Option<TurnResult>) -> Result<TurnResponse, ApiResponse> {
        turn_response(t.as_ref())
            .map_err(|e| Self::reply_error(e, t.map(|r| r.turn_id.to_string())))
    }

    async fn resend(&self, req: &AuthorizedRequest, id: &str) -> Result<ApiResponse> {
        // A dead letter of another shard is resent by that shard's node
        // (M16), with the audit made here.
        let (mut response, before) = if let Some(shards) = &self.shards
            && TurnId::parse(id).is_some_and(|t| t.shard != self.node.shard())
        {
            let shard = self.cluster_turn_id(shards.count(), id)?.shard;
            let r: ResendRequest = json(&req.body)?;
            reason(&r.reason)?;
            let audit = self.audit(req, r.reason).await;
            req.authority.check()?;
            let token = kronik_sched::forwarded_token(&req.authority)?;
            let before = self.node.secret_values().ok();
            let answer = shards
                .resend(shard, id.to_owned(), audit, r.dry_run, token)
                .await;
            if answer.status != 200 {
                return Ok(answer);
            }
            // Shard 0 holds the cluster's only secret store: the shard's
            // node answers unscrubbed, and this scrubs it.
            (
                serde_json::from_slice(&answer.body).map_err(internal)?,
                before,
            )
        } else {
            let lsn = self.turn_id(id)?;
            let r: ResendRequest = json(&req.body)?;
            reason(&r.reason)?;
            let audit = self.audit(req, r.reason).await;
            let before = self.node.secret_values().ok();
            let t = self
                .node
                .resend(lsn, audit, r.dry_run, req.authority.clone())
                .await?;
            match Self::resend_response(t) {
                Ok(response) => (response, before),
                Err(answer) => return Ok(answer),
            }
        };
        Ok(self
            .turn_answer(&mut response, before)
            .await
            .unwrap_or_else(|e| Self::reply_error(e, response.turn_id)))
    }
}

/// Whether an input holds a sealed value (privacy mode `on` with a subject).
pub(crate) fn input_has_sealed(input: Option<&pb::Input>) -> bool {
    input.is_some_and(kronik_proto::sealables::input_sealed)
}

/// Replaces a turn's HTTP path, query and parameter values with the
/// `[sealed]` placeholder, so summaries fall back to the route pattern:
/// for a caller without `pii:read` and a sealed request, before redaction
/// (which drops the seals) and for records from before the path was a
/// sealable field (v0.1 re-review R4).
pub(crate) fn hide_request_line(t: &mut pb::TurnRecord) {
    let h = match t.input.as_mut().and_then(|i| i.kind.as_mut()) {
        Some(pb::input::Kind::Http(h)) => h,
        Some(pb::input::Kind::Connection(pb::ConnectionInput {
            event: Some(pb::connection_input::Event::Open(o)),
            ..
        })) => match o.request.as_mut() {
            Some(h) => h,
            None => return,
        },
        _ => return,
    };
    let sealed = || {
        Some(pb::Sealable::new_plain(
            None,
            kronik_proto::http::SEALED.as_bytes().to_vec(),
        ))
    };
    h.path.clear();
    h.query.clear();
    h.sealed_path = sealed();
    h.sealed_query = sealed();
    for p in &mut h.params {
        p.value.clear();
        p.sealed_value = sealed();
    }
}

/// For a caller without `pii:read`, a sealed HTTP request's path, query,
/// parameter values and `Idempotency-Key` are the subject's data, also in
/// records written before path and query were sealable fields (H10, H8).
pub(crate) fn hide_http_identity(turn: &mut serde_json::Value) {
    let Some(input) = turn.get_mut("input") else {
        return;
    };
    let input = if input["type"] == "connection" {
        match input.get_mut("request").filter(|r| r.is_object()) {
            Some(request) => request,
            None => return,
        }
    } else if input["type"] == "http" {
        input
    } else {
        return;
    };
    let sealed = serde_json::Value::String(kronik_proto::http::SEALED.to_owned());
    for field in ["path", "query"] {
        input[field] = sealed.clone();
    }
    if input["idempotency_key"]
        .as_str()
        .is_some_and(|k| !k.is_empty())
    {
        input["idempotency_key"] = sealed.clone();
    }
    if let Some(params) = input["params"].as_array_mut() {
        for p in params {
            if let Some(pair) = p.as_array_mut()
                && pair.len() == 2
            {
                pair[1] = sealed.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;

    /// ADR 0123: a reply that holds an erased subject's tombstone (the turn
    /// ran across the erasure) is `SUBJECT_ERASED` with the turn id, not an
    /// empty reply.
    #[test]
    fn a_reply_with_an_erased_subjects_tombstone_is_subject_erased() {
        let reply = |value| TurnResult {
            turn_id: TurnId::new("main", 5),
            outcome: pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                output: Some(pb::outcome::Output::Reply(pb::Message {
                    name: "reply".into(),
                    body: Some(pb::Sealable {
                        subject: Some("user:1".into()),
                        value: Some(value),
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            },
            scrubbed_with: None,
        };
        let erased = pb::sealable::Value::Sealed(kronik_privacy::sealer::erased_value(3));
        let Err(e) = turn_response(Some(&reply(erased))) else {
            panic!("an erased reply was answered");
        };
        assert_eq!(e.code, ErrorCode::SubjectErased);
        assert!(e.message.contains("turn main:5"), "{}", e.message);
        let plain = pb::sealable::Value::Plain(b"ok".to_vec());
        assert!(turn_response(Some(&reply(plain))).is_ok());
    }

    /// A turn that answered an operator's message with a blob was refused
    /// as `UNAVAILABLE` ("retry shortly"), although no retry could help
    /// (found by the v0.5.0 release rehearsal). An HTTP answer's blob body
    /// is the reply's `blob`, a reply message's blobs are its `blobs`, both
    /// as references, never bytes; an HTTP answer without a body, which no
    /// committed record has, is a bug.
    #[test]
    fn a_reply_with_blobs_shows_their_references() {
        let blob = |n: u8| pb::BlobRef {
            hash: format!("b3:{}", format!("{n:02x}").repeat(32)),
            size: u64::from(n) * 1000,
            subject: None,
            key_version: 0,
        };
        let turn = |output| TurnResult {
            turn_id: TurnId::new("main", 7),
            outcome: pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                output: Some(output),
                ..Default::default()
            },
            scrubbed_with: None,
        };
        let http = |body| {
            pb::outcome::Output::Http(pb::HttpResponse {
                status: 200,
                body,
                ..Default::default()
            })
        };
        let answered = turn_response(Some(&turn(http(Some(pb::Body {
            value: Some(pb::body::Value::Blob(blob(3))),
        })))))
        .unwrap();
        let reply = answered.reply.unwrap();
        assert_eq!(reply.name, "http 200");
        assert_eq!(reply.blob, Some(BlobReference::from(&blob(3))));
        assert!(reply.body.text.is_none() && reply.body.base64.is_none());
        assert_eq!(
            serde_json::to_value(&reply).unwrap(),
            serde_json::json!({"name": "http 200", "content_type": "",
                "blob": {"hash": blob(3).hash, "size": 3000}})
        );
        let message = pb::outcome::Output::Reply(pb::Message {
            name: "done".into(),
            body: Some(pb::Sealable::new_plain(None, b"ok")),
            blobs: vec![blob(1), blob(2)],
            ..Default::default()
        });
        let reply = turn_response(Some(&turn(message))).unwrap().reply.unwrap();
        assert_eq!(reply.body.text.as_deref(), Some("ok"));
        assert_eq!(
            reply.blobs,
            vec![BlobReference::from(&blob(1)), BlobReference::from(&blob(2))]
        );
        let Err(e) = turn_response(Some(&turn(http(None)))) else {
            panic!("an HTTP answer without a body was shown");
        };
        assert_eq!(e.code, ErrorCode::Internal);
    }

    /// `+` is literal in a path segment (#47) and a space in a query.
    #[test]
    fn a_plus_is_literal_in_a_path_and_a_space_in_a_query() {
        assert_eq!(decode_path("a+b").as_deref(), Some("a+b"));
        assert_eq!(decode_path("a%2Bb").as_deref(), Some("a+b"));
        assert_eq!(decode_path("a%20b").as_deref(), Some("a b"));
        assert_eq!(decode_path("a%2").as_deref(), None);
        assert_eq!(decode_path("a%+A").as_deref(), None);
        assert_eq!(
            Query::parse("n=%+A").err().map(|e| e.code),
            Some(ErrorCode::BadRequest)
        );
        let q = Query::parse("cursor=a+b&n=a%2Bb").unwrap();
        assert_eq!(q.get("cursor"), Some("a b"));
        assert_eq!(q.get("n"), Some("a+b"));
    }

    #[test]
    fn request_lines_show_method_host_and_path_only() {
        let effect = |kind: &str, url: &str| pb::EffectRecord {
            kind: kind.into(),
            request: Some(pb::Sealable::new_plain(
                None,
                pb::HttpEffectRequest {
                    method: "POST".into(),
                    url: url.into(),
                    ..Default::default()
                }
                .encode_to_vec(),
            )),
            ..Default::default()
        };
        let line = |kind, url| request_line(&effect(kind, url));
        assert_eq!(
            line(
                "http.fetch",
                "https://user:pw@api.example.com/v1/a@b?token=x#f"
            )
            .as_deref(),
            Some("POST api.example.com/v1/a@b")
        );
        assert_eq!(
            line("foreign.http", "http://127.0.0.1:8080").as_deref(),
            Some("POST 127.0.0.1:8080")
        );
        assert_eq!(line("actor.call", "http://127.0.0.1/"), None);
    }

    #[test]
    fn credentials_read_redacted_without_pii_read() {
        let header = |name: &str| pb::Header {
            name: name.into(),
            value: Some(pb::Sealable::new_plain(None, b"s3cret")),
        };
        let names = [
            "Authorization",
            "Cookie",
            "X-Api-Key",
            "x-auth-token",
            "accept",
        ];
        let turn = pb::TurnRecord {
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Http(pb::HttpInput {
                    headers: names.iter().map(|n| header(n)).collect(),
                    ..Default::default()
                })),
            }),
            outcome: Some(pb::Outcome {
                output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                    headers: vec![header("Set-Cookie"), header("content-type")],
                    ..Default::default()
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
        let shown = |pii| {
            let mut t = turn.clone();
            redact_credentials(&mut t, pii);
            turn_json("main", 1, &t).to_string()
        };
        let without = shown(false);
        assert_eq!(without.matches("[redacted]").count(), 5, "{without}");
        assert_eq!(
            without.matches("s3cret").count(),
            2,
            "accept, content-type: {without}"
        );
        assert_eq!(shown(true).matches("s3cret").count(), 7);
    }
}

/// M24: the turn JSON of connection turns, against the hand-written turn
/// schema (docs/reference/turn.schema.json).
#[cfg(test)]
mod connection_turn_json_tests {
    use prost::Message as _;

    use super::*;

    const CONN: &str = "c-0123456789abcdef0123456789abcdef";

    fn plain(subject: Option<&str>, v: &[u8]) -> Option<pb::Sealable> {
        Some(pb::Sealable::new_plain(subject.map(String::from), v))
    }

    fn turn(event: pb::connection_input::Event) -> pb::TurnRecord {
        pb::TurnRecord {
            actor: Some(pb::ActorRef {
                kind: "room".into(),
                key: "lobby".into(),
            }),
            code_hash: vec![1; 32],
            causal_key: Some(pb::CausalKey {
                root: "0123456789abcdef0123456789abcdef".into(),
                path: vec![],
            }),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Connection(pb::ConnectionInput {
                    connection: CONN.into(),
                    protocol: pb::ConnectionProtocol::Websocket as i32,
                    route: "/room/{key}/ws".into(),
                    event: Some(event),
                    ..Default::default()
                })),
            }),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn validate(v: &serde_json::Value) {
        let url = "file:///kronik/docs/reference/turn.schema.json";
        let mut schemas = boon::Schemas::new();
        let mut c = boon::Compiler::new();
        c.set_default_draft(boon::Draft::V2020_12);
        c.add_resource(url, serde_json::from_str(openapi::TURN_SCHEMA).unwrap())
            .unwrap();
        let index = c.compile(url, &mut schemas).unwrap();
        if let Err(e) = schemas.validate(v, index) {
            panic!(
                "the turn JSON does not match its schema:\n{e:#}\n{}",
                serde_json::to_string_pretty(v).unwrap()
            );
        }
    }

    #[test]
    fn connection_turns_match_the_turn_schema() {
        use pb::connection_input::Event;
        let mut open = turn(Event::Open(pb::ConnectionOpen {
            request: Some(pb::HttpInput {
                method: "GET".into(),
                path: "/room/lobby/ws".into(),
                query: "user=ada".into(),
                params: vec![pb::Param {
                    name: "key".into(),
                    value: "lobby".into(),
                    sealed_value: None,
                }],
                headers: vec![
                    pb::Header {
                        name: "authorization".into(),
                        value: plain(None, b"Bearer x"),
                    },
                    pb::Header {
                        name: "sec-websocket-protocol".into(),
                        value: plain(None, b"room.v1, bearer.token-1"),
                    },
                ],
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(plain(None, b"").unwrap())),
                }),
                route: "/room/{key}/ws".into(),
                ..Default::default()
            }),
        }));
        open.outcome = Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Accept(pb::ConnectionAccept {
                subprotocol_index: Some(0),
                headers: vec![pb::Header {
                    name: "x-room".into(),
                    value: plain(None, b"lobby"),
                }],
                subject: Some("user:ada".into()),
            })),
            ..Default::default()
        });
        open.connection_ops = vec![
            pb::ConnectionOp {
                connections: vec![CONN.into()],
                seqs: vec![0],
                op: Some(pb::connection_op::Op::Send(pb::Frame {
                    kind: pb::frame::Kind::Event as i32,
                    data: plain(Some("user:ada"), b"{}"),
                    event: "message".into(),
                    id: "1".into(),
                })),
                dropped: Vec::new(),
            },
            pb::ConnectionOp {
                connections: vec![CONN.into()],
                seqs: vec![],
                op: Some(pb::connection_op::Op::Close(pb::ConnectionCloseRequest {
                    code: 1000,
                    reason: plain(None, b"bye"),
                })),
                dropped: Vec::new(),
            },
        ];
        let original = open.clone();
        let sealer = kronik_privacy::sealer::Sealer::plain();
        redact::redact_turn(&mut open, &sealer, false);
        redact_credentials(&mut open, false);
        let v = turn_json("main", 7, &open).0;
        validate(&v);
        assert_eq!(v["input"]["type"], "connection");
        assert_eq!(v["input"]["event"], "open");
        assert_eq!(v["input"]["request"]["route"], "/room/{key}/ws");
        // Without pii:read, credential headers (Sec-WebSocket-Protocol too)
        // are redacted, and the accept shows only the selected
        // subprotocol's position (M24 §8).
        for h in 0..2 {
            assert_eq!(
                v["input"]["request"]["headers"][h]["value"]["value"]["text"],
                "[redacted]"
            );
        }
        assert!(!v.to_string().contains("token-1"), "{v}");
        assert_eq!(v["output"]["accept"]["subprotocol_index"], 0);
        assert_eq!(
            v["output"]["accept"]["subprotocol"],
            serde_json::Value::Null
        );
        let mut with_pii = v.clone();
        accept_subprotocol(&mut with_pii, &open, false);
        assert_eq!(
            with_pii["output"]["accept"]["subprotocol"],
            serde_json::Value::Null
        );
        let mut unredacted = original;
        redact::redact_turn(&mut unredacted, &sealer, true);
        redact_credentials(&mut unredacted, true);
        let mut with_pii = turn_json("main", 7, &unredacted).0;
        accept_subprotocol(&mut with_pii, &unredacted, true);
        assert_eq!(with_pii["output"]["accept"]["subprotocol"], "room.v1");
        validate(&with_pii);
        // The accept's subject, like every subject id, needs pii:read, as
        // on the connections API (#1517).
        assert_eq!(with_pii["output"]["accept"]["subject"], "user:ada");
        assert_eq!(v["output"]["accept"]["subject"], serde_json::Value::Null);
        assert!(!v.to_string().contains("user:ada"), "{v}");
        assert_eq!(v["connection_ops"][0]["frame"]["kind"], "event");
        assert_eq!(v["connection_ops"][1]["op"], "close");
        assert_eq!(v["connection_ops"][1]["code"], 1000);
        // Without pii:read, a sealed open's request line is hidden like an
        // HTTP request's.
        let mut hidden = v.clone();
        hide_http_identity(&mut hidden);
        assert_eq!(hidden["input"]["request"]["path"], "[sealed]");
        validate(&hidden);

        let mut frame = turn(Event::Frame(pb::ConnectionFrame {
            seq: 4,
            frame: Some(pb::Frame {
                kind: pb::frame::Kind::Text as i32,
                data: plain(Some("user:ada"), b"stream 1"),
                ..Default::default()
            }),
        }));
        frame.effects = vec![pb::EffectRecord {
            kind: "connection.send-now".into(),
            target: format!("connection:{CONN}"),
            status: pb::EffectStatus::Closed as i32,
            grounding: pb::Grounding::Live as i32,
            delivery: "unsafe".into(),
            request: plain(
                None,
                &pb::ConnectionSendRequest {
                    connection: CONN.into(),
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
            ..Default::default()
        }];
        let v = turn_json("main", 8, &frame).0;
        validate(&v);
        assert_eq!(v["input"]["seq"], 4);
        assert_eq!(v["input"]["frame"]["data"]["value"]["text"], "stream 1");
        assert_eq!(v["effects"][0]["kind"], "connection.send-now");
        assert_eq!(
            input_summary(frame.input.as_ref(), true).summary,
            format!("frame {CONN} #4 text 8 B")
        );

        let close = turn(Event::Close(pb::ConnectionClose {
            cause: pb::CloseCause::Restart as i32,
            code: 1012,
            restart_after_lsn: 41,
            ..Default::default()
        }));
        let v = turn_json("main", 9, &close).0;
        validate(&v);
        assert_eq!(v["input"]["close"]["initiator"], "host");
        assert_eq!(v["input"]["close"]["cause"], "restart");
        assert_eq!(
            v["input"]["close"]["frames_written"],
            serde_json::Value::Null
        );
        assert_eq!(v["input"]["close"]["restart_after_lsn"], 41);
        assert_eq!(
            input_summary(close.input.as_ref(), true).summary,
            format!("close {CONN} restart 1012")
        );
    }

    /// M25, M26: a body that is a blob shows as its reference, as do the
    /// blobs a message carries; a reference's subject shows only with
    /// `pii:read`. The release rehearsal found an HTTP answer's blob shown
    /// as `"body": null`.
    #[test]
    fn blob_references_match_the_turn_schema() {
        let keyed = pb::BlobRef {
            hash: format!("b3s:{}", "5a".repeat(32)),
            size: 100_000,
            subject: Some("user:1".into()),
            key_version: 1,
        };
        let upload = pb::BlobRef {
            hash: format!("b3:{}", "0f".repeat(32)),
            size: 70_000,
            subject: None,
            key_version: 0,
        };
        let blob_body = |r: &pb::BlobRef| {
            Some(pb::Body {
                value: Some(pb::body::Value::Blob(r.clone())),
            })
        };
        let message = |blobs: Vec<pb::BlobRef>| pb::Message {
            name: "retain".into(),
            content_type: "text/plain".into(),
            body: plain(None, b""),
            blobs,
            retained_compensation_source: None,
        };
        let media = |key: &str| pb::ActorRef {
            kind: "media".into(),
            key: key.into(),
        };
        let record = pb::TurnRecord {
            actor: Some(media("w")),
            code_hash: vec![1; 32],
            causal_key: Some(pb::CausalKey {
                root: "0123456789abcdef0123456789abcdef".into(),
                path: vec![],
            }),
            input: Some(pb::Input {
                kind: Some(pb::input::Kind::Http(pb::HttpInput {
                    method: "POST".into(),
                    path: "/media/w/write".into(),
                    route: "/media/{key}/{op}".into(),
                    body: blob_body(&upload),
                    ..Default::default()
                })),
            }),
            messages: vec![pb::OutboundMessage {
                to: Some(media("r")),
                ordinal: 1,
                message_id: "m-1".into(),
                msg: Some(message(vec![keyed.clone(), upload.clone()])),
            }],
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: blob_body(&keyed),
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
        let shown = |pii: bool| {
            let mut t = record.clone();
            redact::redact_turn(&mut t, &kronik_privacy::sealer::Sealer::plain(), pii);
            let v = turn_json("main", 7, &t).0;
            validate(&v);
            v
        };
        fn reference(r: &pb::BlobRef, subject: Option<&str>) -> serde_json::Value {
            serde_json::json!({"hash": r.hash, "size": r.size, "subject": subject})
        }
        let with = shown(true);
        assert_eq!(
            with["output"]["http"]["body"],
            serde_json::json!({"blob": reference(&keyed, Some("user:1"))})
        );
        assert_eq!(
            with["input"]["body"],
            serde_json::json!({"blob": reference(&upload, None)})
        );
        assert_eq!(
            with["messages"][0]["msg"]["blobs"],
            serde_json::json!([reference(&keyed, Some("user:1")), reference(&upload, None)])
        );
        let without = shown(false);
        assert_eq!(
            without["output"]["http"]["body"],
            serde_json::json!({"blob": reference(&keyed, None)})
        );
        assert!(!without.to_string().contains("user:1"), "{without}");
        let mut bare = record;
        bare.messages[0].msg = Some(message(Vec::new()));
        let v = turn_json("main", 7, &bare).0;
        validate(&v);
        assert!(v["messages"][0]["msg"].get("blobs").is_none(), "{v}");
    }
}
