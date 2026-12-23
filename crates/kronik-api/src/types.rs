//! Request and response bodies of the `/v1` API (docs/design/m1-core.md §4),
//! shared with the CLI client.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kronik_fork::diff::ClusterCoverage;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Bytes as JSON: `text` when valid UTF-8 (responses), and always `base64`.
/// Requests give either one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Payload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

impl Payload {
    pub fn from_bytes(b: &[u8]) -> Payload {
        Payload {
            text: std::str::from_utf8(b).ok().map(str::to_owned),
            base64: Some(STANDARD.encode(b)),
        }
    }

    /// The bytes; `base64` wins when both are given.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        match (&self.base64, &self.text) {
            (Some(b), _) => STANDARD
                .decode(b)
                .map_err(|e| format!("invalid base64: {e}")),
            (None, Some(t)) => Ok(t.clone().into_bytes()),
            (None, None) => Ok(Vec::new()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeployRequest {
    pub wasm_base64: String,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Route {
    pub method: String,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Deployment {
    pub epoch: u64,
    /// 0 for dry runs and unchanged deploys.
    pub lsn: u64,
    pub kind: String,
    pub code_hash: String,
    pub schema_version: u32,
    pub routes: Vec<Route>,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeployResponse {
    pub dry_run: bool,
    pub unchanged: bool,
    pub deployment: Deployment,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeploymentKind {
    pub kind: String,
    pub code_hash: String,
    pub schema_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeploymentEntry {
    pub epoch: u64,
    pub lsn: u64,
    pub cause: String,
    pub kinds: Vec<DeploymentKind>,
    /// Why, as recorded with the deployment.
    #[serde(default)]
    pub reason: String,
    /// Who: `token:<name>`, or `unix:uid=<n>` on the socket without a token.
    #[serde(default)]
    pub token_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeploymentsResponse {
    pub deployments: Vec<DeploymentEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SendRequest {
    pub name: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(flatten)]
    pub body: Payload,
    #[serde(default)]
    pub subject: Option<String>,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Outcome {
    /// committed, rejected, failed, trap, fuel_exhausted, memory_limit,
    /// effect_outcome_unknown.
    pub kind: String,
    pub error_code: Option<String>,
    pub message: Option<String>,
}

/// An output identity, not permission to open a blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobReference {
    pub hash: String,
    pub size: u64,
}

impl From<&kronik_proto::log::v1::BlobRef> for BlobReference {
    fn from(reference: &kronik_proto::log::v1::BlobRef) -> Self {
        Self {
            hash: reference.hash.clone(),
            size: reference.size,
        }
    }
}

/// Inline text/base64 or a body blob identity; attachments are separate.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema)]
#[schemars(extend("not" = {
    "anyOf": [
        {"required": ["blob", "text"], "properties": {"blob": {"type": "object"}, "text": {"type": "string"}}},
        {"required": ["blob", "base64"], "properties": {"blob": {"type": "object"}, "base64": {"type": "string"}}}
    ]
}))]
pub struct Reply {
    pub name: String,
    pub content_type: String,
    #[serde(flatten)]
    pub body: Payload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<BlobReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<BlobReference>,
}

impl Reply {
    pub fn inline(
        name: String,
        content_type: String,
        body: Payload,
        blobs: Vec<BlobReference>,
    ) -> Self {
        Self {
            name,
            content_type,
            body,
            blob: None,
            blobs,
        }
    }

    pub fn blob(name: String, content_type: String, blob: BlobReference) -> Self {
        Self {
            name,
            content_type,
            body: Payload::default(),
            blob: Some(blob),
            blobs: Vec::new(),
        }
    }

    pub(crate) fn body_is_exclusive(&self) -> bool {
        self.blob.is_none() || (self.body.text.is_none() && self.body.base64.is_none())
    }
}

impl Serialize for Reply {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        if !self.body_is_exclusive() {
            return Err(serde::ser::Error::custom(
                "a reply cannot contain both inline data and a body blob",
            ));
        }
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("content_type", &self.content_type)?;
        if let Some(text) = &self.body.text {
            map.serialize_entry("text", text)?;
        }
        if let Some(base64) = &self.body.base64 {
            map.serialize_entry("base64", base64)?;
        }
        if let Some(blob) = &self.blob {
            map.serialize_entry("blob", blob)?;
        }
        if !self.blobs.is_empty() {
            map.serialize_entry("blobs", &self.blobs)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Reply {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            name: String,
            content_type: String,
            #[serde(flatten)]
            body: Payload,
            #[serde(default)]
            blob: Option<BlobReference>,
            #[serde(default)]
            blobs: Vec<BlobReference>,
        }
        let fields = Fields::deserialize(deserializer)?;
        let reply = Self {
            name: fields.name,
            content_type: fields.content_type,
            body: fields.body,
            blob: fields.blob,
            blobs: fields.blobs,
        };
        if !reply.body_is_exclusive() {
            return Err(serde::de::Error::custom(
                "a reply cannot contain both inline data and a body blob",
            ));
        }
        Ok(reply)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TurnResponse {
    pub dry_run: bool,
    /// Absent for dry runs.
    pub turn_id: Option<String>,
    pub outcome: Option<Outcome>,
    pub reply: Option<Reply>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResendRequest {
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// Identity and authority come only from the authenticated request, never JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
    /// The diff the caller read, as the proposal's `diff_hash` (`b3:...`).
    /// Another hash than the proposal's current one answers
    /// `APPROVAL_DIFF_MISMATCH`, and nothing is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Actor {
    pub kind: String,
    pub key: String,
    pub schema_version: u32,
    pub turns: u64,
    pub last_turn_id: String,
    pub sql: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActorsResponse {
    pub actors: Vec<Actor>,
    /// `kind/key` to pass as `after` for the next page; null when no actor
    /// follows this page.
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateEntry {
    pub key: String,
    #[serde(flatten)]
    pub value: Payload,
    /// The value's subject; null for a caller without `pii:read`.
    pub subject: Option<String>,
    pub lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SqlTable {
    pub name: String,
    pub rows: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SqlSummary {
    pub tables: Vec<SqlTable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InspectResponse {
    pub actor: Actor,
    pub state: Vec<StateEntry>,
    pub sql: Option<SqlSummary>,
    /// The blobs the actor holds (M26), when the node has blobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blobs: Option<ActorBlobsSummary>,
}

/// What an actor holds (M26 §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActorBlobsSummary {
    /// Distinct blobs it holds, and their bytes (what its quota counts).
    pub held: u64,
    pub bytes: u64,
}

/// One blob an actor holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActorBlobEntry {
    pub hash: String,
    pub size: u64,
    /// Null without `pii:read`, and for a blob without a subject.
    pub subject: Option<String>,
    /// The record that made the actor hold it.
    pub lsn: u64,
}

/// `GET /v1/actors/{kind}/{key}/blobs` (`kronik blobs list --actor`): the
/// blobs the actor holds, by hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ActorBlobsResponse {
    pub blobs: Vec<ActorBlobEntry>,
    /// Pass as `after` for the next page; null on the last.
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InputSummary {
    /// http, message, timer, migrate or connection (M24).
    #[serde(rename = "type")]
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WriteSummary {
    pub op: String,
    pub key: String,
    /// The value's subject; null for a caller without `pii:read`.
    pub subject: Option<String>,
    /// The value was sealed for a subject that has been erased since: it
    /// reads as `[erased]` (docs/design/m8-privacy.md §5). Omitted when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erased: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MessageSummary {
    pub to: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TurnSummary {
    pub turn_id: String,
    pub lsn: u64,
    pub logical_time_ms: u64,
    pub code_hash: String,
    pub input: InputSummary,
    pub outcome: Outcome,
    pub writes: Vec<WriteSummary>,
    pub messages: Vec<MessageSummary>,
    pub sql_changes: u64,
    pub fuel_used: u64,
    #[serde(default)]
    pub effects: Vec<EffectSummary>,
    /// Every blob reference the turn carries (M25/M26): its input's body or
    /// message, its effects' bodies, the messages, timers and compensations
    /// it made, its hold operations and its reply, distinct and in walk
    /// order. Absent when it has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<BlobReference>,
    /// The turn's buffered connection operations, in call order (M24);
    /// absent when it has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connection_ops: Vec<ConnectionOpSummary>,
}

/// A turn's `send`, `broadcast` or `close` of connections (M24,
/// docs/design/m24-connections.md §12), without the frame's data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionOpSummary {
    /// `send` (also a broadcast) or `close`.
    pub op: String,
    /// How many connections it was for, those that were not live included.
    pub targets: u64,
    /// The first 20 of them.
    pub connections: Vec<String>,
    /// A send's frame kind: `text`, `binary` or `event`.
    pub kind: Option<String>,
    /// A send's frame size in bytes.
    pub bytes: Option<u64>,
    /// A close's code.
    pub code: Option<u32>,
    /// A send's frames by fate (§4.7), in an actor's history.
    pub fates: Option<ConnectionFates>,
}

/// How many frames of a send were written, are queued, were dropped (the
/// connection was gone, closing or not live) or have an unknown fate (a
/// restart hid it, or the connection's row is gone).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionFates {
    pub written: u64,
    pub queued: u64,
    pub dropped: u64,
    pub unknown: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HistoryResponse {
    pub turns: Vec<TurnSummary>,
    /// LSN to pass as `before` for the next page; null when no older turn
    /// exists.
    pub next: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeadLetter {
    pub id: String,
    pub actor: String,
    pub input: InputSummary,
    pub error_code: String,
    pub message: String,
    pub resent_as: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeadLettersResponse {
    pub dead_letters: Vec<DeadLetter>,
    /// The id to pass as `after` for the next page; null when no dead
    /// letter follows this page.
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HealthResponse {
    /// `ok` while the node runs (a stopped node answers an error).
    pub status: String,
    pub version: String,
    pub engine: String,
    pub applied_lsn: u64,
    pub branch: String,
    /// The gateway's bound address, e.g. 127.0.0.1:8080.
    #[serde(default)]
    pub http_listen: Option<String>,
    /// Gateway origin, possibly local. Omitted for TLS without a configured domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_url: Option<String>,
    /// Free bytes on the log's file system, when `[log] disk_reserve` is
    /// set and read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_bytes: Option<u64>,
    /// The log's file system is below `[log] disk_reserve`: new inputs and
    /// changes are refused. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub low_disk: bool,
    /// A turn that the last retention pass kept log segments for, which it
    /// would have deleted otherwise. Omitted when no turn kept any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_pin: Option<RetentionPinView>,
    /// How far the bucket is behind this node. Omitted when the node does not
    /// ship.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ship: Option<ShipView>,
    /// The blob store is below `[blobs] disk_reserve` (M25): uploads that
    /// would become blobs are refused, and turns that write blobs wait.
    /// Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blobs_low_disk: bool,
}

/// How far the bucket of a node that ships is behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ShipView {
    /// Milliseconds since the start of the last round that left nothing to
    /// ship: what the node held then is in the bucket. Since the daemon
    /// started, before the first such round.
    pub behind_ms: u64,
    /// The bucket has every closed log segment through this LSN; retention
    /// keeps the later ones.
    pub through_lsn: u64,
}

/// An open turn that keeps log segments from retention: its re-run reads its
/// `TurnBegin` from the first of them (docs/guides/operations.md, "An open
/// turn that keeps the log").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RetentionPinView {
    /// The open turn's execution id.
    pub execution_id: String,
    /// `live`: the turn is open in the running state; `snapshot`: a kept
    /// snapshot holds it open (it may have ended since), and the segments
    /// are kept until that snapshot is deleted.
    pub source: String,
    /// The turn's actor, for a `live` turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// The LSN of its `TurnBegin`, for a `live` turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub begin_lsn: Option<u64>,
    /// The snapshot's id, for `snapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// The first LSN of the segment that holds the `TurnBegin`.
    pub segment: u64,
    /// The closed segments retention keeps only for this turn, and their
    /// size.
    pub held_segments: u64,
    pub held_bytes: u64,
    /// Since when retention passes keep segments for it, Unix milliseconds.
    pub since_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantRequest {
    pub kind: String,
    pub capability: String,
    /// replay-safe, idempotency-keyed or unsafe; the method's default when
    /// absent.
    #[serde(default)]
    pub delivery: Option<String>,
    /// `N/s`, `N/m` or `N/h`.
    #[serde(default)]
    pub rate: Option<String>,
    /// `compute` or `recorded`. Absent on a new grant means `recorded`
    /// (ADR 0112). An older stored grant with the field absent is `compute`.
    #[serde(default)]
    pub in_forks: Option<String>,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantView {
    pub kind: String,
    pub capability: String,
    pub delivery: Option<String>,
    pub rate: Option<String>,
    pub epoch: u64,
    /// 0 for dry runs.
    pub lsn: u64,
    /// `compute` or `recorded`. What a fork does with an unmatched crypto
    /// call of this secret (ADR 0112).
    pub in_forks: String,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantResponse {
    pub dry_run: bool,
    pub grant: GrantView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrantsResponse {
    pub grants: Vec<GrantView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevokeRequest {
    pub kind: String,
    pub capability: String,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Revoked {
    pub kind: String,
    pub capability: String,
    pub epoch: u64,
    pub lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevokeResponse {
    pub dry_run: bool,
    pub revoked: Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LimitsRequest {
    pub kind: String,
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub message_bytes: Option<u64>,
    #[serde(default)]
    pub state_value_bytes: Option<u64>,
    #[serde(default)]
    pub sql_bytes_per_actor: Option<u64>,
    #[serde(default)]
    pub effect_timeout_ms: Option<u64>,
    #[serde(default)]
    pub effect_response_bytes: Option<u64>,
    /// Header names left out of the kind's `http.fetch` and `foreign.http`
    /// fingerprints besides the six default ones (ADR 0134). A list replaces
    /// the kind's, `[]` clears it, and omitted keeps it.
    #[serde(default)]
    pub fingerprint_exclude_headers: Option<Vec<String>>,
    /// Query-parameter names left out of those fingerprints, as the URL
    /// writes them; as `fingerprint_exclude_headers`.
    #[serde(default)]
    pub fingerprint_exclude_query: Option<Vec<String>>,
    /// Bodies above it become blobs for a kind whose code reads blobs
    /// (M25); at most `message_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_threshold_bytes: Option<u64>,
    /// The largest HTTP request body of a kind whose code reads blobs (M25).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes: Option<u64>,
    /// The blob bytes one actor may keep alive (its holds, and the blobs of
    /// its timers, its waiting messages and its dead letters) and one turn
    /// may create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_bytes_per_actor: Option<u64>,
    /// The bytes one turn's effects may record inline: the requests and
    /// responses of its effect results, a body stored as a blob counting only
    /// its reference (ADR 0145).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_bytes_per_turn: Option<u64>,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LimitsView {
    pub kind: String,
    pub fuel: u64,
    pub memory_bytes: u64,
    pub message_bytes: u64,
    pub state_value_bytes: u64,
    pub sql_bytes_per_actor: u64,
    pub effect_timeout_ms: u64,
    pub effect_response_bytes: u64,
    /// Header names (lowercase) left out of the kind's HTTP fingerprints
    /// besides the six default ones (ADR 0134), sorted.
    #[serde(default)]
    pub fingerprint_exclude_headers: Vec<String>,
    /// Query-parameter names left out of them, sorted.
    #[serde(default)]
    pub fingerprint_exclude_query: Vec<String>,
    pub blob_threshold_bytes: u64,
    pub upload_bytes: u64,
    pub blob_bytes_per_actor: u64,
    /// The bytes one turn's effects may record inline (ADR 0145).
    pub effect_bytes_per_turn: u64,
    /// Set in responses to `POST /v1/limits` (lsn 0 for dry runs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsn: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LimitsResponse {
    pub dry_run: bool,
    pub limits: LimitsView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LimitsListResponse {
    pub limits: Vec<LimitsView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretSetRequest {
    #[serde(flatten)]
    pub value: Payload,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretView {
    pub name: String,
    pub version: u64,
    /// Hex of the keyed version hash; never the value.
    pub version_hash: String,
    pub created_wall_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretResponse {
    pub dry_run: bool,
    /// Absent for dry runs.
    pub secret: Option<SecretView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretsResponse {
    pub secrets: Vec<SecretView>,
    /// Configured bindings, including names whose value has never been observed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<SecretLinkView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretDeleteRequest {
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretDeleted {
    pub name: String,
    pub versions: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretDeleteResponse {
    pub dry_run: bool,
    pub deleted: SecretDeleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretLinkRequest {
    pub backend: String,
    pub r#ref: String,
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /v1/secrets/{name}/restore` (ADR 0177): the exact value of a
/// recorded version that this node lacks. A linked secret's version comes
/// back as its scrub-only copy (ADR 0142), which no turn, read or answer
/// uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretRestoreRequest {
    /// Kronik's version number, as `secret history` and the daemon's log
    /// (`failed_version`) name it.
    pub version: u64,
    #[serde(flatten)]
    pub value: Payload,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    /// Checks that the version qualifies, not the value, which may be
    /// omitted, and writes nothing.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretRestoreResponse {
    pub dry_run: bool,
    /// The version, as the log records it.
    pub secret: SecretView,
    /// Whether the node can again remove every recorded secret value from
    /// what it shows. False while another recorded version is missing, or
    /// while the rebuild has not finished: `kronik secret backends` shows
    /// it.
    pub inventory_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretRefreshRequest {
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretLinkView {
    pub name: String,
    /// Empty means an explicit unlink back to the built-in store.
    pub backend: String,
    pub r#ref: String,
    pub binding: String,
    pub canonical_ref: String,
    pub generation: u64,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretLinkResponse {
    pub dry_run: bool,
    pub link: SecretLinkView,
    pub lsn: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretVersionPhase {
    Reserved,
    Active,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretVersionView {
    pub name: String,
    pub version: u64,
    pub version_hash: String,
    pub hash_revision: u32,
    pub backend: String,
    pub source_version: String,
    pub r#ref: String,
    pub binding: String,
    pub canonical_ref: String,
    pub link_generation: u64,
    pub phase: SecretVersionPhase,
    pub deleted: bool,
    pub created_wall_ms: u64,
    pub token_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretHistoryResponse {
    pub name: String,
    pub versions: Vec<SecretVersionView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretBackendView {
    pub id: String,
    pub kind: String,
    pub binding: String,
    pub configured: bool,
    pub inventory_complete: bool,
    /// When this node last got an answer from the backend (wall clock, ms).
    /// Absent before its first answer, and for `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_ms: Option<u64>,
    /// When a request of this node to the backend last failed (wall clock,
    /// ms). Absent when none has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_ms: Option<u64>,
    /// How it failed: `unavailable`, `denied`, `not_found`, `version_gone`
    /// or `invalid`. Never a provider's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Names linked to the backend that have no value an effect could use
    /// now: the next effect that needs one asks the backend, and fails with
    /// SECRET_UNAVAILABLE while it does not answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncached: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretBackendsResponse {
    pub backends: Vec<SecretBackendView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeysRewrapRequest {
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeysChangeResponse {
    pub dry_run: bool,
    pub keys: kronik_privacy::key_source::KeyStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Compensation {
    pub message_id: String,
    /// pending, dead_letter or done.
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Orphan {
    /// The callee.
    pub actor: String,
    /// The callee's turn that made the change.
    pub turn_id: String,
    pub caller: String,
    pub caller_turn_id: String,
    pub call_message_id: String,
    pub compensation: Option<Compensation>,
    pub resolved_turn_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OrphansResponse {
    pub orphans: Vec<Orphan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Timer {
    /// Decimal string: the u64 does not fit a JSON number exactly.
    pub id: String,
    pub due_ms: u64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TimersResponse {
    pub timers: Vec<Timer>,
}

/// A secret version an effect used (M23): what the effect's recorded request
/// holds of the secret. A secret is a handle: the log and this view know its
/// name, its version and a keyed hash of the version, never the value (I8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EffectSecret {
    /// The secret's name, such as `stripe-key`.
    pub name: String,
    /// The version the name resolved to when the effect ran: 1, 2, ... per
    /// name. At most 2^53 - 1, so exact in a JSON number.
    pub version: u64,
    /// The first 8 hex characters of the version's keyed hash (`kronik
    /// secret list` shows all 32): enough to tell versions apart and to find
    /// the row in `kronik secret history`.
    pub version_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EffectSummary {
    pub ordinal: u32,
    pub kind: String,
    pub target: String,
    /// ok, denied, network, timeout, too_large, outcome_unknown, not_found,
    /// rejected, failed, reentrant, closed (M24).
    pub status: String,
    pub delivery: Option<String>,
    pub error: Option<String>,
    /// For denied effects: the exact command that grants the capability.
    pub hint: Option<String>,
    /// In history, for an HTTP effect: the request's method, host and path,
    /// such as `POST api.example.com/hooks`. Omitted otherwise, and when the
    /// request is sealed for a data subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
    /// The secret versions the effect used, each once, in the order of first
    /// use: the secrets in an HTTP effect's headers, or the one secret of a
    /// `crypto.*` effect or a `secret.reveal`. A rotation shows as a higher
    /// version in a later turn, while earlier turns keep theirs. Never a
    /// value. Omitted when the effect used no secret (a denied one resolved
    /// none) and, like `request`, when the request is sealed for a data
    /// subject, also after the subject is erased.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<EffectSecret>,
    /// Fork turns only: how the effect was answered, `exact`,
    /// `approximate`, `synthetic` or `forked` (a copy of a foreign actor,
    /// M14). Absent for production and live effects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounding: Option<String>,
    /// Synthetic fork effects only: the simulator that answered (`stub`,
    /// `contract`, `neighbor`, `model`, `fail-closed`, `placeholder`; M12). Absent for a
    /// fork turn recorded before M12.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator: Option<String>,
}

fn default_mode() -> String {
    "both".into()
}

fn default_sample() -> f64 {
    1.0
}

/// Replay options shared by fork replay and propose.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayOptions {
    /// `isolated`, `continuous` or `both`.
    #[serde(default = "default_mode")]
    pub mode: String,
    /// The isolated sample, in (0, 1].
    #[serde(default = "default_sample")]
    pub sample: f64,
    #[serde(default)]
    pub ignore_headers: Vec<String>,
    #[serde(default)]
    pub ignore_json_paths: Vec<String>,
    /// Isolated replay workers (default: the machine's cores, at most 16).
    /// A count above the room the daemon's instance pool has for the workers
    /// and their calls is clamped to that room; the diff does not depend on it.
    #[serde(default)]
    pub threads: Option<usize>,
    /// Canned answers for effects without a recording (synthetic
    /// grounding): `[{"method", "url_prefix", "status", "headers",
    /// "body"} | {"url_prefix", "error": "network" | "timeout" |
    /// "too-large" | "denied"}]`.
    #[serde(default)]
    #[schemars(with = "Vec<serde_json::Map<String, serde_json::Value>>")]
    pub stubs: Vec<kronik_fork::stubs::StubRule>,
    /// A fork without access to the privacy keys (propose; a plain fork
    /// keeps the flag it was created with).
    #[serde(default)]
    pub no_pii: bool,
    /// Simulator configuration for this replay only, per target: `[{"target",
    /// "stubs", "contract", "neighbor", "model"}]`, each replacing main's
    /// configuration as of the fork point (I5; the fields of `PUT
    /// /v1/simulators/{target}`). Recorded in the diff's options.
    #[serde(default)]
    #[schemars(with = "Vec<serde_json::Map<String, serde_json::Value>>")]
    pub simulator_overrides: Vec<kronik_fork::simulators::SimulatorOverride>,
}

/// `at`: an LSN (shard 0 in a cluster), `"now"`, or an RFC 3339 logical time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ForkPoint {
    Lsn(u64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForkCreateRequest {
    pub at: ForkPoint,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub no_pii: bool,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForkInfo {
    pub name: String,
    pub fork_lsn: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    pub no_pii: bool,
    pub proposal_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForkCreateResponse {
    pub dry_run: bool,
    pub fork: ForkInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForkEntry {
    pub name: String,
    pub fork_lsn: u64,
    pub head_lsn: u64,
    pub proposal_id: Option<String>,
    pub verified_through_lsn: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    /// The saved whole-cluster diff's hash, once replay finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForksResponse {
    pub forks: Vec<ForkEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForkDeleteResponse {
    pub dry_run: bool,
    pub deleted: String,
}

/// `POST /v1/previews` (M11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreviewCreateRequest {
    /// The proposal whose code the preview runs.
    pub proposal: String,
    /// How long the preview lives, in milliseconds [default: `[fork]
    /// preview_ttl`, 24 h].
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    /// A preview without access to personal data; always so for a caller
    /// without pii:read, and when the proposal has it.
    #[serde(default)]
    pub no_pii: bool,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// A preview fork: where its requests go and when it expires.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreviewInfo {
    /// The fork's name, `v-<12 hex>`.
    pub id: String,
    pub proposal: String,
    /// `<scheme>://<id>.<preview_domain>/` with `[gateway] preview_domain`,
    /// else `<scheme>://<gateway host>/__preview/<id>/`; `https` when the
    /// gateway serves TLS, else `http`.
    pub url: String,
    pub fork_lsn: u64,
    pub no_pii: bool,
    /// Wall-clock Unix milliseconds after which it is deleted.
    pub expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreviewCreateResponse {
    pub dry_run: bool,
    pub preview: PreviewInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreviewsResponse {
    pub previews: Vec<PreviewInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreviewDeleteResponse {
    pub dry_run: bool,
    pub deleted: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ForkDeployResponse {
    pub dry_run: bool,
    pub fork: String,
    pub deployment: DeploymentKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayRequest {
    /// Inclusive upper bound on main (shard 0 in a cluster). Defaults to HEAD.
    #[serde(default)]
    pub to_lsn: Option<u64>,
    #[serde(flatten)]
    pub options: ReplayOptions,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayResponse {
    pub fork: String,
    /// The diff's summary (§5.1).
    #[schemars(schema_with = "crate::openapi::diff_summary")]
    pub summary: serde_json::Value,
    pub diff_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProposeRequest {
    pub wasm_base64: Vec<String>,
    /// A name per component, such as its file name, used in error
    /// messages (M9); optional.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Duration back from the newest root input across all shards.
    #[serde(default)]
    pub window_ms: Option<u64>,
    /// A main LSN (shard 0 in a cluster) instead of a duration.
    #[serde(default)]
    pub at: Option<u64>,
    #[serde(flatten)]
    pub options: ReplayOptions,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
    /// Return at once with the `running` proposal; the replay runs on in
    /// the daemon (M10). Not with `dry_run`.
    #[serde(default, rename = "async")]
    pub run_async: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProposalInfo {
    pub id: String,
    pub fork: String,
    /// `running`, `evaluated`, `approved`, `promoted`, `rejected`, `stale`
    /// or `failed`.
    pub status: String,
    pub fork_lsn: u64,
    pub verified_through_lsn: u64,
    pub diff_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    /// The policy evaluation (§7); null while `running`.
    #[schemars(schema_with = "crate::openapi::policy_evaluation_or_null")]
    pub policy: serde_json::Value,
    /// The diff's summary (§5.1); null while `running`.
    #[schemars(schema_with = "crate::openapi::diff_summary_or_null")]
    pub summary: serde_json::Value,
    /// The code the proposal switches: one entry per changed actor kind.
    pub kinds: Vec<DeploymentKind>,
    /// Components of the request whose code main already ran: skipped, not
    /// in the fork's code (M9).
    #[serde(default)]
    pub unchanged: Vec<DeploymentKind>,
    #[serde(default)]
    pub approval_requests: Vec<ApprovalRequestInfo>,
    /// Completed approvals from the log, including the authenticated audit caller.
    #[serde(default)]
    pub approvals: Vec<ReviewedApproval>,
    /// Limits on verification, such as retention cutting the window short
    /// or a saved partial proposal covering only shard 0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// While `running`: how far the replay has come (M10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ProposalProgress>,
    /// When `failed`: why, as the error JSON (M10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::error_schema")]
    pub error: Option<serde_json::Value>,
    /// A rollback via replay (M13): what it rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebase: Option<RebaseView>,
}

/// Root inputs replayed so far and to replay, per replay mode (0 and 0 for
/// a mode that does not run, or has not counted its inputs yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProposalProgress {
    pub isolated_done: u64,
    pub isolated_total: u64,
    pub continuous_done: u64,
    pub continuous_total: u64,
}

/// What a rebase proposal rolls back (M13).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RebaseView {
    pub rolled_back_epoch: u64,
    /// The fork point: main's last LSN before the rolled-back deployment.
    pub base_lsn: u64,
    /// External effects of the rolled-back code the old code would not
    /// have made (the diff's `irreversible`).
    pub irreversible_effects: u64,
    /// The `StateRebase` switch, once promoted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_lsn: Option<u64>,
}

/// `POST /v1/deployments/{epoch}/rebase`: a rollback via replay (M13).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct RebaseRequest {
    /// `continuous` (default) or `both`; the switch needs continuous replay.
    #[serde(default)]
    pub mode: Option<String>,
    /// Isolated replay workers, for `both`; clamped like a replay's.
    #[serde(default)]
    pub threads: Option<usize>,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

/// The switch of a rollback via replay (M13).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RebaseSwitchInfo {
    /// The `StateRebase` record (0 for a dry run).
    pub lsn: u64,
    pub base_lsn: u64,
    /// The replayed turns that became main's state.
    pub turns: u64,
    pub irreversible_effects: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProposeResponse {
    pub dry_run: bool,
    pub proposal: ProposalInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProposalsResponse {
    pub proposals: Vec<ProposalInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalInfo {
    pub proposal_id: String,
    pub diff_hash: String,
    pub verified_through_lsn: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    pub lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewedApproval {
    pub lsn: u64,
    pub diff_hash: String,
    pub verified_through_lsn: u64,
    /// Present only when the windows of this exact approval are still available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    pub token_id: String,
    pub reason: String,
    pub wall_time_ms: u64,
    /// Present only with pii:read and a stored protected identity; legacy approvals omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_identity: Option<VerifiedApprovalIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerifiedApprovalIdentity {
    Verified { issuer: String, subject: String },
    Erased,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApproveResponse {
    pub dry_run: bool,
    pub approval: ApprovalInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SwitchInfo {
    pub epoch: u64,
    pub lsn: u64,
    /// 0 means "at its own LSN".
    pub effective_lsn: u64,
    pub verified_through_lsn: u64,
    /// Root inputs after verification and before the switch. On a cluster this
    /// counts shard 0 only; each shard records its own gap in its Deployment.
    pub unverified_inputs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    /// Hash of the whole-cluster diff evaluated after catch-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_hash: Option<String>,
    pub kinds: Vec<DeploymentKind>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PromoteResponse {
    pub dry_run: bool,
    pub deployment: SwitchInfo,
    #[schemars(schema_with = "crate::openapi::policy_evaluation")]
    pub policy: serde_json::Value,
    /// Set for a rollback via replay (M13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebase: Option<RebaseSwitchInfo>,
    /// What the operator should know about the switch, such as a kind whose
    /// new code does not handle connections while it holds open ones (M24).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RollbackResponse {
    pub dry_run: bool,
    pub deployment: SwitchInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WatchRequest {
    /// How long to watch after the deployment, and how long the window
    /// before it is that the metrics are compared with, in milliseconds:
    /// more than 0 and at most 86400000 (24h).
    pub for_ms: u64,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
    /// Return at once with the `watching` watch; it runs on in the daemon.
    /// Not with `dry_run`.
    #[serde(default, rename = "async")]
    pub run_async: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WatchResponse {
    pub dry_run: bool,
    /// In a dry run: the current metrics, and in `triggered` (with `lsn`
    /// 0) the guards that would fire now.
    pub watch: WatchInfo,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WatchesResponse {
    pub watches: Vec<WatchInfo>,
}

/// A watch of a deployment (M11).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WatchInfo {
    /// `w-` and 12 hex characters.
    pub id: String,
    /// The watched deployment's epoch and the LSN of its record.
    pub epoch: u64,
    pub deployment_lsn: u64,
    pub for_ms: u64,
    /// Logical time where the window after the deployment starts.
    pub deployment_time_ms: u64,
    /// `watching`, `done` (the window passed), `rolled_back`, `superseded`
    /// (a later deployment of its kinds replaced the watched one; nothing
    /// acted), `stopped` or `failed`.
    pub status: String,
    pub reason: String,
    pub token_id: String,
    pub created_ms: u64,
    /// The guards that fired, in order. Each fires once; a guard that could
    /// not be evaluated also alerts once, with a reason starting "the
    /// guard could not be evaluated: ".
    pub triggered: Vec<WatchTriggered>,
    /// The metrics of the last evaluation (the CEL variable `guard`);
    /// null before the first.
    pub metrics: Option<GuardMetrics>,
    /// When `failed`: why, as the error JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::error_schema")]
    pub error: Option<serde_json::Value>,
    /// When `stopped`: who stopped it and why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<WatchStopped>,
}

/// `kronik watches stop`'s audit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WatchStopped {
    pub token_id: String,
    pub reason: String,
    pub wall_time_ms: u64,
}

/// A guard that fired: its `GuardTriggered` record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WatchTriggered {
    pub guard: String,
    /// `alert` or `rollback`.
    pub action: String,
    /// `alerted`, `rolled_back`, `rollback_refused_schema` or
    /// `rollback_failed`.
    pub outcome: String,
    /// The `GuardTriggered` record's LSN.
    pub lsn: u64,
    /// The rollback deployment's epoch; 0 without one.
    pub rollback_epoch: u64,
    pub reason: String,
}

/// What a guard sees: the deployment's kinds' turns after it and in the
/// equally long window before it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GuardMetrics {
    pub epoch: u64,
    pub kinds: Vec<String>,
    /// A rollback would move a schema version back: guards alert instead.
    pub schema_changed: bool,
    /// Logical time of the window after the deployment seen so far.
    pub observed_ms: u64,
    pub before: GuardWindowMetrics,
    pub after: GuardWindowMetrics,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GuardWindowMetrics {
    pub turns: u64,
    /// Turns whose outcome is not committed.
    pub failed: u64,
    /// `failed / turns`; 0 without turns.
    pub error_rate: f64,
    pub latency_p50_ms: f64,
    pub latency_p99_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyResponse {
    pub rules_toml: String,
    pub epoch: u64,
    pub default: bool,
    /// The guards `kronik watch` evaluates (M11). The policy's own when its
    /// file has a `guard` key (`guard = []`: none), else the defaults.
    pub guards: Vec<PolicyGuard>,
    /// `guards` are the default guards: the policy has no `guard` key.
    pub default_guards: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyGuard {
    pub name: String,
    pub when: String,
    /// `alert` or `rollback`.
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicySetRequest {
    /// At most 64 KiB of UTF-8 and 64 rules and guards combined.
    pub rules_toml: String,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicySetResponse {
    pub dry_run: bool,
    pub epoch: u64,
    pub lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyTestRequest {
    /// Rules to test; the rules in force when absent.
    /// At most 64 KiB of UTF-8 and 64 rules and guards combined.
    #[serde(default)]
    pub rules_toml: Option<String>,
    /// The proposal (or fork) whose diff is evaluated.
    pub proposal: String,
}

/// One node of a causal tree (`GET /v1/turns/{id}/trace`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceNode {
    pub turn_id: String,
    pub actor: String,
    pub input: InputSummary,
    pub outcome: Outcome,
    /// The blob references the turn carries (M25/M26), as in `TurnSummary`;
    /// absent when it has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<BlobReference>,
    pub children: Vec<TraceNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceRoot {
    pub lsn: u64,
    pub root_id: String,
    pub input: InputSummary,
    /// The blob references the root turn carries (M25/M26); absent when it
    /// has none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<BlobReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceResponse {
    pub turn: TurnSummary,
    pub actor: String,
    /// The tree's root input (absent when it is outside the log).
    pub root: Option<TraceRoot>,
    /// From the root input down to the turn's parent.
    pub ancestors: Vec<TurnSummary>,
    /// What the turn caused, as a tree (at most 1000 turns).
    pub descendants: Vec<TraceNode>,
    /// Whether a bound left turns of the tree out; `truncated_by` names it.
    pub truncated: bool,
    /// The bounds that left turns out; absent when none did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_by: Vec<TraceBound>,
}

/// A bound that left turns out of a trace (`TraceResponse::truncated_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceBound {
    /// The turn caused more than 1000 turns: `descendants` holds the first
    /// 1000, each turn's children in log order.
    Descendants,
    /// The causal tree has more turns than a trace reads: the 2000 nearest
    /// the turn in the log and the root input. `ancestors` and `descendants`
    /// leave out the turns beyond them.
    Turns,
}

/// A turn run in a fork (`POST /v1/forks/{name}/actors/{kind}/{key}/messages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForkTurnResponse {
    pub fork: String,
    pub turn_id: String,
    pub outcome: Outcome,
    pub reply: Option<Reply>,
    pub effects: Vec<EffectSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalRequestInfo {
    pub lsn: u64,
    pub command: String,
    pub token_id: String,
    pub reason: String,
    /// No approval followed it yet.
    pub pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalRequest {
    pub proposal_id: String,
    pub diff_hash: String,
    pub verified_through_lsn: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::openapi::cluster_coverage")]
    pub cluster: Option<ClusterCoverage>,
    pub lsn: u64,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestApprovalResponse {
    pub dry_run: bool,
    pub request: ApprovalRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenCreateRequest {
    /// A lowercase letter, then up to 62 lowercase letters, digits and
    /// dashes; never reused.
    pub name: String,
    /// `read`, `fork`, `propose`, `approve`, `promote`, `operate`,
    /// `pii:read`, `admin`; `read`, `fork` and `propose` when absent.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenView {
    pub name: String,
    /// How the token's actions are recorded: `token:<name>`.
    pub token_id: String,
    pub scopes: Vec<String>,
    pub created_wall_ms: u64,
    /// The caller that created it.
    pub created_by: String,
    pub reason: String,
    pub revoked: bool,
    pub revoked_wall_ms: Option<u64>,
    pub revoked_by: Option<String>,
    pub revoke_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenCreateResponse {
    pub dry_run: bool,
    pub token: TokenView,
    /// The bearer token. It is returned only here, once, and never stored;
    /// absent for dry runs.
    pub secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokensResponse {
    pub tokens: Vec<TokenView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenRevokeRequest {
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenRevokeResponse {
    pub dry_run: bool,
    pub token: TokenView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotCreateRequest {
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotEntry {
    /// `<branch>-<lsn>`.
    pub id: String,
    /// The state is exactly the log's through this LSN.
    pub lsn: u64,
    pub created_wall_ms: u64,
    pub engine_version: String,
    /// The files' total size.
    pub bytes: u64,
    /// `interval`, `shutdown` or `manual`.
    pub reason: String,
    /// BLAKE3 over the materialized state at `lsn` (m6-storage §8).
    pub state_hash: String,
    /// True when `<data_dir>/ship.json` records this LSN and manifest digest.
    /// False when shipping is off or the snapshot has not been uploaded.
    /// Missing on an older response decodes as false.
    #[serde(default)]
    pub shipped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotsResponse {
    /// Newest first.
    pub snapshots: Vec<SnapshotEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotCreateResponse {
    pub dry_run: bool,
    /// The snapshot's LSN (for a dry run: the applied LSN it would take).
    pub lsn: u64,
    pub snapshot: Option<SnapshotEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IntegrityResponse {
    pub applied_lsn: u64,
    /// BLAKE3 over the materialized state (m6-storage §8).
    pub state_hash: String,
    /// The first LSN the log still holds (retention deletes older segments).
    pub log_first_lsn: u64,
    /// BLAKE3 over the records `log_first_lsn..=through_lsn` (LSN, kind and
    /// encoded record of each).
    pub log_hash: String,
    /// The last LSN `log_hash` covers: `applied_lsn`, or the `through`
    /// asked for. An older response that omits it decodes as 0.
    #[serde(default)]
    pub through_lsn: u64,
    /// `[retention] history` in milliseconds. Zero when the node has no
    /// storage config (`Node::start` with `storage: None`, including DST).
    /// `start_local` and `kronik serve` always install one; the default is
    /// 7 days. An older response that omits the field decodes as 0.
    #[serde(default)]
    pub retention_history_ms: u64,
    /// Newest record's logical time (`time_hwm`). Zero when the node has
    /// no storage config, or when nothing has advanced logical time.
    #[serde(default)]
    pub newest_logical_time_ms: u64,
    /// Forks whose turn logical time is strictly before this are outside
    /// the window. Zero when the node has no storage config.
    #[serde(default)]
    pub retention_cutoff_ms: u64,
    /// Subjects with sealed values (in the state or the log) whose key the
    /// privacy keystore lacks and that were not erased: those values can't
    /// be read (`KEYSTORE_INCOMPLETE`). Empty on a healthy node. Only a
    /// caller with `pii:read` gets the ids; for any other caller it is
    /// empty, and `keys_missing_count` says how many there are (#1518).
    #[serde(default)]
    pub keys_missing: Vec<String>,
    /// How many subjects lack a key, for every caller: zero on a healthy
    /// node. An older response that omits the field decodes as 0.
    #[serde(default)]
    pub keys_missing_count: u64,
}

/// `GET /v1/audit`: native log positions or the actual metadata audit cut.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum AuditResponse {
    Member(MemberAuditResponse),
    Native(NativeAuditResponse),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NativeAuditResponse {
    pub lines: Vec<kronik_otel::audit::Line>,
    /// The `from` of the next page; absent at the applied LSN.
    pub next: Option<u64>,
    pub applied_lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MemberAuditResponse {
    pub source: kronik_core::ids::SourcePos,
    pub covered_from: u64,
    pub next: Option<u64>,
    pub lines: Vec<kronik_otel::audit::Line>,
}

impl<'de> Deserialize<'de> for AuditResponse {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        if value.get("source").is_some() || value.get("covered_from").is_some() {
            if value.get("applied_lsn").is_some() {
                return Err(serde::de::Error::custom(
                    "metadata audit pages cannot contain a native applied LSN",
                ));
            }
            let page: MemberAuditResponse =
                serde_json::from_value(value).map_err(serde::de::Error::custom)?;
            let kronik_core::ids::SourcePos::Metadata { index } = page.source else {
                return Err(serde::de::Error::custom(
                    "a member audit page requires its metadata source",
                ));
            };
            if index == 0
                || index > i64::MAX as u64
                || page.covered_from == 0
                || page.covered_from > i64::MAX as u64
                || page.covered_from > index + 1
                || page
                    .next
                    .is_some_and(|next| next < page.covered_from || next > index)
            {
                return Err(serde::de::Error::custom(
                    "metadata audit coverage or next page is outside its actual cut",
                ));
            }
            Ok(Self::Member(page))
        } else {
            serde_json::from_value(value)
                .map(Self::Native)
                .map_err(serde::de::Error::custom)
        }
    }
}

impl JsonSchema for AuditResponse {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "AuditResponse".into()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let native = generator.subschema_for::<NativeAuditResponse>();
        let member = generator.subschema_for::<MemberAuditResponse>();
        schemars::Schema::from(serde_json::Map::from_iter([(
            "oneOf".into(),
            serde_json::json!([
                {"allOf":[member,{"not":{"required":["applied_lsn"]},"properties":{
                    "source":{"properties":{"kind":{"const":"metadata"},"index":{"minimum":1,"maximum":i64::MAX}},
                        "required":["kind","index"]},
                    "covered_from":{"minimum":1,"maximum":i64::MAX},
                    "next":{"anyOf":[{"type":"null"},{"type":"integer","minimum":1,"maximum":i64::MAX}]}
                }}]},
                {"allOf":[native,{"not":{"anyOf":[{"required":["source"]},{"required":["covered_from"]}]}}]}
            ]),
        )]))
    }
}

/// `GET /v1/export`: every export stream of the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportStatusResponse {
    pub streams: Vec<ExportStream>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportStream {
    /// `traces` or `audit`.
    pub name: String,
    pub enabled: bool,
    /// The sink's or endpoint's scheme and host only (never a path, query
    /// or credentials); empty when not configured.
    pub sink: String,
    /// The last LSN the sink acknowledged.
    pub cursor: u64,
    pub applied_lsn: u64,
    /// `applied_lsn - cursor` while enabled, else 0.
    pub lag: u64,
    /// Wall-clock milliseconds of the last delivered batch since the start.
    pub last_success_wall_ms: Option<u64>,
    /// While there is lag: milliseconds since the last delivered batch, or
    /// since the stream started without one. `kronik doctor` warns on it.
    #[serde(default)]
    pub stalled_ms: Option<u64>,
    /// The last failure's code (`http_503`, `connect`, `timeout`, ...),
    /// never its text.
    pub last_error: Option<String>,
    /// Ranges retention deleted before the stream read them, since the
    /// start.
    pub gaps: u64,
}

/// `POST /v1/export/{stream}/rewind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportRewindRequest {
    /// Resend the records after this LSN; at most the stream's cursor, and
    /// not before the first retained record (`AUDIT_RANGE_GONE`).
    pub to: u64,
    /// Required: missing or blank answers REASON_REQUIRED.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportRewindResponse {
    pub dry_run: bool,
    pub stream: String,
    /// The cursor before the rewind.
    pub from: u64,
    pub to: u64,
}

/// A long-lived WebSocket or SSE connection (M24,
/// docs/design/m24-connections.md §12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Connection {
    /// `c-` and 32 lowercase hex characters.
    pub id: String,
    /// Its owner, as `kind/key`: the actor whose open turn accepted it.
    pub actor: String,
    /// `websocket` or `sse`.
    pub protocol: String,
    /// The route pattern that it opened on.
    pub route: String,
    /// `open`; `closing` (its owner, the host or the operator closed it, and
    /// its close input is not recorded yet); or `closed`.
    pub state: String,
    pub opened: ConnectionOpened,
    /// Its close input, once recorded.
    pub closed: Option<ConnectionClosed>,
    pub frames: ConnectionFrames,
    /// While this node holds it.
    pub live: Option<ConnectionLive>,
    /// The connection's subject; only with `pii:read`.
    pub subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionOpened {
    /// The open turn that accepted it.
    pub turn_id: String,
    /// The open turn's logical time; null once retention removed it.
    pub logical_time_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionClosed {
    /// The close input's turn.
    pub turn_id: String,
    /// `client`, `actor` or `host`.
    pub initiator: String,
    /// `client`, `actor`, `restart`, `ping-timeout`, `too-large`,
    /// `slow-consumer`, `protocol`, `operator`, `rebase`, `abandoned` or
    /// `unavailable`.
    pub cause: String,
    /// The WebSocket close code received or sent.
    pub code: u32,
}

/// Counts of a connection's frames. Outgoing frames are `written`,
/// `queued`, `dropped` or `unknown` (docs/design/m24-connections.md §4.7):
/// after a restart nobody knows which of the frames before it were
/// written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionFrames {
    /// Frames from the client, recorded as inputs.
    #[serde(rename = "in")]
    pub incoming: u64,
    /// Frames to the client, recorded by its owner's turns.
    pub out: u64,
    pub written: u64,
    pub queued: u64,
    pub dropped: u64,
    pub unknown: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionLive {
    /// Outgoing bytes waiting for the client.
    pub queued_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionsResponse {
    pub connections: Vec<Connection>,
    /// Pass as `after` for the next page; null at the end.
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionCloseRequest {
    /// The close code: 1000, 1001, 1003, 1007, 1008, 1009, 1011, or 3000 to
    /// 4999. Default 1008.
    #[serde(default)]
    pub code: Option<u16>,
    /// The close frame's reason, which the client gets: at most 123 bytes.
    #[serde(default)]
    pub message: String,
    /// Required: missing or blank answers REASON_REQUIRED. Recorded in the
    /// close input's audit.
    #[serde(default)]
    #[schemars(!default, with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionCloseResponse {
    pub dry_run: bool,
    /// The connection: `closing` after a close, unchanged after a dry run.
    pub connection: Connection,
}

/// `GET /v1/blobs` (`kronik blobs status`, M25 §15).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobsStatusResponse {
    /// The node has a blob store, as every `kronik serve` does; a node
    /// embedded without one answers false and every count 0.
    pub enabled: bool,
    /// Blobs that a record within retention or the state references (not
    /// erased), and their bytes.
    pub indexed: u64,
    pub indexed_bytes: u64,
    /// Records at or after this LSN keep their blobs (the lowest of the
    /// log's first LSN, each fork's point + 1 and each replay's floor).
    pub floor: Option<u64>,
    /// Leases held in the daemon's memory: turns, uploads, streams, downloads, replays.
    pub leases: u64,
    /// Free bytes of the data directory's file system.
    pub free_bytes: Option<u64>,
    /// `[blobs] disk_reserve` in bytes; below it new blobs are refused.
    pub reserve_bytes: u64,
    pub below_reserve: bool,
    /// The collector's last pass that deleted, since the daemon started.
    pub last_gc: Option<BlobGcSummary>,
}

/// One pass of the blob collector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobGcSummary {
    /// Blob files in main's store after the pass, and their bytes.
    pub objects: u64,
    pub bytes: u64,
    /// Files it deleted, and their bytes.
    pub deleted: u64,
    pub deleted_bytes: u64,
    /// Files without a root that the next pass deletes if they still have
    /// none.
    pub candidates: u64,
    /// The floor of the pass.
    pub floor: u64,
}

/// What keeps a blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobRootEntry {
    /// `log` (a record at or after the floor), `held` (an actor holds it),
    /// `pin` (a row of the state), `snapshot`, `fork` or `lease`.
    pub kind: String,
    /// `held`: the actor, `kind/key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// `log`: the last record that references it; `held`: the record that
    /// made the actor hold it; `pin`: the record that set the pin;
    /// `snapshot`: the snapshot's LSN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsn: Option<u64>,
    /// `log`: the floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<u64>,
    /// `pin`: the row that carries it: `message` (queued), `timer`,
    /// `dead-letter`, `saved-response`, `saved-call` (a call's saved
    /// outcome), `open-turn` or `open-effect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// `pin`: the row: `kind/key/idempotency key`, an execution id, or
    /// `execution id/ordinal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// `fork`: its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork: Option<String>,
}

/// `GET /v1/blobs/{hash}` (`kronik blobs inspect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobInspectResponse {
    pub hash: String,
    /// `live`, `erased` (its subject was erased), `missing` (referenced,
    /// not in the store: BLOB_MISSING) or `loose` (in the store, never
    /// referenced: the collector deletes it).
    pub state: String,
    /// From the index, when a record referenced it.
    pub size: Option<u64>,
    /// Its subject: null without `pii:read`, and for a blob without one.
    pub subject: Option<String>,
    pub key_version: Option<u32>,
    /// The first and last records that referenced it.
    pub first_ref_lsn: Option<u64>,
    pub last_ref_lsn: Option<u64>,
    /// Its frames are encrypted (privacy mode), when the file was opened.
    pub sealed: Option<bool>,
    /// The file's bytes on disk.
    pub file_bytes: Option<u64>,
    /// What keeps it; empty for a blob the collector deletes.
    pub roots: Vec<BlobRootEntry>,
    /// With `verify=true`: whether the whole file checked out.
    pub verified: Option<bool>,
    pub verify_error: Option<String>,
}

/// One blob file without a root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobGcEntry {
    pub hash: String,
    /// `loose` (no record ever referenced it), `released` (its last holder
    /// released it, and that record is below the floor), `out-of-retention`
    /// (its last reference is below the floor) or `erased`.
    pub reason: String,
    /// The actor (`kind/key`) that released it last, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_by: Option<String>,
    /// From the index, when a record referenced it.
    pub size: Option<u64>,
    /// The file's bytes on disk.
    pub bytes: u64,
    /// Null without `pii:read`.
    pub subject: Option<String>,
    pub last_ref_lsn: Option<u64>,
    /// The previous pass found it without a root too: the next pass
    /// deletes it.
    pub candidate: bool,
}

/// `GET /v1/blobs/gc` (`kronik blobs gc --dry-run`): every blob file of
/// main's store without a root now, ignoring the two-pass grace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobGcPlanResponse {
    /// The node has a blob store (as in `GET /v1/blobs`).
    pub enabled: bool,
    pub blobs: Vec<BlobGcEntry>,
    /// How many, and their bytes.
    pub count: u64,
    pub bytes: u64,
    pub floor: Option<u64>,
    /// Files with a root.
    pub kept: u64,
    /// With `verify=true`: the differences between the index's pins and the
    /// rows they mirror, recomputed from those rows. Always empty unless
    /// the index is wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<Vec<BlobPinDriftEntry>>,
}

/// A difference between the index's pins and the rows they mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobPinDriftEntry {
    pub hash: String,
    /// The row's kind: `message`, `timer`, `dead-letter`, `saved-response`,
    /// `saved-call`, `open-turn` or `open-effect`.
    pub source: String,
    /// The row, as `kronik blobs inspect` shows a pin's owner.
    pub owner: String,
    /// `missing`: the row references the blob and no pin keeps it, so the
    /// collector could delete it under the row; `extra`: a pin no row
    /// accounts for, which keeps the blob too long.
    pub problem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobGcRequest {
    #[schemars(with = "crate::openapi::MutationReason")]
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
    /// Delete every file without a root now, without the grace of a pass.
    #[serde(default)]
    pub immediate: bool,
}

/// `POST /v1/blobs/gc` (`kronik blobs gc`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlobGcResponse {
    pub dry_run: bool,
    /// The node has a blob store (as in `GET /v1/blobs`).
    pub enabled: bool,
    /// Files deleted (a dry run: that a pass now would delete), and their
    /// bytes.
    pub deleted: u64,
    pub bytes: u64,
    /// Files without a root kept for the next pass.
    pub candidates: u64,
    /// Blob files left in main's store.
    pub objects: u64,
    pub floor: Option<u64>,
}
