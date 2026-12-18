//! Signed delivery from actual actor sources, using the same durable M28
//! cursor, replay generations, prepared bodies, immutable secret pin and Net.

use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use kronik_core::authority::AuthLease;
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::{SourcePos, hex};
use kronik_log::{Committed, MetadataWebhookKeyChange};
use kronik_otel::{
    audit::Mapper,
    cursor::{Cursors, Entry, Generation},
    follow::{self, Delivery, Sink, Stream},
    http,
};
use kronik_proto::log::v1 as pb;
use kronik_sched::{
    Node, ShardReader,
    scrub::LogScrubber,
    secrets::{CertifiedSecretSnapshot, SecretSnapshotPublication},
};
use serde::{Deserialize, Serialize};

use crate::events::{self, Event, Identity, Position, ResumeCursor};

/// v3 adds `subindex`, how far a record's delivery went in pages (#1634).
const STATE_SCHEMA: &str = "kronik.webhook-state/v3";
/// Still loaded, as a state at a record boundary.
const STATE_SCHEMA_V2: &str = "kronik.webhook-state/v2";
pub const SIGNATURE_VERSION: &str = "v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretVersion {
    pub name: String,
    pub version: u64,
    pub branch: String,
    pub version_hash: [u8; 16],
    pub hash_revision: u32,
    pub backend: String,
    pub binding: String,
    pub reference: String,
    pub canonical_ref: String,
    pub link_generation: u64,
    pub source_version: String,
}

/// M23 resolves and asserts the complete immutable identity, returning only its MAC.
pub type Resolver = dyn Fn(
        SecretVersion,
        Vec<u8>,
        AuthLease,
    ) -> Pin<Box<dyn Future<Output = Result<[u8; 32], String>> + Send>>
    + Send
    + Sync;

#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub url: String,
    pub secret: SecretVersion,
}

pub fn validate_url(url: &str) -> Result<(), &'static str> {
    let uri = url.parse::<::http::Uri>().map_err(|_| "webhook_url")?;
    if uri
        .authority()
        .is_none_or(|authority| authority.as_str().contains('@'))
        || url.contains('#')
        || !(uri.scheme_str() == Some("https")
            || (uri.scheme_str() == Some("http") && http::is_loopback(url)))
    {
        return Err("webhook_config");
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedEvent {
    id: String,
    #[serde(with = "wire_body")]
    body: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum BatchSchema {
    #[serde(rename = "kronik.webhook-batch/v1")]
    V1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    schema: BatchSchema,
    pin: SecretVersion,
    source: SourcePos,
    through: SourcePos,
    generation: Generation,
    timestamp_ms: u64,
    events: Vec<PreparedEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: String,
    identity: Identity,
    /// Typed acknowledged coordinate. The same tag governs Entry's opaque u64.
    source: SourcePos,
    /// The acknowledged events of the record after `source`: its pages
    /// before the next one (#1634). Zero at a record boundary, and in v2.
    #[serde(default)]
    subindex: u32,
    url: String,
    secret: SecretVersion,
    #[serde(with = "pending")]
    pending: Option<Arc<Batch>>,
}

/// A prepared page of one record's events, and whether the record has
/// events after it (#1634). Only the batch is persisted.
///
/// Two are equal when they disclose the same, whatever their signing time.
/// A page that `deliver` has not persisted is prepared again with a later
/// time, and nothing was signed with the first one (#1994). A persisted page
/// is given back whole, so its retries keep its time.
#[derive(Clone, Debug)]
pub struct Prepared {
    batch: Arc<Batch>,
    more: bool,
}

impl PartialEq for Prepared {
    fn eq(&self, other: &Self) -> bool {
        let Batch {
            schema,
            pin,
            source,
            through,
            generation,
            timestamp_ms: _,
            events,
        } = self.as_ref();
        let theirs = other.as_ref();
        self.more == other.more
            && *schema == theirs.schema
            && *pin == theirs.pin
            && *source == theirs.source
            && *through == theirs.through
            && *generation == theirs.generation
            && *events == theirs.events
    }
}

impl AsRef<Batch> for Prepared {
    fn as_ref(&self) -> &Batch {
        &self.batch
    }
}

mod wire_body {
    use super::*;
    pub fn serialize<S: serde::Serializer>(body: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
        std::str::from_utf8(body)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Bytes, D::Error> {
        String::deserialize(deserializer).map(Bytes::from)
    }
}

mod pending {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        batch: &Option<Arc<Batch>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        batch.as_deref().serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Arc<Batch>>, D::Error> {
        Option::<Batch>::deserialize(deserializer).map(|batch| batch.map(Arc::new))
    }
}

pub struct Webhook {
    host: Host,
    mapper: Arc<Mapper>,
    stream: Arc<Stream>,
    cursors: Arc<Cursors>,
    resolver: Arc<Resolver>,
    state: State,
    /// The last gap this sink wrote an `audit.gap` line for, so that a
    /// rewind that crosses it again does not write a second one.
    recorded_gap: Option<(u64, u64)>,
}

struct Host {
    node: Arc<Node>,
    execution: AuthLease,
}

impl Host {
    fn env(&self) -> &Env {
        self.node.env()
    }

    fn execution(&self) -> &AuthLease {
        &self.execution
    }

    fn catalogue(
        &self,
    ) -> Result<(Arc<CertifiedSecretSnapshot>, SecretSnapshotPublication), ApiError> {
        self.node.native_secret_snapshot_with_publication()
    }

    /// The disclosure check of a pending batch. It reads no record, so it
    /// holds none of this node's segments (#1535).
    async fn capture_actor(&self, original: &AuthLease) -> Result<Arc<ShardReader>, String> {
        original
            .check()
            .map_err(|error| error.code.as_str().to_owned())?;
        let reader = tokio::select! {
            biased;
            () = original.cancelled() => return Err("execution_revoked".into()),
            reader = self.node.capture_disclosure_reader() => reader,
        }
        .map(Arc::new)
        .map_err(|error| error.code.as_str().to_owned())?;
        original
            .check()
            .map_err(|error| error.code.as_str().to_owned())?;
        Ok(reader)
    }

    async fn record_configuration(
        &self,
        change: MetadataWebhookKeyChange,
        binding: SourcePos,
    ) -> Result<(), String> {
        let details = [
            ("change".into(), "webhook.signing_key".into()),
            ("source".into(), events::domain(binding).into_owned()),
            ("from_version".into(), change.from_version.to_string()),
            ("to_version".into(), change.to_version.to_string()),
        ]
        .into();
        self.node
            .record_audit_event_authorized(
                "audit.config",
                &change.stream,
                details,
                pb::Audit {
                    token_id: "system".into(),
                    reason: "the configured webhook signing version changed".into(),
                    wall_time_ms: self.node.env().clock.wall_ms(),
                },
                self.execution.clone(),
            )
            .await
            .map_err(|_| "webhook_config_audit".to_owned())?;
        Ok(())
    }
}

fn at(source: SourcePos, coordinate: u64) -> SourcePos {
    match source {
        SourcePos::Actor { shard, .. } => SourcePos::Actor {
            shard,
            lsn: coordinate,
        },
        SourcePos::Metadata { .. } => SourcePos::Metadata { index: coordinate },
    }
}

/// Restore/status must inspect this durable tag, never infer a namespace from a name.
/// Untagged historical entries are actor-only, including untagged coordinate zero.
pub fn cursor_source(entry: &Entry) -> Result<SourcePos, ApiError> {
    if entry.state.is_null() || entry.state.get("source").is_none() {
        if entry
            .state
            .get("schema")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|schema| schema == STATE_SCHEMA || schema == STATE_SCHEMA_V2)
        {
            return Err(ApiError::new(
                ErrorCode::StorageCorrupt,
                "webhook cursor source is missing",
            ));
        }
        return Ok(SourcePos::Actor {
            shard: None,
            lsn: entry.lsn,
        });
    }
    let state = State::deserialize(&entry.state)
        .map_err(|_| ApiError::new(ErrorCode::StorageCorrupt, "invalid typed webhook cursor"))?;
    validate_state(&state, entry).map_err(|_| {
        ApiError::new(
            ErrorCode::StorageCorrupt,
            "invalid typed webhook source position",
        )
    })?;
    Ok(state.source)
}

fn validate_state(state: &State, entry: &Entry) -> Result<(), String> {
    state.identity.validate()?;
    if !valid_pin(&state.secret, &state.identity) {
        return Err("webhook_state".into());
    }
    if !(state.schema == STATE_SCHEMA || (state.schema == STATE_SCHEMA_V2 && state.subindex == 0))
        || events::coordinate(state.source) != entry.lsn
        || matches!(state.source, SourcePos::Actor { shard: Some(shard), .. } if shard >= kronik_proto::MAX_SHARD_COUNT)
    {
        return Err("webhook_state".into());
    }
    if let Some(batch) = &state.pending {
        if events::domain(state.source) != events::domain(batch.source)
            || events::domain(batch.source) != events::domain(batch.through)
            || !valid_pin(&batch.pin, &state.identity)
            || matches!(batch.source, SourcePos::Metadata { .. }) && batch.events.is_empty()
            || events::coordinate(batch.source) <= entry.lsn
            || events::coordinate(batch.through) < events::coordinate(batch.source)
            || batch.generation != entry.generation()
            || matches!(state.source, SourcePos::Actor { .. })
                && events::coordinate(batch.source) != entry.lsn.saturating_add(1)
        {
            return Err("webhook_state".into());
        }
        // A pending page starts where the acknowledged ones ended (#1634).
        for (index, prepared) in batch.events.iter().enumerate() {
            let event: Event =
                serde_json::from_slice(&prepared.body).map_err(|_| "webhook_state".to_owned())?;
            let branch_matches = match event.source {
                SourcePos::Actor { .. } => {
                    event.branch.as_deref() == Some(state.identity.branch.as_str())
                }
                SourcePos::Metadata { .. } => event.branch.is_none(),
            };
            if event.schema != events::SCHEMA
                || event.installation != state.identity.installation
                || !branch_matches
                || event.source != batch.source
                || u64::from(event.subindex) != u64::from(state.subindex) + index as u64
                || event.id != prepared.id
                || event.id
                    != events::event_id(
                        &state.identity,
                        event.source,
                        event.branch.as_deref(),
                        event.subindex,
                        &event.data.record_hash,
                    )?
                || event.body()?.as_slice() != prepared.body.as_ref()
            {
                return Err("webhook_state".into());
            }
        }
    }
    Ok(())
}

fn valid_pin(pin: &SecretVersion, identity: &Identity) -> bool {
    !pin.name.is_empty() && pin.version > 0 && pin.branch == identity.branch
}

/// The disclosed batch against its records' projection under the current
/// snapshot. A difference is a `disclosure_conflict`: the batch is never
/// sent with other bodies (docs/design/m28-otel.md, "Changed publication").
fn verify_prepared(batch: &Batch, projected: &[Event]) -> Result<(), String> {
    if batch.events.len() != projected.len() {
        return Err("disclosure_conflict".into());
    }
    for (prepared, event) in batch.events.iter().zip(projected) {
        if prepared.id != event.id || prepared.body.as_ref() != event.body()?.as_slice() {
            return Err("disclosure_conflict".into());
        }
    }
    Ok(())
}

/// Signed domain/version, decimal timestamp, stable identity, exact body; never URL.
pub fn signing_input(timestamp_ms: u64, event_id: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    if !event_id.starts_with("ke1.")
        || !event_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
    {
        return Err("webhook_signature".into());
    }
    let mut input = format!("kronik.webhook/v1\n{timestamp_ms}\n{event_id}\n").into_bytes();
    input.extend_from_slice(body);
    Ok(input)
}

async fn advance_cursor(
    env: &Env,
    stream: Arc<Stream>,
    cursors: Arc<Cursors>,
    entry: Entry,
    original: &AuthLease,
) -> Result<Entry, String> {
    original
        .check()
        .map_err(|error| error.code.as_str().to_owned())?;
    let retained = original.clone();
    let mut job = Some(async move {
        let _original = retained;
        if stream.is_stopping() {
            return Err("execution_revoked".into());
        }
        cursors
            .advance(stream.name.as_ref(), entry)
            .await
            .map_err(|_| "webhook_checkpoint".to_owned())
    });
    let mut accepted = None;
    original
        .admit(&mut || {
            let job = job.take().ok_or_else(|| ApiError {
                code: ErrorCode::Internal,
                message: String::new(),
                hint: None,
            })?;
            accepted = Some(env.spawn("events-cursor", job));
            Ok(())
        })
        .map_err(|error| error.code.as_str().to_owned())?;
    accepted
        .ok_or("webhook_checkpoint")?
        .await
        .unwrap_or_else(|| Err("webhook_checkpoint".into()))
}

impl Webhook {
    /// Actor delivery uses the existing follower with Options.batch = 1.
    /// The caller supplies its original native/member execution lease once;
    /// delivery retains it rather than reacquiring authority on retries.
    // The webhook stream's opening inputs; grouping them would only move
    // the same names into a struct every caller unpacks again.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        node: Arc<Node>,
        mapper: Arc<Mapper>,
        identity: Identity,
        shard: Option<u32>,
        stream: Arc<Stream>,
        cursors: Arc<Cursors>,
        settings: Settings,
        resolver: Arc<Resolver>,
        execution: AuthLease,
    ) -> Result<Self, String> {
        if node.branch() != identity.branch {
            return Err("webhook_config".into());
        }
        Self::open_at(
            Host { node, execution },
            mapper,
            identity,
            SourcePos::Actor { shard, lsn: 0 },
            stream,
            cursors,
            settings,
            resolver,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    async fn open_at(
        host: Host,
        mapper: Arc<Mapper>,
        identity: Identity,
        binding: SourcePos,
        stream: Arc<Stream>,
        cursors: Arc<Cursors>,
        settings: Settings,
        resolver: Arc<Resolver>,
    ) -> Result<Self, String> {
        host.execution()
            .check()
            .map_err(|error| error.code.as_str().to_owned())?;
        identity.validate()?;
        ResumeCursor::new(identity.clone()).rewind(Position {
            source: at(binding, 1),
            subindex: 0,
        })?;
        validate_url(&settings.url).map_err(str::to_owned)?;
        if mapper.branch != identity.branch
            || settings.secret.branch != identity.branch
            || settings.secret.version == 0
            || settings.secret.name.is_empty()
            || !stream.name.starts_with("events-")
            || stream.name.len() > 128
            || !stream.is_for_cursors(&cursors)
        {
            return Err("webhook_config".into());
        }
        let mut entry = cursors.get(stream.name.as_ref()).unwrap_or_default();
        let expected = State {
            schema: STATE_SCHEMA.into(),
            identity,
            source: at(binding, entry.lsn),
            subindex: 0,
            url: settings.url,
            secret: settings.secret,
            pending: None,
        };
        let seeded = entry
            .state
            .as_object()
            .is_some_and(|state| state.len() == 1 && state.contains_key("source"));
        if seeded
            && cursor_source(&entry).map_err(|error| error.code.as_str().to_owned())?
                != expected.source
        {
            return Err("webhook_source".into());
        }
        let state = if entry.state.is_null() || seeded {
            entry.state =
                serde_json::to_value(&expected).map_err(|_| "webhook_state".to_owned())?;
            advance_cursor(
                host.env(),
                stream.clone(),
                cursors.clone(),
                entry.clone(),
                host.execution(),
            )
            .await?;
            expected
        } else {
            let mut state =
                State::deserialize(&entry.state).map_err(|_| "webhook_state".to_owned())?;
            validate_state(&state, &entry)?;
            // A v2 state is at a record boundary; the next save writes v3.
            state.schema = STATE_SCHEMA.into();
            if state.identity != expected.identity
                || state.source != expected.source
                || state.url != expected.url
            {
                return Err("webhook_config_changed".into());
            }
            if state.secret != expected.secret {
                // A logical immutable version cannot acquire different identity fields.
                if state.secret.name == expected.secret.name
                    && state.secret.version == expected.secret.version
                {
                    return Err("webhook_secret_identity_changed".into());
                }
                host.record_configuration(
                    MetadataWebhookKeyChange {
                        stream: stream.name.to_string(),
                        from_version: state.secret.version,
                        to_version: expected.secret.version,
                    },
                    binding,
                )
                .await?;
                state.secret = expected.secret;
                entry.state =
                    serde_json::to_value(&state).map_err(|_| "webhook_state".to_owned())?;
                advance_cursor(
                    host.env(),
                    stream.clone(),
                    cursors.clone(),
                    entry.clone(),
                    host.execution(),
                )
                .await?;
            }
            state
        };
        Ok(Self {
            host,
            mapper,
            stream,
            cursors,
            resolver,
            state,
            recorded_gap: None,
        })
    }

    /// The record's next page after its acknowledged events: the pending one
    /// again, or the events up to [`events::MAX_PAGE_BYTES`], the byte limit
    /// of a page of `GET /v1/events` too (#1634).
    async fn prepare_events(
        &mut self,
        projected: Vec<Event>,
        source: SourcePos,
        through: SourcePos,
        generation: Generation,
    ) -> Result<Prepared, String> {
        if events::domain(self.state.source) != events::domain(source)
            || events::domain(source) != events::domain(through)
            || events::coordinate(through) < events::coordinate(source)
            || projected.iter().any(|event| event.source != source)
            || matches!(source, SourcePos::Actor { .. })
                && (events::coordinate(source)
                    != events::coordinate(self.state.source).saturating_add(1)
                    || through != source)
        {
            return Err("webhook_source".into());
        }
        let start = self.state.subindex as usize;
        if let Some(batch) = &self.state.pending {
            if batch.source != source || batch.through != through || batch.generation != generation
            {
                return Err("webhook_state".into());
            }
            let end = start.saturating_add(batch.events.len());
            let page = projected.get(start..end).ok_or("disclosure_conflict")?;
            verify_prepared(batch, page)?;
            return Ok(Prepared {
                batch: batch.clone(),
                more: end < projected.len(),
            });
        }
        let rest = projected.get(start..).ok_or("webhook_state")?;
        let mut prepared = Vec::new();
        let mut bytes = 0;
        for event in rest {
            let body = event.body()?;
            if bytes + body.len() > events::MAX_PAGE_BYTES {
                // One event no page can carry waits for a replay.
                if prepared.is_empty() {
                    return Err(follow::TOO_LARGE.into());
                }
                break;
            }
            bytes += body.len();
            prepared.push(PreparedEvent {
                id: event.id.clone(),
                body: Bytes::from(body),
            });
        }
        let more = prepared.len() < rest.len();
        let batch = Arc::new(Batch {
            schema: BatchSchema::V1,
            pin: self.state.secret.clone(),
            source,
            through,
            generation,
            timestamp_ms: self.host.env().clock.wall_ms(),
            events: prepared,
        });
        Ok(Prepared { batch, more })
    }

    async fn persist_pending(
        &mut self,
        batch: &Arc<Batch>,
        original: &AuthLease,
    ) -> Result<(), String> {
        if let Some(pending) = &self.state.pending {
            return if pending == batch {
                original
                    .check()
                    .map_err(|error| error.code.as_str().to_owned())
            } else {
                Err("webhook_history_conflict".into())
            };
        }
        let mut entry = self
            .cursors
            .get(self.stream.name.as_ref())
            .ok_or("webhook_state")?;
        if cursor_source(&entry).map_err(|error| error.code.as_str().to_owned())?
            != self.state.source
            || entry.generation() != batch.generation
            || events::coordinate(batch.source) <= entry.lsn
        {
            return Err("webhook_state".into());
        }
        let mut state = self.state.clone();
        state.pending = Some(batch.clone());
        entry.state = serde_json::to_value(&state).map_err(|_| "webhook_state".to_owned())?;
        let saved = advance_cursor(
            self.host.env(),
            self.stream.clone(),
            self.cursors.clone(),
            entry,
            original,
        )
        .await?;
        self.state = state;
        if saved
            .pending_rewind()
            .is_some_and(|rewind| rewind.generation != batch.generation)
        {
            return Err("webhook_state".into());
        }
        original
            .check()
            .map_err(|error| error.code.as_str().to_owned())
    }

    fn checkpoint_value(&self, source: SourcePos) -> Result<serde_json::Value, String> {
        if events::domain(self.state.source) != events::domain(source) {
            return Err("webhook_source".into());
        }
        let mut state = self.state.clone();
        state.subindex = self.subindex_at(source);
        state.source = source;
        state.pending = None;
        serde_json::to_value(state).map_err(|_| "webhook_state".into())
    }

    fn accept_checkpoint(&mut self, source: SourcePos) {
        self.state.subindex = self.subindex_at(source);
        self.state.source = source;
        self.state.pending = None;
    }

    /// The acknowledged events of the record after a checkpoint at
    /// `source`. The follower checkpoints at its cursor only after a page
    /// (`Delivery::Partial`) or a rewind, which drops the pending batch; a
    /// page is pending until its checkpoint, so the cursor stays past it
    /// (#1634). A checkpoint that moves is at a record boundary.
    fn subindex_at(&self, source: SourcePos) -> u32 {
        match &self.state.pending {
            Some(page) if source == self.state.source => self
                .state
                .subindex
                .saturating_add(u32::try_from(page.events.len()).unwrap_or(u32::MAX)),
            _ => 0,
        }
    }
}

impl Sink for Webhook {
    type Batch = Prepared;

    async fn prepare(
        &mut self,
        records: &[(pb::ActorSource, Committed)],
        generation: Generation,
        reader: &ShardReader,
        snapshot: &CertifiedSecretSnapshot,
        original: AuthLease,
    ) -> Result<Prepared, String> {
        original
            .check()
            .map_err(|error| error.code.as_str().to_owned())?;
        let SourcePos::Actor { shard, .. } = self.state.source else {
            return Err("metadata_requires_actual_metadata_source".into());
        };
        reader
            .check()
            .map_err(|error| error.code.as_str().to_owned())?;
        if records.len() != 1 {
            return Err("webhook_batch_requires_one_record".into());
        }
        let (source, committed) = &records[0];
        if source.shard != shard || source.lsn != committed.lsn {
            return Err("webhook_source".into());
        }
        let position = SourcePos::Actor {
            shard: source.shard,
            lsn: source.lsn,
        };
        // The node's kept matcher: a delivery is one record, and each built
        // the whole inventory's again (#1914).
        let scrubber = LogScrubber::compiled(self.host.node.certified_scrubber(snapshot).ok());
        let projected = events::project_with_scrubber(
            &self.mapper,
            &self.state.identity,
            source,
            &committed.record,
            &scrubber,
        )
        .map_err(|error| error.code.as_str().to_owned())?;
        self.prepare_events(projected, position, position, generation)
            .await
    }

    async fn deliver(&mut self, prepared: &Prepared, original: AuthLease) -> Delivery {
        let batch = &prepared.batch;
        if let Err(code) = self.persist_pending(batch, &original).await {
            return Delivery::Retry { code, after: None };
        }
        let execution = original;
        for event in &batch.events {
            if let Err(error) = execution.check() {
                return Delivery::Retry {
                    code: error.code.as_str().into(),
                    after: None,
                };
            }
            let input = match signing_input(batch.timestamp_ms, &event.id, &event.body) {
                Ok(input) => input,
                Err(code) => return Delivery::Retry { code, after: None },
            };
            let mac = tokio::select! {
                biased;
                () = execution.cancelled() =>
                    return Delivery::Retry { code: "execution_revoked".into(), after: None },
                mac = (self.resolver)(batch.pin.clone(), input, execution.clone()) => mac,
            };
            if let Err(error) = execution.check() {
                return Delivery::Retry {
                    code: error.code.as_str().into(),
                    after: None,
                };
            }
            let signature = match mac {
                Ok(mac) => format!("{SIGNATURE_VERSION}={}", hex(&mac)),
                Err(_) => {
                    return Delivery::Retry {
                        code: "SECRET_UNAVAILABLE".into(),
                        after: None,
                    };
                }
            };
            let headers = vec![
                ("kronik-signature".into(), signature),
                ("kronik-signature-version".into(), SIGNATURE_VERSION.into()),
                ("kronik-timestamp-ms".into(), batch.timestamp_ms.to_string()),
                ("kronik-event-id".into(), event.id.clone()),
                ("idempotency-key".into(), event.id.clone()),
            ];
            let env = self.host.env();
            let job_env = env.clone();
            let retained_execution = execution.clone();
            let (url, body) = (self.state.url.clone(), event.body.clone());
            let accepted = env.spawn("events-http", async move {
                // Final admission is the canonical transport queue, after connection waits.
                http::post_authorized(
                    &job_env,
                    url,
                    headers,
                    "application/json",
                    body,
                    retained_execution,
                )
                .await
            });
            match accepted.await.unwrap_or(Err("http_job")) {
                Ok(response) if (200..300).contains(&response.status) => {}
                Ok(response) => {
                    return Delivery::Retry {
                        code: format!("http_{}", response.status),
                        after: http::retry_after(&response, env.clock.wall_ms()),
                    };
                }
                Err(code) => {
                    return Delivery::Retry {
                        code: code.into(),
                        after: None,
                    };
                }
            }
        }
        if prepared.more {
            Delivery::Partial
        } else {
            Delivery::Delivered
        }
    }

    async fn checkpoint(&mut self, lsn: u64) -> Result<serde_json::Value, String> {
        if !matches!(self.state.source, SourcePos::Actor { .. }) {
            return Err("metadata_requires_typed_checkpoint".into());
        }
        self.checkpoint_value(at(self.state.source, lsn))
    }

    fn committed(&mut self, lsn: u64, _generation: Generation, _rewind_pending: bool) {
        self.accept_checkpoint(at(self.state.source, lsn));
    }

    async fn rewind(
        &mut self,
        to: u64,
        generation: Generation,
        _reader: &ShardReader,
    ) -> Result<(), String> {
        // A pending batch is disclosed: it was persisted before its first
        // delivery. A rewind to the cursor in its generation is the
        // follower's re-prepare after its retained publication went stale,
        // and the next batch after `to` is that batch again, with its pin and
        // timestamp (#1004). An operator's rewind has a new generation.
        if self.state.pending.as_ref().is_some_and(|batch| {
            batch.generation != generation
                || events::coordinate(batch.source) != to.saturating_add(1)
        }) {
            self.state.pending = None;
        }
        Ok(())
    }

    async fn gap(&mut self, from: u64, to: u64, original: AuthLease) -> Result<(), String> {
        if !matches!(self.state.source, SourcePos::Actor { .. }) {
            return Err("metadata_requires_typed_gap".into());
        }
        // A retained canonical body is still deliverable when its source prefix
        // compacted during a restart. Never let the gap checkpoint discard it.
        if let Some(batch) = self.state.pending.clone() {
            original
                .check()
                .map_err(|error| error.code.as_str().to_owned())?;
            let (snapshot, publication) = self
                .host
                .catalogue()
                .map_err(|error| error.code.as_str().to_owned())?;
            let retained = self.host.capture_actor(&original).await?;
            let disclosure = follow::RetainedDisclosure::native(
                retained,
                snapshot,
                publication,
                original.clone(),
            );
            // Only the page itself is sent here: the follower takes care of
            // the rest of its record (#1634).
            let page = Prepared { batch, more: false };
            match self.deliver(&page, disclosure).await {
                Delivery::Delivered | Delivery::Partial => {}
                Delivery::Retry { code, .. } | Delivery::Dropped { code } => return Err(code),
            }
        }
        if self.recorded_gap == Some((from, to)) {
            return Ok(());
        }
        let node = &self.host.node;
        node.record_audit_event_authorized(
            "audit.gap",
            self.stream.name.as_ref(),
            [
                ("from".into(), from.to_string()),
                ("to".into(), to.to_string()),
            ]
            .into(),
            pb::Audit {
                token_id: "system".into(),
                reason: "retention removed webhook source records".into(),
                wall_time_ms: node.env().clock.wall_ms(),
            },
            original,
        )
        .await
        .map_err(|_| "webhook_gap".to_owned())?;
        self.recorded_gap = Some((from, to));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The follower resumes a page only as an equal one: a later signing time
    /// alone is equal, and a change of anything the page discloses is not.
    #[test]
    fn prepared_pages_differ_in_anything_but_their_signing_time() {
        let native = |lsn| SourcePos::Actor { shard: None, lsn };
        let batch = Batch {
            schema: BatchSchema::V1,
            pin: SecretVersion {
                name: "webhook-key".into(),
                version: 7,
                branch: "main".into(),
                version_hash: [7; 16],
                hash_revision: 1,
                backend: "local".into(),
                binding: String::new(),
                reference: String::new(),
                canonical_ref: String::new(),
                link_generation: 0,
                source_version: String::new(),
            },
            source: native(5),
            through: native(5),
            generation: [1; 16],
            timestamp_ms: 1_000,
            events: vec![PreparedEvent {
                id: "ke1.a".into(),
                body: Bytes::from_static(b"{}"),
            }],
        };
        let page = |batch: &Batch, more| Prepared {
            batch: Arc::new(batch.clone()),
            more,
        };
        let held = page(&batch, false);
        let with = |change: &dyn Fn(&mut Batch)| {
            let mut batch = batch.clone();
            change(&mut batch);
            page(&batch, false)
        };
        assert_eq!(held, with(&|b: &mut Batch| b.timestamp_ms += 1));
        assert_ne!(held, page(&batch, true));
        for changed in [
            with(&|b: &mut Batch| b.pin.version = 8),
            with(&|b: &mut Batch| b.source = native(4)),
            with(&|b: &mut Batch| b.through = native(6)),
            with(&|b: &mut Batch| b.generation = [2; 16]),
            with(&|b: &mut Batch| b.events[0].id = "ke1.b".into()),
            with(&|b: &mut Batch| b.events[0].body = Bytes::from_static(b"[]")),
            with(&|b: &mut Batch| b.events.clear()),
        ] {
            assert_ne!(held, changed);
        }
    }

    /// A delivery carries events and their HMAC, so it goes to HTTPS, or to
    /// HTTP on loopback only, and never to a URL with credentials or a
    /// fragment: the `url` rule of `[[events.webhook]]` in the operations
    /// guide.
    #[test]
    fn a_webhook_url_is_https_or_loopback_http_without_credentials_or_fragment() {
        for url in [
            "https://hooks.example.com/kronik",
            "https://localhost/kronik",
            "http://127.0.0.1:8080/kronik",
            "http://localhost:8080/kronik",
            "http://[::1]:9000/kronik",
        ] {
            assert_eq!(validate_url(url), Ok(()), "{url}");
        }
        for url in [
            // Cleartext off loopback: by a name, and by a name that only
            // looks like a loopback address.
            "http://events.example.net",
            "http://127.0.0.1.example.net/kronik",
            // User info, on loopback too.
            "https://user@hooks.example.com/",
            "https://user:pass@hooks.example.com/kronik",
            "http://user@localhost/kronik",
            "https://hooks.example.com/#x",
            "https://hooks.example.com/kronik#x",
            "ftp://hooks.example.com/kronik",
        ] {
            assert_eq!(validate_url(url), Err("webhook_config"), "{url}");
        }
        for url in [
            "hooks.example.com/kronik",
            "https://hooks.example.com/kronik hook",
        ] {
            assert_eq!(validate_url(url), Err("webhook_url"), "{url}");
        }
    }
}
