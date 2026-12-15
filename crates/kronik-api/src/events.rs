//! Operational events from the native actor source.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::env::BoxFuture;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::SourcePos;
use kronik_fleet::events::{self, Identity, Page, Position, ResumeCursor};
use kronik_log::Committed;
use kronik_otel::audit::{Keys, Mapper};
use kronik_otel::follow::{RetainedDisclosure, ShardLog, Stream};
use kronik_proto::log::v1 as pb;
use kronik_sched::secrets::CertifiedSecretSnapshot;
use kronik_sched::{Node, ShardReadPoint, ShardReader, ShardRecordPage};
use serde::{Deserialize, Serialize};

use crate::{Api, ApiResponse, ApiShards, Query, Result, bad, internal, json, ok, reason};

/// Canonical HTTP endpoints served by the event streaming transport.
pub const STREAM_PATHS: [&str; 2] = ["/v1/events/stream", "/v1/events/ws"];

/// The native actor log's event source; ADR 0162 defers the Member sources.
pub(crate) const NATIVE: &str = "actor-native";

pub struct Events {
    pub identity: Identity,
    node: Arc<Node>,
    /// Each webhook's stream of a source, by name, with the shard above 0
    /// whose source it follows (M16).
    webhooks: BTreeMap<String, (Option<u32>, Arc<Stream>)>,
    /// The sources: the node's own, then (M16) `actor-<s>` for each shard
    /// `s` above 0 of a cluster.
    sources: Vec<String>,
    shards: Option<Arc<dyn ApiShards>>,
}

/// Another shard's committed records, as its node read them for a page of
/// its events (M16), labelled with that shard's source: where its log
/// stands, and the records after the LSN the page reads from, when it reads
/// any.
pub struct ShardRecords {
    pub point: ShardReadPoint,
    pub scanned: Option<(u64, ShardRecordPage)>,
}

impl events::Records for ShardRecords {
    fn point(&self) -> &ShardReadPoint {
        &self.point
    }

    /// The shard's node checked its reader before it answered.
    fn check(&self) -> Result<()> {
        Ok(())
    }

    fn scan(&self, after: u64) -> impl Future<Output = Result<ShardRecordPage>> + Send {
        std::future::ready(match &self.scanned {
            Some((at, page)) if *at == after => Ok(ShardRecordPage {
                records: page.records.clone(),
                scanned_through: page.scanned_through,
                retention_gap: page.retention_gap,
            }),
            _ => Err(ApiError::new(
                ErrorCode::Unavailable,
                "a shard's records were read from another position; retry shortly",
            )),
        })
    }
}

/// The records of `node`'s log that a page of its events reads from LSN
/// `next` on (from the start of its retention without one), labelled with
/// the node's shard: shard 0's API asks a shard's node for them
/// ([`ApiShards::records`]) and makes the events itself, with its keys and
/// secrets (M16).
pub async fn shard_records(node: &Arc<Node>, next: Option<u64>) -> Result<ShardRecords> {
    let reader = node.capture_export_reader_from(next.unwrap_or(1)).await?;
    let mut point = reader.point().clone();
    let SourcePos::Actor {
        shard: None,
        lsn: applied,
    } = point.source
    else {
        return Err(ApiError::new(
            ErrorCode::StorageCorrupt,
            "a shard's reader lost its native domain",
        ));
    };
    // What events::page reads: nothing below retention (a gap) or above
    // the head (a cursor ahead).
    let first = point.retained_from.max(1);
    let next = next.unwrap_or(first);
    let scanned = if next >= first && next <= applied.saturating_add(1) {
        let after = next - 1;
        Some((after, events::Records::scan(&reader, after).await?))
    } else {
        None
    };
    reader.check()?;
    let shard = Some(node.shard());
    point.source = SourcePos::Actor {
        shard,
        lsn: applied,
    };
    let scanned = scanned.map(|(after, mut page)| {
        for (source, _) in &mut page.records {
            source.shard = shard;
        }
        (after, page)
    });
    Ok(ShardRecords { point, scanned })
}

/// Shard `shard`'s log as shard 0 reads it for its events (M16): what a
/// webhook of the source `actor-<shard>` follows, as the API pages it.
pub struct ShardSource {
    pub shards: Arc<dyn ApiShards>,
    pub shard: u32,
}

impl ShardLog for ShardSource {
    fn committed(&self) -> Option<u64> {
        self.shards.committed(self.shard)
    }

    fn records(&self, after: u64) -> BoxFuture<'static, Result<Vec<(pb::ActorSource, Committed)>>> {
        let (shards, shard) = (self.shards.clone(), self.shard);
        Box::pin(async move {
            let next = after.saturating_add(1);
            let mut read = shards.records(shard, Some(next)).await?;
            if read.scanned.is_none() && read.point.retained_from > next {
                read = shards.records(shard, None).await?;
            }
            Ok(read
                .scanned
                .map(|(_, page)| page.records)
                .unwrap_or_default())
        })
    }
}

/// One request's held source and certified values, captured before its public
/// read publication. Rendering consumes this preparation without recapturing.
pub(crate) struct PreparedEventPage {
    feed: Arc<Events>,
    reader: Arc<ShardReader>,
    /// The shard above 0 whose source the page reads (M16); the reader is
    /// then this node's, for the disclosure.
    shard: Option<u32>,
    snapshot: Arc<CertifiedSecretSnapshot>,
    mapper: Mapper,
    disclosure: AuthLease,
}

impl PreparedEventPage {
    pub(crate) async fn read(self, cursor: &ResumeCursor, limit: usize) -> Result<Page> {
        self.disclosure.check()?;
        let patterns = self
            .snapshot
            .values
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect::<Vec<_>>();
        let page = async {
            let Some(shard) = self.shard else {
                return events::page(
                    self.reader.as_ref(),
                    &self.mapper,
                    &self.feed.identity,
                    cursor,
                    &patterns,
                    limit,
                )
                .await;
            };
            let shards = self.feed.shards.as_ref().ok_or_else(unavailable_source)?;
            let records = shards.records(shard, self.feed.next(cursor, shard)).await?;
            events::page(
                &records,
                &self.mapper,
                &self.feed.identity,
                cursor,
                &patterns,
                limit,
            )
            .await
        };
        tokio::select! {
            biased;
            () = self.disclosure.cancelled() => Err(ApiError::new(ErrorCode::Unauthenticated,
                "event page authority was revoked while reading")),
            page = page => page,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplayRequest {
    pub cursor: ResumeCursor,
    pub reason: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct WebhookStatus {
    pub name: String,
    pub enabled: bool,
    pub cursor: SourcePos,
    pub last_error: Option<String>,
    pub gaps: u64,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct WebhooksResponse {
    pub webhooks: Vec<WebhookStatus>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct ReplayResponse {
    pub dry_run: bool,
    pub cursor: ResumeCursor,
}

impl Events {
    pub fn native(identity: Identity, node: Arc<Node>) -> Result<Self> {
        identity
            .validate()
            .map_err(|_| bad("invalid event installation identity"))?;
        if node.branch() != identity.branch {
            return Err(bad("event sources must belong to the installation branch"));
        }
        Ok(Self {
            identity,
            node,
            webhooks: BTreeMap::new(),
            sources: vec![NATIVE.to_owned()],
            shards: None,
        })
    }

    /// Adds the source `actor-<s>` of each shard `s` above 0 of a cluster
    /// (M16): its events are made here from the records its node reads.
    pub fn with_shards(mut self, shards: Arc<dyn ApiShards>) -> Self {
        self.sources.truncate(1);
        self.sources.extend(
            (1..shards.count()).map(|s| events::domain(Self::shard_source(s)).into_owned()),
        );
        self.shards = Some(shards);
        self
    }

    fn shard_source(shard: u32) -> SourcePos {
        SourcePos::Actor {
            shard: Some(shard),
            lsn: 1,
        }
    }

    /// The shard above 0 that `source` names, if it is one of this feed's.
    fn source_shard(&self, source: &str) -> Option<u32> {
        let shard = source.strip_prefix("actor-")?.parse().ok()?;
        self.sources
            .iter()
            .skip(1)
            .any(|s| s == source)
            .then_some(shard)
    }

    /// The next LSN `cursor` reads of `shard`'s source, if it has read it.
    fn next(&self, cursor: &ResumeCursor, shard: u32) -> Option<u64> {
        cursor
            .streams
            .get(events::domain(Self::shard_source(shard)).as_ref())
            .map(|p| events::coordinate(p.source))
    }

    /// `source` is a shard's that `cursor` has read up to what this member
    /// knows its group committed: a page would read nothing new, so the
    /// stream does not ask its node (M16). The native source is idle once
    /// `cursor` has read it to the applied head (#1908).
    pub fn idle(&self, source: &str, cursor: &ResumeCursor) -> bool {
        if source == NATIVE {
            return self.native_at_head(cursor).is_some();
        }
        let (Some(shard), Some(shards)) = (self.source_shard(source), &self.shards) else {
            return false;
        };
        let read = cursor.streams.get(source).is_some_and(|p| p.subindex == 0);
        read && matches!((self.next(cursor, shard), shards.committed(shard)),
            (Some(next), Some(committed)) if next > committed)
    }

    /// The native source's next LSN while `cursor` has read it up to the
    /// applied head: a page would read nothing new (#1908).
    pub(crate) fn native_at_head(&self, cursor: &ResumeCursor) -> Option<u64> {
        let next = cursor
            .streams
            .get(NATIVE)
            .filter(|position| position.subindex == 0)
            .map(|position| events::coordinate(position.source))?;
        (next == self.node.applied_lsn().saturating_add(1)).then_some(next)
    }

    /// Resolves once the log holds `next`, as the export follower waits.
    /// Never without an LSN to wait for.
    pub(crate) async fn wait_applied(&self, next: Option<u64>) {
        match next {
            Some(next) => self.node.store().applied.wait(next).await,
            None => std::future::pending().await,
        }
    }

    pub fn with_webhooks(mut self, webhooks: BTreeMap<String, (Option<u32>, Arc<Stream>)>) -> Self {
        self.webhooks = webhooks;
        self
    }

    pub fn source_names(&self) -> impl Iterator<Item = &str> {
        self.sources.iter().map(String::as_str)
    }

    /// How long an event page waits for a secret inventory a refresh retired.
    /// A mutation waits this long before it records a reason without one.
    pub(crate) fn secret_page_wait(&self) -> Duration {
        self.node
            .fetch_timeout_for_coverage()
            .saturating_add(Duration::from_secs(5))
    }

    pub fn cursor(&self, raw: Option<&str>) -> Result<ResumeCursor> {
        let cursor = match raw {
            Some(raw) if raw.len() <= events::MAX_CURSOR_BYTES => {
                serde_json::from_str(raw).map_err(|_| bad("invalid event resume cursor"))?
            }
            Some(_) => return Err(bad("event resume cursor is too large")),
            None => ResumeCursor::new(self.identity.clone()),
        };
        cursor
            .validate(&self.identity)
            .map_err(|_| bad("event cursor belongs to another installation or branch"))?;
        if cursor
            .streams
            .keys()
            .any(|source| !self.sources.contains(source))
        {
            return Err(bad("event cursor names an unavailable source"));
        }
        Ok(cursor)
    }

    /// This node's reader. A page of another shard is read from that shard's
    /// node, and this reader is only its disclosure check, so it holds none
    /// of this node's segments (#1535). A page of the native source reads
    /// from `next`, so its reader holds none before it (#1908).
    async fn capture(
        &self,
        shard: Option<u32>,
        next: Option<u64>,
        original: AuthLease,
    ) -> Result<Arc<ShardReader>> {
        original.check()?;
        let capture = async {
            match shard {
                Some(_) => self.node.capture_disclosure_reader().await,
                None => {
                    self.node
                        .capture_export_reader_from(next.unwrap_or(1))
                        .await
                }
            }
        };
        let reader = Arc::new(tokio::select! {
            biased;
            () = original.cancelled() => return Err(ApiError::new(ErrorCode::Unauthenticated,
                "event source authority was revoked before capture")),
            reader = capture => reader?,
        });
        original.check()?;
        Ok(reader)
    }

    /// The returned existing M28 guard is the request's complete attenuated
    /// original. Bind it before public-read admission; never wrap it again with
    /// the same catalogue publication or take another snapshot while rendering.
    pub(crate) async fn prepare(
        self: &Arc<Self>,
        source: &str,
        cursor: &ResumeCursor,
        original: AuthLease,
    ) -> Result<(PreparedEventPage, AuthLease)> {
        original.check()?;
        let shard = self.source_shard(source);
        if source != NATIVE && shard.is_none() {
            return Err(bad("unknown event source"));
        }
        let (snapshot, publication) = self.node.native_secret_snapshot_with_publication()?;
        // A shard's page is made here as well: this node's reader, keys and
        // secrets hold its disclosure.
        let next = cursor
            .streams
            .get(NATIVE)
            .map(|position| events::coordinate(position.source));
        let reader = self.capture(shard, next, original.clone()).await?;
        if events::domain(reader.point().source).as_ref() != NATIVE {
            return Err(bad("captured event reader belongs to another source"));
        }
        let disclosure =
            RetainedDisclosure::native(reader.clone(), snapshot.clone(), publication, original);
        disclosure.check()?;
        let mapper = Mapper {
            keys: Keys::Omit,
            sealer: self.node.sealer().clone(),
            branch: self.identity.branch.clone(),
        };
        let prepared = PreparedEventPage {
            feed: self.clone(),
            reader,
            shard,
            snapshot,
            mapper,
            disclosure: disclosure.clone(),
        };
        Ok((prepared, disclosure))
    }

    pub async fn page(
        self: &Arc<Self>,
        cursor: &ResumeCursor,
        source: &str,
        limit: usize,
        original: AuthLease,
    ) -> Result<(Page, AuthLease)> {
        let (prepared, disclosure) = self.prepare(source, cursor, original).await?;
        let page = prepared.read(cursor, limit).await?;
        Ok((page, disclosure))
    }

    fn status(&self) -> WebhooksResponse {
        let webhooks = self
            .webhooks
            .iter()
            .map(|(name, (shard, stream))| {
                let progress = stream.progress();
                WebhookStatus {
                    name: name.clone(),
                    enabled: stream.enabled,
                    cursor: SourcePos::Actor {
                        shard: *shard,
                        lsn: progress.cursor,
                    },
                    last_error: progress.last_error,
                    gaps: progress.gaps,
                }
            })
            .collect();
        WebhooksResponse { webhooks }
    }

    async fn validate_replay(
        &self,
        stream: &Stream,
        shard: Option<u32>,
        cursor: &ResumeCursor,
        original: AuthLease,
    ) -> Result<Position> {
        original.check()?;
        let source = shard.map_or(NATIVE.into(), |s| events::domain(Self::shard_source(s)));
        let position = *cursor
            .streams
            .get(source.as_ref())
            .ok_or_else(|| bad("replay cursor lacks the webhook source"))?;
        if position.subindex != 0 {
            return Err(bad("webhook replay must begin at a record boundary"));
        }
        let point = match shard {
            None => self
                .capture(
                    None,
                    Some(events::coordinate(position.source)),
                    original.clone(),
                )
                .await?
                .point()
                .clone(),
            // Where another shard's log stands, as its node reads it (M16).
            Some(s) => {
                let shards = self.shards.as_ref().ok_or_else(unavailable_source)?;
                let next = events::coordinate(position.source);
                shards.records(s, Some(next)).await?.point
            }
        };
        let SourcePos::Actor {
            shard: captured,
            lsn: through,
        } = point.source
        else {
            return Err(bad("invalid captured actor replay source"));
        };
        let SourcePos::Actor {
            shard: requested_shard,
            lsn,
        } = position.source
        else {
            return Err(bad("invalid actor replay source"));
        };
        if captured != requested_shard || events::domain(point.source) != source {
            return Err(bad("captured replay reader belongs to another source"));
        }
        if lsn < point.retained_from.max(1) || lsn > through.saturating_add(1) {
            return Err(range_gone());
        }
        if lsn - 1 > stream.progress().cursor {
            return Err(bad("webhook replay may only rewind"));
        }
        original.check()?;
        Ok(position)
    }
}

impl Api {
    pub fn with_event_feed(mut self, events: Arc<Events>) -> Self {
        self.events = Some(events);
        self
    }

    pub(crate) fn event_feed(&self) -> Result<Arc<Events>> {
        self.events.clone().ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unavailable,
                "operational events are not configured",
            )
        })
    }

    pub(crate) async fn event_page_response(
        &self,
        query: &Query,
        header_cursor: Option<&str>,
        original: AuthLease,
    ) -> Result<(ApiResponse, AuthLease)> {
        // A refresh retires the publication for the same short window a
        // mutation waits out. A one-shot page waits too, or `events list`
        // fails the way the tail used to (#1228).
        let started = self.node.env().clock.monotonic();
        let bound = self.event_feed()?.secret_page_wait();
        loop {
            match self
                .event_page_once(query, header_cursor, original.clone())
                .await
            {
                Ok(page) => return Ok(page),
                Err(error)
                    if error.code == ErrorCode::SecretUnavailable
                        && self.node.env().clock.monotonic().saturating_sub(started) < bound =>
                {
                    self.node.env().clock.sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn event_page_once(
        &self,
        query: &Query,
        header_cursor: Option<&str>,
        original: AuthLease,
    ) -> Result<(ApiResponse, AuthLease)> {
        original.check()?;
        let feed = self.event_feed()?;
        let mut cursor = feed.cursor(header_cursor.or(query.get("cursor")))?;
        let limit = query.num("limit")?.unwrap_or(100);
        if limit == 0 || limit > events::MAX_EVENTS as u64 {
            return Err(bad("event limit must be between 1 and 256"));
        }
        // Without a source, the page is the first source's, in order, that
        // has anything to read at the cursor: with a cluster's shards
        // (M16), shard 0's, then shard 1's, and so on; a shard this member
        // knows has nothing new is not asked. When none has, the page is
        // the last one read, caught up. A node has one source. The first
        // source is always asked, so a caught-up cursor still gets its page.
        let walk = query.get("source").is_none();
        let sources: Vec<&str> = match query.get("source") {
            Some(source) => vec![source],
            None => feed.source_names().collect(),
        };
        let last = sources.len().saturating_sub(1);
        let mut caught_up = None;
        for (i, source) in sources.into_iter().enumerate() {
            if walk && i > 0 && feed.idle(source, &cursor) {
                continue;
            }
            let (prepared, disclosure) = feed.prepare(source, &cursor, original.clone()).await?;
            let mut page = prepared.read(&cursor, limit as usize).await?;
            if walk && page.events.is_empty() && page.gap.is_none() && !page.more {
                cursor = page.cursor.clone();
                caught_up = Some((page, disclosure));
                continue;
            }
            // The later sources may have more.
            page.more |= i < last;
            caught_up = Some((page, disclosure));
            break;
        }
        let (page, disclosure) = caught_up.ok_or_else(unavailable_source)?;
        let response = ok(&page)?;
        disclosure.check()?;
        Ok((response, disclosure))
    }

    pub(crate) async fn event_page(
        &self,
        req: &crate::AuthorizedRequest,
        query: &Query,
    ) -> Result<ApiResponse> {
        let (response, original) = self
            .event_page_response(query, None, req.authority.clone())
            .await?;
        self.node
            .authorized_effect(original, move || async move { Ok(response) })
            .await
    }

    pub(crate) fn event_schemas(&self) -> Result<ApiResponse> {
        ok(&events::schemas().map_err(internal)?)
    }
    pub(crate) fn event_webhooks(&self) -> Result<ApiResponse> {
        self.ok_scrubbed(self.event_feed()?.status())
    }

    pub(crate) async fn event_replay(
        &self,
        req: &crate::AuthorizedRequest,
        name: &str,
    ) -> Result<ApiResponse> {
        let request: ReplayRequest = json(&req.body)?;
        reason(&request.reason)?;
        let feed = self.event_feed()?;
        let encoded = serde_json::to_string(&request.cursor).map_err(internal)?;
        let cursor = feed.cursor(Some(&encoded))?;
        let (shard, stream) = feed
            .webhooks
            .get(name)
            .ok_or_else(|| bad("unknown event webhook"))?;
        let position = feed
            .validate_replay(stream, *shard, &cursor, req.authority.clone())
            .await?;
        req.authority.check()?;
        if !request.dry_run {
            let details = [
                ("source", events::domain(position.source).into_owned()),
                ("position", events::coordinate(position.source).to_string()),
            ];
            self.audit_event(
                req,
                "events.webhook.replay",
                name,
                &details,
                request.reason.clone(),
            )
            .await?;
            if let Err(error) = stream
                .rewind(
                    &feed.node,
                    events::coordinate(position.source) - 1,
                    req.authority.clone(),
                )
                .await
            {
                let mut failed = details.to_vec();
                failed.push(("code", error.code.as_str().to_owned()));
                let _ = self
                    .audit_event(
                        req,
                        "events.webhook.replay.failed",
                        name,
                        &failed,
                        request.reason.clone(),
                    )
                    .await;
                return Err(error);
            }
        }
        ok(&ReplayResponse {
            dry_run: request.dry_run,
            cursor,
        })
    }
}

fn unavailable_source() -> ApiError {
    ApiError::new(ErrorCode::Unavailable, "event sources are unavailable")
}

fn range_gone() -> ApiError {
    ApiError::new(
        ErrorCode::AuditRangeGone,
        "webhook replay position is outside retained history",
    )
}
