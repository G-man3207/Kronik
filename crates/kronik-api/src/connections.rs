//! The M24 connection endpoints (docs/design/m24-connections.md §12): list
//! and inspect long-lived WebSocket and SSE connections, and close one as
//! the operator.
//!
//! A view joins the connection's row in state.db (live, or closed until
//! retention's base passes its close) with what the hub knows of the ones
//! it holds. Its only personal data is the subject, which needs
//! `pii:read` (§8); routes and counts are not personal data.
//!
//! In a cluster of several shards the hub of shard 0's node holds them all
//! and each row is on its owner's shard (ADR 0180).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::ActorRef;
use kronik_proto::connection as conn;
use kronik_proto::log::v1 as pb;
use kronik_sched::connections::LiveStats;
use kronik_store::db::{ConnectionRow, ConnectionState};

use crate::types::{
    Connection, ConnectionCloseRequest, ConnectionCloseResponse, ConnectionClosed, ConnectionFates,
    ConnectionFrames, ConnectionLive, ConnectionOpSummary, ConnectionOpened, ConnectionsResponse,
    TurnSummary,
};
use crate::{
    Api, ApiResponse, ApiShards, AuthorizedRequest, Query, Result, bad, internal, json, ok, reason,
};

/// How many target ids an operation's summary lists.
const OP_TARGETS_SHOWN: usize = 20;

/// History filtered to one connection reads its owner's turns in pages of
/// this many records ...
pub(crate) const HISTORY_SCAN_PAGE: usize = 200;
/// ... and at most this many records per request.
pub(crate) const HISTORY_SCAN: usize = 5000;

pub(crate) fn connection_id(id: &str) -> Result<&str> {
    if conn::valid_id(id) {
        Ok(id)
    } else {
        Err(bad(format!(
            "invalid connection id {id:?}: `c-` and 32 lowercase hex characters"
        )))
    }
}

fn not_found(id: &str, what: &str) -> ApiError {
    ApiError::new(
        ErrorCode::ConnectionNotFound,
        format!("connection {id} {what}"),
    )
}

/// A turn's connection operations as history shows them, without their
/// fates, which need the node.
pub(crate) fn op_summaries(t: &pb::TurnRecord) -> Vec<ConnectionOpSummary> {
    t.connection_ops
        .iter()
        .map(|op| {
            let targets: Vec<&String> = op.connections.iter().chain(&op.dropped).collect();
            let (name, kind, bytes, code) = match &op.op {
                Some(pb::connection_op::Op::Send(f)) => (
                    "send",
                    Some(conn::frame_kind_name(f.kind).to_owned()),
                    Some(conn::frame_bytes(f) as u64),
                    None,
                ),
                Some(pb::connection_op::Op::Close(c)) => ("close", None, None, Some(c.code)),
                None => ("unspecified", None, None, None),
            };
            ConnectionOpSummary {
                op: name.to_owned(),
                targets: targets.len() as u64,
                connections: targets
                    .into_iter()
                    .take(OP_TARGETS_SHOWN)
                    .cloned()
                    .collect(),
                kind,
                bytes,
                code,
                fates: None,
            }
        })
        .collect()
}

/// Whether a turn is one of connection `id`'s: its input is one of the
/// connection's, or it sent to it or closed it, now or buffered.
pub(crate) fn touches(t: &pb::TurnRecord, id: &str) -> bool {
    conn::input(t.input.as_ref()).is_some_and(|c| c.connection == id)
        || t.connection_ops
            .iter()
            .any(|op| op.connections.iter().chain(&op.dropped).any(|c| c == id))
        || t.effects.iter().any(|e| {
            e.kind == "connection.send-now" && e.target.strip_prefix("connection:") == Some(id)
        })
}

/// The connections that one history request looked up: a row (none when
/// retention removed it) and the hub's counts while it holds it.
pub(crate) type FateCache = HashMap<String, Option<(ConnectionRow, Option<LiveStats>)>>;

impl Api {
    /// Adds the fates of a turn's sends to its summary (§4.7): the frame
    /// with seq `s` of a connection was written if `s` is below its count
    /// of frames written; on an open connection, any later frame is queued
    /// (it waits in the queue, its writer has it and has not confirmed it
    /// yet, or the hub has not received it yet); on a closing or closed
    /// one it was dropped, as when no live connection had the id. After a
    /// restart, the frames of turns up to the restart's LSN have an unknown
    /// fate, and later ones were dropped.
    pub(crate) async fn fill_fates(
        &self,
        summary: &mut TurnSummary,
        t: &pb::TurnRecord,
        lsn: u64,
        cache: &mut FateCache,
    ) {
        let new: BTreeSet<&String> = t
            .connection_ops
            .iter()
            .filter(|op| matches!(op.op, Some(pb::connection_op::Op::Send(_))))
            .flat_map(|op| &op.connections)
            .filter(|id| !cache.contains_key(*id))
            .collect();
        if !new.is_empty() {
            let ids: Vec<String> = new.into_iter().cloned().collect();
            let stats = self.node.live_stats(&ids).await;
            for id in ids {
                let row = self.node.store().db().connection_any(&id).ok().flatten();
                let entry = row.map(|row| (row, stats.get(&id).copied()));
                cache.insert(id, entry);
            }
        }
        for (s, op) in summary.connection_ops.iter_mut().zip(&t.connection_ops) {
            if !matches!(op.op, Some(pb::connection_op::Op::Send(_))) {
                continue;
            }
            let mut fates = ConnectionFates {
                dropped: op.dropped.len() as u64,
                ..ConnectionFates::default()
            };
            for (id, &seq) in op.connections.iter().zip(&op.seqs) {
                let fate = match cache.get(id).and_then(Option::as_ref) {
                    None => &mut fates.unknown,
                    Some((row, stats)) => match (row.closed_lsn, stats, row.frames_written) {
                        (None, Some(s), _) if seq < s.frames_written => &mut fates.written,
                        // Not written yet, and the connection goes on: the
                        // frame waits in the queue, or the writer has it
                        // (an SSE stream confirms a frame only when the
                        // next chunk goes out).
                        (None, Some(s), _) if s.open => &mut fates.queued,
                        (None, Some(_), _) => &mut fates.dropped,
                        (None, None, _) => &mut fates.unknown,
                        (Some(_), _, Some(w)) if seq < w => &mut fates.written,
                        (Some(_), _, Some(_)) => &mut fates.dropped,
                        (Some(_), _, None) if row.restart_after_lsn.is_some_and(|r| lsn > r) => {
                            &mut fates.dropped
                        }
                        (Some(_), _, None) => &mut fates.unknown,
                    },
                };
                *fate += 1;
            }
            s.fates = Some(fates);
        }
    }

    fn turn_ref(&self, lsn: u64) -> String {
        self.node.turn_id(lsn).to_string()
    }

    /// `GET /v1/connections`: open connections by default, in id order.
    pub(crate) async fn connections(&self, q: &Query, pii: bool) -> Result<ApiResponse> {
        let mut page = self.connections_page(q, pii).await?;
        if let Some(shards) = self.sharded() {
            // Every shard's page after the same id, merged.
            let mut more = page.next.is_some();
            for answer in self.ask_shards(shards, "/v1/connections", q, pii).await? {
                match Self::shard_page::<ConnectionsResponse>(answer) {
                    Ok(other) => {
                        more |= other.next.is_some();
                        page.connections.extend(other.connections);
                    }
                    Err(failed) => return Ok(failed),
                }
            }
            let limit = q.limit()?;
            page.connections.sort_by(|a, b| a.id.cmp(&b.id));
            // Another connection follows when the merge leaves one out or a
            // shard has more than its page (#1520).
            more |= page.connections.len() > limit;
            page.connections.truncate(limit);
            page.next = more
                .then(|| page.connections.last().map(|c| c.id.clone()))
                .flatten();
        }
        ok(&page)
    }

    async fn connections_page(&self, q: &Query, pii: bool) -> Result<ConnectionsResponse> {
        let state = match q.get("state") {
            None | Some("open") => ConnectionState::Open,
            Some("closed") => ConnectionState::Closed,
            Some("all") => ConnectionState::All,
            Some(other) => {
                return Err(bad(format!(
                    "state must be open, closed or all, not {other:?}"
                )));
            }
        };
        let actor = match (q.get("actor"), q.get("kind")) {
            (Some(_), Some(_)) => return Err(bad("give actor or kind, not both")),
            (Some(a), None) => Some(ActorRef::parse(a).map_err(|e| bad(e.to_string()))?),
            (None, _) => None,
        };
        let owner = match (&actor, q.get("kind")) {
            (Some(a), _) => Some((a.kind.as_str(), Some(a.key.as_str()))),
            (None, Some(kind)) => Some((kind, None)),
            (None, None) => None,
        };
        let after = match q.get("after") {
            Some(a) => connection_id(a)?,
            None => "",
        };
        // One row past the page says whether another page exists: the
        // cursor is exclusive, so a full last page would lead to an empty
        // one (#1520).
        let limit = q.limit()?;
        let mut rows = self
            .node
            .store()
            .db()
            .connections(owner, state, after, limit + 1)
            .map_err(internal)?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let next = more
            .then(|| rows.last().map(|(r, _)| r.id.clone()))
            .flatten();
        let live: Vec<String> = rows
            .iter()
            .filter(|(r, _)| r.closed_lsn.is_none())
            .map(|(r, _)| r.id.clone())
            .collect();
        let stats = self.node.live_stats(&live).await;
        let mut connections = Vec::with_capacity(rows.len());
        let mut openings = Vec::with_capacity(rows.len());
        for (row, pos) in rows {
            if let Some(pos) = pos {
                openings.push((row.opened_lsn, pos, connections.len()));
            }
            let stats = stats.get(&row.id).copied();
            connections.push(self.connection_view(row, stats, pii, None));
        }
        openings.sort_unstable_by_key(|&(lsn, ..)| lsn);
        let mut log = self.node.reader().position_reader();
        for (lsn, pos, index) in openings {
            if let Ok(c) = log.read(lsn, pos).await
                && c.lsn == lsn
            {
                connections[index].opened.logical_time_ms =
                    c.record.turn().map(|t| t.logical_time_ms);
            }
        }
        Ok(ConnectionsResponse { connections, next })
    }

    /// `GET /v1/connections/{id}`.
    pub(crate) async fn connection(&self, id: &str, pii: bool) -> Result<ApiResponse> {
        let id = connection_id(id)?;
        let row = self
            .node
            .store()
            .db()
            .connection_any(id)
            .map_err(internal)?;
        if let Some(row) = row {
            return ok(&self.connection_now(row, pii).await);
        }
        if let Some(shards) = self.sharded().filter(|_| conn::valid_id(id)) {
            let path = format!("/v1/connections/{id}");
            let answers = self
                .ask_shards(shards, &path, &Query(Vec::new()), pii)
                .await?;
            // A shard that could not be asked may be the one that has it.
            if let Some(answer) = answers
                .into_iter()
                .filter(|a| a.status != 404)
                .min_by_key(|a| a.status)
            {
                return Ok(answer);
            }
        }
        Err(not_found(id, "does not exist"))
    }

    /// `GET path` of every other shard, at once, in shard order.
    pub(crate) async fn ask_shards(
        &self,
        shards: &Arc<dyn ApiShards>,
        path: &str,
        q: &Query,
        pii: bool,
    ) -> Result<Vec<ApiResponse>> {
        // Nothing in what these reads answer is scrubbed.
        let reads: Vec<_> = (0..shards.count())
            .filter(|s| *s != self.node.shard())
            .map(|s| {
                let read = shards.read(s, path.to_owned(), q.encode(), pii, Arc::default());
                self.node.env().spawn("api-shard-read", read)
            })
            .collect();
        let mut answers = Vec::with_capacity(reads.len());
        for read in reads {
            answers.push(read.await.ok_or_else(Self::stopping)?);
        }
        Ok(answers)
    }

    /// `POST /v1/connections/{id}/close`: the operator closes an open
    /// connection held by this node, with a code and a message for the
    /// client; the reason goes into the close input's audit (I12).
    pub(crate) async fn close_connection(
        &self,
        req: &AuthorizedRequest,
        id: &str,
        pii: bool,
    ) -> Result<ApiResponse> {
        // The reason first, as for every mutation (I12).
        let r: ConnectionCloseRequest = json(&req.body)?;
        reason(&r.reason)?;
        let id = connection_id(id)?;
        let code = r.code.unwrap_or(1008);
        if !conn::valid_close_code(code) {
            return Err(bad(format!(
                "code {code} is not a close code an operator can send: use 1000, 1001, 1003, \
                 1007, 1008, 1009, 1011, or 3000 to 4999"
            )));
        }
        if r.message.len() > conn::MAX_CLOSE_REASON_BYTES {
            return Err(bad(format!(
                "message must be at most {} bytes, not {}",
                conn::MAX_CLOSE_REASON_BYTES,
                r.message.len()
            )));
        }
        let row = self.node.store().db().connection(id).map_err(internal)?;
        // The gateway's hub holds it; its row can be another shard's.
        let shard = self.sharded().and_then(|shards| {
            let shard = shards.remote(&self.node.hub().owner(id)?)?;
            Some((shards, shard))
        });
        let actor = match (&row, self.node.hub().owner(id)) {
            (Some(row), _) => row.actor.clone(),
            (None, Some(owner)) if shard.is_some() => owner,
            _ => return Err(not_found(id, "is not open")),
        };
        if !self.node.hub().live_stats(id).is_some_and(|s| s.open) {
            return Err(not_found(id, "is not open on this node"));
        }
        if !r.dry_run {
            // The mutation's record is an AuditEvent written before the
            // close, so that its reason is durable whatever happens to the
            // connection next (a stop before its close input, say); a close
            // that then fails adds `connection.close.failed`. The close
            // input also carries the audit, for history and replay.
            let audit = self.audit(req, r.reason.clone()).await;
            let hub = self.node.hub().clone();
            let (conn, message) = (id.to_owned(), r.message.clone());
            self.intent(
                req,
                "connection.close",
                id,
                &[("actor", actor.to_string()), ("code", code.to_string())],
                &r.reason,
                move || hub.close_operator(&conn, code, &message, audit),
            )
            .await?;
        }
        let connection = match (row, shard) {
            (Some(row), _) => self.connection_now(row, pii).await,
            (None, Some((shards, shard))) => {
                let path = format!("/v1/connections/{id}");
                let read = shards.read(shard, path, String::new(), pii, Arc::default());
                match Self::shard_page::<Connection>(read.await) {
                    Ok(connection) => connection,
                    Err(failed) => return Ok(failed),
                }
            }
            (None, None) => return Err(not_found(id, "is not open")),
        };
        ok(&ConnectionCloseResponse {
            dry_run: r.dry_run,
            connection,
        })
    }

    async fn connection_now(&self, row: ConnectionRow, pii: bool) -> Connection {
        let stats = match row.closed_lsn {
            None => self
                .node
                .live_stats(std::slice::from_ref(&row.id))
                .await
                .remove(&row.id),
            Some(_) => None,
        };
        // The open turn's record; gone once retention removed it.
        let logical_time_ms = match self.node.read_record(row.opened_lsn).await {
            Ok(Some(c)) => c.record.turn().map(|t| t.logical_time_ms),
            _ => None,
        };
        self.connection_view(row, stats, pii, logical_time_ms)
    }

    /// A connection as the API shows it: its row, the open turn's logical
    /// time, and the hub's counts while it holds it.
    fn connection_view(
        &self,
        row: ConnectionRow,
        stats: Option<LiveStats>,
        pii: bool,
        logical_time_ms: Option<u64>,
    ) -> Connection {
        let out = row.next_seq;
        let (written, queued, dropped, unknown) = match (row.closed_lsn, stats, row.frames_written)
        {
            // Held here: written by its writer; on an open connection the
            // rest is queued (in the queue, or taken by the writer and not
            // confirmed yet: an SSE stream confirms a frame when the next
            // chunk goes out); on a closing one, what its queue still holds
            // is queued and the rest was dropped by the close.
            (None, Some(s), _) => {
                let written = s.frames_written.min(out);
                let queued = if s.open {
                    out - written
                } else {
                    s.queued_frames.min(out - written)
                };
                (written, queued, out - written - queued, 0)
            }
            (Some(_), _, Some(w)) => (w.min(out), 0, out - w.min(out), 0),
            // A restart ended it: whether its frames were written died with
            // the process. A live row that this node does not hold is one
            // whose restart close is not recorded yet.
            _ => (0, 0, 0, out),
        };
        let state = if row.closed_lsn.is_some() {
            "closed"
        } else if row.closing_lsn.is_some() || !stats.is_some_and(|s| s.open) {
            "closing"
        } else {
            "open"
        };
        Connection {
            id: row.id,
            actor: row.actor.to_string(),
            protocol: conn::protocol_name(row.protocol).to_owned(),
            route: row.route,
            state: state.to_owned(),
            opened: ConnectionOpened {
                turn_id: self.turn_ref(row.opened_lsn),
                logical_time_ms,
            },
            closed: row.closed_lsn.map(|lsn| {
                let cause = row.cause.unwrap_or(0);
                ConnectionClosed {
                    turn_id: self.turn_ref(lsn),
                    initiator: conn::initiator(cause).to_owned(),
                    cause: conn::cause_name(cause).to_owned(),
                    code: row.code.unwrap_or(0),
                }
            }),
            frames: ConnectionFrames {
                incoming: row.frames_in,
                out,
                written,
                queued,
                dropped,
                unknown,
            },
            live: stats.map(|s| ConnectionLive {
                queued_bytes: s.queued_bytes as u64,
            }),
            subject: if pii { row.subject } else { None },
        }
    }
}
