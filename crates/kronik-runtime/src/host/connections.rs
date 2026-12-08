//! The host side of `kronik:actor/connections` (M24,
//! docs/design/m24-connections.md §2.4 and §4). The interface is complete
//! from its first version (ADR 0113).
//!
//! `send`, `broadcast` and `close` are buffered in call order, like
//! `messaging.send`, and leave the turn through
//! [`crate::turn::TurnOutput::connection_ops`] only when it commits. A
//! turn may use the connection its open input names and the live
//! connections its actor accepted (ADR 0114, amended 2026-11-13 and
//! 2026-11-14). Any other well-formed id (a connection that closed, that
//! was never accepted, or that another actor holds) is recorded as dropped
//! and never delivered: a turn decides only from its own actor's rows,
//! which change only through that actor's own turns, so a replay decides
//! the same. A malformed id traps. At the end of
//! the turn the buffered frames to live connections take their outgoing
//! seqs (§4.5): after the connection's `next_seq` as of the turn's start (0
//! for the connection the turn opens) and after the frames the turn sent
//! with `send-now`.
//!
//! `send-now` is an effect (§4.4): after `send`'s checks, the gate records
//! it and, on a live connection, hands the frame over during the turn. Its
//! frame takes the next seq of the connection at once.

use std::collections::{BTreeMap, HashMap, HashSet};

use kronik_proto::connection::{MAX_CLOSE_REASON_BYTES, valid_close_code};
use kronik_proto::log::v1 as pb;
use wasmtime::bail;

use super::connection_bindings::kronik::actor::connections as wit;
use super::{ConnectionView, SendNowOutcome, SendNowRequest, TurnHost};

/// `send`, `broadcast` and `close` calls per turn (§4.11).
pub const MAX_OPERATIONS: usize = 10_000;
/// Frame targets per turn: every send's and broadcast's connections.
pub const MAX_TARGETS: usize = 100_000;
/// Buffered frame payload bytes per turn, counted once per operation.
pub const MAX_PAYLOAD_BYTES: usize = 16 << 20;

/// What a turn may do with a connection id (ADR 0114, amended).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// The connection this turn opens, or a live connection of its actor.
    Held(pb::ConnectionProtocol),
    /// Not a live connection of this actor: recorded as dropped, never
    /// delivered.
    Dropped,
}

/// The connection state of one turn.
#[derive(Default)]
pub(crate) struct TurnConnections {
    /// The connection this turn's open input names: it is held, and it
    /// opens when the turn commits.
    pub(crate) opening: Option<(String, pb::ConnectionProtocol)>,
    /// The buffered operations, in call order; seqs come at the end.
    pub(crate) ops: Vec<pb::ConnectionOp>,
    /// The `connections` rows the turn looked at, as of its start.
    views: HashMap<String, Option<ConnectionView>>,
    /// Frames each connection got with `send-now` in this turn: `OK` and
    /// outcome-unknown ones, which may have been sent.
    pub(crate) sent_now: HashMap<String, u64>,
    calls: usize,
    targets: usize,
    bytes: usize,
}

impl TurnConnections {
    /// The first outgoing seq of a frame to `conn` that this turn buffers.
    fn first_seq(&self, conn: &str) -> u64 {
        let base = match &self.opening {
            Some((id, _)) if id == conn => 0,
            _ => self
                .views
                .get(conn)
                .and_then(|v| v.as_ref())
                .map_or(0, |v| v.next_seq),
        };
        base + self.sent_now.get(conn).copied().unwrap_or(0)
    }

    /// The buffered operations with their seqs: target by target, in
    /// operation order (§4.5). A close takes none.
    pub(crate) fn take_ops(&mut self) -> Vec<pb::ConnectionOp> {
        let mut next: BTreeMap<String, u64> = BTreeMap::new();
        let mut ops = std::mem::take(&mut self.ops);
        for op in &mut ops {
            if !matches!(op.op, Some(pb::connection_op::Op::Send(_))) {
                continue;
            }
            op.seqs = op
                .connections
                .iter()
                .map(|c| {
                    let n = next.entry(c.clone()).or_insert_with(|| self.first_seq(c));
                    let seq = *n;
                    *n += 1;
                    seq
                })
                .collect();
        }
        ops
    }
}

impl TurnHost {
    /// What this turn may do with `conn` (ADR 0114, amended): a held
    /// connection, or a dropped target. The decision reads only whether
    /// `conn` is a live connection of this turn's actor: whether another
    /// actor's connection is live depends on when that actor's turns were
    /// applied, which the log does not order against this turn (I1). A
    /// malformed id traps.
    pub(crate) fn target(&mut self, conn: &str) -> wasmtime::Result<Target> {
        if let Some((id, protocol)) = &self.conns.opening
            && id == conn
        {
            return Ok(Target::Held(*protocol));
        }
        if !kronik_proto::connection::valid_id(conn) {
            bail!(
                "connections: {conn:?} is not a connection id: c- and 32 lowercase hex \
                 characters"
            );
        }
        let view = match self.conns.views.get(conn) {
            Some(view) => *view,
            None => {
                let state = self.state_view()?.clone();
                let view = match state.connection(conn) {
                    Ok(view) => view,
                    Err(e) => return Err(self.host_failure(e)),
                };
                self.conns.views.insert(conn.to_owned(), view);
                view
            }
        };
        match view {
            Some(v) if v.owner_is_self => Ok(Target::Held(v.protocol)),
            Some(_) => {
                // A debugging aid, not recorded: the turn drops it either way.
                tracing::warn!(
                    actor = %self.actor,
                    connection = %conn,
                    "a turn used another actor's live connection; only the actor that \
                     accepted a connection sends on it or closes it, so it is dropped"
                );
                Ok(Target::Dropped)
            }
            None => Ok(Target::Dropped),
        }
    }

    /// Counts an operation against the turn's limits (§4.11).
    fn charge_operation(&mut self, targets: usize, bytes: usize) -> wasmtime::Result<()> {
        let c = &mut self.conns;
        c.calls += 1;
        c.targets += targets;
        c.bytes += bytes;
        if c.calls > MAX_OPERATIONS {
            bail!(
                "connections: more than {MAX_OPERATIONS} send, broadcast and close calls in one turn"
            );
        }
        if c.targets > MAX_TARGETS {
            bail!("connections: more than {MAX_TARGETS} frame targets in one turn");
        }
        if c.bytes > MAX_PAYLOAD_BYTES {
            bail!("connections: more than {MAX_PAYLOAD_BYTES} bytes of frames in one turn");
        }
        Ok(())
    }

    /// The log form of a guest frame for connections of `protocols`, tagged
    /// with the turn's default subject, and its payload size. The size
    /// includes the subject copied onto the frame: a turn may start with a
    /// subject `set-subject` did not check.
    pub(crate) fn frame_to_pb(
        &self,
        frame: wit::Frame,
        protocols: &[pb::ConnectionProtocol],
    ) -> wasmtime::Result<(pb::Frame, usize)> {
        let (kind, data, event, id) = match frame {
            wit::Frame::Text(t) => (
                pb::frame::Kind::Text,
                t.into_bytes(),
                String::new(),
                String::new(),
            ),
            wit::Frame::Binary(b) => {
                if protocols.contains(&pb::ConnectionProtocol::Sse) {
                    bail!("connections: a binary frame cannot go to an SSE connection");
                }
                (pb::frame::Kind::Binary, b, String::new(), String::new())
            }
            wit::Frame::Event(e) => {
                for (name, value) in [("event", &e.event), ("id", &e.id)] {
                    if value.contains(['\r', '\n', '\0']) {
                        bail!("connections: an event's {name} must not contain CR, LF or NUL");
                    }
                }
                (pb::frame::Kind::Event, e.data.into_bytes(), e.event, e.id)
            }
        };
        let bytes =
            data.len() + event.len() + id.len() + self.subject.as_ref().map_or(0, String::len);
        if bytes > self.limits.message_bytes {
            bail!(
                "connections: a frame of {bytes} bytes is over the kind's message limit of {}",
                self.limits.message_bytes
            );
        }
        Ok((
            pb::Frame {
                kind: kind as i32,
                data: Some(pb::Sealable::new_plain(self.subject.clone(), data)),
                event,
                id,
            },
            bytes,
        ))
    }
}

impl wit::Host for TurnHost {
    async fn send(&mut self, conn: String, frame: wit::Frame) -> wasmtime::Result<()> {
        self.deny_in_describe("connections")?;
        let target = self.target(&conn)?;
        let protocols: &[pb::ConnectionProtocol] = match &target {
            Target::Held(p) => std::slice::from_ref(p),
            Target::Dropped => &[],
        };
        let (frame, bytes) = self.frame_to_pb(frame, protocols)?;
        self.charge_operation(1, bytes)?;
        let (connections, dropped) = match target {
            Target::Held(_) => (vec![conn], Vec::new()),
            Target::Dropped => (Vec::new(), vec![conn]),
        };
        self.conns.ops.push(pb::ConnectionOp {
            connections,
            seqs: Vec::new(),
            op: Some(pb::connection_op::Op::Send(frame)),
            dropped,
        });
        Ok(())
    }

    async fn broadcast(&mut self, conns: Vec<String>, frame: wit::Frame) -> wasmtime::Result<()> {
        self.deny_in_describe("connections")?;
        // The target limit before any id is looked up, counting the list as
        // given: a list past it costs no lookups (review M7).
        if self.conns.targets.saturating_add(conns.len()) > MAX_TARGETS {
            bail!("connections: more than {MAX_TARGETS} frame targets in one turn");
        }
        // The first occurrence of an id keeps its place.
        let mut seen = HashSet::new();
        let mut live = Vec::new();
        let mut dropped = Vec::new();
        let mut protocols = Vec::new();
        for conn in conns {
            if seen.contains(&conn) {
                continue;
            }
            match self.target(&conn)? {
                Target::Held(p) => {
                    protocols.push(p);
                    live.push(conn.clone());
                }
                Target::Dropped => dropped.push(conn.clone()),
            }
            seen.insert(conn);
        }
        let (frame, bytes) = self.frame_to_pb(frame, &protocols)?;
        let targets = live.len() + dropped.len();
        if targets == 0 {
            self.charge_operation(0, 0)?;
            return Ok(());
        }
        self.charge_operation(targets, bytes)?;
        self.conns.ops.push(pb::ConnectionOp {
            connections: live,
            seqs: Vec::new(),
            op: Some(pb::connection_op::Op::Send(frame)),
            dropped,
        });
        Ok(())
    }

    async fn close(&mut self, conn: String, code: u16, reason: String) -> wasmtime::Result<()> {
        self.deny_in_describe("connections")?;
        let target = self.target(&conn)?;
        if !valid_close_code(code) {
            bail!(
                "connections: close code {code} is not allowed; use 1000, 1001, 1003, 1007, \
                 1008, 1009, 1011 or 3000 to 4999"
            );
        }
        if reason.len() > MAX_CLOSE_REASON_BYTES {
            bail!(
                "connections: a close reason is at most {MAX_CLOSE_REASON_BYTES} bytes, this one {}",
                reason.len()
            );
        }
        self.charge_operation(
            1,
            reason.len() + self.subject.as_ref().map_or(0, String::len),
        )?;
        let (connections, dropped) = match target {
            Target::Held(_) => (vec![conn], Vec::new()),
            Target::Dropped => (Vec::new(), vec![conn]),
        };
        self.conns.ops.push(pb::ConnectionOp {
            connections,
            seqs: Vec::new(),
            op: Some(pb::connection_op::Op::Close(pb::ConnectionCloseRequest {
                code: u32::from(code),
                reason: Some(pb::Sealable::new_plain(
                    self.subject.clone(),
                    reason.into_bytes(),
                )),
            })),
            dropped,
        });
        Ok(())
    }

    async fn send_now(
        &mut self,
        conn: String,
        frame: wit::Frame,
    ) -> wasmtime::Result<Result<(), wit::SendError>> {
        self.deny_in_describe("connections")?;
        if self
            .conns
            .opening
            .as_ref()
            .is_some_and(|(id, _)| *id == conn)
        {
            bail!(
                "connections: send-now on the connection this turn opens; use send: the \
                 connection opens when this turn commits"
            );
        }
        let (live, closing, protocols) = match self.target(&conn)? {
            Target::Held(p) => {
                let closing = self
                    .conns
                    .views
                    .get(&conn)
                    .copied()
                    .flatten()
                    .is_some_and(|v| v.closing);
                (true, closing, vec![p])
            }
            Target::Dropped => (false, false, Vec::new()),
        };
        let (frame, _) = self.frame_to_pb(frame, &protocols)?;
        let gate = self.gate("connections.send-now")?;
        let ordinal = self.ordinal();
        let seq = if live { self.conns.first_seq(&conn) } else { 0 };
        let req = SendNowRequest {
            connection: conn.clone(),
            live,
            closing,
            seq,
            frame,
            subject: self.subject.clone(),
        };
        let res = gate.send_now(ordinal, req).await;
        Ok(match res.map_err(|e| self.gate_failure(e))? {
            SendNowOutcome::Ok => {
                *self.conns.sent_now.entry(conn).or_insert(0) += 1;
                Ok(())
            }
            SendNowOutcome::Closed => Err(wit::SendError::Closed),
            // It may have been sent with its seq: the next frame takes the
            // next one.
            SendNowOutcome::OutcomeUnknown => {
                *self.conns.sent_now.entry(conn).or_insert(0) += 1;
                Err(wit::SendError::OutcomeUnknown)
            }
            SendNowOutcome::Denied(m) => Err(wit::SendError::Denied(m)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_actor_close_rejects_1010_and_a_124_byte_reason() {
        let id = "c-0123456789abcdef0123456789abcdef";
        let mut host = crate::host::TurnHost::new(crate::host::HostInit {
            actor: kronik_core::ids::ActorRef {
                kind: "room".into(),
                key: "lobby".into(),
            },
            causal_key: kronik_core::causal::root("close".into()),
            now_ms: 0,
            seed: [0; 32],
            limits: crate::host::TurnLimits::default(),
            subject: None,
            state: None,
            sql: None,
            gate: None,
            blobs: None,
            describe_only: false,
        });
        host.conns.opening = Some((id.to_owned(), pb::ConnectionProtocol::Websocket));

        let Err(code) = wit::Host::close(&mut host, id.to_owned(), 1010, String::new()).await
        else {
            panic!("an actor close of 1010 was accepted");
        };
        assert!(code.to_string().contains("1010"), "{code}");
        assert!(host.conns.ops.is_empty(), "a rejected close was recorded");

        let Err(reason) = wit::Host::close(
            &mut host,
            id.to_owned(),
            1000,
            "x".repeat(MAX_CLOSE_REASON_BYTES + 1),
        )
        .await
        else {
            panic!("an actor close with a 124-byte reason was accepted");
        };
        assert!(reason.to_string().contains("124"), "{reason}");

        // 1011 is the allowed neighbour of 1010; 123 bytes is the limit.
        wit::Host::close(
            &mut host,
            id.to_owned(),
            1011,
            "x".repeat(MAX_CLOSE_REASON_BYTES),
        )
        .await
        .unwrap_or_else(|e| panic!("an allowed actor close failed: {e}"));
        match host.conns.ops.last().and_then(|op| op.op.as_ref()) {
            Some(pb::connection_op::Op::Close(close)) => assert_eq!(close.code, 1011),
            other => panic!("expected a recorded close, got {other:?}"),
        }
    }

    #[test]
    fn seqs_follow_the_start_and_send_now_target_by_target() {
        let mut c = TurnConnections {
            opening: Some(("c-new".into(), pb::ConnectionProtocol::Websocket)),
            ..TurnConnections::default()
        };
        c.views.insert(
            "c-old".into(),
            Some(ConnectionView {
                owner_is_self: true,
                protocol: pb::ConnectionProtocol::Websocket,
                next_seq: 7,
                closing: false,
            }),
        );
        c.sent_now.insert("c-old".into(), 2);
        let send = |conns: &[&str]| pb::ConnectionOp {
            connections: conns.iter().map(|s| (*s).into()).collect(),
            seqs: vec![],
            op: Some(pb::connection_op::Op::Send(pb::Frame::default())),
            dropped: Vec::new(),
        };
        c.ops = vec![
            send(&["c-new"]),
            send(&["c-old", "c-new"]),
            pb::ConnectionOp {
                connections: vec!["c-old".into()],
                seqs: vec![],
                op: Some(pb::connection_op::Op::Close(
                    pb::ConnectionCloseRequest::default(),
                )),
                dropped: Vec::new(),
            },
            send(&["c-old"]),
        ];
        let ops = c.take_ops();
        let seqs: Vec<Vec<u64>> = ops.iter().map(|o| o.seqs.clone()).collect();
        assert_eq!(seqs, [vec![0], vec![9, 1], vec![], vec![10]]);
    }

    /// A turn can start with a subject `set-subject` never checked. That
    /// copy counts toward the payload cap, and a frame that does not fit is
    /// not stored.
    #[tokio::test]
    async fn a_frame_and_a_close_count_the_subject_they_copy() {
        let id = "c-0123456789abcdef0123456789abcdef";
        let mut host = crate::host::TurnHost::new(crate::host::HostInit {
            actor: kronik_core::ids::ActorRef {
                kind: "room".into(),
                key: "lobby".into(),
            },
            causal_key: kronik_core::causal::root("subject".into()),
            now_ms: 0,
            seed: [0; 32],
            limits: crate::host::TurnLimits::default(),
            subject: Some("s".repeat(MAX_PAYLOAD_BYTES + 1)),
            state: None,
            sql: None,
            gate: None,
            blobs: None,
            describe_only: false,
        });
        host.conns.opening = Some((id.to_owned(), pb::ConnectionProtocol::Websocket));

        let err = wit::Host::send(&mut host, id.to_owned(), wit::Frame::Text("x".into()))
            .await
            .expect_err("a subject of the payload cap plus a frame does not fit");
        assert!(err.to_string().contains("message limit"), "{err}");
        assert!(host.conns.ops.is_empty());

        let err = wit::Host::close(&mut host, id.to_owned(), 1000, String::new())
            .await
            .expect_err("a close copies the same subject");
        assert!(err.to_string().contains("bytes of frames"), "{err}");
        assert!(host.conns.ops.is_empty());
    }
}
