//! Long-lived connections (M24): their opens, frames and closes as root inputs of their owner.
use super::*;

/// The transport counts on a close input. Once the hub lets a connection
/// go, its row cannot tell us what the transport wrote or read (#1748).
pub(super) struct CloseCounts {
    frames_written: u64,
    frames_written_known: bool,
    frames_received: u64,
}

/// Save only the facts a replacement close needs before the turn consumes
/// the input. The host supplies its own cause, code and empty reason.
pub(super) fn close_counts(input: &pb::Input) -> Option<(String, CloseCounts)> {
    let c = kronik_proto::connection::input(Some(input))?;
    let pb::connection_input::Event::Close(close) = c.event.as_ref()? else {
        return None;
    };
    let counts = CloseCounts {
        frames_written: close.frames_written,
        frames_written_known: close.frames_written_known,
        frames_received: close.frames_received,
    };
    Some((c.connection.clone(), counts))
}

impl Node {
    /// The live connections of this node (M24).
    pub fn hub(&self) -> &Arc<crate::connections::Hub> {
        &self.hub
    }

    /// The way to the gateway's hub, on a shard above 0 (M16).
    pub(crate) fn edge(&self) -> Option<&Arc<crate::connections::remote::Edge>> {
        self.edge.as_ref()
    }

    /// What the hub that holds them knows of `ids` (§12): this node's, or
    /// the gateway's on a shard above 0.
    pub async fn live_stats(
        &self,
        ids: &[String],
    ) -> HashMap<String, crate::connections::LiveStats> {
        match &self.edge {
            Some(edge) => edge.stats(ids).await,
            None => ids
                .iter()
                .filter_map(|id| Some((id.clone(), self.hub.live_stats(id)?)))
                .collect(),
        }
    }

    /// Closes the connections `ids` of this shard that no hub holds (ADR
    /// 0180): for `Restart` as a start closes those its last process held,
    /// for `Abandoned` those that never had a client.
    pub(crate) fn close_lost(&self, ids: &[String], cause: pb::CloseCause) {
        for id in ids {
            self.close_one_lost(id, cause, None);
        }
    }

    fn close_one_lost(&self, id: &str, cause: pb::CloseCause, counts: Option<CloseCounts>) {
        let row = match self.store.db().connection(id) {
            Ok(Some(row)) => row,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(connection = %id, error = %e, "cannot read a connection the gateway does not hold");
                return;
            }
        };
        // Not again while its close is queued: the turns before it can
        // name it too, and its own turn can fail.
        if !lock(&self.closing).insert(id.to_owned()) {
            return;
        }
        tracing::info!(connection = %id, owner = %row.actor, cause = kronik_proto::connection::cause_name(cause as i32), "closing a connection no hub holds");
        let done = self.admit_host_close(row, cause, self.applied_lsn(), counts);
        let (node, id) = (self.me.clone(), id.to_owned());
        drop(self.env.spawn("connection-lost", async move {
            if let Some(done) = done {
                let _ = done.await;
            }
            if let Some(node) = node.upgrade() {
                lock(&node.closing).remove(&id);
            }
        }));
    }

    /// The close input of `conn` ended in an error and wrote no record
    /// (#1550): the hub dropped the connection when it admitted that input,
    /// and a shard above 0 that stays in step with its gateway never comes
    /// back to it, so it gets one host close `unavailable` (1013), as a
    /// refused frame does (ADR 0180). Not when the turn left its
    /// `TurnBegin` open, whose re-run at the next start closes it, nor for
    /// a failed close from [`Node::close_one_lost`]: the next start or catch-up
    /// closes that one.
    pub(super) async fn close_unrecorded(&self, actor: &ActorRef, conn: &str, counts: CloseCounts) {
        // A `TurnBegin` this attempt appended is open once it is applied.
        if self
            .wait_applied_or_fatal(self.committed_head())
            .await
            .is_err()
        {
            return;
        }
        match self.store.db().open_turns() {
            Ok(open) if open.iter().all(|t| t.actor != *actor) => {}
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(connection = %conn, error = %e, "cannot read the open turns; the next start closes the connection");
                return;
            }
        }
        self.close_one_lost(conn, pb::CloseCause::Unavailable, Some(counts));
    }

    /// Admits the open of a long-lived connection (M24 §5.3, §5.4): a root
    /// input of `actor` with the upgrade request or the GET, registered
    /// with the hub within its caps (`CONNECTION_LIMIT`; `cap_exempt` for a
    /// trusted proxy's clients). The offered subprotocols stay in the
    /// request's `Sec-WebSocket-Protocol` header, which is sealable (§8).
    /// Returns the connection id (`c-` and the root id) and the open turn's
    /// waiter.
    pub fn connection_open(
        &self,
        actor: ActorRef,
        mut request: pb::HttpInput,
        protocol: pb::ConnectionProtocol,
        subject: Option<String>,
        client: Option<std::net::IpAddr>,
        cap_exempt: bool,
    ) -> Result<(String, Arc<Waiter>), ApiError> {
        self.check_running()?;
        // The log requires a body (an empty one for the request).
        if request.body.is_none() {
            request.body = Some(pb::Body {
                value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                    subject.clone(),
                    Vec::new(),
                ))),
            });
        }
        // Opens are not deduplicated at ingress (§4.2).
        request.idempotency_key.clear();
        request.request_hash.clear();
        let root = random_id(&self.env);
        let id = kronik_proto::connection::id_for_root(&root);
        let route = request.route.clone();
        self.hub.register(
            &id,
            &actor,
            protocol,
            &route,
            subject.clone(),
            client,
            cap_exempt,
        )?;
        let input = pb::Input {
            kind: Some(pb::input::Kind::Connection(pb::ConnectionInput {
                connection: id.clone(),
                protocol: protocol as i32,
                route,
                event: Some(pb::connection_input::Event::Open(pb::ConnectionOpen {
                    request: Some(request),
                })),
                ..Default::default()
            })),
        };
        let rx = self.start_root(actor, root, input, subject, OperationOrigin::Internal);
        let waiter = Arc::new(Waiter::default());
        let hub = self.hub.clone();
        let done = waiter.clone();
        let conn = id.clone();
        let env = self.env.clone();
        self.env.spawn("connection-open", async move {
            let r = rx.await.unwrap_or_else(|_| {
                Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the turn was abandoned",
                ))
            });
            // A committed accept is published only once the hub has settled
            // it. While the row is still opening the client must not see
            // 101, and open_finished must not drop an accept the log holds
            // (#1239). An accept its turn also closed is published too: the
            // client gets 101, then the turn's frames and the close (#1428).
            let accepted = r.as_ref().is_ok_and(|t| {
                t.committed() && matches!(t.outcome.output, Some(pb::outcome::Output::Accept(_)))
            });
            if accepted {
                while hub.opening(&conn) {
                    env.clock.sleep(std::time::Duration::from_millis(20)).await;
                }
                if !hub.accept_ready(&conn) {
                    done.complete(Err(ApiError::new(
                        ErrorCode::Unavailable,
                        "the client left before the connection was open",
                    )));
                    return;
                }
            }
            // A committed turn settled the open before its result came
            // (accepted or not); one that ended otherwise (no record, or a
            // failed record without a run) did not.
            hub.open_finished(&conn);
            done.complete(r);
        });
        Ok((id, waiter))
    }

    /// Admits a frame or the close of a connection as a root input of its
    /// owner (M24 §4.1). A close is admitted whenever the node runs, also
    /// below the disk reserve, so the connection's lifecycle completes.
    pub(crate) fn admit_connection(
        &self,
        actor: ActorRef,
        input: pb::ConnectionInput,
        subject: Option<String>,
        close: bool,
    ) -> Result<oneshot::Receiver<Result<TurnResult, ApiError>>, ApiError> {
        if close {
            self.check_alive()?;
        } else {
            self.check_running()?;
        }
        let root = random_id(&self.env);
        let input = pb::Input {
            kind: Some(pb::input::Kind::Connection(input)),
        };
        Ok(self.start_root(actor, root, input, subject, OperationOrigin::Internal))
    }

    /// The close input of a connection the last process held (M24 §4.8):
    /// the host's cause `restart`, code 1012, the frames written unknown,
    /// and the log's last LSN at the start.
    /// After a rebase switch (§7.7): the connections of the rebased `kinds`
    /// close on the wire (`Hub::close_for_rebase`), and every connection
    /// the rebased state holds open gets a host close input with the
    /// reason `rebase` (1012), unless a close input of it is queued
    /// already. A connection the hub held records how many frames its
    /// writer wrote; one that only the rebased history accepted, none. A
    /// connection the rebased history never accepted gets no input: in
    /// that history it never existed. Called with the switch's drain held,
    /// so no turn runs meanwhile.
    pub(crate) fn close_after_rebase(&self, kinds: &std::collections::BTreeSet<String>) {
        let written = self.hub.close_for_rebase(kinds);
        let queued: std::collections::BTreeSet<String> = lock(&self.actors)
            .iter()
            .filter(|(actor, _)| kinds.contains(&actor.kind))
            .flat_map(|(_, slot)| slot.queue.iter())
            .filter_map(|job| match job.input.kind.as_ref() {
                Some(pb::input::Kind::Connection(c))
                    if matches!(c.event, Some(pb::connection_input::Event::Close(_))) =>
                {
                    Some(c.connection.clone())
                }
                _ => None,
            })
            .collect();
        let rows = match self.store().db().open_connections() {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "cannot read the rebased connections; the next start closes them");
                return;
            }
        };
        for row in rows {
            if !kinds.contains(&row.actor.kind) || queued.contains(&row.id) {
                continue;
            }
            let input = pb::ConnectionInput {
                connection: row.id.clone(),
                protocol: row.protocol,
                route: row.route.clone(),
                event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                    cause: pb::CloseCause::Rebase as i32,
                    code: u32::from(crate::connections::RESTART_CODE),
                    // Empty, tagged with the connection's subject (§4.10).
                    reason: Some(pb::Sealable::new_plain(row.subject.clone(), Vec::new())),
                    frames_written: written.get(&row.id).copied().unwrap_or(0),
                    frames_written_known: true,
                    frames_received: 0,
                    restart_after_lsn: 0,
                })),
                ..Default::default()
            };
            if let Err(e) = self.admit_connection(row.actor, input, row.subject, true) {
                tracing::warn!(connection = %row.id, error = %e, "cannot admit a rebase close; the next start closes it");
            }
        }
    }

    pub(super) fn admit_restart_close(&self, row: kronik_store::db::ConnectionRow, last: Lsn) {
        self.admit_host_close(row, pb::CloseCause::Restart, last, None);
    }

    fn admit_host_close(
        &self,
        row: kronik_store::db::ConnectionRow,
        cause: pb::CloseCause,
        last: Lsn,
        counts: Option<CloseCounts>,
    ) -> Option<oneshot::Receiver<Result<TurnResult, ApiError>>> {
        let restart = cause == pb::CloseCause::Restart;
        let counts = counts.unwrap_or(CloseCounts {
            frames_written: 0,
            frames_written_known: !restart,
            frames_received: 0,
        });
        let input = pb::ConnectionInput {
            connection: row.id.clone(),
            protocol: row.protocol,
            route: row.route.clone(),
            event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                cause: cause as i32,
                code: u32::from(crate::connections::host_code(cause)),
                // Empty, tagged with the connection's subject: the close
                // turn's default subject (§4.10).
                reason: Some(pb::Sealable::new_plain(row.subject.clone(), Vec::new())),
                frames_written: counts.frames_written,
                frames_written_known: counts.frames_written_known,
                frames_received: counts.frames_received,
                restart_after_lsn: if restart { last } else { 0 },
            })),
            ..Default::default()
        };
        self.admit_connection(row.actor, input, row.subject, true)
            .inspect_err(|e| {
                tracing::warn!(connection = %row.id, error = %e, "cannot admit a host close");
            })
            .ok()
    }
}
