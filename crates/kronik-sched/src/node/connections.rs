//! Long-lived connections (M24): their opens, frames and closes as root inputs of their owner.
use super::*;

impl Node {
    /// The live connections of this node (M24).
    pub fn hub(&self) -> &Arc<crate::connections::Hub> {
        &self.hub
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
        self.env.spawn("connection-open", async move {
            let r = rx.await.unwrap_or_else(|_| {
                Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the turn was abandoned",
                ))
            });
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
        let input = pb::ConnectionInput {
            connection: row.id.clone(),
            protocol: row.protocol,
            route: row.route.clone(),
            event: Some(pb::connection_input::Event::Close(pb::ConnectionClose {
                cause: pb::CloseCause::Restart as i32,
                code: u32::from(crate::connections::RESTART_CODE),
                // Empty, tagged with the connection's subject: the close
                // turn's default subject (§4.10).
                reason: Some(pb::Sealable::new_plain(row.subject.clone(), Vec::new())),
                frames_written: 0,
                frames_written_known: false,
                frames_received: 0,
                restart_after_lsn: last,
            })),
            ..Default::default()
        };
        if let Err(e) = self.admit_connection(row.actor, input, row.subject, true) {
            tracing::warn!(connection = %row.id, error = %e, "cannot admit a restart close");
        }
    }
}
