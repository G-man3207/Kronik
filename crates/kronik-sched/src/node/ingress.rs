//! HTTP ingress from the gateway (M25 §6): root inputs, their Idempotency-Key and the body policy.
use super::*;

impl Node {
    /// Admits an HTTP root input. With an `Idempotency-Key`, the saved
    /// response and the in-flight table are checked under one lock.
    pub fn ingress(
        &self,
        actor: ActorRef,
        http: pb::HttpInput,
        subject: Option<String>,
    ) -> Result<Ingress, ApiError> {
        self.ingress_with(actor, http, subject, IngressExtras::default())
    }

    /// How the gateway reads a body for `kind` (M25 §6.2): as a blob above
    /// the kind's threshold when its current code reads blobs and the node
    /// has a blob store.
    pub fn body_policy(&self, kind: &str) -> BodyPolicy {
        if self.blobs.is_none() {
            return BodyPolicy::Inline;
        }
        match self.kind(kind) {
            Some(k) if k.program.reads_blobs() => {
                let limits = self.config_now().limits(kind);
                BodyPolicy::Blobs {
                    threshold: limits.blob_threshold(),
                    upload_bytes: limits.upload_bytes,
                }
            }
            _ => BodyPolicy::Inline,
        }
    }

    /// Whether `key` of `actor` has a turn in flight or a saved response
    /// that a version-4 hash can match (M25 §6.2): the gateway then only
    /// hashes a large body instead of keeping it. A version-3 row does not
    /// count: it never matches a body the gateway did not hold.
    pub fn ingress_peek(&self, actor: &ActorRef, key: &str) -> Result<bool, ApiError> {
        if key.is_empty() {
            return Ok(false);
        }
        if lock(&self.inflight).contains_key(&(actor.clone(), key.to_owned())) {
            return Ok(true);
        }
        let saved = self
            .store
            .db()
            .ingress(&actor.kind, &actor.key, key)
            .map_err(store_err)?;
        let ttl = self.cfg.ingress_ttl.as_millis() as u64;
        let now = self.env.clock.wall_ms().max(self.clock.high_water());
        Ok(saved.is_some_and(|row| {
            row.request_hash.len() == 33
                && row.request_hash.first() == Some(&crate::INGRESS_HASH_VERSION)
                && row.logical_time_ms.saturating_add(ttl) > now
        }))
    }

    /// [`Node::ingress`] with what the gateway adds (M25 §6.2, §6.3).
    pub fn ingress_with(
        &self,
        actor: ActorRef,
        mut http: pb::HttpInput,
        subject: Option<String>,
        extras: IngressExtras,
    ) -> Result<Ingress, ApiError> {
        self.check_alive()?;
        let IngressExtras {
            legacy_hash,
            upload,
            body_withheld,
        } = extras;
        // A hash of this request: the recorded one, or for a row saved
        // before version 4, the version-3 one of an inline body.
        let same_request = |saved: &[u8]| {
            saved == http.request_hash.as_slice() || legacy_hash.as_deref() == Some(saved)
        };
        let withheld = || {
            ApiError::new(
                ErrorCode::Unavailable,
                "the request with this Idempotency-Key finished while its body was read, and its \
                 saved response expired; send the request again",
            )
        };
        // The log requires a body (an empty one for bodiless requests); a
        // record without one could be written but not read back.
        if http.body.is_none() {
            http.body = Some(pb::Body {
                value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                    None,
                    Vec::new(),
                ))),
            });
        }
        let waiter = Arc::new(Waiter::default());
        let input = |http| pb::Input {
            kind: Some(pb::input::Kind::Http(http)),
        };
        if subject.is_some() && !http.idempotency_key.is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "a subject request must keep its ingress key only in the header",
            ));
        }
        let key = self.sealer.ingress_key(&http).map_err(internal)?;
        let Some(key) = key else {
            if body_withheld {
                return Err(withheld());
            }
            self.check_running()?;
            let rx = self.start_root(
                actor,
                random_id(&self.env),
                input(http),
                subject,
                OperationOrigin::Internal,
            );
            self.complete_later(rx, waiter.clone(), None, upload);
            return Ok(Ingress::Started(waiter));
        };
        let entry = (actor.clone(), key);
        let mut inflight = lock(&self.inflight);
        if let Some(e) = inflight.get(&entry) {
            // A turn re-run after an upgrade carries its version-3 hash.
            if !same_request(&e.request_hash) {
                return Err(reused(&entry.1));
            }
            return Ok(Ingress::Joined(e.waiter.clone()));
        }
        let saved = self
            .store
            .db()
            .ingress(&actor.kind, &actor.key, &entry.1)
            .map_err(store_err)?;
        // A row saved with an older request hash (v1: without the
        // requester; v2: with cookie values) counts as expired, so its
        // response is never replayed to someone else and a key is not
        // refused for a credential that rotated.
        // A v1 hash is 32 bytes without a version byte; its first byte can
        // still be 3.
        // A version-3 row matches only the version-3 hash of an inline body
        // (M25 §6.3); without one it counts as expired.
        if let Some(row) = saved.filter(|r| {
            r.request_hash.len() == 33
                && (r.request_hash.first() == Some(&crate::INGRESS_HASH_VERSION)
                    || (legacy_hash.is_some()
                        && r.request_hash.first() == Some(&crate::LEGACY_INGRESS_HASH_VERSION)))
        }) {
            let ttl = self.cfg.ingress_ttl.as_millis() as u64;
            let now = self.env.clock.wall_ms().max(self.clock.high_water());
            if row.logical_time_ms.saturating_add(ttl) > now {
                if !same_request(&row.request_hash) {
                    return Err(reused(&entry.1));
                }
                let mut outcome = row.outcome;
                self.unseal_response(&mut outcome);
                return Ok(Ingress::Done(Box::new(TurnResult {
                    turn_id: self.turn_id(row.lsn),
                    outcome,
                    scrubbed_with: None,
                })));
            }
        }
        if body_withheld {
            return Err(withheld());
        }
        // Joins and saved replies above write nothing: only a new turn
        // needs the disk reserve.
        self.check_running()?;
        inflight.insert(
            entry.clone(),
            Inflight {
                request_hash: http.request_hash.clone(),
                waiter: waiter.clone(),
            },
        );
        drop(inflight);
        let rx = self.start_root(
            actor,
            random_id(&self.env),
            input(http),
            subject,
            OperationOrigin::Internal,
        );
        self.complete_later(rx, waiter.clone(), Some(entry), upload);
        Ok(Ingress::Started(waiter))
    }

    /// Hands the turn's result to `waiter` when it arrives. `upload`, the
    /// lease of a spooled body, lives until then: the turn's record, which
    /// references the blob, is applied before its result arrives.
    pub(super) fn complete_later(
        &self,
        rx: oneshot::Receiver<Result<TurnResult, ApiError>>,
        waiter: Arc<Waiter>,
        entry: Option<(ActorRef, String)>,
        upload: Option<kronik_blob::Lease>,
    ) {
        let Some(me) = self.me() else { return };
        self.env.spawn("ingress", async move {
            let r = rx.await.unwrap_or_else(|_| {
                Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the turn was abandoned",
                ))
            });
            drop(upload);
            // The ingress row is applied before the result arrives, so
            // removing the in-flight entry leaves no window without either.
            if let Some(entry) = entry {
                lock(&me.inflight).remove(&entry);
            }
            waiter.complete(r);
        });
    }
}

fn reused(key: &str) -> ApiError {
    ApiError::new(
        ErrorCode::IdempotencyKeyReused,
        format!("Idempotency-Key {key:?} was used for a different request"),
    )
}
