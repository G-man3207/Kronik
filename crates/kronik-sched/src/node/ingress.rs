//! HTTP ingress from the gateway (M25 §6): root inputs, their Idempotency-Key and the body policy.
use super::*;
use prost::Message as _;

const NODE_TURNS: usize = 4096;
const ACTOR_TURNS: usize = 256;
const NODE_BYTES: usize = 256 << 20;
const ACTOR_BYTES: usize = kronik_log::MAX_RECORD as usize;

#[derive(Default)]
struct Usage {
    turns: usize,
    bytes: usize,
}

#[derive(Default)]
struct Pending {
    total: Usage,
    actors: HashMap<ActorRef, Usage>,
}

/// Clones share the same admission limits, including across shard starts.
#[derive(Clone, Default)]
pub struct IngressBudget(Arc<Mutex<Pending>>);

impl std::fmt::Debug for IngressBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngressBudget").finish_non_exhaustive()
    }
}

pub(super) struct Reservation {
    budget: IngressBudget,
    actor: ActorRef,
    bytes: usize,
}

impl IngressBudget {
    fn reserve(&self, actor: &ActorRef, bytes: usize) -> Result<Reservation, ApiError> {
        if bytes > ACTOR_BYTES {
            return Err(ApiError::new(
                ErrorCode::PayloadTooLarge,
                "the HTTP input exceeds the maximum log record size",
            ));
        }
        let mut pending = lock(&self.0);
        if pending.total.turns >= NODE_TURNS || pending.total.bytes + bytes > NODE_BYTES {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "too much HTTP work pending on this node; no turn was queued",
            ));
        }
        if let Some(used) = pending.actors.get_mut(actor) {
            if used.turns >= ACTOR_TURNS || used.bytes + bytes > ACTOR_BYTES {
                return Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "too much HTTP work pending for this actor; no turn was queued",
                ));
            }
            used.turns += 1;
            used.bytes += bytes;
        } else {
            pending
                .actors
                .insert(actor.clone(), Usage { turns: 1, bytes });
        }
        pending.total.turns += 1;
        pending.total.bytes += bytes;
        Ok(Reservation {
            budget: self.clone(),
            actor: actor.clone(),
            bytes,
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut pending = lock(&self.budget.0);
        pending.total.turns -= 1;
        pending.total.bytes -= self.bytes;
        if let Some(used) = pending.actors.get_mut(&self.actor) {
            used.turns -= 1;
            used.bytes -= self.bytes;
            if used.turns == 0 {
                pending.actors.remove(&self.actor);
            }
        }
    }
}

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
        let input = |http| pb::Input {
            kind: Some(pb::input::Kind::Http(http)),
        };
        if subject.is_some() && !http.idempotency_key.is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "a subject request must keep its ingress key only in the header",
            ));
        }
        let admit = || {
            if body_withheld {
                return Err(withheld());
            }
            self.check_running()?;
            if lock(&self.actors).get(&actor).is_some_and(|s| s.held) {
                return Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the actor is waiting for recovery at the next start; no turn was queued",
                ));
            }
            self.cfg.ingress_budget.reserve(&actor, http.encoded_len())
        };
        let key = self.sealer.ingress_key(&http).map_err(internal)?;
        let Some(key) = key else {
            let reservation = admit()?;
            let waiter = Arc::new(Waiter::default());
            let rx = self.start_root(
                actor,
                random_id(&self.env),
                input(http),
                subject,
                OperationOrigin::Internal,
            );
            self.complete_later(rx, waiter.clone(), None, upload, Some(reservation));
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
        let reservation = admit()?;
        let waiter = Arc::new(Waiter::default());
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
        self.complete_later(rx, waiter.clone(), Some(entry), upload, Some(reservation));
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
        reservation: Option<Reservation>,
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
            drop(reservation);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_bytes_limit_one_actor_and_all_shards_together() {
        let budget = IngressBudget::default();
        let other_shard = budget.clone();
        let a = ActorRef::parse("counter/a").unwrap();
        let b = ActorRef::parse("counter/b").unwrap();
        let c = ActorRef::parse("counter/c").unwrap();
        let first = budget.reserve(&a, ACTOR_BYTES).unwrap();
        assert!(matches!(budget.reserve(&a, 1), Err(e) if e.code == ErrorCode::Unavailable));
        let second = other_shard.reserve(&b, NODE_BYTES - ACTOR_BYTES).unwrap();
        assert!(matches!(budget.reserve(&c, 1), Err(e) if e.code == ErrorCode::Unavailable));
        drop(first);
        let replacement = other_shard.reserve(&a, ACTOR_BYTES).unwrap();
        drop((second, replacement));
        assert!(lock(&budget.0).actors.is_empty());
        assert!(matches!(
            budget.reserve(&c, ACTOR_BYTES + 1),
            Err(e) if e.code == ErrorCode::PayloadTooLarge
        ));
    }

    #[test]
    fn small_inputs_cannot_exhaust_the_node_by_spreading_over_actors() {
        let budget = IngressBudget::default();
        let mut held = Vec::new();
        for i in 0..NODE_TURNS {
            let actor = ActorRef::new("counter", i.to_string()).unwrap();
            held.push(budget.reserve(&actor, 1).unwrap());
        }
        let next = ActorRef::parse("counter/next").unwrap();
        assert!(matches!(budget.reserve(&next, 1), Err(e) if e.code == ErrorCode::Unavailable));
        held.pop();
        let _admitted = budget.reserve(&next, 1).unwrap();
    }
}
