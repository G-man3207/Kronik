//! A fork's copies of `fork_mode = "sandbox"` foreign actors
//! (docs/design/m14-foreign-forks.md §4, ADR 0019): started from the
//! nearest checkpoint, brought to the fork point with main's recorded
//! calls, stopped with the fork's live state.

use kronik_core::env::{Env, NetError};
use kronik_effects::KindLimits;
use kronik_effects::foreign::{CopySpec, ForeignCopy};

use super::*;
use crate::diff::ForeignFork;
use crate::replay::ForkCopies;

/// The copies a fork's live replay state holds; stopped when dropped.
pub(super) struct Copies {
    env: Env,
    copies: BTreeMap<String, Arc<dyn ForeignCopy>>,
}

impl Copies {
    pub(super) fn fork(&self) -> ForkCopies {
        ForkCopies {
            env: self.env.clone(),
            copies: self.copies.clone(),
        }
    }

    /// Stops every copy now (the fork's directory is deleted next).
    pub(super) async fn stop(mut self) {
        for (_, c) in std::mem::take(&mut self.copies) {
            c.stop().await;
        }
    }
}

impl Drop for Copies {
    fn drop(&mut self) {
        for (_, c) in std::mem::take(&mut self.copies) {
            self.env
                .spawn("fork-copy-stop", async move { c.stop().await });
        }
    }
}

/// Why a replay starts no copies (`options.foreign[].why`).
pub(super) const DRY_RUN: &str = "a dry run starts no copies";
pub(super) const PREVIEW: &str = "a preview starts no copies";
pub(super) const REBASE: &str = "a rollback via replay answers from production's recordings only";
const NO_PII: &str = "a fork without personal data gets no copies";

/// Stops the copies of a fork's live state, if any, and waits for it: a
/// new replay's copies must not start while old ones are being stopped.
pub(super) async fn retire(live: Option<Live>) {
    if let Some(c) = live.and_then(|mut l| l.copies.take()) {
        c.stop().await;
    }
}

impl Proposals {
    /// Starts the copies of the fork `id` for its continuous replay: every
    /// `sandbox` actor of the fork's configuration with a checkpoint at or
    /// before `fork_lsn`. Returns them and what the diff says about each.
    /// `skip`: why this replay starts none (a dry run, a rebase); a fork
    /// without personal data starts none either.
    pub(super) async fn start_copies(
        &self,
        id: &str,
        index: &ProductionIndex,
        fork_lsn: Lsn,
        no_pii: bool,
        skip: Option<&str>,
    ) -> Result<(Option<Copies>, Vec<ForeignFork>), ApiError> {
        let config = crate::config_at(index, fork_lsn);
        let sandboxed: Vec<String> = config
            .foreign_actors()
            .filter(|f| f.fork_mode == "sandbox")
            .map(|f| f.name.clone())
            .collect();
        if sandboxed.is_empty() {
            return Ok((None, Vec::new()));
        }
        let skip = skip.or(no_pii.then_some(NO_PII));
        let host = self.node.foreign_host();
        // The fork re-runs these roots: their calls must not reach the copy
        // twice.
        let roots: BTreeSet<&str> = index
            .roots
            .iter()
            .map(|r| r.causal_key.root.as_str())
            .collect();
        // Every started copy is in here at once, so a replay cancelled
        // while copies start stops them (review M14 M3).
        let mut copies = Copies {
            env: self.node.env().clone(),
            copies: BTreeMap::new(),
        };
        let mut info = Vec::new();
        for name in sandboxed {
            let recorded = |why: String| ForeignFork {
                name: name.clone(),
                mode: "recorded".into(),
                checkpoint_lsn: None,
                replayed_calls: 0,
                why,
            };
            if let Some(why) = skip {
                info.push(recorded(why.into()));
                continue;
            }
            let Some(host) = &host else {
                info.push(recorded("this daemon runs no foreign actors".into()));
                continue;
            };
            let Some(ck) = host
                .checkpoints(&name)
                .into_iter()
                .rfind(|c| c.lsn <= fork_lsn)
            else {
                info.push(recorded(format!(
                    "no checkpoint at or before the fork point {fork_lsn}"
                )));
                continue;
            };
            // The copy's disk is a copy of the checkpoint's data: not when it
            // would not fit above `[log] disk_reserve`.
            if let Some(room) = self.node.disk_budget()
                && ck.bytes > room
            {
                info.push(recorded(format!(
                    "the copy needs {} bytes, more than the {room} bytes free above [log] disk_reserve",
                    ck.bytes
                )));
                continue;
            }
            let spec = CopySpec {
                fork: id.to_owned(),
                name: name.clone(),
                checkpoint: ck.clone(),
                dir: self.dir(id).join("foreign").join(&name),
            };
            let copy = match host.start_copy(spec).await {
                Ok(c) => c,
                Err(e) => {
                    info.push(recorded(e));
                    continue;
                }
            };
            copies.copies.insert(name.clone(), copy.clone());
            match self
                .bring_to(&*copy, &name, ck.lsn, fork_lsn, index, &roots)
                .await
            {
                Ok(n) => {
                    info.push(ForeignFork {
                        name: name.clone(),
                        mode: "sandbox".into(),
                        checkpoint_lsn: Some(ck.lsn),
                        replayed_calls: n,
                        why: String::new(),
                    });
                }
                Err(e) => {
                    copies.stop().await;
                    return Err(e);
                }
            }
        }
        Ok(((!copies.copies.is_empty()).then_some(copies), info))
    }

    /// Sends main's recorded calls to `name` in `(from, to]` to the copy, in
    /// log order; answers are dropped. Calls of turns under `roots` (which
    /// the fork re-runs) and calls denied before they left are skipped;
    /// secret headers are not in the log and are not sent. A call that gets
    /// no answer fails it (`FOREIGN_UNAVAILABLE`, issue #1606); the count is
    /// of the answered calls. An answer is read up to what production's
    /// could be ([`recorded_request`], with the limits of the call's kind
    /// as of its turn's configuration epoch, issue #1709).
    async fn bring_to(
        &self,
        copy: &dyn ForeignCopy,
        name: &str,
        from: Lsn,
        to: Lsn,
        index: &ProductionIndex,
        roots: &BTreeSet<&str>,
    ) -> Result<u64, ApiError> {
        let mut calls = Vec::new();
        if to > from {
            let target = format!("foreign:{name}");
            // A turn writes its `TurnBegin` before its first external effect.
            let mut rerun = BTreeSet::new();
            // The kind and configuration epoch of each turn begun in the range
            // and not yet recorded: a checkpoint is taken while no turn runs,
            // so every call's turn is here.
            let mut turns = BTreeMap::new();
            self.node
                .reader()
                .read(from + 1, to, |c| {
                    match c.record {
                        Record::TurnBegin(b)
                            if b.causal_key
                                .as_ref()
                                .is_some_and(|k| roots.contains(k.root.as_str())) =>
                        {
                            rerun.insert(b.execution_id);
                        }
                        Record::TurnBegin(b) => {
                            let kind = b.actor.map(|a| a.kind).unwrap_or_default();
                            turns.insert(b.execution_id, (kind, b.config_epoch));
                        }
                        Record::TurnRecord(t) => {
                            turns.remove(&t.execution_id);
                        }
                        Record::EffectResult(r) if !rerun.contains(&r.execution_id) => {
                            if let Some(e) = r.effect
                                && e.kind == "foreign.http"
                                && e.target == target
                                && e.status != pb::EffectStatus::Denied as i32
                            {
                                calls.push((c.lsn, e, turns.get(&r.execution_id).cloned()));
                            }
                        }
                        _ => {}
                    }
                    Ok(())
                })
                .await
                .map_err(internal)?;
        }
        let mut config = kronik_effects::ConfigHistory::default();
        if !calls.is_empty() {
            for (_, r) in index.config_records(to) {
                config.push(r);
            }
        }
        let record_limit = self.node.turn_record_limit();
        let privacy = self.privacy(false);
        let mut sent = 0;
        for (lsn, mut e, turn) in calls {
            privacy.reveal_effect(&mut e);
            // A turn begun before the range (none is, see above) is held to
            // what a turn's record can take only.
            let limits = turn.map_or(
                KindLimits {
                    effect_response_bytes: u64::MAX,
                    effect_bytes_per_turn: u64::MAX,
                    ..KindLimits::default()
                },
                |(kind, epoch)| config.at(epoch).limits(&kind),
            );
            let Some(req) = recorded_request(&e, &limits, record_limit) else {
                continue;
            };
            // Answers do not matter: the copy only has to do what
            // production's actor did. A call without one may not have
            // reached the copy, or may still run there: the copy is not at
            // the fork point, and the next call must not overtake it.
            let limit = req.max_response_bytes;
            let why = match self
                .node
                .env()
                .timeout(std::time::Duration::from_secs(30), copy.http(req))
                .await
            {
                Ok(Ok(_)) => {
                    sent += 1;
                    continue;
                }
                Ok(Err(NetError::Connect(m) | NetError::Io(m))) => m,
                Ok(Err(NetError::TooLarge)) => {
                    format!("the response was larger than {limit} bytes")
                }
                Err(_) => "no response within 30 s".into(),
            };
            return Err(ApiError::new(
                ErrorCode::ForeignUnavailable,
                format!(
                    "the copy of {name} could not be brought to the fork point {to}: \
                     main's call at LSN {lsn} got no answer: {why}"
                ),
            ));
        }
        Ok(sent)
    }
}

/// The wire request of a recorded `foreign.http` effect, without secret
/// headers (their values are never in the log). Its answer may be as large
/// as production's could be (issue #1709): `limits` (the call's kind's, as
/// of the call) `effect_response_bytes`, within what a turn's record of
/// `record_limit` bytes and its effect bytes leave after the request.
/// Production read with what its turn had left of them, never more.
pub(crate) fn recorded_request(
    e: &pb::EffectRecord,
    limits: &KindLimits,
    record_limit: usize,
) -> Option<kronik_core::env::HttpRequest> {
    let request = e.request.as_ref()?;
    let bytes = match request.value.as_ref()? {
        pb::sealable::Value::Plain(b) => b,
        pb::sealable::Value::Sealed(_) => return None,
    };
    let r = pb::HttpEffectRequest::decode(bytes.as_slice()).ok()?;
    let record_room = kronik_sched::record_budget::response_room(
        &kronik_sched::record_budget::Budget::new(record_limit, 0),
        kronik_sched::record_budget::fetch_need(bytes.len()),
        limits.effect_response_bytes,
    );
    let effect_bytes_room = limits
        .effect_bytes_per_turn
        .saturating_sub(request.encoded_len() as u64);
    Some(kronik_core::env::HttpRequest {
        method: r.method,
        url: r.url,
        headers: r
            .headers
            .into_iter()
            .filter_map(|h| match h.value {
                Some(pb::http_effect_header::Value::Text(t)) => Some((h.name, t)),
                _ => None,
            })
            .collect(),
        body: r.body.into(),
        max_response_bytes: record_room.min(effect_bytes_room),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_requests_keep_text_headers_only() {
        let req = pb::HttpEffectRequest {
            method: "POST".into(),
            url: "foreign://pg/sql".into(),
            fingerprint_version: 0,
            headers: vec![
                pb::HttpEffectHeader {
                    name: "content-type".into(),
                    value: Some(pb::http_effect_header::Value::Text("text/plain".into())),
                },
                pb::HttpEffectHeader {
                    name: "authorization".into(),
                    value: Some(pb::http_effect_header::Value::Secret(pb::SecretRef {
                        name: "pg-token".into(),
                        ..Default::default()
                    })),
                },
            ],
            body: b"SELECT 1".to_vec(),
            ..Default::default()
        };
        let e = pb::EffectRecord {
            kind: "foreign.http".into(),
            request: Some(pb::Sealable::new_plain(None, req.encode_to_vec())),
            ..Default::default()
        };
        let wire = recorded_request(&e, &KindLimits::default(), 128 << 20).expect("a request");
        assert_eq!(
            (wire.method.as_str(), wire.url.as_str()),
            ("POST", "foreign://pg/sql")
        );
        assert_eq!(
            wire.headers,
            [("content-type".to_owned(), "text/plain".to_owned())]
        );
        assert_eq!(&wire.body[..], b"SELECT 1");
        // A sealed request (an erased subject, or --no-pii) is not sent.
        let mut sealed = e.clone();
        sealed.request = Some(pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed::default())),
        });
        assert!(recorded_request(&sealed, &KindLimits::default(), 128 << 20).is_none());
    }

    /// Issue #1709: the answer may be as large as production's could be:
    /// the kind's `effect_response_bytes`, within what a turn's record and
    /// its effect bytes leave after the request.
    #[test]
    fn a_recorded_request_reads_what_production_could() {
        // 34 bytes: "POST" (2 + 4), the URL (2 + 16) and the body (2 + 8).
        let req = pb::HttpEffectRequest {
            method: "POST".into(),
            url: "foreign://pg/sql".into(),
            body: b"SELECT 1".to_vec(),
            ..Default::default()
        };
        // Its request as recorded: 36 bytes, the plain value (2 + 34).
        let e = pb::EffectRecord {
            kind: "foreign.http".into(),
            request: Some(pb::Sealable::new_plain(None, req.encode_to_vec())),
            ..Default::default()
        };
        let cap = |effect_response_bytes: u64, record_limit: usize| {
            let limits = KindLimits {
                effect_response_bytes,
                ..KindLimits::default()
            };
            recorded_request(&e, &limits, record_limit)
                .expect("a request")
                .max_response_bytes
        };
        // The kind's limit, the default or a raised one.
        assert_eq!(cap(10 << 20, 128 << 20), 10_485_760);
        assert_eq!(cap(20 << 20, 128 << 20), 20_971_520);
        // Past the 32 MiB of effect bytes a turn records: what the request
        // leaves of them.
        assert_eq!(cap(64 << 20, 128 << 20), 33_554_432 - 36);
        // Past a record of 1 MiB: what the request (2 + 1 + 34), the
        // sealing allowance of its request and response (2 * 64) and a
        // result without a body (4096) leave of it.
        assert_eq!(cap(64 << 20, 1 << 20), 1_048_576 - 37 - 128 - 4096);
    }
}
