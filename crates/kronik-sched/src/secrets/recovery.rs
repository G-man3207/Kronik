//! Recorded successful reveals are prerequisites, not new guest-visible effects.
//! The caller runs preflight before opening SQL or taking an execution permit.
use std::sync::Mutex;
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::causal;
use kronik_core::env::Env;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::ActorRef;
use kronik_effects::Config;
use kronik_privacy::sealer::{Opened, Sealer};
use kronik_proto::{Record, log::v1 as pb};
use prost::Message;
use zeroize::Zeroizing;

use crate::erasure::Born;
use crate::{Node, TurnResult};

pub(crate) const RETRY_INITIAL: Duration = Duration::from_millis(100);
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(5);
/// How many times a re-run that meets `Unavailable` (not a secret) is tried
/// again by the worker: about 36 s at the backoff above.
pub(crate) const RERUN_UNAVAILABLE_ATTEMPTS: u32 = 12;
/// How many starts a re-run may end with `Unavailable` before the turn is
/// closed as failed. A condition that survives two starts has not cleared in
/// the in-start wait either, so the third is the last one that runs it.
pub(crate) const RERUN_UNAVAILABLE_STARTS: u32 = 3;
/// A waiting re-run says so on its first wait and then every this many.
pub(crate) const RERUN_WARN_EVERY: u32 = 12;

/// Whether the worker waits and tries a re-run again after it failed with
/// `code`; `unavailable_waits` is how often it has waited for a plain
/// `Unavailable` already, and `unavailable_attempts` is this start's
/// allowance for those waits.
///
/// A re-run must not end open while what it waits for can still come: a
/// secret, without bound (the recorded value is needed again, design m23
/// 5.3), and a prerequisite that is unavailable for a while, for a few
/// attempts. The latter is the call machinery and the recorded call results,
/// which can also be permanent (an erased subject, a record that cannot be
/// projected): the actor must not be held for ever behind one of those, so
/// after `RERUN_UNAVAILABLE_ATTEMPTS` the job ends, as before, and the next
/// start runs the turn again. [`RERUN_UNAVAILABLE_STARTS`] bounds those
/// starts. Nothing is retried on a node that has failed. The recovery
/// fixture passes zero attempts to reach the cross-start bound at once. An
/// erased subject's value is never waited for: a callee's answer of one is
/// the call error `SUBJECT_ERASED` (`effects::map_call_outcome`), and a
/// re-run whose recorded results hold one is closed with that code before
/// its guest runs (`Node::recorded_erased`).
pub(crate) fn rerun_waits_with_limit(
    code: ErrorCode,
    unavailable_waits: u32,
    node_failed: bool,
    unavailable_attempts: u32,
) -> bool {
    match code {
        ErrorCode::SecretUnavailable => true,
        ErrorCode::Unavailable => unavailable_waits < unavailable_attempts && !node_failed,
        _ => false,
    }
}

/// Whether a re-run that has ended `UNAVAILABLE` on `starts` starts is closed
/// as failed instead of being run again at the next start.
pub(crate) fn rerun_unavailable_exhausted(starts: u32) -> bool {
    starts >= RERUN_UNAVAILABLE_STARTS
}
const STALL_METRIC: &str = "kronik_secret_recovery_stalled";
static STALLED: Mutex<u64> = Mutex::new(0);

pub(crate) struct Stalled(());
impl Stalled {
    pub(crate) fn new() -> Self {
        let mut count = super::lock(&STALLED);
        *count += 1;
        kronik_metrics::set(STALL_METRIC, &[], *count as f64);
        Self(())
    }
}
impl Drop for Stalled {
    fn drop(&mut self) {
        let mut count = super::lock(&STALLED);
        *count -= 1;
        kronik_metrics::set(STALL_METRIC, &[], *count as f64);
    }
}

async fn wait_for_availability(env: &Env, stalled: &mut Option<Stalled>, delay: &mut Duration) {
    stalled.get_or_insert_with(Stalled::new);
    env.clock.sleep(*delay).await;
    *delay = delay.saturating_mul(2).min(RETRY_MAX);
}

fn gone() -> ApiError {
    ApiError::new(
        ErrorCode::SecretVersionGone,
        "A recorded successful secret reveal cannot recover its immutable identity",
    )
}
fn unavailable() -> ApiError {
    ApiError::new(
        ErrorCode::SecretUnavailable,
        "A recorded request required for recovery cannot be opened",
    )
}
fn corrupt() -> ApiError {
    ApiError::new(
        ErrorCode::StorageCorrupt,
        "Invalid canonical recorded request in secret recovery",
    )
}

enum RequestBytes<'a> {
    Plain(&'a [u8]),
    Open(Zeroizing<Vec<u8>>),
}
impl AsRef<[u8]> for RequestBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Plain(bytes) => bytes,
            Self::Open(bytes) => bytes,
        }
    }
}
fn request_bytes<'a>(
    sealer: &Sealer,
    request: Option<&'a pb::Sealable>,
) -> Result<RequestBytes<'a>, ApiError> {
    let request = request.ok_or_else(corrupt)?;
    match &request.value {
        Some(pb::sealable::Value::Plain(bytes)) => Ok(RequestBytes::Plain(bytes)),
        Some(pb::sealable::Value::Sealed(_)) => match sealer.open(request) {
            Opened::Value(bytes) => Ok(RequestBytes::Open(Zeroizing::new(bytes.into_owned()))),
            Opened::Erased { .. } | Opened::Unreadable { .. } => Err(unavailable()),
        },
        None => Err(corrupt()),
    }
}

/// The one causal identity formula used by live calls and recovery.
pub(crate) fn compensation(
    actor: &ActorRef,
    key: &pb::CausalKey,
    ordinal: u32,
    to: &ActorRef,
    msg: pb::Message,
) -> pb::OutboundMessage {
    let key = causal::compensation(key, actor, ordinal, to);
    pb::OutboundMessage {
        to: Some(to.to_pb()),
        msg: Some(msg),
        ordinal,
        message_id: causal::causal_id(&key),
    }
}

impl Node {
    /// `begin` is already durable. Only this actor waits for availability;
    /// matched HTTP and crypto outcomes require no value and are not examined.
    pub(crate) async fn prepare_recorded_secrets(
        &self,
        begin: &pb::TurnBegin,
        effects: &[pb::EffectRecord],
        config: &Config,
        original: AuthLease,
    ) -> Result<(), ApiError> {
        original.check()?;
        let mut checked: Vec<(String, u64, [u8; 16])> = Vec::new();
        let mut stalled = None;
        for effect in effects.iter().filter(|effect| {
            effect.kind == "secret.reveal" && effect.status == pb::EffectStatus::Ok as i32
        }) {
            if config.epoch != begin.config_epoch {
                return Err(gone());
            }
            let mut delay = RETRY_INITIAL;
            let reference = loop {
                original.check()?;
                match request_bytes(self.sealer(), effect.request.as_ref()) {
                    Ok(bytes) => {
                        break pb::RevealEffectRequest::decode(bytes.as_ref())
                            .map_err(|_| gone())?
                            .secret
                            .ok_or_else(gone)?;
                    }
                    Err(error) if error.code == ErrorCode::SecretUnavailable => {
                        wait_for_availability(&self.env, &mut stalled, &mut delay).await;
                    }
                    Err(_) => return Err(gone()),
                }
            };
            let version = reference.resolved_version().map_err(|_| gone())?;
            let hash: [u8; 16] = reference
                .version_hash
                .as_slice()
                .try_into()
                .map_err(|_| gone())?;
            if !reference.template.is_empty()
                || effect.target.strip_prefix("secret-reveal:") != Some(reference.name.as_str())
            {
                return Err(gone());
            }
            if let Some((_, _, verified)) = checked
                .iter()
                .find(|(name, seen, _)| *name == reference.name && *seen == version)
            {
                if *verified != hash {
                    return Err(gone());
                }
                continue;
            }
            loop {
                original.check()?;
                match self
                    .resolve_secret(&reference.name, Some(version), config, original.clone())
                    .await
                {
                    Ok(Some(value)) => {
                        let matches = value.meta.name == reference.name
                            && value.meta.version == version
                            && value.meta.version_hash == hash;
                        let _value = Zeroizing::new(value.value);
                        if !matches {
                            return Err(gone());
                        }
                        break;
                    }
                    Ok(None) => {
                        return Err(gone());
                    }
                    Err(error) if error.code == ErrorCode::SecretUnavailable => {
                        wait_for_availability(&self.env, &mut stalled, &mut delay).await;
                    }
                    Err(error)
                        if matches!(
                            error.code,
                            ErrorCode::SecretVersionGone
                                | ErrorCode::SecretNotFound
                                | ErrorCode::SecretRefNotAllowed
                                | ErrorCode::SecretExternal
                                | ErrorCode::BadRequest
                        ) =>
                    {
                        return Err(gone());
                    }
                    Err(error) => return Err(error),
                }
            }
            checked.push((reference.name, version, hash));
        }
        Ok(())
    }

    /// Closes the original open turn without executing guest code. The source
    /// journal is untouched; normal sealing may protect a new copy of old plain
    /// tagged payloads, but never changes their logical recorded outcomes.
    pub(crate) async fn fail_recorded_secret(
        &self,
        begin: pb::TurnBegin,
        effects: Vec<pb::EffectRecord>,
        code: ErrorCode,
        born: Born,
    ) -> Result<TurnResult, ApiError> {
        if code != ErrorCode::SecretVersionGone {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "Only definitive recorded secret loss can terminate recovery",
            ));
        }
        self.close_open_turn(
            begin,
            effects,
            code,
            "A secret version that the turn recorded is no longer recoverable".into(),
            false,
            born,
        )
        .await
    }

    /// Counts a start whose re-run of `begin` ended `UNAVAILABLE`, and closes
    /// the turn failed when it has used [`RERUN_UNAVAILABLE_STARTS`]. Returns
    /// `None` while the turn is left open for another start.
    ///
    /// Only `UNAVAILABLE` is bounded here. `SECRET_UNAVAILABLE` says the
    /// recorded value itself cannot be fetched yet, and the turn waits for it
    /// without bound (design m23 5.3). A start with a different failure either
    /// closed the turn already or did not get far enough to spend a start.
    ///
    /// `last_result_lsn` is the last effect result the start's last attempt
    /// appended (0: none); the retry waited for those of earlier attempts
    /// (#1241). The close waits until it is applied, so that its record
    /// holds that effect (#1426); a node that fails meanwhile returns the
    /// error and leaves the turn open.
    pub(crate) async fn close_exhausted_unavailable_rerun(
        &self,
        begin: pb::TurnBegin,
        last_result_lsn: u64,
        born: Born,
    ) -> Result<Option<TurnResult>, ApiError> {
        let starts = self
            .store()
            .db()
            .note_rerun_unavailable(&self.cfg.branch, &begin.execution_id)
            .map_err(crate::node::store_err)?;
        let execution_id = begin.execution_id.clone();
        let actor = begin.actor.as_ref();
        let (kind, key) = actor
            .map(|a| (a.kind.as_str(), a.key.as_str()))
            .unwrap_or_default();
        if !rerun_unavailable_exhausted(starts) {
            tracing::warn!(
                kind,
                key,
                execution_id = %execution_id,
                starts,
                limit = RERUN_UNAVAILABLE_STARTS,
                "the re-run of an open turn is still UNAVAILABLE after this start's retries; \
                 the turn is re-run at the next start"
            );
            return Ok(None);
        }
        tracing::warn!(
            kind,
            key,
            execution_id = %execution_id,
            starts,
            limit = RERUN_UNAVAILABLE_STARTS,
            "the re-run of an open turn is still UNAVAILABLE after its last allowed start: \
             the turn is closed as failed, and a message or timer input other than a call's \
             is a dead letter"
        );
        // open_effects misses a result the last attempt fsynced until it is
        // applied, and the close would leave that effect out (#1426).
        self.wait_applied_or_fatal(last_result_lsn).await?;
        let recorded = self.recorded_effects(&execution_id)?;
        let result = self
            .close_open_turn(
                begin,
                recorded,
                ErrorCode::Unavailable,
                format!(
                    "the re-run of this open turn was UNAVAILABLE on {starts} starts, so it was \
                     closed as failed instead of running again; a message or timer input other \
                     than a call's is a dead letter: fix what the turn needs, then resend it"
                ),
                false,
                born,
            )
            .await?;
        // The open row is gone. A failure to drop the count only costs one
        // row until the next start sweeps the counts no open turn owns.
        if let Err(error) = self
            .store()
            .db()
            .clear_rerun_unavailable(&self.cfg.branch, &execution_id)
        {
            tracing::warn!(%error, execution_id = %execution_id, "clearing an open turn's start count failed");
        }
        Ok(Some(result))
    }

    /// Closes the open turn of `begin` as failed with `code`, without running
    /// guest code: with the TurnBegin's own execution id, so applying the
    /// record deletes its `open_turns` and `open_effects` rows and no later
    /// start runs it again; with its recorded `effects`, so a successful call
    /// stays an orphan, and the compensations those calls recorded are sent
    /// when the record can hold them. The closing record is fitted to one log
    /// record (#26): what an earlier release recorded past the budget is left
    /// out, but its input is never. Only a legacy input that alone exceeds the
    /// log's own record limit can therefore leave the turn open; the error
    /// below says so, as the record format has no closing record without an
    /// input.
    /// `erased_calls`: a call request of an erased subject cannot be opened,
    /// so whether it had a compensation is gone with it; the call is skipped
    /// instead of refusing the close (the turn's input or kind is gone for
    /// good, so waiting would keep it open forever). `born`: where the
    /// turn's values came from; its compensations carry it (crate::erasure).
    pub(crate) async fn close_open_turn(
        &self,
        begin: pb::TurnBegin,
        effects: Vec<pb::EffectRecord>,
        code: ErrorCode,
        message: String,
        erased_calls: bool,
        born: Born,
    ) -> Result<TurnResult, ApiError> {
        let actor_pb = begin.actor.as_ref().ok_or_else(corrupt)?;
        let actor =
            ActorRef::new(actor_pb.kind.clone(), actor_pb.key.clone()).map_err(|_| corrupt())?;
        let key = begin.causal_key.as_ref().ok_or_else(corrupt)?;
        let mut compensations = Vec::new();
        // A timed-out call's callee may still commit (#30), and a successful
        // call whose answer an erasure tombstoned did commit (ADR 0124):
        // both compensations are recorded here, and delivered only if the
        // callee's change stands.
        let mut timed_out = std::collections::BTreeSet::new();
        for effect in effects
            .iter()
            .filter(|effect| effect.successful_call() || effect.timed_out_call())
        {
            if erased_calls
                && effect
                    .request
                    .as_ref()
                    .is_some_and(|r| matches!(self.sealer().open(r), Opened::Erased { .. }))
            {
                continue;
            }
            if effect.timed_out_call() {
                timed_out.insert(effect.ordinal);
            }
            let bytes = request_bytes(self.sealer(), effect.request.as_ref())?;
            let request = pb::CallEffectRequest::decode(bytes.as_ref()).map_err(|_| corrupt())?;
            let target = request.to.ok_or_else(corrupt)?;
            let to = ActorRef::new(target.kind, target.key).map_err(|_| corrupt())?;
            if request.message_id != causal::message_id(key, effect.ordinal)
                || effect
                    .target
                    .strip_prefix("actor:")
                    .and_then(|target| ActorRef::parse(target).ok())
                    .as_ref()
                    != Some(&to)
            {
                return Err(corrupt());
            }
            if let Some(message) = request.compensate {
                compensations.push(compensation(&actor, key, effect.ordinal, &to, message));
            }
        }
        let outcome = pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            error_code: code.as_str().into(),
            message,
            output: None,
        };
        let time = begin.logical_time_ms;
        let key = begin.causal_key.ok_or_else(corrupt)?;
        // The log holds ciphertext. Bill the plaintext a live turn bills:
        // ciphertext plus another seal allowance strips a record the gate
        // admitted (#1242).
        let input_cost = match begin.input.clone() {
            Some(mut input) => {
                let _ = self.sealer().unseal_input(&mut input);
                crate::record_budget::input_cost(&mut input)
            }
            None => 0,
        };
        let mut record = pb::TurnRecord {
            execution_id: begin.execution_id,
            actor: begin.actor,
            code_hash: begin.code_hash,
            engine_version: begin.engine_version,
            causal_key: Some(key.clone()),
            logical_time_ms: time,
            random_seed: begin.random_seed,
            input: begin.input,
            effects,
            outcome: Some(outcome.clone()),
            compensations: compensations.clone(),
            config_epoch: begin.config_epoch,
            ..Default::default()
        };
        self.unseal_effects(&mut record.effects);
        let fitted =
            crate::record_budget::fit_closing(&mut record, self.turn_record_limit(), input_cost);
        match fitted {
            crate::record_budget::Fit::Fits => {}
            crate::record_budget::Fit::Over => {
                // Only the input is left, and an earlier release recorded it
                // past this budget. The log takes TURN_RESERVE more than the
                // budget; a TurnBegin that an earlier release wrote within a
                // few hundred bytes of the log's own limit leaves no room for
                // the outcome's text. Keep its code only, then let the append
                // decide: sealing may add to what is measured here.
                let limit = self.record_limit();
                if Record::TurnRecord(record.clone()).encoded_len() > limit
                    && let Some(outcome) = record.outcome.as_mut()
                {
                    outcome.message.clear();
                }
                let bytes = Record::TurnRecord(record.clone()).encoded_len();
                tracing::warn!(
                    execution_id = %record.execution_id,
                    bytes,
                    limit,
                    "the record closing the turn is over the turn budget without its effects \
                     and compensations (its input alone is); appending it, and the log refuses \
                     it if it is over its record limit"
                );
            }
            _ => tracing::warn!(
                execution_id = %record.execution_id,
                "the record closing the turn left out its effects' payloads to fit in one log \
                 record; the effect results in the log keep them"
            ),
        }
        // The stripping ladder may have left the compensations out: then
        // the committed calls are orphans, and nothing may be delivered as
        // if the record still held them.
        let deliver_compensations = !record.compensations.is_empty();
        let execution_id = record.execution_id.clone();
        let mut closing = Record::TurnRecord(record);
        let fence = self.seal_born(&mut closing, born).await?;
        self.tombstone_outbound(&mut compensations, born);
        self.stamp_released(&mut closing);
        let lsn = self.commit(closing).await;
        drop(fence);
        let lsn = match lsn {
            Err(error)
                if fitted == crate::record_budget::Fit::Over
                    && error.code == ErrorCode::PayloadTooLarge =>
            {
                // The input alone is over the log's record limit, so no
                // record of this format could close the begin. Say what the
                // surviving row and its pin mean.
                tracing::error!(
                    execution_id = %execution_id,
                    "the record closing the turn is over the log's record limit even without \
                     its effects and compensations (its input alone is): the turn cannot be \
                     closed, and its segment stays pinned for retention"
                );
                return Err(error);
            }
            other => other?,
        };
        if !timed_out.is_empty() || deliver_compensations {
            self.wake_call_recovery();
        }
        if deliver_compensations {
            for message in compensations {
                let compensates = causal::message_id(&key, message.ordinal);
                if timed_out.contains(&message.ordinal)
                    && self.released_compensation(&compensates, lsn).is_none()
                {
                    continue;
                }
                self.deliver(
                    &actor,
                    &key,
                    time,
                    message,
                    pb::MessageSource::Compensation,
                    &compensates,
                    born,
                );
            }
        }
        Ok(TurnResult {
            turn_id: self.turn_id(lsn),
            outcome,
            scrubbed_with: None,
        })
    }
}

#[cfg(test)]
#[path = "recovery/tests.rs"]
mod tests;
