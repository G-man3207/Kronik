//! The per-turn effect gate (docs/design/m2-effects.md §3-§5): capability
//! checks at the turn's epoch, `TurnBegin` before the first external effect,
//! call or secret use, `EffectResult` fsynced before the guest sees a
//! result, replay of recorded results in re-runs, and re-execution by
//! delivery class.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kronik_core::authority::AuthLease;
use kronik_core::causal;
use kronik_core::env::{BoxFuture, HttpRequest, NetError};
use kronik_core::error::ErrorCode;
use kronik_core::ids::{ActorRef, TurnId};
use kronik_core::sync::lock;
use kronik_effects::http::{
    CompiledScrubber, ScrubError, Target, fingerprint as legacy_http_fingerprint, fingerprint_v2,
    is_loopback, names_authority, parse_request_url, prepared_version,
};
use kronik_effects::simulator::{EffectRequest, RecordedMatch, ReplayContext};
use kronik_effects::{Config, Delivery, Grant, KindLimits};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{
    CallOutcome, CryptoAlgorithm, CryptoOutcome, EffectGate, FetchBody, FetchHeader, FetchOutcome,
    FetchRequest, FetchResponse, FetchResponseBody, GateError, SendNowOutcome, SendNowRequest,
};
use prost::Message as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::Mutation;
use crate::node::{Node, OperationOrigin};

/// The recorded error of an effect whose capability `cap` the actor type is
/// not granted; a fork's replay records the same words.
pub fn not_granted(cap: &str) -> String {
    format!("{}: {cap}", ErrorCode::CapabilityNotGranted.as_str())
}

/// The capability a [`not_granted`] error names, else `None`.
pub fn not_granted_capability(error: &str) -> Option<&str> {
    error
        .strip_prefix(ErrorCode::CapabilityNotGranted.as_str())?
        .strip_prefix(": ")
}

/// `Some` when a granted `http:` host still cannot cover the fetch target
/// (#269): an explicit port names a service the host-only capability cannot
/// express, and a secret header never transits cleartext `http`. Loopback is
/// excepted: sidecars and test servers live there, and the bytes never leave
/// the host. A fork applies it to a fetch it answers without a recording.
pub fn scheme_or_port_refusal(
    scheme: &str,
    host: &str,
    port: Option<u16>,
    secret_header: bool,
) -> Option<String> {
    if is_loopback(host) {
        return None;
    }
    if let Some(port) = port {
        return Some(format!(
            "{}: {host}:{port}",
            ErrorCode::HttpPortRefused.as_str()
        ));
    }
    (scheme == "http" && secret_header)
        .then(|| format!("{}: {host}", ErrorCode::SecretCleartextRefused.as_str()))
}

/// `Some` when the guest sets a `Host` header that does not name the fetch
/// URL's authority (#2058). The gate grants and connects to the URL's host;
/// a proxy or virtual-host listener there routes by `Host`, so another host
/// would reach a backend no grant covers. One text `Host` naming the URL's
/// host and port is sent as given. A fork applies it to a fetch it answers
/// without a recording.
pub fn host_header_refusal(target: &Target, headers: &[(String, FetchHeader)]) -> Option<String> {
    let mut hosts = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"));
    let named =
        matches!(hosts.next()?, (_, FetchHeader::Text(value)) if names_authority(target, value));
    (!named || hosts.next().is_some())
        .then(|| format!("{}: {}", ErrorCode::HttpHostRefused.as_str(), target.host))
}

pub fn secret_ref(
    meta: kronik_privacy::SecretMeta,
    template: String,
) -> Result<pb::SecretRef, GateError> {
    let mut reference = pb::SecretRef {
        name: meta.name,
        template,
        version_hash: meta.version_hash,
        ..Default::default()
    };
    reference
        .set_resolved_version(meta.version)
        .map_err(|e| GateError::Host(e.to_string()))?;
    Ok(reference)
}

pub fn header_reference(reference: &pb::SecretRef, template: &str) -> pb::SecretRef {
    pb::SecretRef {
        name: reference.name.clone(),
        template: template.to_owned(),
        version: reference.version,
        wide_version: reference.wide_version,
        version_hash: reference.version_hash.clone(),
    }
}

pub fn saved_header_reference<'a>(
    source: &'a pb::HttpEffectRequest,
    index: usize,
    header_name: &str,
    secret: &str,
) -> Result<Option<&'a pb::SecretRef>, GateError> {
    if !matches!(source.fingerprint_version, 0 | 2 | 3) {
        return Err(GateError::Host(
            "The recorded HTTP fingerprint version is invalid".into(),
        ));
    }
    if source.fingerprint_version == 0
        && let Some(header) = source.headers.get(index)
        && header.name.eq_ignore_ascii_case(header_name)
        && let Some(pb::http_effect_header::Value::Secret(reference)) = &header.value
        && reference.name == secret
    {
        return Ok(Some(reference));
    }
    let mut selected: Option<&pb::SecretRef> = None;
    for header in &source.headers {
        let Some(pb::http_effect_header::Value::Secret(reference)) = &header.value else {
            continue;
        };
        if reference.name != secret {
            continue;
        }
        if let Some(previous) = selected {
            if previous.version != reference.version
                || previous.wide_version != reference.wide_version
                || previous.version_hash != reference.version_hash
            {
                return Err(GateError::Host(
                    "The recorded header reference is ambiguous".into(),
                ));
            }
        } else {
            selected = Some(reference);
        }
    }
    Ok(selected)
}

/// Fixed host disclosure data, never a replacement HTTP success body.
pub const WITHHELD_EFFECT_BODY: &[u8] = b"[withheld: redaction could not be completed]";
pub const LEGACY_REDACTION_CODE: &str = "LEGACY_REDACTION_INCOMPATIBLE";

fn effect_plain_payload(payload: Option<&pb::Sealable>) -> Result<&[u8], GateError> {
    match payload.and_then(|payload| payload.value.as_ref()) {
        Some(pb::sealable::Value::Plain(bytes)) => Ok(bytes),
        Some(pb::sealable::Value::Sealed(_)) => {
            Err(GateError::Prerequisite(ErrorCode::SecretUnavailable))
        }
        None => Err(GateError::Host(
            "A recorded effect payload is missing".into(),
        )),
    }
}

/// The actual inline-response producer, shared with replay. It processes
/// structured fields once, then records the exact bytes returned to the guest.
/// The caller MUST fsync `rec` before returning the outcome, including status 11.
pub fn prepare_inline_fetch_response(
    rec: &mut pb::EffectRecord,
    subject: &Option<String>,
    mut response: pb::HttpEffectResponse,
    matcher: &CompiledScrubber<'_>,
    output_bytes: usize,
) -> Result<FetchOutcome, GateError> {
    let status = u16::try_from(response.status)
        .map_err(|_| GateError::Host("The HTTP response status is invalid".into()))?;
    let redacted =
        crate::scrub::http_response(&mut response, matcher, output_bytes).and_then(|()| {
            if response.encoded_len() > kronik_log::MAX_RECORD as usize {
                Err(ScrubError::OutputLimit)
            } else {
                Ok(())
            }
        });
    if let Err(error) = redacted {
        response.body.zeroize();
        for header in &mut response.headers {
            header.name.zeroize();
            header.value.zeroize();
        }
        rec.status = pb::EffectStatus::HostRedactionFailure as i32;
        rec.error = error.to_string();
        rec.response = Some(pb::Sealable::new_plain(
            subject.clone(),
            pb::HttpEffectResponse {
                status: u32::from(status),
                headers: Vec::new(),
                body: WITHHELD_EFFECT_BODY.to_vec(),
                body_blob: None,
            }
            .encode_to_vec(),
        ));
        return Ok(FetchOutcome::HostRedactionFailure);
    }
    rec.status = pb::EffectStatus::Ok as i32;
    if let Some(blob) = &response.body_blob
        && !rec.blobs.iter().any(|listed| listed.hash == blob.hash)
    {
        rec.blobs.push(blob.clone());
    }
    rec.response = Some(pb::Sealable::new_plain(
        subject.clone(),
        response.encode_to_vec(),
    ));
    let body = match response.body_blob {
        Some(blob) => FetchResponseBody::Blob(blob),
        None => FetchResponseBody::Inline(response.body),
    };
    Ok(FetchOutcome::Ok(FetchResponse {
        status,
        headers: response
            .headers
            .into_iter()
            .map(|header| (header.name, header.value))
            .collect(),
        body,
    }))
}

/// The recorded error of a fetch whose body is a blob reference the turn
/// may not use (M25 §7.2); a fork's replay records the same words.
pub fn not_held_error(hash: &str, size: u64) -> String {
    format!(
        "BLOB_NOT_HELD: the request body is the blob {hash} ({size} bytes), which the turn \
         neither holds nor received"
    )
}

/// What an HTTP exchange gave the gate.
enum Exchanged {
    /// A response: its body inline, or a blob of the turn's (M25 §7.3).
    Response {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        blob: Option<pb::BlobRef>,
    },
    /// The response could not be stored: the blob store is below its reserve.
    StoreFull(String),
    /// The blob store's disk failed while storing the response.
    StoreFailed(String),
    /// The response could not be stored for another reason.
    Failed(String),
    /// The inline response would pass what is left of the turn's effect
    /// bytes (ADR 0145).
    OverEffectBytes,
    /// The inline body passed what is left of the turn's record (`limit`).
    OverRecord(u64),
}

/// The call error of a call whose callee's answer belongs to an erased
/// subject (ADR 0123): `call-error::failed` with the code and the words of
/// the outcome the store saves in place of such an answer
/// ([`kronik_store::db::ERASED_CALL_RESPONSE`]). The answer's values are
/// gone for good, so this is a result like any other: recorded, served to a
/// re-run and to a fork's replay, and the caller's turn goes on as its
/// guest decides.
pub const ERASED_ANSWER: &str = kronik_proto::ERASED_CALL_ERROR;

/// Whether a callee's outcome is a committed answer that belongs to an
/// erased subject ([`map_call_outcome`]): a reply whose body is the
/// erasure's tombstone, an HTTP answer with a tombstoned header or inline
/// body, or an HTTP blob `blob_erased` says is gone (ADR 0123). The failure
/// a v0.5.0 store saved in place of a committed answer is one too. A failed
/// callee turn is not, whatever its message says.
fn erased_answer(
    outcome: &pb::Outcome,
    blob_erased: &mut dyn FnMut(&pb::BlobRef) -> Result<bool, GateError>,
) -> Result<bool, GateError> {
    use kronik_privacy::sealer::{http_answer_erased, is_erased};
    let committed = outcome.kind == pb::OutcomeKind::Committed as i32;
    match &outcome.output {
        Some(pb::outcome::Output::Reply(message)) => {
            Ok(committed && message.body.as_ref().is_some_and(is_erased))
        }
        Some(pb::outcome::Output::Http(response)) => {
            if !committed {
                return Ok(false);
            }
            // Unreadable keystore: not a success that keeps the blob reference.
            let mut error = None;
            let erased = http_answer_erased(response, |blob| match blob_erased(blob) {
                Ok(erased) => erased,
                Err(e) => {
                    error = Some(e);
                    false
                }
            });
            if let Some(error) = error {
                return Err(error);
            }
            Ok(erased)
        }
        Some(pb::outcome::Output::Accept(_)) => Ok(false),
        None => Ok(outcome.kind == pb::OutcomeKind::Failed as i32
            && outcome.error_code == ErrorCode::SubjectErased.as_str()
            && outcome.message == kronik_store::db::ERASED_CALL_RESPONSE),
    }
}

/// Whether `rec` is a call that failed because its callee's answer belonged
/// to an erased subject: [`ERASED_ANSWER`], or the store's words alone, as
/// a caller recorded them before the error carried its code. A fork's
/// replay serves it as recorded: the answer is gone for the fork too.
pub fn erased_answer_recorded(rec: &pb::EffectRecord) -> bool {
    rec.kind == "actor.call"
        && rec.status == pb::EffectStatus::Failed as i32
        && (rec.error == ERASED_ANSWER || rec.error == kronik_proto::ERASED_CALL_MESSAGE)
}

/// A successful reply must already be resolved through the gate's actual
/// source/key path. Opaque protected data and closed cleanup references are
/// not empty successful replies or ordinary call arguments. An answer that
/// belongs to an erased subject never gets here: [`map_call_outcome`] makes
/// it a call error first. A sealed body that is not erased is a missing
/// prerequisite (its key may come back with a restored keystore).
pub fn validate_call_reply(reply: Option<&pb::Message>) -> Result<(), GateError> {
    if let Some(reply) = reply {
        if reply.retained_compensation_source.is_some() {
            return Err(GateError::Host(
                "A retained cleanup reference is not a call reply".into(),
            ));
        }
        if !matches!(
            reply.body.as_ref().and_then(|body| body.value.as_ref()),
            Some(pb::sealable::Value::Plain(_))
        ) {
            return Err(GateError::Prerequisite(ErrorCode::Unavailable));
        }
    }
    Ok(())
}

/// Observe an ALREADY PREPARED callee outcome without replacing its markers.
/// A genuine strict source scope proves the unchanged result; otherwise a
/// matching field cannot be safely disclosed. A qualified callee MUST have
/// its withheld FX11 fsynced before the runtime receives the typed failure.
/// The references an `actor.call` carries, for its `EffectRecord.blobs`
/// (M26 §4): its message's and its compensation's, sorted by identity, each
/// once.
pub fn call_blobs(msg: &pb::Message, compensate: Option<&pb::Message>) -> Vec<pb::BlobRef> {
    let mut blobs: Vec<pb::BlobRef> = msg
        .blobs
        .iter()
        .chain(compensate.into_iter().flat_map(|c| &c.blobs))
        .cloned()
        .collect();
    blobs.sort_by(|a, b| a.hash.cmp(&b.hash));
    blobs.dedup_by(|a, b| a.hash == b.hash);
    blobs
}

pub fn prepare_call_outcome(
    record: &mut pb::EffectRecord,
    outcome: CallOutcome,
    turn_id: String,
    matcher: &CompiledScrubber<'_>,
    output_bytes: usize,
    current_scope: Option<&[pb::SecretRef]>,
    prepared_scope: Option<&[pb::SecretRef]>,
) -> Result<CallOutcome, GateError> {
    record.observed_callee_status = None;
    // An erased answer is the callee's committed outcome, even though the
    // guest gets a call error: the caller's failure still owes its orphan
    // and compensation (ADR 0123, ADR 0124).
    let callee_committed = matches!(&outcome, CallOutcome::Erased(_));
    let mut response = None;
    let (observed, prepared) = match outcome {
        CallOutcome::Ok(reply) => {
            validate_call_reply(reply.as_ref())?;
            let value = pb::CallEffectResponse { reply, turn_id };
            let fields = value.reply.iter().flat_map(|message| {
                let Some(pb::sealable::Value::Plain(bytes)) =
                    message.body.as_ref().and_then(|body| body.value.as_ref())
                else {
                    unreachable!("the gate validated the reply body")
                };
                [
                    message.name.as_bytes(),
                    message.content_type.as_bytes(),
                    bytes.as_slice(),
                ]
            });
            let prepared =
                crate::scrub::prepared_fields_safe(current_scope, prepared_scope, matcher, fields)
                    .and_then(|()| {
                        // The reply's references are listed again in
                        // `EffectRecord.blobs` (M26 §4).
                        let listed = value
                            .reply
                            .as_ref()
                            .map_or(0, |reply| crate::record_budget::blobs_need(&reply.blobs));
                        if value.encoded_len() + listed
                            <= output_bytes.min(kronik_log::MAX_RECORD as usize)
                        {
                            Ok(())
                        } else {
                            Err(ScrubError::OutputLimit)
                        }
                    });
            response = Some(value);
            (
                pb::EffectStatus::Ok,
                prepared.map(|()| CallOutcome::Ok(None)),
            )
        }
        CallOutcome::Rejected(mut error) => {
            let prepared = crate::scrub::prepared_fields_safe(
                current_scope,
                prepared_scope,
                matcher,
                std::iter::once(error.as_bytes()),
            )
            .and({
                if error.len() <= output_bytes {
                    Ok(())
                } else {
                    Err(ScrubError::OutputLimit)
                }
            });
            let result = prepared.map(|()| CallOutcome::Rejected(std::mem::take(&mut error)));
            error.zeroize();
            (pb::EffectStatus::Rejected, result)
        }
        CallOutcome::Failed(mut error) | CallOutcome::Erased(mut error) => {
            let prepared = crate::scrub::prepared_fields_safe(
                current_scope,
                prepared_scope,
                matcher,
                std::iter::once(error.as_bytes()),
            )
            .and({
                if error.len() <= output_bytes {
                    Ok(())
                } else {
                    Err(ScrubError::OutputLimit)
                }
            });
            let result = prepared.map(|()| {
                let error = std::mem::take(&mut error);
                if callee_committed {
                    CallOutcome::Erased(error)
                } else {
                    CallOutcome::Failed(error)
                }
            });
            error.zeroize();
            (pb::EffectStatus::Failed, result)
        }
        CallOutcome::NotFound => {
            record.status = pb::EffectStatus::NotFound as i32;
            record.error = ErrorCode::ActorNotFound.as_str().into();
            return Ok(CallOutcome::NotFound);
        }
        CallOutcome::Reentrant => {
            record.status = pb::EffectStatus::Reentrant as i32;
            record.error = "CALL_REENTRANT".into();
            return Ok(CallOutcome::Reentrant);
        }
        CallOutcome::Timeout => {
            record.status = pb::EffectStatus::Timeout as i32;
            record.error = "CALL_TIMEOUT".into();
            return Ok(CallOutcome::Timeout);
        }
        // The gate refuses a call before it is performed: a callee's
        // outcome is never one.
        CallOutcome::NotSent(_) => {
            return Err(GateError::Host(
                "A call that was not sent has no callee outcome".into(),
            ));
        }
    };
    if let Err(error) = prepared {
        if let Some(response) = &mut response
            && let Some(reply) = &mut response.reply
        {
            crate::scrub::wipe_message(reply);
            reply.name = "WITHHELD".into();
            reply.content_type = "application/octet-stream".into();
            if let Some(body) = &mut reply.body {
                body.value = Some(pb::sealable::Value::Plain(WITHHELD_EFFECT_BODY.to_vec()));
            }
        }
        if record.callee_source.is_none() {
            return Err(GateError::Prerequisite(ErrorCode::Unavailable));
        }
        record.status = pb::EffectStatus::HostRedactionFailure as i32;
        record.observed_callee_status = Some(if callee_committed {
            pb::EffectStatus::Ok as i32
        } else {
            observed as i32
        });
        record.error = error.to_string();
        if let Some(response) = response {
            let subject = response
                .reply
                .as_ref()
                .and_then(|reply| reply.body.as_ref())
                .and_then(|body| body.subject.clone());
            record.response = Some(pb::Sealable::new_plain(
                subject.clone(),
                response.encode_to_vec(),
            ));
        }
        return Err(GateError::HostRedactionFailure);
    }
    record.status = observed as i32;
    if callee_committed && record.callee_source.is_some() {
        record.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
    }
    let prepared = match prepared {
        // The redaction plan already handled every failure class that could
        // carry callee content; a bare Ok without a response is a host bug
        // surfaced as an explicit gate error instead of a panic.
        Ok(outcome) => outcome,
        Err(_) => {
            return Err(GateError::Host(
                "the call outcome's redaction plan did not resolve to a known outcome".into(),
            ));
        }
    };
    match prepared {
        CallOutcome::Ok(_outcome) => {
            let mut response = response.ok_or_else(|| {
                GateError::Host(
                    "the call outcome reported success without a response to redact".into(),
                )
            })?;
            let subject = response
                .reply
                .as_ref()
                .and_then(|reply| reply.body.as_ref())
                .and_then(|body| body.subject.clone());
            record.response = Some(pb::Sealable::new_plain(
                subject.clone(),
                response.encode_to_vec(),
            ));
            if let Some(reply) = &response.reply
                && !reply.blobs.is_empty()
            {
                record.blobs.extend(reply.blobs.iter().cloned());
                record.blobs.sort_by(|a, b| a.hash.cmp(&b.hash));
                record.blobs.dedup_by(|a, b| a.hash == b.hash);
            }
            Ok(CallOutcome::Ok(response.reply.take()))
        }
        CallOutcome::Rejected(error) => {
            record.error = error.clone();
            Ok(CallOutcome::Rejected(error))
        }
        CallOutcome::Failed(error) => {
            // Those exact bytes are a v0.5.0 tombstone. Keep the words when they fit.
            let error = if error == ERASED_ANSWER || error == kronik_proto::ERASED_CALL_MESSAGE {
                let marked = format!("callee failed: {error}");
                if marked.len() <= output_bytes {
                    marked
                } else {
                    // Shorter than either sentence, so a fit stays Failed.
                    "callee failed".into()
                }
            } else {
                error
            };
            record.error = error.clone();
            Ok(CallOutcome::Failed(error))
        }
        CallOutcome::Erased(error) => {
            record.error = error.clone();
            Ok(CallOutcome::Erased(error))
        }
        _ => unreachable!("the prepared callee result"),
    }
}

/// After an EXACT, verified legacy fingerprint match, determine whether the
/// historical guest result can still be disclosed. This never rewrites the
/// original EffectResult. Only the NEW terminal turn receives a safe explicit
/// host-disclosure projection; its original fingerprint remains an identity,
/// not the fingerprint of the deliberately withheld payload.
pub fn legacy_http_disclosure(
    mut record: pb::EffectRecord,
    source: &pb::HttpEffectRequest,
    matcher: &CompiledScrubber<'_>,
) -> Result<pb::EffectRecord, GateError> {
    if prepared_version(source.fingerprint_version)
        || record.status == pb::EffectStatus::HostRedactionFailure as i32
    {
        return Ok(record);
    }
    if source.fingerprint_version != 0 {
        return Err(GateError::Host(
            "The recorded HTTP fingerprint version is invalid".into(),
        ));
    }
    effect_plain_payload(record.request.as_ref())?;
    let mut response = record
        .response
        .as_ref()
        .map(|payload| {
            pb::HttpEffectResponse::decode(effect_plain_payload(Some(payload))?)
                .map_err(|_| GateError::Host("The legacy HTTP response is invalid".into()))
        })
        .transpose()?;
    if record.status == pb::EffectStatus::Ok as i32 && response.is_none() {
        return Err(GateError::Prerequisite(ErrorCode::SecretUnavailable));
    }
    let changed = (|| -> Result<bool, ScrubError> {
        let remaining = std::cell::Cell::new(kronik_log::MAX_RECORD as usize);
        let error = std::cell::Cell::new(None);
        let changes = |bytes: &[u8]| {
            let Some(left) = remaining.get().checked_sub(bytes.len()) else {
                error.set(Some(ScrubError::OutputLimit));
                return true;
            };
            remaining.set(left);
            // A true ORIGINAL match includes byte-identical literal markers;
            // no replacement buffer or second matcher is needed for proof.
            matcher.is_match(bytes)
        };
        let (target, raw_host) =
            parse_request_url(&source.url).map_err(|_| ScrubError::InvalidText)?;
        let request_changed = crate::scrub::http_url_contains(&target, raw_host, &changes)?
            || (!crate::scrub::protocol_method(&source.method)
                && changes(source.method.as_bytes()))
            || changes(&source.body)
            || source.headers.iter().any(|header| {
                changes(header.name.as_bytes())
                    || match &header.value {
                        Some(pb::http_effect_header::Value::Text(text)) => changes(text.as_bytes()),
                        Some(pb::http_effect_header::Value::Secret(reference)) => reference
                            .template
                            .split("{}")
                            .any(|part| changes(part.as_bytes())),
                        None => false,
                    }
            });
        if let Some(cause) = error.take() {
            return Err(cause);
        }
        if request_changed {
            return Ok(true);
        }
        let error_changed = changes(record.error.as_bytes());
        if let Some(cause) = error.take() {
            return Err(cause);
        }
        if error_changed {
            return Ok(true);
        }
        if let Some(response) = &response {
            let response_changed = response
                .headers
                .iter()
                .flat_map(|header| [header.name.as_bytes(), header.value.as_bytes()])
                .chain(std::iter::once(response.body.as_slice()))
                .any(&changes);
            if let Some(cause) = error.take() {
                return Err(cause);
            }
            if response_changed {
                return Ok(true);
            }
        }
        Ok(false)
    })();
    let status = response.as_ref().map(|response| response.status);
    if let Some(response) = &mut response {
        response.body.zeroize();
        for header in &mut response.headers {
            header.name.zeroize();
            header.value.zeroize();
        }
    }
    // Resource/unknown inventory is NOT proof of an unsafe historical result.
    let changed = changed.map_err(|_| GateError::Prerequisite(ErrorCode::SecretUnavailable))?;
    if !changed {
        return Ok(record);
    }
    let headers = source
        .headers
        .iter()
        .filter_map(|header| {
            let Some(pb::http_effect_header::Value::Secret(reference)) = &header.value else {
                return None;
            };
            Some(pb::HttpEffectHeader {
                name: "x-kronik-withheld-secret".into(),
                value: Some(pb::http_effect_header::Value::Secret(pb::SecretRef {
                    name: reference.name.clone(),
                    template: "{}".into(),
                    version: reference.version,
                    wide_version: reference.wide_version,
                    version_hash: reference.version_hash.clone(),
                })),
            })
        })
        .collect();
    let request = pb::HttpEffectRequest {
        method: if crate::scrub::protocol_method(&source.method) {
            source.method.clone()
        } else {
            "WITHHELD".into()
        },
        url: "[withheld]".into(),
        headers,
        body: WITHHELD_EFFECT_BODY.to_vec(),
        fingerprint_version: 0,
        ..Default::default()
    };
    let response = status.map(|status| pb::HttpEffectResponse {
        status,
        headers: Vec::new(),
        body: WITHHELD_EFFECT_BODY.to_vec(),
        body_blob: None,
    });
    for (payload, bytes) in [
        (&mut record.request, Some(request.encode_to_vec())),
        (
            &mut record.response,
            response.map(|response| response.encode_to_vec()),
        ),
    ] {
        let Some(bytes) = bytes else { continue };
        let payload = payload
            .as_mut()
            .ok_or_else(|| GateError::Host("The legacy payload is missing".into()))?;
        match payload.value.as_mut() {
            Some(pb::sealable::Value::Plain(old)) => old.zeroize(),
            _ => return Err(GateError::Prerequisite(ErrorCode::SecretUnavailable)),
        }
        // Keep the ORIGINAL subject; never invent an encryption namespace.
        payload.value = Some(pb::sealable::Value::Plain(bytes));
    }
    // The original capability target included FREE host data, not merely a
    // closed protocol identifier. Keep the old receipt's binding immutable;
    // the NEW observation must not copy that unsafe host into its target.
    record.target.zeroize();
    record.target = if record.kind == "foreign.http" {
        "foreign:[withheld]"
    } else {
        "http:[withheld]"
    }
    .into();
    record.status = pb::EffectStatus::HostRedactionFailure as i32;
    record.error.zeroize();
    record.error = LEGACY_REDACTION_CODE.into();
    Ok(record)
}

/// Disclosure of an EXACT verified v0 call. A successful call whose
/// compensation holds a secret is refused (`Unavailable`): there is no pinned
/// source of the original cleanup to retain instead. The old receipt is not
/// appended or rewritten.
pub fn legacy_call_disclosure(
    mut record: pb::EffectRecord,
    mut source: pb::CallEffectRequest,
    matcher: &CompiledScrubber<'_>,
) -> Result<(pb::EffectRecord, Option<pb::Message>), GateError> {
    fn withhold(message: &mut pb::Message) -> Result<(), GateError> {
        crate::scrub::wipe_message(message);
        let body = message
            .body
            .as_mut()
            .ok_or(GateError::Prerequisite(ErrorCode::Unavailable))?;
        body.value = Some(pb::sealable::Value::Plain(WITHHELD_EFFECT_BODY.to_vec()));
        message.name = "WITHHELD".into();
        message.content_type = "application/octet-stream".into();
        message.blobs.clear();
        Ok(())
    }
    let mut response = None;
    let result = (|| {
        if source.fingerprint_version != 0 || record.kind != "actor.call" {
            return Err(GateError::Host(
                "The legacy call identity is invalid".into(),
            ));
        }
        let status = pb::EffectStatus::try_from(record.status)
            .map_err(|_| GateError::Host("The legacy call status is invalid".into()))?;
        response = record
            .response
            .as_ref()
            .map(|payload| {
                pb::CallEffectResponse::decode(effect_plain_payload(Some(payload))?)
                    .map_err(|_| GateError::Host("The legacy call response is invalid".into()))
            })
            .transpose()?;
        if status == pb::EffectStatus::Ok && response.is_none() {
            return Err(GateError::Prerequisite(ErrorCode::Unavailable));
        }
        if let Some(response) = &response {
            validate_call_reply(response.reply.as_ref())?;
        }
        let unsafe_compensation = source
            .compensate
            .as_ref()
            .is_some_and(|message| crate::scrub::message_contains_sensitive(message, matcher));
        let changed = unsafe_compensation
            || source
                .msg
                .as_ref()
                .is_some_and(|message| crate::scrub::message_contains_sensitive(message, matcher))
            || matcher.is_match(record.error.as_bytes())
            || response
                .as_ref()
                .and_then(|response| response.reply.as_ref())
                .is_some_and(|message| crate::scrub::message_contains_sensitive(message, matcher));
        if changed
            && record.callee_source.is_some()
            && !matches!(
                status,
                pb::EffectStatus::Ok | pb::EffectStatus::Rejected | pb::EffectStatus::Failed
            )
        {
            return Err(GateError::Prerequisite(ErrorCode::Unavailable));
        }
        if status == pb::EffectStatus::Ok && unsafe_compensation {
            return Err(GateError::Prerequisite(ErrorCode::Unavailable));
        }
        // An unsafe compensation of a successful call was refused above.
        let cleanup = if status == pb::EffectStatus::Ok {
            source.compensate.take()
        } else {
            None
        };
        if changed {
            if let Some(message) = &mut source.msg {
                withhold(message)?;
            }
            // A retained cleanup reference is a whole OUTBOUND Message, never
            // an ordinary CallRequest argument or a reply selector.
            let request = pb::CallEffectRequest {
                to: source.to.take(),
                msg: source.msg.take(),
                compensate: None,
                message_id: std::mem::take(&mut source.message_id),
                ..Default::default()
            };
            if let Some(response) = &mut response
                && let Some(reply) = &mut response.reply
            {
                withhold(reply)?;
            }
            for (payload, bytes) in [
                (&mut record.request, Some(request.encode_to_vec())),
                (
                    &mut record.response,
                    response.as_ref().map(|response| response.encode_to_vec()),
                ),
            ] {
                let Some(bytes) = bytes else { continue };
                let payload = payload
                    .as_mut()
                    .ok_or(GateError::Prerequisite(ErrorCode::Unavailable))?;
                match payload.value.as_mut() {
                    Some(pb::sealable::Value::Plain(old)) => old.zeroize(),
                    _ => return Err(GateError::Prerequisite(ErrorCode::Unavailable)),
                }
                payload.value = Some(pb::sealable::Value::Plain(bytes));
            }
            record.status = pb::EffectStatus::HostRedactionFailure as i32;
            record.observed_callee_status = record.callee_source.as_ref().map(|_| status as i32);
            record.error.zeroize();
            record.error = LEGACY_REDACTION_CODE.into();
        }
        Ok((std::mem::take(&mut record), cleanup))
    })();
    for message in [&mut source.msg, &mut source.compensate]
        .into_iter()
        .flatten()
    {
        crate::scrub::wipe_message(message);
    }
    if let Some(response) = &mut response
        && let Some(reply) = &mut response.reply
    {
        crate::scrub::wipe_message(reply);
    }
    if result.is_err() {
        for payload in [&mut record.request, &mut record.response]
            .into_iter()
            .flatten()
        {
            if let Some(pb::sealable::Value::Plain(bytes)) = &mut payload.value {
                bytes.zeroize();
            }
        }
    }
    result
}

/// What the turn needs to know to record its effects.
pub(crate) struct TurnSpec {
    pub origin: OperationOrigin,
    pub actor: ActorRef,
    pub execution_id: String,
    pub causal_key: pb::CausalKey,
    pub time: u64,
    /// The turn's start on the monotonic clock: effects record their
    /// `offset_us` from it (m28-otel §3.3).
    pub started: std::time::Duration,
    pub config: Arc<Config>,
    pub limits: KindLimits,
    pub call_chain: Vec<ActorRef>,
    /// The `TurnBegin` written before the first external effect. A new
    /// turn's has no input: [`TurnFx::admitted_begin`] adds
    /// [`FxState::input`].
    pub begin: pb::TurnBegin,
    /// Recorded results of an earlier execution (re-runs only).
    pub recorded: Option<Vec<pb::EffectRecord>>,
    /// What the turn's record may take, with what it holds before any
    /// effect already taken (crate::record_budget).
    pub budget: crate::record_budget::Budget,
    /// Where the turn's values came from: the callee input of a call carries
    /// it (crate::erasure).
    pub born: crate::erasure::Born,
    /// The size above which an HTTP response becomes a blob, when the
    /// turn's code reads blobs and the node has a blob store (M25 §7.3).
    pub blob_threshold: Option<u64>,
}

#[derive(Default)]
pub(crate) struct FxState {
    pub begun: bool,
    /// The turn's input, shared with the turn while its guest runs: only a
    /// `TurnBegin` that is written copies it (#2147). Whoever takes the
    /// state back drops it, so the turn's record takes the input itself.
    pub input: Option<Arc<pb::Input>>,
    /// Every effect of the turn, denied ones included.
    pub records: Vec<pb::EffectRecord>,
    /// What the turn's record may still take: every effect and compensation
    /// is charged here, and a new effect that does not fit is refused before
    /// it happens (`TURN_TOO_LARGE`).
    pub budget: crate::record_budget::Budget,
    /// What the turn's effects may still record inline (ADR 0145): every
    /// result is charged, and a new effect that would pass it fails with
    /// `EFFECT_BYTES_EXCEEDED`.
    pub effect_bytes: crate::record_budget::EffectBytes,
    pub last_result_lsn: u64,
    /// Compensations of successful calls, delivered if the turn fails.
    pub compensations: Vec<pb::OutboundMessage>,
    /// Revealed or used secret values, scrubbed from guest logs.
    pub secrets: Vec<(String, Arc<Zeroizing<Vec<u8>>>)>,
    /// Identity-only metadata of exactly the same acquired values, in order.
    /// A different count/name means the whole preparation scope is UNKNOWN.
    pub secret_refs: Vec<pb::SecretRef>,
    pub secret_scope_unknown: bool,
    /// The literal and output matchers over `secrets`, keyed by their
    /// count: the turn only adds secrets.
    literal: crate::scrub::TurnMatcher<usize>,
    output: crate::scrub::TurnMatcher<usize>,
}

impl FxState {
    /// The literal matcher over the turn's secrets so far, for requests.
    pub(crate) fn literal_matcher(&mut self) -> Result<CompiledScrubber<'static>, ScrubError> {
        let secrets = &self.secrets;
        crate::scrub::turn_matcher(&mut self.literal, secrets.len(), || {
            CompiledScrubber::new(
                &secret_patterns(secrets),
                crate::scrub::MAX_SECRET_PATTERN_BYTES,
            )
            .map(CompiledScrubber::into_owned)
        })
    }

    /// The output matcher over the turn's secrets so far, for logs, frames
    /// and the turn's output.
    pub(crate) fn output_matcher(&mut self) -> Result<CompiledScrubber<'static>, ScrubError> {
        let secrets = &self.secrets;
        crate::scrub::turn_matcher(&mut self.output, secrets.len(), || {
            CompiledScrubber::new_output(
                &secret_patterns(secrets),
                crate::scrub::MAX_SECRET_PATTERN_BYTES,
            )
            .map(CompiledScrubber::into_owned)
        })
    }

    fn scope_complete(&self) -> bool {
        !self.secret_scope_unknown && scope_covers_values(&self.secrets, &self.secret_refs)
    }

    fn empty_scope() -> Arc<[pb::SecretRef]> {
        static EMPTY: std::sync::LazyLock<Arc<[pb::SecretRef]>> =
            std::sync::LazyLock::new(|| Arc::from([]));
        EMPTY.clone()
    }

    pub(crate) fn secret_scope(&self) -> Option<Arc<[pb::SecretRef]>> {
        self.scope_complete().then(|| {
            if self.secret_refs.is_empty() {
                Self::empty_scope()
            } else {
                Arc::from(self.secret_refs.as_slice())
            }
        })
    }

    pub(crate) fn take_secret_scope(&mut self) -> Option<Arc<[pb::SecretRef]>> {
        self.scope_complete().then(|| {
            if self.secret_refs.is_empty() {
                Self::empty_scope()
            } else {
                Arc::from(std::mem::take(&mut self.secret_refs))
            }
        })
    }
}

/// A temporary borrowed index, never a second allocation of secret bytes.
pub fn secret_patterns(secrets: &[(String, Arc<Zeroizing<Vec<u8>>>)]) -> Vec<(&str, &[u8])> {
    secrets
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect()
}

fn scope_covers_values(
    values: &[(String, Arc<Zeroizing<Vec<u8>>>)],
    references: &[pb::SecretRef],
) -> bool {
    references.len() == values.len()
        && references.iter().zip(values).all(|(reference, (name, _))| {
            reference.name == *name && crate::scrub::scope_identity(reference).is_ok()
        })
}

/// The snapshot's secret scope, without copying its value bytes: its
/// references when they name exactly its values, in order; `None`
/// (unknown) otherwise, even for empty values. This checks metadata
/// coverage, not authority.
pub fn snapshot_secret_scope(
    snapshot: &crate::secrets::CertifiedSecretSnapshot,
) -> Option<Arc<[pb::SecretRef]>> {
    snapshot
        .references
        .clone()
        .filter(|references| scope_covers_values(&snapshot.values, references))
}

/// What the node can say of the current version of a secret for a new effect.
enum NewSecret {
    Found(kronik_privacy::SecretValue),
    Missing,
    Unavailable,
}

/// What `TurnFx::fetch` uses once its target is granted.
struct FetchGrant {
    foreign: bool,
    kind: &'static str,
    cap_target: String,
    grant: Grant,
}

/// The headers `TurnFx::fetch` records, the secret values it sends and a
/// failure found while resolving them.
struct FetchHeaders {
    headers: Vec<pb::HttpEffectHeader>,
    wire_secrets: Vec<(String, Arc<Zeroizing<Vec<u8>>>)>,
    failure: Option<(pb::EffectStatus, String)>,
}

pub(crate) struct TurnFx {
    node: Arc<Node>,
    spec: TurnSpec,
    original_execution: AuthLease,
    pub state: Mutex<FxState>,
    /// The turn's blob host (M25), attached once the turn has one.
    blobs: std::sync::OnceLock<crate::blobs::TurnBlobs>,
}

/// The `EffectGate` handed to the runtime.
pub(crate) struct Gate(pub Arc<TurnFx>);

impl TurnFx {
    fn remember_secret(&self, reference: &pb::SecretRef, value: Arc<Zeroizing<Vec<u8>>>) {
        let mut state = lock(&self.state);
        state.secret_refs.push(header_reference(reference, ""));
        state.secrets.push((reference.name.clone(), value));
    }
    /// Scrub-only hydration of an admitted identity. No provider I/O and no
    /// value is returned for a reveal, wire header, resend, or fork.
    async fn remember_recorded_secret(&self, reference: &pb::SecretRef) -> Result<(), GateError> {
        let bytes = self.node.scrub_secret(reference).await.map_err(|error| {
            if error.code == ErrorCode::SecretUnavailable {
                GateError::Prerequisite(error.code)
            } else {
                GateError::Host(error.code.as_str().into())
            }
        })?;
        self.remember_secret(reference, bytes);
        Ok(())
    }

    pub fn new(
        node: Arc<Node>,
        spec: TurnSpec,
        input: Arc<pb::Input>,
        original_execution: AuthLease,
    ) -> Arc<TurnFx> {
        let begun = spec.recorded.is_some();
        let budget = spec.budget.clone();
        let effect_bytes =
            crate::record_budget::EffectBytes::new(spec.limits.effect_bytes_per_turn);
        Arc::new(TurnFx {
            node,
            spec,
            original_execution,
            state: Mutex::new(FxState {
                begun,
                input: Some(input),
                budget,
                effect_bytes,
                ..FxState::default()
            }),
            blobs: std::sync::OnceLock::new(),
        })
    }

    /// Gives the gate the turn's blob host, for blob request bodies and
    /// responses above the threshold (M25 §7.2, §7.3).
    pub(crate) fn attach_blobs(&self, blobs: crate::blobs::TurnBlobs) {
        let _ = self.blobs.set(blobs);
    }

    /// Refuses a new effect whose `need` bytes (its request and a result
    /// without a body) do not fit in what is left of the turn's record: it
    /// does not happen and the turn traps with `TURN_TOO_LARGE`.
    fn admit(&self, ordinal: u32, kind: &str, need: usize) -> Result<(), GateError> {
        let state = lock(&self.state);
        if state.budget.fits(need) {
            Ok(())
        } else {
            Err(state.budget.refuse(ordinal, kind))
        }
    }

    /// What is left of the turn's record.
    fn room(&self) -> crate::record_budget::Budget {
        lock(&self.state).budget.clone()
    }

    /// What is left of the turn's effect bytes (ADR 0145).
    fn effect_room(&self) -> crate::record_budget::EffectBytes {
        lock(&self.state).effect_bytes.clone()
    }

    /// A result an earlier execution recorded (a re-run): the guest sees
    /// it whatever its size, so it is charged and never refused.
    fn push_recorded(&self, mut rec: pb::EffectRecord) {
        let cost = crate::record_budget::effect_cost(&mut rec);
        let mut state = lock(&self.state);
        state.budget.charge(cost);
        state
            .effect_bytes
            .charge(crate::record_budget::effect_bytes(&rec));
        state.records.push(rec);
    }

    /// The turn's `TurnBegin`: a re-run's as it was written, a new turn's
    /// with its input, as long as [`FxState::input`] holds it.
    pub(crate) fn admitted_begin(&self) -> pb::TurnBegin {
        let mut begin = self.spec.begin.clone();
        if begin.input.is_none() {
            begin.input = lock(&self.state).input.as_deref().cloned();
        }
        begin
    }

    fn kind(&self) -> &str {
        &self.spec.actor.kind
    }

    pub(crate) fn rerun(&self) -> bool {
        self.spec.recorded.is_some()
    }

    fn unsafe_may_have_run(&self) -> bool {
        self.rerun()
            || self
                .node
                .cfg
                .recovery_roots
                .contains(&self.spec.causal_key.root)
    }

    async fn record_unknown(&self, mut rec: pb::EffectRecord) -> Result<(), GateError> {
        self.begin().await?;
        rec.status = pb::EffectStatus::OutcomeUnknown as i32;
        rec.error = if self.rerun() {
            "outcome unknown: the daemon stopped before the result was recorded"
        } else {
            "outcome unknown: the request may have run after the last backup"
        }
        .into();
        self.record(rec).await
    }

    fn recorded(&self, req: &EffectRequest) -> Result<Option<pb::EffectRecord>, GateError> {
        let Some(recorded) = &self.spec.recorded else {
            return Ok(None);
        };
        let m = RecordedMatch {
            grounding: pb::Grounding::Live,
        };
        match m.lookup(req, &ReplayContext { recorded }) {
            Ok(r) => Ok(r.map(|r| r.record)),
            Err(d) => Err(GateError::Diverged(format!(
                "effect {} ({}) differs from the recorded request",
                d.ordinal, req.kind
            ))),
        }
    }

    /// [`Self::recorded`] for an effect whose fingerprint is keyed for its
    /// subject (`Sealer::effect_fingerprint`): a record written before
    /// keyed fingerprints, with the plain fingerprint `plain`, matches too.
    fn recorded_keyed(
        &self,
        req: &EffectRequest,
        plain: &[u8],
    ) -> Result<Option<pb::EffectRecord>, GateError> {
        match self.recorded(req) {
            Err(_)
                if self
                    .recorded_raw(req.ordinal)
                    .is_some_and(|r| r.kind == req.kind && r.fingerprint == plain) =>
            {
                Ok(self.recorded_raw(req.ordinal).cloned().map(|mut r| {
                    r.grounding = pb::Grounding::Live as i32;
                    r
                }))
            }
            other => other,
        }
    }

    fn recorded_raw(&self, ordinal: u32) -> Option<&pb::EffectRecord> {
        self.spec
            .recorded
            .as_ref()
            .and_then(|r| r.iter().find(|e| e.ordinal == ordinal))
    }

    /// Mutation testing of the DST harness only (ADR 0004 §7): the
    /// `TurnBegin` comes after the effect, with its result.
    fn begins_late(&self) -> bool {
        self.node.cfg.mutation == Some(Mutation::EffectBeforeTurnBegin)
    }

    /// Makes the `TurnBegin` durable before an effect (I14).
    async fn begin(&self) -> Result<(), GateError> {
        if self.begins_late() {
            return Ok(());
        }
        self.append_begin().await
    }

    /// Appends and fsyncs the `TurnBegin` once.
    async fn append_begin(&self) -> Result<(), GateError> {
        if lock(&self.state).begun {
            return Ok(());
        }
        // Sealed against the turn's provenance: an erasure that began while
        // the turn ran leaves tombstones, never a newer key (crate::erasure).
        let mut begin = Record::TurnBegin(self.admitted_begin());
        let fence = self
            .node
            .seal_born(&mut begin, self.spec.born)
            .await
            .map_err(|e| GateError::Host(e.to_string()))?;
        self.node
            .append_origin(begin, self.spec.origin.clone())
            .await
            .map_err(|e| GateError::Host(e.to_string()))?;
        drop(fence);
        lock(&self.state).begun = true;
        Ok(())
    }

    /// Microseconds since the turn started.
    fn since_start(&self) -> u64 {
        self.node
            .env
            .clock
            .monotonic()
            .saturating_sub(self.spec.started)
            .as_micros() as u64
    }

    /// Appends and fsyncs the result before the guest sees it, without the
    /// values of the secrets the turn used or revealed so far (I8).
    async fn record(&self, mut rec: pb::EffectRecord) -> Result<(), GateError> {
        if self.begins_late() {
            self.append_begin().await?;
        }
        if rec.duration_us == 0 {
            rec.duration_us = self.since_start().saturating_sub(rec.offset_us);
        }
        let status = pb::EffectStatus::try_from(rec.status)
            .map(|s| kronik_metrics::enum_label(s.as_str_name(), "EFFECT_STATUS_"))
            .unwrap_or_default();
        kronik_metrics::inc(
            "kronik_effects_total",
            &[("kind", &rec.kind), ("status", &status)],
        );
        // The caller admitted the effect with room for this result (its
        // request, a capped response, a result without a body); a result
        // that still does not fit is never appended.
        let cost = crate::record_budget::effect_cost(&mut rec);
        {
            let mut state = lock(&self.state);
            if !state.budget.fits(cost) {
                tracing::warn!(
                    kind = %rec.kind,
                    ordinal = rec.ordinal,
                    cost,
                    "an effect result does not fit in what is left of its turn's record"
                );
                return Err(state.budget.refuse(rec.ordinal, &rec.kind));
            }
            state.budget.charge(cost);
            state
                .effect_bytes
                .charge(crate::record_budget::effect_bytes(&rec));
        }
        let mut result = Record::EffectResult(pb::EffectResult {
            execution_id: self.spec.execution_id.clone(),
            effect: Some(rec.clone()),
        });
        let fence = self
            .node
            .seal_born(&mut result, self.spec.born)
            .await
            .map_err(|e| GateError::Host(e.to_string()))?;
        let lsn = self
            .node
            .append(result)
            .await
            .map_err(|e| GateError::Host(e.to_string()))?;
        drop(fence);
        let mut state = lock(&self.state);
        state.last_result_lsn = state.last_result_lsn.max(lsn);
        state.records.push(rec);
        Ok(())
    }

    /// A deterministic result that needs no fsync (denied by configuration).
    /// Its record is charged like any other; one that does not fit traps
    /// the turn with `TURN_TOO_LARGE`.
    fn note(&self, mut rec: pb::EffectRecord) -> Result<(), GateError> {
        let cost = crate::record_budget::effect_cost(&mut rec);
        let mut state = lock(&self.state);
        state.budget.take(cost, rec.ordinal, &rec.kind)?;
        state
            .effect_bytes
            .charge(crate::record_budget::effect_bytes(&rec));
        state.records.push(rec);
        Ok(())
    }

    /// A new effect whose request, or whose request and largest response,
    /// does not fit in what is left of the turn's effect bytes: it does not
    /// happen, and its result says so (ADR 0145). Deterministic, so noted
    /// without an fsync, as a denial is. `status` is the one whose outcome
    /// the guest sees for the effect's kind.
    fn refuse_effect_bytes(
        &self,
        ordinal: u32,
        kind: &str,
        target: String,
        fingerprint: Vec<u8>,
        status: pb::EffectStatus,
    ) -> Result<String, GateError> {
        let mut rec = self.base(ordinal, kind, target, fingerprint);
        rec.status = status as i32;
        rec.error = self.effect_room().exceeded(false);
        let error = rec.error.clone();
        self.note(rec)?;
        Ok(error)
    }

    fn base(&self, ordinal: u32, kind: &str, target: String, fp: Vec<u8>) -> pb::EffectRecord {
        pb::EffectRecord {
            ordinal,
            kind: kind.into(),
            target,
            fingerprint: fp,
            grounding: pb::Grounding::Live as i32,
            offset_us: self.since_start(),
            ..Default::default()
        }
    }

    fn denied(&self, ordinal: u32, kind: &str, target: String, error: String) -> pb::EffectRecord {
        let mut r = self.base(ordinal, kind, target, Vec::new());
        r.status = pb::EffectStatus::Denied as i32;
        r.error = error;
        r
    }

    async fn secret_value(
        &self,
        name: &str,
        version: Option<u64>,
    ) -> Result<Option<kronik_privacy::SecretValue>, GateError> {
        self.begin().await?;
        self.node
            .resolve_secret(
                name,
                version,
                &self.spec.config,
                self.original_execution.clone(),
            )
            .await
            .map_err(|error| GateError::Prerequisite(error.code))
    }

    /// The current version of a secret, for an effect that has no recorded
    /// result yet.
    ///
    /// A secret the node cannot get is no reason to abandon a live turn after
    /// its `TurnBegin`. An open `TurnBegin` means that the daemon died, and the
    /// next start would run the turn again, whatever the caller has been told.
    /// So the caller records an error result for the effect, as for a missing
    /// secret, and the guest decides what to do with it (design m23 section 6,
    /// ADR 0091). Two cases:
    ///
    /// - The backend did not answer, or was too slow (`SecretUnavailable`). A
    ///   re-run does not record the error: it is the same turn, the condition
    ///   may be over, and it waits in the worker, as it does for the recorded
    ///   effects whose value it needs again.
    /// - The backend refused (bad credentials, an answer that cannot be used),
    ///   or the node no longer trusts the backend binding of the link
    ///   (`SecretVersionGone`, from the lookup of the *current* version: a
    ///   recorded version keeps that code). Waiting changes nothing, and a wait
    ///   for ever holds the actor, so a re-run records the error as well. The
    ///   guest is told no more than for an outage; the log says why.
    async fn new_secret_value(&self, name: &str) -> Result<NewSecret, GateError> {
        match self.secret_value(name, None).await {
            Ok(Some(value)) => Ok(NewSecret::Found(value)),
            Ok(None) => Ok(NewSecret::Missing),
            Err(GateError::Prerequisite(ErrorCode::SecretUnavailable)) if !self.rerun() => {
                Ok(NewSecret::Unavailable)
            }
            Err(GateError::Prerequisite(ErrorCode::SecretVersionGone)) => {
                Ok(NewSecret::Unavailable)
            }
            Err(error) => Err(error),
        }
    }

    async fn fetch(&self, ordinal: u32, req: FetchRequest) -> Result<FetchOutcome, GateError> {
        if let Some(record) = self.recorded_raw(ordinal)
            && matches!(record.kind.as_str(), "http.fetch" | "foreign.http")
            && record.status == pb::EffectStatus::HostRedactionFailure as i32
        {
            // A durable failure, including a prior safe terminal disclosure
            // projection, never becomes OK when an inventory later improves.
            self.push_recorded(record.clone());
            return Ok(FetchOutcome::HostRedactionFailure);
        }
        let subject = req.subject.clone();
        let (target, raw_host) = match parse_request_url(&req.url) {
            Ok(t) => t,
            Err(_) => {
                let error = ErrorCode::BadRequest.as_str().to_owned();
                self.note(self.denied(
                    ordinal,
                    "http.fetch",
                    "http:[withheld]".into(),
                    error.clone(),
                ))?;
                return Ok(FetchOutcome::Denied(error));
            }
        };
        let FetchGrant {
            foreign,
            kind,
            cap_target,
            grant,
        } = match self.authorize_fetch(ordinal, &target, &req.headers)? {
            Ok(granted) => granted,
            Err(error) => return Ok(FetchOutcome::Denied(error)),
        };
        // Legacy missing-secret denials had no request, and never went on the wire.
        if let Some(record) = self.recorded_raw(ordinal)
            && record.kind == kind
            && record.status == pb::EffectStatus::Denied as i32
            && record.request.is_none()
            && req.headers.iter().any(|(header, value)| !header.eq_ignore_ascii_case("idempotency-key")
                && matches!(value, FetchHeader::Secret { name, .. } if record.target == format!("secret:{name}")))
        {
            self.push_recorded(record.clone());
            return Ok(FetchOutcome::Denied(record.error.clone()));
        }
        let recorded_req = self
            .recorded_raw(ordinal)
            .map(|record| {
                match record
                    .request
                    .as_ref()
                    .and_then(|request| request.value.as_ref())
                {
                    Some(pb::sealable::Value::Plain(bytes)) => {
                        pb::HttpEffectRequest::decode(bytes.as_slice())
                            .map_err(|_| GateError::Host("Invalid recorded HTTP request".into()))
                    }
                    _ => Err(GateError::Host(
                        "The recorded HTTP request cannot be opened".into(),
                    )),
                }
            })
            .transpose()?;
        let delivery = grant
            .delivery
            .unwrap_or_else(|| Delivery::default_for(&req.method));
        let unsafe_unrecorded =
            delivery == Delivery::Unsafe && recorded_req.is_none() && self.unsafe_may_have_run();
        let FetchHeaders {
            headers,
            wire_secrets,
            mut failure,
        } = self
            .fetch_headers(
                ordinal,
                &req.headers,
                recorded_req.as_ref(),
                unsafe_unrecorded,
            )
            .await?;
        let mut blob_body = None;
        let wire_body = match req.body {
            FetchBody::Inline(bytes) => bytes,
            FetchBody::NotHeld { hash, size } => {
                failure = Some((pb::EffectStatus::Denied, not_held_error(&hash, size)));
                Vec::new()
            }
            FetchBody::Blob(_) if foreign => return Err(GateError::ForeignBlobBody),
            // M25 §7.2: recorded as the reference, streamed from the store.
            FetchBody::Blob(blob) => {
                blob_body = Some(blob);
                Vec::new()
            }
        };
        let mut request = pb::HttpEffectRequest {
            method: req.method.clone(),
            url: req.url.clone(),
            headers,
            body: wire_body.clone(),
            fingerprint_version: 2,
            body_blob: blob_body.clone(),
            ..Default::default()
        };
        // Recorded and fingerprinted without the values of secrets revealed
        // so far (I8), so a fork's placeholder (`[secret:<name>]`) matches
        // the recording exactly; `request` itself goes on the wire.
        let (matcher, legacy) = {
            let mut state = lock(&self.state);
            let matcher = state
                .literal_matcher()
                .map_err(|error| GateError::Host(error.to_string()))?;
            let legacy = match recorded_req.as_ref() {
                Some(source) if source.fingerprint_version == 0 => Some((
                    source,
                    crate::scrub::legacy_verification_fingerprint(
                        &mut request,
                        source,
                        &secret_patterns(&state.secrets),
                    )
                    .map_err(|error| GateError::Host(error.to_string()))?,
                )),
                Some(source) if prepared_version(source.fingerprint_version) => None,
                Some(_) => {
                    return Err(GateError::Host(
                        "The recorded HTTP fingerprint version is invalid".into(),
                    ));
                }
                None => None,
            };
            (matcher, legacy)
        };
        if let Some(legacy) = legacy {
            return self.replay_legacy_fetch(
                ordinal,
                kind,
                &cap_target,
                subject.as_deref(),
                legacy,
                &matcher,
            );
        }
        let body = std::mem::take(&mut request.body);
        let mut recorded = pb::HttpEffectRequest {
            body,
            ..request.clone()
        };
        let recorded_target = crate::scrub::http_request(
            &mut recorded,
            &target,
            raw_host,
            &matcher,
            kronik_log::MAX_RECORD as usize,
        )
        .map_err(|error| GateError::Host(error.to_string()))?;
        // The actor type's fingerprint rules at the turn's epoch, recorded in
        // the request they fingerprint it under (ADR 0134).
        self.spec
            .config
            .fingerprint_rules(&self.spec.actor.kind)
            .apply(&mut recorded)
            .map_err(GateError::Host)?;
        if recorded.encoded_len() > kronik_log::MAX_RECORD as usize {
            return Err(GateError::Host(ScrubError::OutputLimit.to_string()));
        }
        let plain_fp = fingerprint_v2(&recorded, &recorded_target).map_err(GateError::Host)?;
        let recorded_cap = format!(
            "{}:{}",
            if foreign { "foreign" } else { "http" },
            recorded_target.host
        );
        let fp = self
            .node
            .sealer()
            .effect_fingerprint(subject.as_deref(), plain_fp.clone());
        let ereq = EffectRequest {
            ordinal,
            kind: kind.into(),
            target: recorded_cap.clone(),
            fingerprint: fp.clone(),
            http: None,
        };
        if let Some(rec) = self.recorded_keyed(&ereq, &plain_fp)? {
            let outcome = outcome_of_fetch(&rec);
            self.push_recorded(rec);
            return outcome;
        }
        // A new effect: its request and a result without a body must fit in
        // what is left of the turn's record, or it does not happen (#26).
        let need = crate::record_budget::fetch_need(recorded.encoded_len());
        self.admit(ordinal, kind, need)?;
        let idem = causal::idempotency_key(&self.spec.causal_key, ordinal);
        let mut rec = self.base(ordinal, kind, recorded_cap, fp);
        rec.request = Some(pb::Sealable::new_plain(
            subject.clone(),
            recorded.encode_to_vec(),
        ));
        // Its request as recorded must fit in what is left of the turn's
        // effect bytes, or it is not sent (ADR 0145).
        let effect_room = self.effect_room();
        let request_bytes = crate::record_budget::effect_bytes(&rec);
        if !effect_room.fits(request_bytes) {
            self.refuse_effect_bytes(
                ordinal,
                kind,
                rec.target.clone(),
                rec.fingerprint.clone(),
                pb::EffectStatus::TooLarge,
            )?;
            return Ok(FetchOutcome::TooLarge(Some(
                self.spec.limits.effect_bytes_per_turn,
            )));
        }
        rec.blobs = blob_body.iter().cloned().collect();
        // The record must not precede its blob (ADR 0117 §4): a body the
        // turn wrote itself is named durably only at its commit otherwise.
        if blob_body.is_some()
            && let Some(blobs) = self.blobs.get()
        {
            blobs.ensure_durable().await.map_err(|e| match e {
                e if e.is_store_full() => GateError::BlobStoreFull(e.to_string()),
                kronik_blob::BlobError::Io { context, source } => {
                    GateError::BlobIo(format!("naming a request body blob: {context}: {source}"))
                }
                other => GateError::Host(format!("naming a request body blob: {other}")),
            })?;
        }
        rec.idempotency_key = idem.clone();
        rec.delivery = delivery.as_str().into();
        if let Some((status, error)) = failure {
            rec.status = status as i32;
            rec.error = error.clone();
            self.record(rec).await?;
            return Ok(if status == pb::EffectStatus::Denied {
                FetchOutcome::Denied(error)
            } else {
                FetchOutcome::Network(error)
            });
        }
        if unsafe_unrecorded {
            self.record_unknown(rec).await?;
            return Ok(FetchOutcome::OutcomeUnknown);
        }
        self.begin().await?;
        if let Some(rate) = grant.rate {
            let key = format!("{}|{}|{}", grant.kind, grant.capability, target.host);
            match self.node.cluster_pacer() {
                Some(link) => link.pace(key, rate).await,
                None => {
                    self.node
                        .rates
                        .acquire(self.node.env.clock.as_ref(), &key, rate)
                        .await
                }
            }
        }
        let wire_headers = self
            .fetch_wire_headers(&request.headers, wire_secrets, idem)
            .await?;
        let started = self.node.env.clock.monotonic();
        rec.offset_us = started.saturating_sub(self.spec.started).as_micros() as u64;
        // The response may take what is left of the turn's record after
        // the request, at most the kind's effect_response_bytes, and an
        // inline one at most what is left of the turn's effect bytes after
        // the request (ADR 0145).
        let record_room = crate::record_budget::response_room(
            &self.room(),
            need,
            self.spec.limits.effect_response_bytes,
        );
        let effect_bytes_room = effect_room.remaining().saturating_sub(request_bytes);
        let max_response_bytes = record_room.min(effect_bytes_room);
        // A kind that reads blobs streams the exchange (M25 §7.3): a body
        // above its threshold becomes a blob, under the effect timeout that
        // covers the whole exchange.
        let streamed = match (self.spec.blob_threshold, self.blobs.get()) {
            (Some(threshold), Some(blobs)) if !foreign => Some((threshold, blobs.clone())),
            _ => None,
        };
        let blob_limit = streamed.is_some();
        let exchange: BoxFuture<'static, Result<Exchanged, NetError>> = match streamed {
            Some((threshold, blobs)) => {
                let body = match &blob_body {
                    Some(blob) => kronik_core::env::HttpBody::Stream {
                        len: blob.size,
                        source: blobs.source(blob).await.map_err(|e| {
                            GateError::Host(format!("reading a request body blob: {e:?}"))
                        })?,
                    },
                    None => kronik_core::env::HttpBody::Bytes(bytes::Bytes::from(wire_body)),
                };
                let limit = self.spec.limits.effect_response_bytes;
                let call = self.node.env.net.http_stream_authorized(
                    kronik_core::env::HttpStreamRequest {
                        method: req.method,
                        url: req.url,
                        headers: wire_headers,
                        body,
                        max_response_bytes: limit,
                    },
                    self.original_execution.clone(),
                );
                let matcher = lock(&self.state)
                    .literal_matcher()
                    .map_err(|error| GateError::Host(error.to_string()))?;
                let subject = subject.clone();
                Box::pin(async move {
                    let mut response = call.await?;
                    let mut first = bytes::BytesMut::new();
                    while first.len() as u64 <= threshold {
                        match response.body.next().await {
                            Ok(Some(chunk)) => first.extend_from_slice(&chunk),
                            Ok(None) => {
                                if first.len() as u64 > record_room {
                                    return Ok(Exchanged::OverRecord(record_room));
                                }
                                if first.len() as u64 > effect_bytes_room {
                                    return Ok(Exchanged::OverEffectBytes);
                                }
                                return Ok(Exchanged::Response {
                                    status: response.status,
                                    headers: response.headers,
                                    body: first.to_vec(),
                                    blob: None,
                                });
                            }
                            Err(e) if kronik_core::env::is_response_too_large(&e) => {
                                return Err(NetError::TooLarge);
                            }
                            Err(e) => return Err(NetError::Io(e.to_string())),
                        }
                    }
                    match blobs
                        .store_stream(
                            subject.as_deref(),
                            first.freeze(),
                            &mut *response.body,
                            matcher,
                            limit,
                        )
                        .await
                    {
                        Ok(blob) => Ok(Exchanged::Response {
                            status: response.status,
                            headers: response.headers,
                            body: Vec::new(),
                            blob: Some(blob),
                        }),
                        Err(crate::blobs::StreamError::TooLarge) => Err(NetError::TooLarge),
                        Err(crate::blobs::StreamError::Source(e)) => Err(NetError::Io(e)),
                        Err(crate::blobs::StreamError::StoreFull(m)) => Ok(Exchanged::StoreFull(m)),
                        Err(crate::blobs::StreamError::Io(m)) => Ok(Exchanged::StoreFailed(m)),
                        Err(crate::blobs::StreamError::Store(m)) => Ok(Exchanged::Failed(m)),
                    }
                })
            }
            None => {
                let wire = HttpRequest {
                    method: req.method,
                    url: req.url,
                    headers: wire_headers,
                    body: bytes::Bytes::from(wire_body),
                    max_response_bytes,
                };
                let call: BoxFuture<'static, Result<kronik_core::env::HttpResponse, NetError>> =
                    match (foreign, &self.node.foreign) {
                        (false, _) => self
                            .node
                            .env
                            .net
                            .http_authorized(wire, self.original_execution.clone()),
                        (true, Some(host)) => {
                            let timeout = self.spec.limits.effect_timeout;
                            host.http_within(&target.host, wire, timeout)
                        }
                        (true, None) => {
                            let e = kronik_effects::foreign::unavailable(
                                &target.host,
                                "foreign actors are not available in this process",
                            );
                            Box::pin(std::future::ready(Err(e)))
                        }
                    };
                Box::pin(async move {
                    let response = call.await?;
                    Ok(Exchanged::Response {
                        status: response.status,
                        headers: response.headers,
                        body: Vec::from(response.body),
                        blob: None,
                    })
                })
            }
        };
        let res = self
            .node
            .env
            .timeout(self.spec.limits.effect_timeout, exchange)
            .await;
        rec.duration_us = self
            .node
            .env
            .clock
            .monotonic()
            .saturating_sub(started)
            .as_micros() as u64;
        // On a shard above 0 the same TooLarge can come from the cluster
        // port, even when the body fits the turn's limit (#1741). Keep the
        // error code and the limit in the diagnostic for replay.
        let may_be_port_limit =
            foreign && self.node.shard() != 0 && matches!(res, Ok(Err(NetError::TooLarge)));
        // The guest sees the answer as a re-run will (from the scrubbed
        // recording): without the values of every secret known so far,
        // inserted or revealed (I8, I1).
        let outcome = match res {
            Err(_) => {
                rec.status = pb::EffectStatus::Timeout as i32;
                rec.error = format!(
                    "no response within {} ms",
                    self.spec.limits.effect_timeout.as_millis()
                );
                FetchOutcome::Timeout
            }
            Ok(Err(NetError::TooLarge)) if blob_limit => {
                let limit = self.spec.limits.effect_response_bytes;
                rec.status = pb::EffectStatus::TooLarge as i32;
                rec.error = format!("the response exceeds {limit} bytes");
                FetchOutcome::TooLarge(Some(limit))
            }
            Ok(Err(NetError::TooLarge)) if effect_bytes_room < record_room => {
                rec.status = pb::EffectStatus::TooLarge as i32;
                rec.error = effect_room.exceeded(true);
                FetchOutcome::TooLarge(Some(self.spec.limits.effect_bytes_per_turn))
            }
            Ok(Ok(Exchanged::OverEffectBytes)) => {
                rec.status = pb::EffectStatus::TooLarge as i32;
                rec.error = effect_room.exceeded(true);
                FetchOutcome::TooLarge(Some(self.spec.limits.effect_bytes_per_turn))
            }
            Ok(Ok(Exchanged::OverRecord(limit))) => {
                rec.status = pb::EffectStatus::TooLarge as i32;
                rec.error = format!(
                    "the response exceeds {limit} bytes, what is left of the turn's record"
                );
                FetchOutcome::TooLarge(Some(limit))
            }
            Ok(Err(NetError::TooLarge)) => {
                rec.status = pb::EffectStatus::TooLarge as i32;
                rec.error = if max_response_bytes < self.spec.limits.effect_response_bytes {
                    format!(
                        "the response exceeds {max_response_bytes} bytes, what is left of the \
                         turn's record"
                    )
                } else {
                    format!("the response exceeds {max_response_bytes} bytes")
                };
                FetchOutcome::TooLarge(Some(max_response_bytes))
            }
            Ok(Err(NetError::Connect(mut error) | NetError::Io(mut error))) => {
                match crate::scrub::text(&mut error, &matcher, kronik_log::MAX_RECORD as usize) {
                    Ok(()) => {
                        rec.status = pb::EffectStatus::Network as i32;
                        rec.error = error.clone();
                        FetchOutcome::Network(error)
                    }
                    Err(_) => {
                        error.zeroize();
                        rec.status = pb::EffectStatus::Network as i32;
                        rec.error = "network diagnostic withheld by host policy".into();
                        FetchOutcome::Network(rec.error.clone())
                    }
                }
            }
            // Not recorded: the turn runs again once there is room, as after
            // a crash once the request left (M25 §4.7, I17).
            Ok(Ok(Exchanged::StoreFull(message))) => {
                return Err(GateError::BlobStoreFull(message));
            }
            Ok(Ok(Exchanged::StoreFailed(message))) => {
                return Err(GateError::BlobIo(format!(
                    "storing a response blob: {message}"
                )));
            }
            Ok(Ok(Exchanged::Failed(message))) => {
                return Err(GateError::Host(format!(
                    "storing a response blob: {message}"
                )));
            }
            Ok(Ok(Exchanged::Response {
                status,
                headers,
                body,
                blob,
            })) => prepare_inline_fetch_response(
                &mut rec,
                &subject,
                pb::HttpEffectResponse {
                    status: u32::from(status),
                    headers: headers
                        .into_iter()
                        .map(|(name, value)| pb::HeaderPair { name, value })
                        .collect(),
                    body,
                    body_blob: blob,
                },
                &matcher,
                self.spec
                    .limits
                    .effect_response_bytes
                    .min(u64::from(kronik_log::MAX_RECORD)) as usize,
            )?,
        };
        if may_be_port_limit {
            rec.error.push_str(
                " (the foreign request or response may instead be too large for the cluster port)",
            );
        }
        // With its headers (or a long error text) the result may still not
        // fit in what is left of the turn's record: then it is too large for
        // this turn, as a body over the cap is, and the guest never sees it.
        let outcome = match outcome {
            FetchOutcome::HostRedactionFailure => outcome,
            _ if !self
                .room()
                .fits(crate::record_budget::effect_cost(&mut rec)) =>
            {
                rec.response = None;
                rec.status = pb::EffectStatus::TooLarge as i32;
                let left = self.room().remaining() as u64;
                rec.error = record_fit_error(left);
                FetchOutcome::TooLarge(Some(left))
            }
            // With its headers the response may still pass what is left of
            // the turn's effect bytes (ADR 0145): it is not recorded, and the
            // guest never sees it.
            _ if !effect_room.fits(crate::record_budget::effect_bytes(&rec)) => {
                rec.response = None;
                rec.status = pb::EffectStatus::TooLarge as i32;
                rec.error = effect_room.exceeded(true);
                FetchOutcome::TooLarge(Some(self.spec.limits.effect_bytes_per_turn))
            }
            outcome => outcome,
        };
        self.record(rec).await?;
        Ok(outcome)
    }

    /// The capability checks of `fetch` for a parsed target. `Ok(Err(error))`:
    /// the effect was denied and noted, and `fetch` answers `Denied(error)`.
    fn authorize_fetch(
        &self,
        ordinal: u32,
        target: &Target,
        requested: &[(String, FetchHeader)],
    ) -> Result<Result<FetchGrant, String>, GateError> {
        // foreign:// reaches a foreign actor (docs/design/m7-foreign.md §8):
        // the same pipeline as http.fetch with its own kind, capability and
        // transport.
        let foreign = target.scheme == "foreign";
        let kind = if foreign {
            "foreign.http"
        } else {
            "http.fetch"
        };
        let cap_target = if foreign {
            format!("foreign:{}", target.host)
        } else {
            format!("http:{}", target.host)
        };
        let grant = if foreign {
            self.spec.config.grant(self.kind(), &cap_target).cloned()
        } else {
            self.spec
                .config
                .http_grant(self.kind(), &target.host)
                .cloned()
        };
        let Some(grant) = grant else {
            let named = if foreign {
                cap_target.clone()
            } else {
                format!(
                    "http:{}",
                    kronik_effects::config::http_capability_host(&target.host)
                )
            };
            let e = not_granted(&named);
            let withheld = if foreign {
                "foreign:[withheld]"
            } else {
                "http:[withheld]"
            };
            self.note(self.denied(ordinal, kind, withheld.into(), e.clone()))?;
            return Ok(Err(e));
        };
        if foreign && self.spec.config.foreign(&target.host).is_none() {
            let e = ErrorCode::ForeignNotFound.as_str().to_owned();
            self.note(self.denied(ordinal, kind, "foreign:[withheld]".into(), e.clone()))?;
            return Ok(Err(e));
        }
        // #269: the capability names only the host, so the gate refuses
        // what it cannot express: an explicit port, and a secret header
        // over cleartext http, loopback excepted.
        if !foreign
            && let Some(error) = scheme_or_port_refusal(
                &target.scheme,
                &target.host,
                target.port,
                requested
                    .iter()
                    .any(|(_, value)| matches!(value, FetchHeader::Secret { .. })),
            )
            .or_else(|| host_header_refusal(target, requested))
        {
            self.note(self.denied(ordinal, kind, cap_target.clone(), error.clone()))?;
            return Ok(Err(error));
        }
        for (header, value) in requested {
            if header.eq_ignore_ascii_case("idempotency-key") {
                continue;
            }
            if let FetchHeader::Secret { name, .. } = value {
                let cap = format!("secret:{name}");
                if self.spec.config.grant(self.kind(), &cap).is_none() {
                    let error = not_granted(&cap);
                    self.note(self.denied(ordinal, kind, cap, error.clone()))?;
                    return Ok(Err(error));
                }
            }
        }
        Ok(Ok(FetchGrant {
            foreign,
            kind,
            cap_target,
            grant,
        }))
    }

    /// The recorded form of each requested header and, for a new effect, the
    /// current value of each secret it sends.
    async fn fetch_headers(
        &self,
        ordinal: u32,
        requested: &[(String, FetchHeader)],
        recorded_req: Option<&pb::HttpEffectRequest>,
        unsafe_unrecorded: bool,
    ) -> Result<FetchHeaders, GateError> {
        let mut failure = None;
        let mut headers: Vec<pb::HttpEffectHeader> = Vec::new();
        let mut wire_secrets: Vec<(String, Arc<Zeroizing<Vec<u8>>>)> = Vec::new();
        for (name, value) in requested {
            if name.eq_ignore_ascii_case("idempotency-key") {
                continue;
            }
            let value = match value {
                FetchHeader::Text(text) => pb::http_effect_header::Value::Text(text.clone()),
                FetchHeader::Secret {
                    name: secret,
                    template,
                } => {
                    let recorded_ref = recorded_req
                        .map(|request| saved_header_reference(request, headers.len(), name, secret))
                        .transpose()?
                        .flatten();
                    let mut reference = match recorded_ref {
                        Some(reference) => header_reference(reference, template),
                        None => pb::SecretRef {
                            name: secret.clone(),
                            template: template.clone(),
                            ..Default::default()
                        },
                    };
                    if recorded_ref.is_some() && !reference.is_unresolved() {
                        // Scrub-only bytes normalize an ALREADY recorded
                        // identity; they NEVER enter wire_secrets or authorize
                        // a fresh effect, resend, reveal, or fork.
                        self.remember_recorded_secret(&reference).await?;
                    }
                    if !reference.is_unresolved() {
                        reference
                            .resolved_version()
                            .map_err(|error| GateError::Host(error.to_string()))?;
                    } else if self
                        .recorded_raw(ordinal)
                        .is_some_and(|record| record.status == pb::EffectStatus::Ok as i32)
                    {
                        return Err(GateError::Host(
                            "A successful recorded HTTP effect has an unresolved secret".into(),
                        ));
                    }
                    if recorded_req.is_none() && !unsafe_unrecorded && failure.is_none() {
                        if let Some(previous) =
                            headers.iter().find_map(|header| match &header.value {
                                Some(pb::http_effect_header::Value::Secret(previous))
                                    if previous.name == *secret =>
                                {
                                    Some(previous)
                                }
                                _ => None,
                            })
                        {
                            reference = header_reference(previous, template);
                        } else {
                            match self.new_secret_value(secret).await? {
                                NewSecret::Found(value) => {
                                    reference = secret_ref(value.meta, template.clone())?;
                                    let bytes = Arc::new(Zeroizing::new(value.value));
                                    self.remember_secret(&reference, bytes.clone());
                                    wire_secrets.push((secret.clone(), bytes));
                                }
                                NewSecret::Missing => {
                                    failure = Some((
                                        pb::EffectStatus::Denied,
                                        ErrorCode::SecretNotFound.as_str().to_owned(),
                                    ))
                                }
                                // Recorded like a network error: nothing was sent.
                                NewSecret::Unavailable => {
                                    failure = Some((
                                        pb::EffectStatus::Network,
                                        ErrorCode::SecretUnavailable.as_str().to_owned(),
                                    ))
                                }
                            }
                        }
                    }
                    pb::http_effect_header::Value::Secret(reference)
                }
            };
            headers.push(pb::HttpEffectHeader {
                name: name.clone(),
                value: Some(value),
            });
        }
        Ok(FetchHeaders {
            headers,
            wire_secrets,
            failure,
        })
    }

    /// The re-run of an HTTP effect recorded with fingerprint version 0:
    /// verifies the saved fingerprint and returns the recorded result.
    fn replay_legacy_fetch(
        &self,
        ordinal: u32,
        kind: &str,
        cap_target: &str,
        subject: Option<&str>,
        (source, plain_fp): (&pb::HttpEffectRequest, Vec<u8>),
        matcher: &CompiledScrubber<'_>,
    ) -> Result<FetchOutcome, GateError> {
        let saved = self
            .recorded_raw(ordinal)
            .ok_or_else(|| GateError::Host("The legacy result is missing".into()))?;
        let source_plain = legacy_http_fingerprint(source)
            .map_err(|_| GateError::Host("The legacy request fingerprint is invalid".into()))?;
        let source_subject = saved
            .request
            .as_ref()
            .and_then(|payload| payload.subject.as_deref());
        let source_keyed = self
            .node
            .sealer()
            .effect_fingerprint(source_subject, source_plain.clone());
        if saved.fingerprint != source_plain && saved.fingerprint != source_keyed {
            return Err(GateError::Host(
                "The legacy result fingerprint is invalid".into(),
            ));
        }
        // Retained inventory may contain values not known to the old
        // writer. A different normalization is not proof of a different
        // request and must never authorize a resend or a hash alias.
        if plain_fp != source_plain {
            return Err(GateError::Prerequisite(ErrorCode::SecretUnavailable));
        }
        let fingerprint = self
            .node
            .sealer()
            .effect_fingerprint(subject, plain_fp.clone());
        let expected = EffectRequest {
            ordinal,
            kind: kind.into(),
            target: cap_target.to_owned(),
            fingerprint,
            http: None,
        };
        let record = self
            .recorded_keyed(&expected, &plain_fp)?
            .ok_or_else(|| GateError::Host("The verified legacy result is missing".into()))?;
        let record = legacy_http_disclosure(record, source, matcher)?;
        let outcome = outcome_of_fetch(&record);
        self.push_recorded(record);
        outcome
    }

    /// The headers `fetch` sends: each recorded header with the values of its
    /// secrets, resolved again at their recorded version when they come from
    /// the recording, and the idempotency key last.
    async fn fetch_wire_headers(
        &self,
        headers: &[pb::HttpEffectHeader],
        mut wire_secrets: Vec<(String, Arc<Zeroizing<Vec<u8>>>)>,
        idem: String,
    ) -> Result<Vec<(String, String)>, GateError> {
        // The values of secrets taken from the recording are needed on the
        // wire again (replay-safe or idempotency-keyed re-execution).
        for h in headers {
            if let Some(pb::http_effect_header::Value::Secret(s)) = &h.value
                && !wire_secrets.iter().any(|(name, _)| *name == s.name)
            {
                let version = s
                    .resolved_version()
                    .map_err(|e| GateError::Host(e.to_string()))?;
                let Some(v) = self.secret_value(&s.name, Some(version)).await? else {
                    return Err(GateError::Prerequisite(ErrorCode::SecretVersionGone));
                };
                if v.meta.version_hash != s.version_hash {
                    return Err(GateError::Prerequisite(ErrorCode::SecretVersionGone));
                }
                let bytes = Arc::new(Zeroizing::new(v.value));
                self.remember_secret(s, bytes.clone());
                wire_secrets.push((s.name.clone(), bytes));
            }
        }
        let mut wire_headers: Vec<(String, String)> = Vec::new();
        for h in headers {
            match &h.value {
                Some(pb::http_effect_header::Value::Text(t)) => {
                    wire_headers.push((h.name.clone(), t.clone()))
                }
                Some(pb::http_effect_header::Value::Secret(s)) => {
                    if let Some((_, value)) = wire_secrets.iter().find(|(name, _)| *name == s.name)
                    {
                        let value = std::str::from_utf8(value).map_err(|_| {
                            GateError::Host(
                                "The credential cannot be used as an HTTP text header".into(),
                            )
                        })?;
                        let rendered = if s.template.contains("{}") {
                            s.template.replace("{}", value)
                        } else {
                            value.to_owned()
                        };
                        wire_headers.push((h.name.clone(), rendered));
                    }
                }
                None => {}
            }
        }
        wire_headers.push(("idempotency-key".into(), idem));
        Ok(wire_headers)
    }

    /// A successful call's compensation, which a failed turn records and
    /// delivers. Its call was admitted with room for it ([`crate::record_budget::call_need`]),
    /// or happened in an earlier execution: it is charged, never refused.
    fn remember_compensation(&self, ordinal: u32, to: &ActorRef, message: Option<pb::Message>) {
        if let Some(message) = message {
            let mut compensation = crate::secrets::recovery::compensation(
                &self.spec.actor,
                &self.spec.causal_key,
                ordinal,
                to,
                message,
            );
            let cost = crate::record_budget::message_cost(&mut compensation);
            let mut state = lock(&self.state);
            state.budget.charge(cost);
            state.compensations.push(compensation);
        }
    }

    async fn validate_call_carriers(
        &self,
        request: pb::CallEffectRequest,
    ) -> Result<pb::CallEffectRequest, GateError> {
        let protected = [&request.msg, &request.compensate]
            .into_iter()
            .flatten()
            .any(|message| {
                !matches!(
                    message.body.as_ref().and_then(|body| body.value.as_ref()),
                    Some(pb::sealable::Value::Plain(_))
                )
            });
        if !protected {
            return Ok(request);
        }
        self.begin().await?;
        let node = self.node.clone();
        self.node
            .env
            .blocking("validate original call protection", move || {
                for message in [&request.msg, &request.compensate].into_iter().flatten() {
                    let body = message.body.as_ref().ok_or_else(|| {
                        GateError::Host("The call message body is missing".into())
                    })?;
                    match &body.value {
                        Some(pb::sealable::Value::Plain(_)) => {}
                        Some(pb::sealable::Value::Sealed(envelope))
                            if envelope.key_version > 0 && body.subject.is_some() =>
                        {
                            match node.sealer().open(body) {
                                kronik_privacy::sealer::Opened::Value(bytes) => {
                                    let _plaintext = Zeroizing::new(bytes.into_owned());
                                }
                                _ => return Err(GateError::Prerequisite(ErrorCode::Unavailable)),
                            }
                        }
                        _ => return Err(GateError::Prerequisite(ErrorCode::Unavailable)),
                    }
                }
                Ok(request)
            })
            .await
            .ok_or_else(|| GateError::Host("The call protection worker stopped".into()))?
    }

    async fn call(
        &self,
        ordinal: u32,
        to: ActorRef,
        msg: pb::Message,
        compensate: Option<pb::Message>,
    ) -> Result<CallOutcome, GateError> {
        let kind = "actor.call";
        let target = format!("actor:{to}");
        let message_id = causal::message_id(&self.spec.causal_key, ordinal);
        if let Some(record) = self.recorded_raw(ordinal)
            && record.kind == kind
            && record.status == pb::EffectStatus::HostRedactionFailure as i32
        {
            if record.successful_call() {
                let mut request =
                    pb::CallEffectRequest::decode(effect_plain_payload(record.request.as_ref())?)
                        .map_err(|_| {
                        GateError::Host("The recorded successful call request is invalid".into())
                    })?;
                if request.compensate.is_some() && request.fingerprint_version != 2 {
                    return Err(GateError::Prerequisite(ErrorCode::Unavailable));
                }
                self.remember_compensation(ordinal, &to, request.compensate.take());
            }
            self.push_recorded(record.clone());
            return Err(GateError::HostRedactionFailure);
        }
        let source = self
            .recorded_raw(ordinal)
            .map(|record| {
                pb::CallEffectRequest::decode(effect_plain_payload(record.request.as_ref())?)
                    .map_err(|_| GateError::Host("The recorded call request is invalid".into()))
            })
            .transpose()?;
        let mut request = pb::CallEffectRequest {
            to: Some(to.to_pb()),
            msg: Some(msg),
            compensate,
            message_id: message_id.clone(),
            fingerprint_version: 2,
        };
        let (matcher, legacy, current_scope) = {
            let mut state = lock(&self.state);
            let matcher = state
                .literal_matcher()
                .map_err(|_| GateError::Prerequisite(ErrorCode::SecretUnavailable))?;
            let legacy = match source.as_ref() {
                Some(source) if source.fingerprint_version == 0 => Some(
                    crate::scrub::legacy_call_verification_fingerprint(
                        &mut request,
                        source,
                        &secret_patterns(&state.secrets),
                    )
                    .map_err(|_| GateError::Prerequisite(ErrorCode::SecretUnavailable))?,
                ),
                Some(source) if source.fingerprint_version == 2 => None,
                Some(_) => {
                    return Err(GateError::Host(
                        "The recorded call fingerprint version is invalid".into(),
                    ));
                }
                None => None,
            };
            (matcher, legacy, state.secret_scope())
        };
        if let Some(candidate_plain) = legacy {
            let source = source.ok_or_else(|| {
                GateError::Host("the legacy re-run's recorded source is missing".into())
            })?;
            if source.to.as_ref() != Some(&to.to_pb())
                || source.message_id != message_id
                || source.msg.is_none()
            {
                return Err(GateError::Host(
                    "The legacy call destination or causal identity is invalid".into(),
                ));
            }
            let source_plain =
                crate::scrub::legacy_call_source_fingerprint(&source).map_err(|_| {
                    GateError::Host("The legacy call source fingerprint is invalid".into())
                })?;
            let raw = self.recorded_raw(ordinal).ok_or_else(|| {
                GateError::Host("the legacy re-run's recorded result is missing".into())
            })?;
            let original_subject = raw
                .request
                .as_ref()
                .and_then(|payload| payload.subject.as_deref());
            let original_keyed = self
                .node
                .sealer()
                .effect_fingerprint(original_subject, source_plain.clone());
            if raw.fingerprint != source_plain && raw.fingerprint != original_keyed {
                return Err(GateError::Host(
                    "The legacy call result fingerprint is invalid".into(),
                ));
            }
            if candidate_plain != source_plain {
                return Err(GateError::Prerequisite(ErrorCode::SecretUnavailable));
            }
            let expected = EffectRequest {
                ordinal,
                kind: kind.into(),
                target: target.clone(),
                fingerprint: original_keyed,
                http: None,
            };
            let record = self
                .recorded_keyed(&expected, &source_plain)?
                .ok_or_else(|| {
                    GateError::Host("The verified legacy call result is missing".into())
                })?;
            // An unsafe successful legacy cleanup is refused, never a fresh
            // effect fallback.
            let (record, cleanup) = legacy_call_disclosure(record, source, &matcher)?;
            self.remember_compensation(ordinal, &to, cleanup);
            let outcome = outcome_of_call(&record);
            self.push_recorded(record);
            return outcome;
        }
        match crate::scrub::call_request(&mut request, &matcher, kronik_log::MAX_RECORD as usize) {
            Ok(()) => {}
            Err(
                crate::scrub::CallRequestError::UnsafeCompensation
                | crate::scrub::CallRequestError::UnsafeMessage,
            ) => {
                for message in [&mut request.msg, &mut request.compensate]
                    .into_iter()
                    .flatten()
                {
                    crate::scrub::wipe_message(message);
                }
                if self.recorded_raw(ordinal).is_some() {
                    return Err(GateError::Prerequisite(ErrorCode::Unavailable));
                }
                let error = ErrorCode::PolicyDenied.as_str().to_owned();
                self.note(self.denied(ordinal, kind, target, error.clone()))?;
                return Ok(CallOutcome::NotSent(error));
            }
            Err(crate::scrub::CallRequestError::Redaction(error)) => {
                return Err(if error == ScrubError::InvalidText {
                    GateError::Host("The call request contains an invalid protected field".into())
                } else {
                    GateError::Prerequisite(ErrorCode::SecretUnavailable)
                });
            }
        }
        request = self.validate_call_carriers(request).await?;
        let subject = request
            .msg
            .as_ref()
            .and_then(|message| message.body.as_ref())
            .and_then(|body| body.subject.clone());
        let encoded = request.encode_to_vec();
        let cleanup = request.compensate.take();
        let msg = request
            .msg
            .take()
            .ok_or_else(|| GateError::Host("The call message is missing".into()))?;
        // The references the call carries (M26 §4); the reply's join them
        // in prepare_call_outcome.
        let blobs = call_blobs(&msg, cleanup.as_ref());
        let plain = blake3::hash(&encoded).as_bytes().to_vec();
        let fingerprint = self
            .node
            .sealer()
            .effect_fingerprint(subject.as_deref(), plain.clone());
        let expected = EffectRequest {
            ordinal,
            kind: kind.into(),
            target: target.clone(),
            fingerprint: fingerprint.clone(),
            http: None,
        };
        if let Some(record) = self.recorded_keyed(&expected, &plain)? {
            if record.successful_call() || record.timed_out_call() {
                self.remember_compensation(ordinal, &to, cleanup);
            }
            let outcome = outcome_of_call(&record);
            self.push_recorded(record);
            return outcome;
        }
        // A new call: its request, its compensation's copy and a result
        // without a body must fit in what is left of the turn's record, or
        // it does not happen (#26).
        let need = crate::record_budget::call_need(encoded.len(), cleanup.as_ref(), &to.to_pb())
            + crate::record_budget::blobs_need(&blobs);
        self.admit(ordinal, kind, need)?;
        // Its request as recorded and the largest reply the callee may send
        // (its type's message size) must fit in what is left of the turn's
        // effect bytes, or it does not happen (ADR 0145).
        let request = Some(pb::Sealable::new_plain(subject.clone(), encoded));
        let reply_bytes_most = self
            .spec
            .config
            .limits(&to.kind)
            .message_bytes
            .saturating_add(crate::record_budget::SMALL_EFFECT_BYTES);
        let request_bytes = request.as_ref().map_or(0, |s| s.encoded_len()) as u64;
        if !self
            .effect_room()
            .fits(request_bytes.saturating_add(reply_bytes_most))
        {
            let error = self.refuse_effect_bytes(
                ordinal,
                kind,
                target,
                fingerprint,
                pb::EffectStatus::Failed,
            )?;
            return Ok(CallOutcome::NotSent(error));
        }
        self.begin().await?;
        let mut record = self.base(ordinal, kind, target, fingerprint);
        record.request = request;
        record.blobs = blobs;
        let (outcome, source, prepared_scope) =
            self.perform_call(ordinal, &to, msg, &message_id).await?;
        if self.node.hold_after_call() {
            std::future::pending::<()>().await;
        }
        let turn_id = match source {
            Some((source, turn_id)) => {
                record.callee_source = Some(source);
                turn_id
            }
            None => String::new(),
        };
        // A reply larger than what is left of the turn's record is withheld,
        // as one over effect_response_bytes is.
        let reply_bytes = crate::record_budget::response_room(
            &self.room(),
            need,
            self.spec
                .limits
                .effect_response_bytes
                .min(u64::from(kronik_log::MAX_RECORD)),
        );
        let prepared = prepare_call_outcome(
            &mut record,
            outcome,
            turn_id,
            &matcher,
            reply_bytes as usize,
            current_scope.as_deref(),
            prepared_scope.as_deref(),
        );
        if prepared
            .as_ref()
            .is_err_and(|error| !matches!(error, GateError::HostRedactionFailure))
        {
            return prepared;
        }
        // A timed-out call's callee may still commit (#30): its compensation
        // is recorded with a failed turn, and delivered only if it does.
        if record.successful_call() || record.timed_out_call() {
            self.remember_compensation(ordinal, &to, cleanup);
        }
        self.record(record).await?;
        prepared
    }

    /// Runs the callee's turn (or returns its saved outcome).
    async fn qualified_call_source(
        &self,
        ordinal: u32,
        to: &ActorRef,
        message_id: &str,
        lsn: u64,
    ) -> Result<pb::ActorSource, GateError> {
        let key = causal::child(&self.spec.causal_key, &self.spec.actor, ordinal);
        let callee = to.to_pb();
        let caller = self.spec.actor.to_pb();
        self.node.actor_source(lsn, |record| {
            let Record::TurnRecord(turn) = record else { return false };
            turn.actor.as_ref() == Some(&callee) && turn.causal_key.as_ref() == Some(&key)
                && matches!(turn.input.as_ref().and_then(|input| input.kind.as_ref()),
                    Some(pb::input::Kind::Message(input)) if input.source == pb::MessageSource::Call as i32
                        && input.sender.as_ref() == Some(&caller) && input.message_id == message_id)
        }).await.map_err(|_| GateError::Prerequisite(ErrorCode::Unavailable))
    }

    /// The callee's input of a call.
    fn call_input(&self, msg: pb::Message, message_id: &str) -> pb::Input {
        let mut chain = self.spec.call_chain.clone();
        chain.push(self.spec.actor.clone());
        pb::Input {
            kind: Some(pb::input::Kind::Message(pb::MessageInput {
                source: pb::MessageSource::Call as i32,
                sender: Some(self.spec.actor.to_pb()),
                msg: Some(msg),
                message_id: message_id.to_owned(),
                sent_logical_time_ms: self.spec.time,
                call_chain: chain.iter().map(ActorRef::to_pb).collect(),
                ..Default::default()
            })),
        }
    }

    /// A call to an actor of another shard (M16): an RPC to the shard's
    /// leader, which runs the callee's turn, or answers the outcome it saved
    /// for the call's message id, until the effect timeout.
    async fn perform_remote_call(
        &self,
        link: Arc<dyn crate::ClusterLink>,
        shard: u32,
        ordinal: u32,
        to: &ActorRef,
        msg: pb::Message,
        message_id: &str,
    ) -> Result<
        (
            CallOutcome,
            Option<(pb::ActorSource, String)>,
            Option<Arc<[pb::SecretRef]>>,
        ),
        GateError,
    > {
        let subject = crate::body_subject(Some(&msg));
        let mut input = self.call_input(msg, message_id);
        let erasures = self.node.leaves_shard(&mut input, self.spec.born);
        // A blob the turn made names a key that no record of it carries yet.
        let mut blobs = Vec::new();
        kronik_proto::blobs::input(Some(&input), &mut blobs);
        if self.node.shard() == 0 && blobs.iter().any(|b| b.subject.is_some()) {
            self.node
                .settle_keys(false)
                .await
                .map_err(|e| GateError::Host(e.code.as_str().into()))?;
        }
        let job = crate::RemoteJob {
            to: Some(to.to_pb()),
            input: Some(input),
            causal_key: Some(causal::child(
                &self.spec.causal_key,
                &self.spec.actor,
                ordinal,
            )),
            parent_time: self.spec.time,
            subject,
            erasures,
            rebase_epoch: self.node.delivery_epoch(),
            ..Default::default()
        };
        let env = self.node.env.clone();
        let run = async move {
            let mut wait = Duration::from_millis(20);
            loop {
                // A shard without a leader, or out of reach, is retried
                // until the call's effect timeout.
                let transient = |code: ErrorCode| {
                    matches!(
                        code,
                        ErrorCode::NotLeader | ErrorCode::Unavailable | ErrorCode::Internal
                    )
                };
                match link.run(shard, vec![job.clone()]).await {
                    Ok(mut done) => {
                        if let Some(d) = done.pop() {
                            match d.error() {
                                Some(e) if transient(e.code) && e.code != ErrorCode::Internal => {}
                                Some(e) => return Err(e),
                                None => return Ok(d),
                            }
                        }
                    }
                    Err(e) if !transient(e.code) => return Err(e),
                    Err(_) => {}
                }
                env.clock.sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(1));
            }
        };
        match self
            .node
            .env
            .timeout(self.spec.limits.effect_timeout, run)
            .await
        {
            Err(_) => Ok((CallOutcome::Timeout, None, None)),
            Ok(Err(error)) => Err(GateError::Host(error.code.as_str().into())),
            Ok(Ok(done)) => {
                let source = done
                    .source
                    .ok_or_else(|| GateError::Host("The callee's shard named no source".into()))?;
                let mut outcome = done.outcome.unwrap_or_default();
                self.node.unseal_response(&mut outcome);
                Ok((
                    map_call_outcome(outcome, |blob| {
                        erased_subject_blob(self.node.sealer(), blob)
                    })?,
                    Some((source, done.turn_id)),
                    None,
                ))
            }
        }
    }

    async fn perform_call(
        &self,
        ordinal: u32,
        to: &ActorRef,
        msg: pb::Message,
        message_id: &str,
    ) -> Result<
        (
            CallOutcome,
            Option<(pb::ActorSource, String)>,
            Option<Arc<[pb::SecretRef]>>,
        ),
        GateError,
    > {
        if *to == self.spec.actor || self.spec.call_chain.contains(to) {
            return Ok((CallOutcome::Reentrant, None, None));
        }
        if !self.node.kind_exists(&to.kind) {
            return Ok((CallOutcome::NotFound, None, None));
        }
        if let Some((link, shard)) = self.node.remote_shard(to) {
            return self
                .perform_remote_call(link, shard, ordinal, to, msg, message_id)
                .await;
        }
        let node = self.node.clone();
        let saved_id = message_id.to_owned();
        let saved = self
            .node
            .env
            .blocking("read saved call outcome", move || {
                let saved = node
                    .store()
                    .db()
                    .call_outcome(&saved_id)
                    .map_err(|_| GateError::Prerequisite(ErrorCode::Unavailable))?;
                saved
                    .map(|(lsn, mut outcome)| {
                        // An erased subject's value is its tombstone, as in
                        // the live answer: a call error, not a prerequisite.
                        node.unseal_response(&mut outcome);
                        Ok((
                            lsn,
                            map_call_outcome(outcome, |blob| {
                                erased_subject_blob(node.sealer(), blob)
                            })?,
                        ))
                    })
                    .transpose()
            })
            .await
            .ok_or_else(|| GateError::Host("The saved call worker stopped".into()))??;
        if let Some((lsn, outcome)) = saved {
            let source = self
                .qualified_call_source(ordinal, to, message_id, lsn)
                .await?;
            let turn_id =
                TurnId::on(source.branch.clone(), source.shard.unwrap_or(0), lsn).to_string();
            // No version string or current inventory proves the historical
            // publisher's exact normalization scope.
            return Ok((outcome, Some((source, turn_id)), None));
        }
        let input = self.call_input(msg, message_id);
        let key = causal::child(&self.spec.causal_key, &self.spec.actor, ordinal);
        let rx = self
            .node
            .enqueue_call(to.clone(), input, key, self.spec.time, self.spec.born);
        match self
            .node
            .env
            .timeout(self.spec.limits.effect_timeout, rx)
            .await
        {
            Err(_) => Ok((CallOutcome::Timeout, None, None)),
            Ok(Err(_)) => Err(GateError::Prerequisite(ErrorCode::Unavailable)),
            Ok(Ok(Err(error))) => Err(GateError::Host(error.code.as_str().into())),
            Ok(Ok(Ok(result))) => {
                let source = self
                    .qualified_call_source(ordinal, to, message_id, result.turn_id.lsn)
                    .await?;
                let turn_id =
                    TurnId::on(source.branch.clone(), source.shard.unwrap_or(0), source.lsn)
                        .to_string();
                Ok((
                    map_call_outcome(result.outcome, |blob| {
                        erased_subject_blob(self.node.sealer(), blob)
                    })?,
                    Some((source, turn_id)),
                    result.scrubbed_with,
                ))
            }
        }
    }

    async fn crypto(
        &self,
        ordinal: u32,
        algorithm: CryptoAlgorithm,
        secret: String,
        data: Vec<u8>,
    ) -> Result<CryptoOutcome, GateError> {
        let (kind, alg) = match algorithm {
            CryptoAlgorithm::HmacSha256 => ("crypto.hmac-sha256", "hmac-sha256"),
            CryptoAlgorithm::SignEd25519 => ("crypto.sign-ed25519", "sign-ed25519"),
        };
        let cap = format!("secret:{secret}");
        if self.spec.config.grant(self.kind(), &cap).is_none() {
            let e = not_granted(&cap);
            self.note(self.denied(ordinal, kind, cap, e.clone()))?;
            return Ok(CryptoOutcome::Denied(e));
        }
        let data_hash = blake3::hash(&data).as_bytes().to_vec();
        let mut h = blake3::Hasher::new();
        h.update(alg.as_bytes());
        h.update(b"\0");
        h.update(secret.as_bytes());
        h.update(b"\0");
        h.update(&data_hash);
        let fp = h.finalize().as_bytes().to_vec();
        let ereq = EffectRequest {
            ordinal,
            kind: kind.into(),
            target: cap.clone(),
            fingerprint: fp.clone(),
            http: None,
        };
        if let Some(rec) = self.recorded(&ereq)? {
            if rec.request.is_some() {
                let request =
                    pb::CryptoEffectRequest::decode(effect_plain_payload(rec.request.as_ref())?)
                        .map_err(|_| {
                            GateError::Host("The recorded crypto request is invalid".into())
                        })?;
                if request.algorithm != alg || request.data_hash != data_hash {
                    return Err(GateError::Host(
                        "The recorded crypto request identity is invalid".into(),
                    ));
                }
                if let Some(reference) = request.secret {
                    if reference.name != secret {
                        return Err(GateError::Host(
                            "The recorded crypto secret identity is invalid".into(),
                        ));
                    }
                    if !reference.is_unresolved() {
                        self.remember_recorded_secret(&reference).await?;
                    }
                } else if rec.status == pb::EffectStatus::Ok as i32 {
                    return Err(GateError::Prerequisite(ErrorCode::SecretUnavailable));
                }
            } else if rec.status == pb::EffectStatus::Ok as i32 {
                return Err(GateError::Prerequisite(ErrorCode::SecretUnavailable));
            }
            self.push_recorded(rec.clone());
            return Ok(if rec.status == pb::EffectStatus::Ok as i32 {
                CryptoOutcome::Ok(effect_plain_payload(rec.response.as_ref())?.to_vec())
            } else if rec.status == pb::EffectStatus::Denied as i32 {
                CryptoOutcome::Denied(rec.error)
            } else {
                CryptoOutcome::Unsupported(rec.error)
            });
        }
        self.admit(ordinal, kind, crate::record_budget::SMALL_NEED)?;
        if !self
            .effect_room()
            .fits(crate::record_budget::SMALL_EFFECT_BYTES)
        {
            let error =
                self.refuse_effect_bytes(ordinal, kind, cap, fp, pb::EffectStatus::Denied)?;
            return Ok(CryptoOutcome::Denied(error));
        }
        self.begin().await?;
        let mut rec = self.base(ordinal, kind, cap, fp);
        let outcome = match self.new_secret_value(&secret).await? {
            NewSecret::Missing => {
                rec.status = pb::EffectStatus::Denied as i32;
                rec.error = format!("SECRET_NOT_FOUND: {secret}");
                CryptoOutcome::Denied(rec.error.clone())
            }
            NewSecret::Unavailable => {
                rec.status = pb::EffectStatus::Denied as i32;
                rec.error = format!("{}: {secret}", ErrorCode::SecretUnavailable.as_str());
                CryptoOutcome::Denied(rec.error.clone())
            }
            NewSecret::Found(v) => {
                let reference = secret_ref(v.meta, String::new())?;
                rec.request = Some(pb::Sealable::new_plain(
                    None,
                    pb::CryptoEffectRequest {
                        algorithm: alg.into(),
                        secret: Some(reference.clone()),
                        data_hash,
                    }
                    .encode_to_vec(),
                ));
                let result = match algorithm {
                    CryptoAlgorithm::HmacSha256 => {
                        Ok(kronik_effects::crypto::hmac_sha256(&v.value, &data))
                    }
                    CryptoAlgorithm::SignEd25519 => {
                        kronik_effects::crypto::sign_ed25519(&v.value, &data)
                    }
                };
                self.remember_secret(&reference, Arc::new(Zeroizing::new(v.value)));
                match result {
                    Ok(out) => {
                        rec.status = pb::EffectStatus::Ok as i32;
                        rec.response = Some(pb::Sealable::new_plain(None, out.clone()));
                        CryptoOutcome::Ok(out)
                    }
                    Err(e) => {
                        rec.status = pb::EffectStatus::Failed as i32;
                        rec.error = e.clone();
                        CryptoOutcome::Unsupported(e)
                    }
                }
            }
        };
        self.record(rec).await?;
        Ok(outcome)
    }

    /// The frame a `send-now` may store or hand over: the same output
    /// matcher as a buffered frame (I8). On failure the frame is wiped, so
    /// a dropped error does not keep the secret.
    fn scrub_send_now_frame(&self, mut frame: pb::Frame) -> Result<pb::Frame, ScrubError> {
        let matcher = lock(&self.state).output_matcher();
        let result = matcher.and_then(|matcher| crate::scrub::frame(&mut frame, &matcher));
        if result.is_err() {
            if let Some(pb::sealable::Value::Plain(bytes)) =
                frame.data.as_mut().and_then(|data| data.value.as_mut())
            {
                bytes.zeroize();
            }
            frame.event.zeroize();
            frame.id.zeroize();
        }
        result?;
        Ok(frame)
    }

    /// Scrubbing failed closed: nothing is sent, and the effect records the
    /// failure without the frame.
    fn send_now_redaction(
        &self,
        ordinal: u32,
        target: String,
        fingerprint: Vec<u8>,
        error: ScrubError,
    ) -> Result<SendNowOutcome, GateError> {
        let mut rec = self.base(
            ordinal,
            kronik_proto::connection::SEND_NOW_KIND,
            target,
            fingerprint,
        );
        rec.status = pb::EffectStatus::HostRedactionFailure as i32;
        rec.error = error.to_string();
        rec.delivery = Delivery::Unsafe.as_str().into();
        self.note(rec)?;
        Err(GateError::HostRedactionFailure)
    }

    /// `connections.send-now` (M24 §4.4): an `unsafe` effect of kind
    /// `connection.send-now` on the target `connection:<id>`. An id without
    /// a live connection answers `closed` and a kind without the grant
    /// `denied`, both from recorded facts and without an fsync (ADR 0114,
    /// amended). A re-run returns a recorded result and never sends one it
    /// lacks (`OUTCOME_UNKNOWN`, I17). A new one appends and fsyncs the
    /// `TurnBegin` (I14), hands the frame to the connection's writer (the
    /// hub waits up to the effect timeout for room in its queue) and
    /// records the result before the guest sees it. The frame is scrubbed
    /// with the same matcher as a buffered send before it is stored or
    /// handed over (I8).
    async fn send_now(
        &self,
        ordinal: u32,
        req: SendNowRequest,
    ) -> Result<SendNowOutcome, GateError> {
        use kronik_proto::connection::{
            SEND_NOW_KIND as KIND, send_now_fingerprint, send_now_request,
        };
        let target = format!("connection:{}", req.connection);
        // Fingerprint the guest's frame, not the scrubbed one: a re-run and
        // a record from before scrubbing match on this hash (I17). The bytes
        // that leave, and the request below, are the scrubbed frame.
        let fp = self.node.sealer().effect_fingerprint(
            req.subject.as_deref(),
            send_now_fingerprint(&req.connection, &req.frame),
        );
        let scrubbed = self.scrub_send_now_frame(req.frame);
        let cap = kronik_effects::Capability::SEND_NOW;
        if req.live && self.spec.config.grant(self.kind(), cap).is_none() {
            let e = not_granted(cap);
            self.note(self.denied(ordinal, KIND, target, e.clone()))?;
            send_now_metric(self.kind(), pb::EffectStatus::Denied);
            return Ok(SendNowOutcome::Denied(e));
        }
        if req.live {
            let ereq = EffectRequest {
                ordinal,
                kind: KIND.into(),
                target: target.clone(),
                fingerprint: fp.clone(),
                http: None,
            };
            if let Some(rec) = self.recorded(&ereq)? {
                let outcome = outcome_of_send_now(&rec)?;
                self.push_recorded(rec);
                return Ok(outcome);
            }
        }
        let frame = match scrubbed {
            Ok(frame) => frame,
            Err(error) => return self.send_now_redaction(ordinal, target, fp, error),
        };
        let request = |seq: u64| {
            Some(pb::Sealable::new_plain(
                req.subject.clone(),
                send_now_request(&req.connection, seq, &frame).encode_to_vec(),
            ))
        };
        if !req.live {
            let mut rec = self.base(ordinal, KIND, target, fp);
            rec.status = pb::EffectStatus::Closed as i32;
            rec.request = request(0);
            rec.delivery = Delivery::Unsafe.as_str().into();
            self.note(rec)?;
            send_now_metric(self.kind(), pb::EffectStatus::Closed);
            return Ok(SendNowOutcome::Closed);
        }
        // A request and a result without a body must fit, as for a fetch.
        let need = crate::record_budget::fetch_need(
            send_now_request(&req.connection, req.seq, &frame).encoded_len(),
        );
        self.admit(ordinal, KIND, need)?;
        // The frame as recorded must fit in what is left of the turn's
        // effect bytes, or it is not sent (ADR 0145).
        let frame_bytes = request(req.seq).as_ref().map_or(0, |s| s.encoded_len()) as u64;
        if !self.effect_room().fits(frame_bytes) {
            let error =
                self.refuse_effect_bytes(ordinal, KIND, target, fp, pb::EffectStatus::Denied)?;
            send_now_metric(self.kind(), pb::EffectStatus::Denied);
            return Ok(SendNowOutcome::Denied(error));
        }
        let mut rec = self.base(ordinal, KIND, target, fp);
        rec.delivery = Delivery::Unsafe.as_str().into();
        if self.unsafe_may_have_run() {
            rec.request = request(req.seq);
            self.record_unknown(rec).await?;
            send_now_metric(self.kind(), pb::EffectStatus::OutcomeUnknown);
            return Ok(SendNowOutcome::OutcomeUnknown);
        }
        self.begin().await?;
        let hub = self.node.hub().clone();
        let timeout = self.spec.limits.effect_timeout;
        let status = match self.node.edge() {
            // The gateway of the cluster holds it (ADR 0180).
            Some(edge) => {
                edge.send_now(
                    &self.node.env,
                    &req.connection,
                    req.seq,
                    frame.clone(),
                    timeout,
                )
                .await
            }
            None => {
                hub.send_now(&req.connection, req.seq, frame.clone(), timeout)
                    .await
            }
        };
        if status == crate::connections::SendNowStatus::Ok && self.node.hold_after_send_now() {
            hub.written_through(&req.connection, req.seq).await;
            std::future::pending::<()>().await;
        }
        let (status, outcome) = match status {
            crate::connections::SendNowStatus::Ok => (pb::EffectStatus::Ok, SendNowOutcome::Ok),
            crate::connections::SendNowStatus::Closed => {
                (pb::EffectStatus::Closed, SendNowOutcome::Closed)
            }
            crate::connections::SendNowStatus::Timeout => {
                rec.error = "the connection's outgoing queue stayed full for the effect timeout; \
                             it closes as a slow consumer"
                    .into();
                (pb::EffectStatus::Timeout, SendNowOutcome::Closed)
            }
            crate::connections::SendNowStatus::Unreachable => {
                rec.error = "the gateway that holds the connection was not reached within the \
                             effect timeout; the frame was not sent"
                    .into();
                (pb::EffectStatus::Timeout, SendNowOutcome::Closed)
            }
            crate::connections::SendNowStatus::Unknown => {
                rec.error = "outcome unknown: the answer of the gateway that holds the \
                             connection was lost"
                    .into();
                (
                    pb::EffectStatus::OutcomeUnknown,
                    SendNowOutcome::OutcomeUnknown,
                )
            }
        };
        rec.status = status as i32;
        // An unknown one may have been sent with its seq (§4.5).
        rec.request = request(match status {
            pb::EffectStatus::Ok | pb::EffectStatus::OutcomeUnknown => req.seq,
            _ => 0,
        });
        self.record(rec).await?;
        send_now_metric(self.kind(), status);
        Ok(outcome)
    }

    async fn reveal(
        &self,
        ordinal: u32,
        name: String,
    ) -> Result<Result<String, String>, GateError> {
        let kind = "secret.reveal";
        let cap = format!("secret-reveal:{name}");
        if self.spec.config.grant(self.kind(), &cap).is_none() {
            let e = not_granted(&cap);
            self.note(self.denied(ordinal, kind, cap, e.clone()))?;
            return Ok(Err(e));
        }
        let fp = blake3::hash(format!("reveal\0{name}").as_bytes())
            .as_bytes()
            .to_vec();
        let ereq = EffectRequest {
            ordinal,
            kind: kind.into(),
            target: cap.clone(),
            fingerprint: fp.clone(),
            http: None,
        };
        if let Some(rec) = self.recorded(&ereq)? {
            self.push_recorded(rec.clone());
            if rec.status != pb::EffectStatus::Ok as i32 {
                return Ok(Err(rec.error));
            }
            let req = pb::RevealEffectRequest::decode(effect_plain_payload(rec.request.as_ref())?)
                .map_err(|_| GateError::Host("The recorded reveal request is invalid".into()))?;
            let reference = req
                .secret
                .ok_or_else(|| GateError::Host("missing recorded secret reference".into()))?;
            let version = reference
                .resolved_version()
                .map_err(|e| GateError::Host(e.to_string()))?;
            if reference.name != name {
                return Err(GateError::Host("recorded secret name mismatch".into()));
            }
            return Ok(match self.secret_value(&name, Some(version)).await? {
                Some(v) => {
                    if v.meta.version_hash != reference.version_hash {
                        return Err(GateError::Prerequisite(ErrorCode::SecretVersionGone));
                    }
                    let bytes = Arc::new(Zeroizing::new(v.value));
                    self.remember_secret(&reference, bytes.clone());
                    let revealed = std::str::from_utf8(bytes.as_slice())
                        .map_err(|_| GateError::Prerequisite(ErrorCode::Unavailable))?
                        .to_owned();
                    Ok(revealed)
                }
                None => return Err(GateError::Prerequisite(ErrorCode::SecretVersionGone)),
            });
        }
        self.admit(ordinal, kind, crate::record_budget::SMALL_NEED)?;
        if !self
            .effect_room()
            .fits(crate::record_budget::SMALL_EFFECT_BYTES)
        {
            let error =
                self.refuse_effect_bytes(ordinal, kind, cap, fp, pb::EffectStatus::Denied)?;
            return Ok(Err(error));
        }
        self.begin().await?;
        let mut rec = self.base(ordinal, kind, cap, fp);
        let out = match self.new_secret_value(&name).await? {
            NewSecret::Missing => {
                rec.status = pb::EffectStatus::Denied as i32;
                rec.error = format!("SECRET_NOT_FOUND: {name}");
                Err(rec.error.clone())
            }
            NewSecret::Unavailable => {
                rec.status = pb::EffectStatus::Denied as i32;
                rec.error = format!("{}: {name}", ErrorCode::SecretUnavailable.as_str());
                Err(rec.error.clone())
            }
            NewSecret::Found(v) => {
                let reference = secret_ref(v.meta, String::new())?;
                rec.request = Some(pb::Sealable::new_plain(
                    None,
                    pb::RevealEffectRequest {
                        secret: Some(reference.clone()),
                    }
                    .encode_to_vec(),
                ));
                let bytes = Arc::new(Zeroizing::new(v.value));
                self.remember_secret(&reference, bytes.clone());
                match std::str::from_utf8(bytes.as_slice()) {
                    Ok(value) => {
                        rec.status = pb::EffectStatus::Ok as i32;
                        Ok(value.to_owned())
                    }
                    Err(_) => {
                        rec.status = pb::EffectStatus::Denied as i32;
                        rec.error = ErrorCode::BadRequest.as_str().into();
                        Err(rec.error.clone())
                    }
                }
            }
        };
        self.record(rec).await?;
        Ok(out)
    }
}

/// The byte limit a too-large fetch error names, so a re-run reports the
/// same payload. Absent when the error is from before the number was written.
fn too_large_limit(error: &str) -> Option<u64> {
    for marker in ["exceeds ", "more than "] {
        let Some(rest) = error.split(marker).nth(1) else {
            continue;
        };
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse() {
            return Some(n);
        }
    }
    None
}

/// A fetch result that does not fit in the turn's remaining record budget.
/// `left` is that remainder, named so a re-run reports the same limit.
pub fn record_fit_error(left: u64) -> String {
    format!("the response does not fit in what is left of the turn's record (exceeds {left} bytes)")
}

/// The guest-visible result of a recorded fetch.
/// Decode a recorded outcome without turning corrupt/unopenable data into
/// an empty success. Status 11 never reaches any guest HTTP error variant.
pub fn outcome_of_fetch(rec: &pb::EffectRecord) -> Result<FetchOutcome, GateError> {
    Ok(
        match pb::EffectStatus::try_from(rec.status)
            .map_err(|_| GateError::Host("The recorded effect status is invalid".into()))?
        {
            pb::EffectStatus::Ok => {
                let response =
                    pb::HttpEffectResponse::decode(effect_plain_payload(rec.response.as_ref())?)
                        .map_err(|_| {
                            GateError::Host("The recorded HTTP response is invalid".into())
                        })?;
                // A recorded blob body (M25) is given back as the same
                // reference; it must be listed in the record's blobs.
                kronik_proto::blobs::check_http_payload_blob(
                    &response.body,
                    response.body_blob.as_ref(),
                    &rec.blobs,
                )
                .map_err(|_| GateError::Host("The recorded HTTP response is invalid".into()))?;
                FetchOutcome::Ok(FetchResponse {
                    status: u16::try_from(response.status).map_err(|_| {
                        GateError::Host("The recorded HTTP status is invalid".into())
                    })?,
                    headers: response
                        .headers
                        .into_iter()
                        .map(|header| (header.name, header.value))
                        .collect(),
                    body: match response.body_blob {
                        Some(blob) => FetchResponseBody::Blob(blob),
                        None => FetchResponseBody::Inline(response.body),
                    },
                })
            }
            pb::EffectStatus::HostRedactionFailure => FetchOutcome::HostRedactionFailure,
            pb::EffectStatus::Timeout => FetchOutcome::Timeout,
            pb::EffectStatus::TooLarge => FetchOutcome::TooLarge(too_large_limit(&rec.error)),
            pb::EffectStatus::OutcomeUnknown => FetchOutcome::OutcomeUnknown,
            pb::EffectStatus::Network => FetchOutcome::Network(rec.error.clone()),
            _ => FetchOutcome::Denied(rec.error.clone()),
        },
    )
}

/// The guest-visible result of a recorded `connection.send-now` (M24): `ok`;
/// `closed` for `CLOSED` and `TIMEOUT`; `outcome-unknown`; or `denied`.
pub fn outcome_of_send_now(rec: &pb::EffectRecord) -> Result<SendNowOutcome, GateError> {
    Ok(
        match pb::EffectStatus::try_from(rec.status)
            .map_err(|_| GateError::Host("The recorded send-now status is invalid".into()))?
        {
            pb::EffectStatus::HostRedactionFailure => {
                return Err(GateError::HostRedactionFailure);
            }
            pb::EffectStatus::Ok => SendNowOutcome::Ok,
            pb::EffectStatus::Closed | pb::EffectStatus::Timeout => SendNowOutcome::Closed,
            pb::EffectStatus::OutcomeUnknown => SendNowOutcome::OutcomeUnknown,
            pb::EffectStatus::Denied => SendNowOutcome::Denied(rec.error.clone()),
            _ => {
                return Err(GateError::Host(
                    "The recorded send-now status is invalid".into(),
                ));
            }
        },
    )
}

/// `kronik_connection_send_now_total` by kind and result (the status).
fn send_now_metric(kind: &str, status: pb::EffectStatus) {
    let result = kronik_metrics::enum_label(status.as_str_name(), "EFFECT_STATUS_");
    kronik_metrics::inc(
        "kronik_connection_send_now_total",
        &[("kind", kind), ("result", &result)],
    );
}

pub fn outcome_of_call(rec: &pb::EffectRecord) -> Result<CallOutcome, GateError> {
    Ok(
        match pb::EffectStatus::try_from(rec.status)
            .map_err(|_| GateError::Host("The recorded call status is invalid".into()))?
        {
            pb::EffectStatus::HostRedactionFailure => return Err(GateError::HostRedactionFailure),
            pb::EffectStatus::Ok => {
                let response =
                    pb::CallEffectResponse::decode(effect_plain_payload(rec.response.as_ref())?)
                        .map_err(|_| {
                            GateError::Host("The recorded call response is invalid".into())
                        })?;
                validate_call_reply(response.reply.as_ref())?;
                CallOutcome::Ok(response.reply)
            }
            pb::EffectStatus::NotFound => CallOutcome::NotFound,
            pb::EffectStatus::Rejected => CallOutcome::Rejected(rec.error.clone()),
            pb::EffectStatus::Reentrant => CallOutcome::Reentrant,
            pb::EffectStatus::Timeout => CallOutcome::Timeout,
            pb::EffectStatus::Failed if rec.successful_call() => {
                CallOutcome::Erased(rec.error.clone())
            }
            _ => CallOutcome::Failed(rec.error.clone()),
        },
    )
}

/// Whether `blob` is a subject's blob erased through its key version, the
/// same answer a read of the blob gives (M26 §9.3). A keystore read failure
/// is a missing prerequisite: the call must not be recorded as a success
/// that keeps the reference (ADR 0123).
pub fn erased_subject_blob(
    sealer: &kronik_privacy::sealer::Sealer,
    blob: &pb::BlobRef,
) -> Result<bool, GateError> {
    use kronik_blob::KeyAccess as _;
    let Some(subject) = blob.subject.as_deref() else {
        return Ok(false);
    };
    match sealer
        .blob_key_access()
        .identity_key(subject, blob.key_version)
    {
        kronik_blob::KeyAnswer::Erased => Ok(true),
        kronik_blob::KeyAnswer::Unavailable(_) => {
            Err(GateError::Prerequisite(ErrorCode::Unavailable))
        }
        kronik_blob::KeyAnswer::Found(_) | kronik_blob::KeyAnswer::Missing => Ok(false),
    }
}

/// The callee's turn outcome as the caller sees it. An answer that belongs
/// to an erased subject is the call error [`ERASED_ANSWER`] on a callee that
/// committed ([`CallOutcome::Erased`], ADR 0123/0124): a callee whose turn
/// ran across the erasure answers with its tombstones, and so does its saved
/// outcome, which a re-run of the caller gets. An HTTP tombstoned header, or
/// a blob of the erased subject, is that answer: the caller does not keep
/// the reference. As a missing prerequisite it left the caller's turn open,
/// to fail the same way at every start; as a failed callee it would have
/// dropped the caller's compensation.
pub fn map_call_outcome(
    outcome: pb::Outcome,
    mut blob_erased: impl FnMut(&pb::BlobRef) -> Result<bool, GateError>,
) -> Result<CallOutcome, GateError> {
    let kind = pb::OutcomeKind::try_from(outcome.kind)
        .map_err(|_| GateError::Host("The committed callee outcome kind is invalid".into()))?;
    if erased_answer(&outcome, &mut blob_erased)? {
        return Ok(CallOutcome::Erased(ERASED_ANSWER.into()));
    }
    Ok(match kind {
        pb::OutcomeKind::Committed => CallOutcome::Ok(match outcome.output {
            // Only an open turn accepts (M24), and a callee's turn is a
            // message turn: no reply.
            Some(pb::outcome::Output::Accept(_)) => None,
            Some(pb::outcome::Output::Reply(message)) => {
                validate_call_reply(Some(&message))?;
                Some(message)
            }
            Some(pb::outcome::Output::Http(response)) => {
                let name = format!("http {}", response.status);
                let message = match response.body.and_then(|body| body.value) {
                    Some(pb::body::Value::Inline(body)) => pb::Message {
                        name,
                        content_type: String::new(),
                        body: Some(body),
                        ..Default::default()
                    },
                    // A blob body (M25), such as a blob the callee wrote, is
                    // the reply's one blob, with an empty body (M26 §2, §4):
                    // the reply is the edge that gives it to the caller,
                    // which may read and retain it, and the callee's saved
                    // outcome pins it. Refusing it as a missing prerequisite
                    // left the caller's turn open, to fail the same way at
                    // every run. An erased subject's blob is
                    // `CallOutcome::Erased` before this arm, so that
                    // reference is not retained.
                    Some(pb::body::Value::Blob(blob)) => pb::Message {
                        name,
                        content_type: String::new(),
                        body: Some(pb::Sealable::new_plain(None, Vec::new())),
                        blobs: vec![blob],
                        ..Default::default()
                    },
                    // A committed record always has one (Record::validate).
                    None => {
                        return Err(GateError::Host(
                            "The committed callee's HTTP answer has no body".into(),
                        ));
                    }
                };
                validate_call_reply(Some(&message))?;
                Some(message)
            }
            None => None,
        }),
        pb::OutcomeKind::Rejected => CallOutcome::Rejected(outcome.message),
        pb::OutcomeKind::Unspecified => {
            return Err(GateError::Host(
                "The committed callee outcome kind is missing".into(),
            ));
        }
        _ if outcome.error_code == ErrorCode::ActorNotFound.as_str() => CallOutcome::NotFound,
        _ => CallOutcome::Failed(outcome.message),
    })
}

impl EffectGate for Gate {
    fn fetch(
        &self,
        ordinal: u32,
        req: FetchRequest,
    ) -> BoxFuture<'static, Result<FetchOutcome, GateError>> {
        let fx = self.0.clone();
        Box::pin(async move { fx.fetch(ordinal, req).await })
    }

    fn call(
        &self,
        ordinal: u32,
        to: ActorRef,
        msg: pb::Message,
        compensate: Option<pb::Message>,
    ) -> BoxFuture<'static, Result<CallOutcome, GateError>> {
        let fx = self.0.clone();
        #[cfg(test)]
        let msg = fx.node.cfg.test_call_message.clone().unwrap_or(msg);
        Box::pin(async move { fx.call(ordinal, to, msg, compensate).await })
    }

    fn crypto(
        &self,
        ordinal: u32,
        algorithm: CryptoAlgorithm,
        secret: String,
        data: Vec<u8>,
    ) -> BoxFuture<'static, Result<CryptoOutcome, GateError>> {
        let fx = self.0.clone();
        Box::pin(async move { fx.crypto(ordinal, algorithm, secret, data).await })
    }

    fn reveal(
        &self,
        ordinal: u32,
        name: String,
    ) -> BoxFuture<'static, Result<Result<String, String>, GateError>> {
        let fx = self.0.clone();
        Box::pin(async move { fx.reveal(ordinal, name).await })
    }

    fn send_now(
        &self,
        ordinal: u32,
        req: SendNowRequest,
    ) -> BoxFuture<'static, Result<SendNowOutcome, GateError>> {
        let fx = self.0.clone();
        Box::pin(async move { fx.send_now(ordinal, req).await })
    }
}

#[cfg(test)]
mod target_rule_tests {
    use super::{FetchHeader, host_header_refusal, scheme_or_port_refusal};
    use kronik_effects::http::parse_url;

    /// #2058: one text `Host` naming the URL's host and port, in any letter
    /// case and with or without the scheme's default port, passes; another
    /// host or port, a second `Host`, a secret one, or one that is not a
    /// bare authority is refused.
    #[test]
    fn a_host_header_must_name_the_url_authority() {
        let refusal = |url: &str, hosts: &[&str]| {
            let headers: Vec<_> = hosts
                .iter()
                .map(|value| ("Host".to_owned(), FetchHeader::Text((*value).into())))
                .collect();
            host_header_refusal(&parse_url(url).unwrap(), &headers)
        };
        for (url, host) in [
            ("https://shared.example/x", "shared.example"),
            ("https://shared.example/x", "Shared.EXAMPLE:443"),
            ("https://shared.example:443/x", "shared.example"),
            ("http://shared.example/x", "shared.example:80"),
            ("http://127.0.0.1:8080/x", "127.0.0.1:8080"),
            ("http://[::1]:8080/x", "[::1]:8080"),
        ] {
            assert_eq!(refusal(url, &[host]), None, "{url} {host}");
        }
        assert_eq!(refusal("https://shared.example/x", &[]), None);
        for (url, hosts) in [
            ("https://shared.example/x", &["admin.internal"][..]),
            ("https://shared.example/x", &["shared.example:80"]),
            ("https://shared.example/x", &["shared.example:8443"]),
            ("https://shared.example/x", &["shared.example:"]),
            ("https://shared.example/x", &["shared.example:+443"]),
            ("https://shared.example/x", &["shared.example:70000"]),
            ("https://shared.example/x", &["user@shared.example"]),
            ("https://shared.example/x", &["shared.example/admin"]),
            ("https://shared.example/x", &[" shared.example"]),
            (
                "https://shared.example/x",
                &["shared.example", "admin.internal"],
            ),
            (
                "https://shared.example/x",
                &["shared.example", "shared.example"],
            ),
            ("http://127.0.0.1:8080/x", &["127.0.0.1"]),
        ] {
            assert_eq!(
                refusal(url, hosts).as_deref(),
                Some(format!("HTTP_HOST_REFUSED: {}", parse_url(url).unwrap().host).as_str()),
                "{url} {hosts:?}"
            );
        }
        let secret = [(
            "host".to_owned(),
            FetchHeader::Secret {
                name: "vhost".into(),
                template: "{}".into(),
            },
        )];
        assert_eq!(
            host_header_refusal(&parse_url("https://shared.example/").unwrap(), &secret),
            Some("HTTP_HOST_REFUSED: shared.example".into())
        );
    }

    #[test]
    fn only_loopback_accepts_non_default_ports_or_cleartext_secrets() {
        let refusal = |url: &str, secret_header| {
            let target = parse_url(url).unwrap();
            scheme_or_port_refusal(&target.scheme, &target.host, target.port, secret_header)
        };
        for (url, secret_header) in [
            ("http://example.com/", false),
            ("http://example.com:80/", false),
            ("https://example.com/", true),
            ("https://example.com:443/", true),
            ("http://localhost:8080/", true),
            ("http://127.0.0.1:8080/", true),
            ("http://[::1]:8080/", true),
        ] {
            assert_eq!(refusal(url, secret_header), None, "{url}");
        }
        assert_eq!(
            refusal("https://example.com:8443/", false).as_deref(),
            Some("HTTP_PORT_REFUSED: example.com:8443")
        );
        assert_eq!(
            refusal("http://example.com:443/", false).as_deref(),
            Some("HTTP_PORT_REFUSED: example.com:443")
        );
        assert_eq!(
            refusal("http://example.com:80/", true).as_deref(),
            Some("SECRET_CLEARTEXT_REFUSED: example.com")
        );
    }
}

#[cfg(test)]
mod not_granted_tests {
    use super::{not_granted, not_granted_capability};

    /// #1951: the error production records for a capability the actor type
    /// lacks, and the capability read back from it. A bare code or another
    /// code names none.
    #[test]
    fn a_denial_names_its_capability_and_reads_it_back() {
        let error = not_granted("http:api.example.com");
        assert_eq!(error, "CAPABILITY_NOT_GRANTED: http:api.example.com");
        assert_eq!(not_granted_capability(&error), Some("http:api.example.com"));
        for other in [
            "CAPABILITY_NOT_GRANTED",
            "HTTP_PORT_REFUSED: example.com:8443",
        ] {
            assert_eq!(not_granted_capability(other), None, "{other}");
        }
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn a_snapshot_scope_is_its_references_only_when_they_name_its_values() {
        let value = Arc::new(Zeroizing::new(b"credential".to_vec()));
        let published: Arc<[pb::SecretRef]> = Arc::from([pb::SecretRef {
            name: "key".into(),
            version: 2,
            version_hash: vec![2; 16],
            ..Default::default()
        }]);
        let snapshot = crate::secrets::CertifiedSecretSnapshot {
            values: Arc::from([("key".into(), value.clone())]),
            references: Some(published.clone()),
            fingerprint: [1; 32],
        };
        assert_eq!(
            snapshot_secret_scope(&snapshot).unwrap().as_ref(),
            published.as_ref()
        );
        let uncovered = crate::secrets::CertifiedSecretSnapshot {
            values: Arc::from([("key".into(), value.clone()), ("key".into(), value.clone())]),
            references: Some(published.clone()),
            fingerprint: [1; 32],
        };
        assert!(snapshot_secret_scope(&uncovered).is_none());
        // A reference that names another secret, or that has no identity of
        // its own, covers no value either.
        let renamed = crate::secrets::CertifiedSecretSnapshot {
            values: Arc::from([("other".into(), value.clone())]),
            references: Some(published),
            fingerprint: [1; 32],
        };
        assert!(snapshot_secret_scope(&renamed).is_none());
        let unresolved = crate::secrets::CertifiedSecretSnapshot {
            values: Arc::from([("key".into(), value)]),
            references: Some(Arc::from([pb::SecretRef {
                name: "key".into(),
                version_hash: vec![2; 16],
                ..Default::default()
            }])),
            fingerprint: [1; 32],
        };
        assert!(snapshot_secret_scope(&unresolved).is_none());
        let unknown = crate::secrets::CertifiedSecretSnapshot {
            values: Arc::from([]),
            references: None,
            fingerprint: [2; 32],
        };
        assert!(snapshot_secret_scope(&unknown).is_none());
    }

    fn test_message(bytes: &[u8]) -> pb::Message {
        pb::Message {
            name: "message".into(),
            content_type: "text/plain".into(),
            body: Some(pb::Sealable::new_plain(None, bytes.to_vec())),
            ..Default::default()
        }
    }

    #[test]
    fn already_prepared_call_result_is_not_rescrubbed_when_scope_is_proved() {
        let secrets = [("e", b"e".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let reference = pb::SecretRef {
            name: "e".into(),
            version: 1,
            version_hash: vec![1; 16],
            ..Default::default()
        };
        let scope = [reference];
        let reply = test_message(b"[secret:e]");
        let mut record = pb::EffectRecord::default();
        let outcome = prepare_call_outcome(
            &mut record,
            CallOutcome::Ok(Some(reply.clone())),
            "turn".into(),
            &matcher,
            4096,
            Some(&scope),
            Some(&scope),
        )
        .unwrap();
        let CallOutcome::Ok(Some(actual)) = outcome else {
            panic!("expected an unchanged reply")
        };
        assert_eq!(actual, reply);
        assert_eq!(record.status, pb::EffectStatus::Ok as i32);
        assert!(record.observed_callee_status.is_none());
    }

    #[test]
    fn unknown_call_scope_with_a_match_requires_real_source_before_host_observation() {
        let secrets = [("marker", b"[secret:marker]".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let mut unqualified = pb::EffectRecord::default();
        assert!(matches!(
            prepare_call_outcome(
                &mut unqualified,
                CallOutcome::Ok(Some(test_message(b"[secret:marker]"))),
                "turn".into(),
                &matcher,
                4096,
                None,
                None
            ),
            Err(GateError::Prerequisite(ErrorCode::Unavailable))
        ));
        assert_ne!(
            unqualified.status,
            pb::EffectStatus::HostRedactionFailure as i32
        );
        let mut qualified = pb::EffectRecord {
            callee_source: Some(pb::ActorSource {
                shard: None,
                lsn: 7,
                branch: "main".into(),
            }),
            ..Default::default()
        };
        assert!(matches!(
            prepare_call_outcome(
                &mut qualified,
                CallOutcome::Ok(Some(test_message(b"[secret:marker]"))),
                "turn".into(),
                &matcher,
                4096,
                None,
                None
            ),
            Err(GateError::HostRedactionFailure)
        ));
        assert_eq!(
            qualified.status,
            pb::EffectStatus::HostRedactionFailure as i32
        );
        assert_eq!(
            qualified.observed_callee_status,
            Some(pb::EffectStatus::Ok as i32)
        );
        let response = pb::CallEffectResponse::decode(
            effect_plain_payload(qualified.response.as_ref()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            effect_plain_payload(response.reply.unwrap().body.as_ref()).unwrap(),
            WITHHELD_EFFECT_BODY
        );
    }

    #[test]
    fn successful_call_reply_requires_a_real_plain_body_not_an_empty_fallback() {
        assert!(validate_call_reply(None).is_ok());
        assert!(validate_call_reply(Some(&test_message(b""))).is_ok());
        assert!(matches!(
            validate_call_reply(Some(&pb::Message::default())),
            Err(GateError::Prerequisite(ErrorCode::Unavailable))
        ));
    }

    /// A callee's answer that belongs to an erased subject - a reply or an
    /// HTTP answer whose body is the erasure's tombstone, or the outcome the
    /// store saves in its place - is the call error `SUBJECT_ERASED`, never
    /// a missing prerequisite, which left the caller's turn open for every
    /// start (ADR 0123). A sealed body that is not erased stays one, and so
    /// does a callee's own failure with the code: its message is unchanged.
    #[test]
    fn an_answer_of_an_erased_subject_is_a_subject_erased_call_error() {
        let tombstone = pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(
                kronik_privacy::sealer::erased_value(3),
            )),
        };
        let committed = |output| pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(output),
            ..Default::default()
        };
        let erased = |outcome| match map_call_outcome(outcome, |_| Ok(false)) {
            Ok(CallOutcome::Erased(error)) => error == ERASED_ANSWER,
            _ => false,
        };
        assert!(erased(committed(pb::outcome::Output::Reply(pb::Message {
            name: "reply".into(),
            body: Some(tombstone.clone()),
            ..Default::default()
        }))));
        assert!(erased(committed(pb::outcome::Output::Http(
            pb::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(tombstone.clone())),
                }),
            }
        ))));
        let stored = pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            error_code: ErrorCode::SubjectErased.as_str().into(),
            message: kronik_store::db::ERASED_CALL_RESPONSE.into(),
            output: None,
        };
        assert!(erased(stored.clone()));
        assert_eq!(
            ERASED_ANSWER,
            format!(
                "{}: {}",
                ErrorCode::SubjectErased.as_str(),
                kronik_store::db::ERASED_CALL_RESPONSE
            )
        );
        // The callee's own input was erased: its failure, as it was.
        let own = pb::Outcome {
            message: "the input belongs to an erased subject".into(),
            ..stored
        };
        assert!(matches!(
            map_call_outcome(own, |_| Ok(false)),
            Ok(CallOutcome::Failed(m)) if m == "the input belongs to an erased subject"
        ));
        // Sealed under a key this keystore lacks, not erased: a restored
        // keystore may still open it.
        let sealed = pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed {
                key_version: 1,
                nonce: vec![7; 24],
                ciphertext: vec![1; 32],
            })),
        };
        assert!(matches!(
            map_call_outcome(
                committed(pb::outcome::Output::Reply(pb::Message {
                    body: Some(sealed),
                    ..Default::default()
                })),
                |_| Ok(false),
            ),
            Err(GateError::Prerequisite(ErrorCode::Unavailable))
        ));
        // A recorded result of either wording is one a fork serves.
        let recorded = |error: &str| pb::EffectRecord {
            kind: "actor.call".into(),
            status: pb::EffectStatus::Failed as i32,
            error: error.into(),
            ..Default::default()
        };
        assert!(erased_answer_recorded(&recorded(ERASED_ANSWER)));
        assert!(erased_answer_recorded(&recorded(
            kronik_store::db::ERASED_CALL_RESPONSE
        )));
        assert!(!erased_answer_recorded(&recorded("deliberate failure")));
        assert!(matches!(
            outcome_of_call(&recorded(ERASED_ANSWER)),
            Ok(CallOutcome::Failed(m)) if m == ERASED_ANSWER
        ));
        let mut recorded_committed = recorded(ERASED_ANSWER);
        recorded_committed.callee_source = Some(pb::ActorSource {
            shard: None,
            lsn: 11,
            branch: "main".into(),
        });
        recorded_committed.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
        assert!(matches!(
            outcome_of_call(&recorded_committed),
            Ok(CallOutcome::Erased(m)) if m == ERASED_ANSWER
        ));

        // A failed caller's record still names the callee it owes and carries
        // the commit the guest could not read (ADR 0124).
        let secrets = [("none", b"none".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::ActorSource {
            shard: None,
            lsn: 11,
            branch: "main".into(),
        };
        let mut record = pb::EffectRecord {
            kind: "actor.call".into(),
            callee_source: Some(source.clone()),
            grounding: pb::Grounding::Live as i32,
            ..Default::default()
        };
        let outcome = prepare_call_outcome(
            &mut record,
            CallOutcome::Erased(ERASED_ANSWER.into()),
            "main:11".into(),
            &matcher,
            4096,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(outcome, CallOutcome::Erased(m) if m == ERASED_ANSWER));
        assert_eq!(record.status, pb::EffectStatus::Failed as i32);
        assert_eq!(record.error, ERASED_ANSWER);
        assert!(record.response.is_none());
        assert_eq!(
            record.observed_callee_status,
            Some(pb::EffectStatus::Ok as i32)
        );
        assert!(record.successful_call());
        assert!(
            Record::EffectResult(pb::EffectResult {
                execution_id: "0".repeat(32),
                effect: Some(record.clone()),
            })
            .validate()
            .is_ok()
        );

        // A deliberate callee failure is not a committed answer, even with
        // the same source.
        let mut failed = pb::EffectRecord {
            kind: "actor.call".into(),
            callee_source: Some(source),
            ..Default::default()
        };
        let outcome = prepare_call_outcome(
            &mut failed,
            CallOutcome::Failed("deliberate failure".into()),
            String::new(),
            &matcher,
            4096,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(outcome, CallOutcome::Failed(m) if m == "deliberate failure"));
        assert_eq!(failed.status, pb::EffectStatus::Failed as i32);
        assert!(failed.observed_callee_status.is_none());
        assert!(!failed.successful_call());
    }

    /// A callee that fails with the host's erasure sentence is a failed call,
    /// not a v0.5.0 tombstone. The guest's words stay in the record; the
    /// bytes are not the sentence `successful_call` treats as committed, so
    /// a re-run sees `Failed` and the caller records no compensation.
    #[test]
    fn a_failed_callee_with_the_erasure_sentence_is_not_a_committed_erasure() {
        let secrets = [("none", b"none".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::ActorSource {
            shard: None,
            lsn: 11,
            branch: "main".into(),
        };
        for sentence in [ERASED_ANSWER, kronik_proto::ERASED_CALL_MESSAGE] {
            let mut record = pb::EffectRecord {
                kind: "actor.call".into(),
                callee_source: Some(source.clone()),
                grounding: pb::Grounding::Live as i32,
                ..Default::default()
            };
            let outcome = prepare_call_outcome(
                &mut record,
                CallOutcome::Failed(sentence.into()),
                String::new(),
                &matcher,
                4096,
                None,
                None,
            )
            .unwrap();
            let CallOutcome::Failed(message) = outcome else {
                panic!("a failed callee stays failed, got {outcome:?}");
            };
            assert_ne!(message, ERASED_ANSWER);
            assert_ne!(message, kronik_proto::ERASED_CALL_MESSAGE);
            assert!(
                message.contains(sentence),
                "the guest message stays available: {message}"
            );
            assert_eq!(record.error, message);
            assert_eq!(record.status, pb::EffectStatus::Failed as i32);
            assert!(record.observed_callee_status.is_none());
            assert!(!record.successful_call());
            assert!(!record.timed_out_call());
            let stored = Record::EffectResult(pb::EffectResult {
                execution_id: "0".repeat(32),
                effect: Some(record),
            });
            stored.validate().unwrap();
            let Record::EffectResult(decoded) =
                Record::decode(stored.kind(), &stored.encode()).unwrap()
            else {
                panic!("effect did not decode");
            };
            let decoded = decoded.effect.unwrap();
            assert!(!decoded.successful_call());
            assert!(matches!(
                outcome_of_call(&decoded),
                Ok(CallOutcome::Failed(m)) if m == message
            ));
        }
        // A prefix that no longer fits must not become a redaction failure.
        for sentence in [ERASED_ANSWER, kronik_proto::ERASED_CALL_MESSAGE] {
            let mut record = pb::EffectRecord {
                kind: "actor.call".into(),
                callee_source: Some(source.clone()),
                grounding: pb::Grounding::Live as i32,
                ..Default::default()
            };
            let outcome = prepare_call_outcome(
                &mut record,
                CallOutcome::Failed(sentence.into()),
                String::new(),
                &matcher,
                sentence.len(),
                None,
                None,
            )
            .unwrap();
            let CallOutcome::Failed(message) = outcome else {
                panic!("a fitting sentence stays failed, got {outcome:?}");
            };
            assert_eq!(message, "callee failed");
            assert_eq!(record.error, message);
            assert_eq!(record.status, pb::EffectStatus::Failed as i32);
            assert!(!record.successful_call());
            assert!(matches!(
                outcome_of_call(&record),
                Ok(CallOutcome::Failed(m)) if m == "callee failed"
            ));
        }
        // A v0.5.0 tombstone already has these bytes. This version does not
        // write them for a failed callee.
        let legacy = pb::EffectRecord {
            kind: "actor.call".into(),
            status: pb::EffectStatus::Failed as i32,
            error: ERASED_ANSWER.into(),
            callee_source: Some(source),
            grounding: pb::Grounding::Live as i32,
            ..Default::default()
        };
        assert!(legacy.successful_call());
        assert!(matches!(
            outcome_of_call(&legacy),
            Ok(CallOutcome::Erased(m)) if m == ERASED_ANSWER
        ));
    }

    /// A committed HTTP answer with a tombstoned header, or a blob of an
    /// erased subject, is [`CallOutcome::Erased`]. The recorded effect is the
    /// ADR 0124 shape: `FAILED`, no reply, `observed_callee_status = OK`.
    /// A living subject's blob stays a successful reply (#1245).
    #[test]
    fn an_http_answer_with_a_tombstone_or_an_erased_blob_is_not_a_success() {
        let tombstone = pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(
                kronik_privacy::sealer::erased_value(3),
            )),
        };
        let plain = pb::Sealable::new_plain(Some("user:2".into()), b"ok");
        let blob = |subject: &str| pb::BlobRef {
            hash: format!("b3s:{}", "ab".repeat(32)),
            size: 4,
            subject: Some(subject.into()),
            key_version: 3,
        };
        let http = |headers, body| pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                status: 200,
                headers,
                body: Some(pb::Body { value: Some(body) }),
            })),
            ..Default::default()
        };
        let header = |value| pb::Header {
            name: "x-name".into(),
            value: Some(value),
        };
        let secrets = [("none", b"none".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::ActorSource {
            shard: None,
            lsn: 11,
            branch: "main".into(),
        };
        let recorded = |outcome, blob_erased: &dyn Fn(&pb::BlobRef) -> bool| {
            let mapped = map_call_outcome(outcome, |b| Ok(blob_erased(b))).unwrap();
            match &mapped {
                CallOutcome::Erased(message) if message == ERASED_ANSWER => {}
                other => panic!("expected an erased answer, got {other:?}"),
            }
            let mut record = pb::EffectRecord {
                kind: "actor.call".into(),
                callee_source: Some(source.clone()),
                grounding: pb::Grounding::Live as i32,
                ..Default::default()
            };
            let out = prepare_call_outcome(
                &mut record,
                mapped,
                "main:11".into(),
                &matcher,
                4096,
                None,
                None,
            )
            .unwrap();
            assert!(matches!(out, CallOutcome::Erased(m) if m == ERASED_ANSWER));
            assert_eq!(record.status, pb::EffectStatus::Failed as i32);
            assert_eq!(record.error, ERASED_ANSWER);
            assert!(
                record.response.is_none(),
                "the erased answer must not be stored as a reply"
            );
            assert!(record.blobs.is_empty());
            assert_eq!(
                record.observed_callee_status,
                Some(pb::EffectStatus::Ok as i32)
            );
            assert!(record.successful_call());
            assert!(
                Record::EffectResult(pb::EffectResult {
                    execution_id: "0".repeat(32),
                    effect: Some(record),
                })
                .validate()
                .is_ok()
            );
        };
        let never = |_: &pb::BlobRef| false;
        recorded(
            http(
                vec![header(tombstone.clone())],
                pb::body::Value::Inline(plain),
            ),
            &never,
        );
        // A tombstoned header must not fall through to the blob reply arm.
        recorded(
            http(
                vec![header(tombstone)],
                pb::body::Value::Blob(blob("user:9")),
            ),
            &never,
        );
        recorded(
            http(vec![], pb::body::Value::Blob(blob("user:1"))),
            &|b: &pb::BlobRef| b.subject.as_deref() == Some("user:1"),
        );
        let living = map_call_outcome(http(vec![], pb::body::Value::Blob(blob("user:9"))), |_| {
            Ok(false)
        })
        .unwrap();
        let CallOutcome::Ok(Some(reply)) = living else {
            panic!("a living blob is a successful reply, got {living:?}");
        };
        assert_eq!(reply.blobs, vec![blob("user:9")]);

        let plain_sealer = kronik_privacy::sealer::Sealer::plain();
        assert!(!erased_subject_blob(&plain_sealer, &blob("user:1")).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let owner = kronik_privacy::key_source::lock_data(dir.path()).unwrap();
        let (master, _) = kronik_privacy::MasterKey::open(
            &dir.path().join("master.key"),
            dir.path(),
            Some([7; 32]),
        )
        .unwrap();
        let sealer = kronik_privacy::sealer::Sealer::new(
            kronik_privacy::keystore::Keystore::open_owned(&owner, &master).unwrap(),
        );
        sealer.set_on(true);
        let mut value = pb::Sealable::new_plain(Some("user:1".into()), b"x");
        sealer
            .seal_value(
                &mut value,
                &|bytes| {
                    bytes.fill(3);
                    Ok(())
                },
                1,
            )
            .unwrap();
        let version = match &value.value {
            Some(pb::sealable::Value::Sealed(sealed)) => sealed.key_version,
            _ => panic!("seal did not seal"),
        };
        let owned = pb::BlobRef {
            key_version: version,
            ..blob("user:1")
        };
        assert!(!erased_subject_blob(&sealer, &owned).unwrap());
        sealer.erase("user:1", 2).unwrap();
        assert!(erased_subject_blob(&sealer, &owned).unwrap());
        let mapped = map_call_outcome(http(vec![], pb::body::Value::Blob(owned)), |b| {
            erased_subject_blob(&sealer, b)
        })
        .unwrap();
        assert!(matches!(mapped, CallOutcome::Erased(m) if m == ERASED_ANSWER));
    }

    /// An empty shared slot is not "no such key". A call whose answer is
    /// that subject's blob is a missing prerequisite, not a recorded
    /// success. The same copy, once installed, is an erasure.
    #[test]
    fn an_empty_shared_slot_does_not_record_a_subject_blob_as_success() {
        let master = kronik_privacy::MasterKey::from_bytes([1; 32]).unwrap();
        let own = kronik_privacy::sealer::Sealer::new(std::sync::Arc::new(
            kronik_privacy::keystore::Keystore::open_memory(&master).unwrap(),
        ));
        let version = own
            .blob_keys(
                "user:1",
                &|bytes| {
                    bytes.fill(3);
                    Ok(())
                },
                1,
            )
            .unwrap()
            .key_version;
        own.erase("user:1", 2).unwrap();
        let blob = pb::BlobRef {
            hash: format!("b3s:{}", "ab".repeat(32)),
            size: 4,
            subject: Some("user:1".into()),
            key_version: version,
        };
        let slot = std::sync::Arc::new(kronik_privacy::sealer::KeystoreSlot::default());
        let shard = kronik_privacy::sealer::Sealer::shared(slot.clone());
        let prerequisite = Err(GateError::Prerequisite(ErrorCode::Unavailable));
        assert_eq!(erased_subject_blob(&shard, &blob), prerequisite);
        let outcome = pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Blob(blob.clone())),
                }),
            })),
            ..Default::default()
        };
        assert!(matches!(
            map_call_outcome(outcome.clone(), |b| erased_subject_blob(&shard, b)),
            Err(GateError::Prerequisite(ErrorCode::Unavailable))
        ));
        let backup = own.keystore().unwrap().export_backup([9; 24]).unwrap();
        slot.set(std::sync::Arc::new(
            kronik_privacy::keystore::Keystore::copy_of_backup(&master, &backup).unwrap(),
        ));
        assert_eq!(erased_subject_blob(&shard, &blob), Ok(true));
        assert!(matches!(
            map_call_outcome(outcome, |b| erased_subject_blob(&shard, b)),
            Ok(CallOutcome::Erased(m)) if m == ERASED_ANSWER
        ));
        assert_eq!(
            erased_subject_blob(&kronik_privacy::sealer::Sealer::plain(), &blob),
            Ok(false)
        );
    }

    #[test]
    fn unsafe_successful_legacy_cleanup_is_refused_and_a_safe_one_is_kept() {
        let secrets = [("S", b"ab".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::CallEffectRequest {
            to: Some(pb::ActorRef {
                kind: "worker".into(),
                key: "destination".into(),
            }),
            msg: Some(test_message(b"safe")),
            compensate: Some(test_message(b"ab")),
            message_id: "original-delivery".into(),
            ..Default::default()
        };
        let original = pb::EffectRecord {
            kind: "actor.call".into(),
            ordinal: 2,
            target: "actor:worker/destination".into(),
            status: pb::EffectStatus::Ok as i32,
            fingerprint: crate::scrub::legacy_call_source_fingerprint(&source).unwrap(),
            request: Some(pb::Sealable::new_plain(None, source.encode_to_vec())),
            response: Some(pb::Sealable::new_plain(
                None,
                pb::CallEffectResponse {
                    reply: Some(test_message(b"safe reply")),
                    ..Default::default()
                }
                .encode_to_vec(),
            )),
            ..Default::default()
        };
        assert!(matches!(
            legacy_call_disclosure(original.clone(), source.clone(), &matcher),
            Err(GateError::Prerequisite(ErrorCode::Unavailable))
        ));
        // A successful call whose message holds the secret and whose
        // compensation does not: the compensation is kept as it is, and the
        // receipt is projected.
        let source = pb::CallEffectRequest {
            msg: Some(test_message(b"ab")),
            compensate: Some(test_message(b"safe")),
            ..source
        };
        let original = pb::EffectRecord {
            fingerprint: crate::scrub::legacy_call_source_fingerprint(&source).unwrap(),
            request: Some(pb::Sealable::new_plain(None, source.encode_to_vec())),
            ..original
        };
        let bytes = original.encode_to_vec();
        let (projection, cleanup) =
            legacy_call_disclosure(original.clone(), source, &matcher).unwrap();
        assert_eq!(cleanup, Some(test_message(b"safe")));
        assert_eq!(
            projection.status,
            pb::EffectStatus::HostRedactionFailure as i32
        );
        assert_eq!(projection.fingerprint, original.fingerprint);
        assert!(projection.callee_source.is_none() && projection.observed_callee_status.is_none());
        let projected_request = pb::CallEffectRequest::decode(
            effect_plain_payload(projection.request.as_ref()).unwrap(),
        )
        .unwrap();
        assert!(projected_request.compensate.is_none());
        assert_eq!(original.encode_to_vec(), bytes);
    }

    fn legacy_http_record(
        source: &pb::HttpEffectRequest,
        status: pb::EffectStatus,
        response: Option<pb::HttpEffectResponse>,
    ) -> pb::EffectRecord {
        pb::EffectRecord {
            kind: "http.fetch".into(),
            status: status as i32,
            ordinal: 3,
            target: format!(
                "http:{}",
                kronik_effects::http::parse_url(&source.url).unwrap().host
            ),
            fingerprint: legacy_http_fingerprint(source).unwrap(),
            request: Some(pb::Sealable::new_plain(None, source.encode_to_vec())),
            response: response
                .map(|response| pb::Sealable::new_plain(None, response.encode_to_vec())),
            ..Default::default()
        }
    }

    #[test]
    fn legacy_projection_withholds_the_free_capability_host_without_rewriting_source_identity() {
        let secrets = [("S", b"ab".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::HttpEffectRequest {
            method: "GET".into(),
            url: "https://ab.example/".into(),
            ..Default::default()
        };
        let original = legacy_http_record(
            &source,
            pb::EffectStatus::Ok,
            Some(pb::HttpEffectResponse {
                status: 200,
                body: b"ok".to_vec(),
                ..Default::default()
            }),
        );
        assert_eq!(original.target, "http:ab.example");
        let projected = legacy_http_disclosure(original.clone(), &source, &matcher).unwrap();
        assert_eq!(
            projected.status,
            pb::EffectStatus::HostRedactionFailure as i32
        );
        assert_eq!(projected.target, "http:[withheld]");
        assert_eq!(projected.fingerprint, original.fingerprint);
        let response = pb::HttpEffectResponse::decode(
            effect_plain_payload(projected.response.as_ref()).unwrap(),
        )
        .unwrap();
        assert_eq!(response.status, 200);
    }

    #[test]
    fn legacy_original_uppercase_host_match_is_not_hidden_by_canonical_fingerprinting() {
        let secrets = [("host", b"ABC".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::HttpEffectRequest {
            method: "GET".into(),
            url: "https://ABC.example/".into(),
            ..Default::default()
        };
        let original = legacy_http_record(
            &source,
            pb::EffectStatus::Ok,
            Some(pb::HttpEffectResponse {
                status: 200,
                body: b"ok".to_vec(),
                ..Default::default()
            }),
        );
        assert_eq!(original.target, "http:abc.example");
        let mut lower = source.clone();
        lower.url = "https://abc.example/".into();
        assert_eq!(
            legacy_http_fingerprint(&source).unwrap(),
            legacy_http_fingerprint(&lower).unwrap()
        );
        let projection = legacy_http_disclosure(original.clone(), &source, &matcher).unwrap();
        assert_eq!(
            projection.status,
            pb::EffectStatus::HostRedactionFailure as i32
        );
        assert_eq!(projection.target, "http:[withheld]");
        assert_eq!(projection.fingerprint, original.fingerprint);
    }

    #[test]
    fn legacy_literal_marker_occurrence_is_not_a_generated_marker_exemption() {
        let secrets = [("marker", b"[secret:marker]".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        for in_request in [false, true] {
            let source = pb::HttpEffectRequest {
                method: "POST".into(),
                url: "http://h/".into(),
                body: if in_request {
                    b"[secret:marker]".to_vec()
                } else {
                    Vec::new()
                },
                ..Default::default()
            };
            let original = legacy_http_record(
                &source,
                pb::EffectStatus::Ok,
                Some(pb::HttpEffectResponse {
                    status: 201,
                    body: if in_request {
                        Vec::new()
                    } else {
                        b"[secret:marker]".to_vec()
                    },
                    ..Default::default()
                }),
            );
            let projected = legacy_http_disclosure(original.clone(), &source, &matcher).unwrap();
            assert_eq!(
                projected.status,
                pb::EffectStatus::HostRedactionFailure as i32
            );
            assert_eq!(projected.fingerprint, original.fingerprint);
            let response = pb::HttpEffectResponse::decode(
                effect_plain_payload(projected.response.as_ref()).unwrap(),
            )
            .unwrap();
            assert_eq!(response.status, 201);
            assert_eq!(response.body, WITHHELD_EFFECT_BODY);
        }
    }

    #[test]
    fn legacy_missing_ok_response_is_unknown_not_proof_or_empty_success() {
        let secrets = [("T", b"true".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::HttpEffectRequest {
            method: "GET".into(),
            url: "http://h/".into(),
            ..Default::default()
        };
        let original = legacy_http_record(&source, pb::EffectStatus::Ok, None);
        assert!(matches!(
            legacy_http_disclosure(original, &source, &matcher),
            Err(GateError::Prerequisite(ErrorCode::SecretUnavailable))
        ));
    }

    #[test]
    fn legacy_nonwire_error_projection_does_not_invent_an_http_response() {
        let secrets = [("T", b"true".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let source = pb::HttpEffectRequest {
            method: "GET".into(),
            url: "http://h/".into(),
            ..Default::default()
        };
        for status in [pb::EffectStatus::Network, pb::EffectStatus::Denied] {
            let mut original = legacy_http_record(&source, status, None);
            original.error = "true".into();
            let projected = legacy_http_disclosure(original.clone(), &source, &matcher).unwrap();
            assert_eq!(
                projected.status,
                pb::EffectStatus::HostRedactionFailure as i32
            );
            assert!(projected.response.is_none());
            assert_eq!(original.status, status as i32);
            assert_eq!(original.error, "true");
        }
    }

    #[test]
    fn inline_postwire_redaction_failure_keeps_actual_status_and_original_subject() {
        let secrets = [("A", b"a".as_slice())];
        let matcher = CompiledScrubber::new(&secrets, 1024).unwrap();
        let mut record = pb::EffectRecord::default();
        let outcome = prepare_inline_fetch_response(
            &mut record,
            &Some("subject".into()),
            pb::HttpEffectResponse {
                status: 206,
                body: b"a".to_vec(),
                ..Default::default()
            },
            &matcher,
            0,
        )
        .unwrap();
        assert!(matches!(outcome, FetchOutcome::HostRedactionFailure));
        assert_eq!(record.status, pb::EffectStatus::HostRedactionFailure as i32);
        assert_eq!(
            record.response.as_ref().unwrap().subject.as_deref(),
            Some("subject")
        );
        let response =
            pb::HttpEffectResponse::decode(effect_plain_payload(record.response.as_ref()).unwrap())
                .unwrap();
        assert_eq!(response.status, 206);
        assert_eq!(response.body, WITHHELD_EFFECT_BODY);
    }

    #[test]
    fn effect_references_keep_legacy_wire_and_roundtrip_wide_versions() {
        for version in [
            kronik_proto::secret::LEGACY_SECRET_VERSION_MAX,
            kronik_proto::secret::LEGACY_SECRET_VERSION_MAX + 1,
            kronik_proto::secret::MAX_SECRET_VERSION,
        ] {
            let reference = secret_ref(
                kronik_privacy::SecretMeta {
                    name: "k".into(),
                    version,
                    version_hash: vec![7; 16],
                    created_wall_ms: 0,
                },
                String::new(),
            )
            .unwrap();
            assert_eq!(reference.resolved_version().unwrap(), version);
            if version == kronik_proto::secret::LEGACY_SECRET_VERSION_MAX {
                let mut legacy = vec![0x0a, 1, b'k', 0x18, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x22, 16];
                legacy.extend_from_slice(&[7; 16]);
                assert_eq!(reference.encode_to_vec(), legacy);
            } else {
                assert_eq!(reference.version, 0);
                assert_eq!(reference.wide_version, version);
            }
            let reveal = pb::RevealEffectRequest {
                secret: Some(reference.clone()),
            };
            let decoded =
                pb::RevealEffectRequest::decode(reveal.encode_to_vec().as_slice()).unwrap();
            assert_eq!(decoded.secret.unwrap().resolved_version().unwrap(), version);
            let crypto = pb::CryptoEffectRequest {
                algorithm: "hmac-sha256".into(),
                secret: Some(reference.clone()),
                data_hash: vec![1; 32],
            };
            let decoded =
                pb::CryptoEffectRequest::decode(crypto.encode_to_vec().as_slice()).unwrap();
            assert_eq!(decoded.secret.unwrap().resolved_version().unwrap(), version);
            let http = pb::HttpEffectRequest {
                method: "GET".into(),
                url: "https://example.com".into(),
                headers: vec![pb::HttpEffectHeader {
                    name: "authorization".into(),
                    value: Some(pb::http_effect_header::Value::Secret(reference)),
                }],
                body: Vec::new(),
                ..Default::default()
            };
            let decoded = pb::HttpEffectRequest::decode(http.encode_to_vec().as_slice()).unwrap();
            let Some(pb::http_effect_header::Value::Secret(reference)) = &decoded.headers[0].value
            else {
                panic!("missing HTTP secret identity");
            };
            assert_eq!(reference.resolved_version().unwrap(), version);
        }
        for version in [0, kronik_proto::secret::MAX_SECRET_VERSION + 1] {
            assert!(
                secret_ref(
                    kronik_privacy::SecretMeta {
                        name: "k".into(),
                        version,
                        version_hash: vec![7; 16],
                        created_wall_ms: 0,
                    },
                    String::new()
                )
                .is_err()
            );
        }
    }
}

#[cfg(test)]
mod too_large_limit_tests {
    use super::{outcome_of_fetch, record_fit_error};
    use kronik_proto::log::v1 as pb;
    use kronik_runtime::FetchOutcome;

    fn recorded(error: &str) -> pb::EffectRecord {
        pb::EffectRecord {
            status: pb::EffectStatus::TooLarge as i32,
            error: error.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_recorded_too_large_keeps_the_limit_the_error_names() {
        let bytes = crate::record_budget::EffectBytes::new(33_554_432);
        let sent = bytes.exceeded(true);
        let unsent = bytes.exceeded(false);
        let fit = record_fit_error(4096);
        let cases = [
            ("the response exceeds 32 bytes", Some(32u64)),
            (
                "the response exceeds 100 bytes, what is left of the turn's record",
                Some(100),
            ),
            (sent.as_str(), Some(33_554_432)),
            (unsent.as_str(), Some(33_554_432)),
            (fit.as_str(), Some(4096)),
            (
                "the response does not fit in what is left of the turn's record",
                None,
            ),
        ];
        for (error, limit) in cases {
            assert_eq!(
                outcome_of_fetch(&recorded(error)).unwrap(),
                FetchOutcome::TooLarge(limit),
                "{error}"
            );
        }
    }
}
