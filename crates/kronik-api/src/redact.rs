//! How the API shows user data (docs/design/m8-privacy.md §5): one helper,
//! [`render_sealable`], so the JSON API, MCP (which calls the API) and the
//! CLI agree.
//!
//! - Credential headers read `[redacted]` for everyone, even in `off` mode.
//!   Other plain values are shown as recorded.
//! - Sealed values are unsealed for callers with `pii:read`; others see
//!   `[sealed]`.
//! - Values of an erased subject are `[erased]` for every caller; a value
//!   whose key this keystore lacks is `[unreadable:<subject>]` (only callers
//!   with `pii:read` get that far).
//! - Callers without `pii:read` never see a subject id: [`redact`] drops
//!   the subject of every value for them, and [`redact_turn`] that of every
//!   blob reference (M26 §9.5; its keyed hash reveals nothing) and of a
//!   connection accept (M24 §12).

use kronik_privacy::sealer::{Opened, Sealer};
use kronik_proto::log::v1 as pb;

/// What the API shows for one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rendered {
    Value(Vec<u8>),
    Sealed,
    Erased,
    Unreadable(String),
}

impl Rendered {
    /// The bytes the JSON shows: the value, or its placeholder text.
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Rendered::Value(v) => v,
            Rendered::Sealed => kronik_proto::http::SEALED.as_bytes().to_vec(),
            Rendered::Erased => b"[erased]".to_vec(),
            Rendered::Unreadable(s) => format!("[unreadable:{s}]").into_bytes(),
        }
    }
}

/// One value for a caller that may (`pii`) or may not read personal data.
pub fn render_sealable(s: &pb::Sealable, sealer: &Sealer, pii: bool) -> Rendered {
    let sealed = matches!(s.value, Some(pb::sealable::Value::Sealed(_)));
    let subject = s.subject.clone().unwrap_or_default();
    match sealer.open(s) {
        Opened::Erased { .. } => Rendered::Erased,
        _ if sealed && !pii => Rendered::Sealed,
        Opened::Value(v) => Rendered::Value(v.into_owned()),
        Opened::Unreadable { .. } => Rendered::Unreadable(subject),
    }
}

/// Replaces a value with what the caller may see, as a plain value, so the
/// existing renderers show it unchanged. Without `pii` the subject goes
/// too, sealed or not.
pub fn redact(s: &mut pb::Sealable, sealer: &Sealer, pii: bool) {
    if !matches!(s.value, Some(pb::sealable::Value::Plain(_)) | None) {
        let shown = render_sealable(s, sealer, pii).into_bytes();
        s.value = Some(pb::sealable::Value::Plain(shown));
    }
    if !pii {
        s.subject = None;
    }
}

/// Whether a value is sealed for an erased subject: `history`, which
/// shows no values, marks such writes `[erased]`.
pub fn is_erased(s: &pb::Sealable, sealer: &Sealer) -> bool {
    matches!(s.value, Some(pb::sealable::Value::Sealed(_)))
        && matches!(sealer.open(s), Opened::Erased { .. })
}

fn redact_headers(headers: &mut [pb::Header], mut copied_key: Option<&mut String>) {
    for h in headers {
        if kronik_core::http::credential_header(&h.name)
            && let Some(s) = &mut h.value
        {
            if let Some(key) = copied_key.as_deref_mut()
                && !key.is_empty()
                && s.plain() == Some(key.as_bytes())
            {
                *key = "[redacted]".into();
            }
            if s.subject.as_deref() == Some(kronik_proto::http::CREDENTIAL_OWNER) {
                s.subject = None;
            }
            s.value = Some(pb::sealable::Value::Plain(b"[redacted]".to_vec()));
        }
    }
}

fn redact_request(i: &mut pb::Input) {
    match &mut i.kind {
        Some(pb::input::Kind::Http(h)) => {
            redact_headers(&mut h.headers, Some(&mut h.idempotency_key));
        }
        Some(pb::input::Kind::Connection(pb::ConnectionInput {
            event: Some(pb::connection_input::Event::Open(o)),
            ..
        })) => {
            if let Some(h) = &mut o.request {
                redact_headers(&mut h.headers, None);
            }
        }
        _ => {}
    }
}

/// [`redact`] for every value of a turn record; without `pii` the blob
/// references and a connection accept lose their subject too, as the
/// connections API drops it (#1517).
pub fn redact_turn(t: &mut pb::TurnRecord, sealer: &Sealer, pii: bool) {
    if let Some(pb::input::Kind::Http(h)) = t.input.as_mut().and_then(|i| i.kind.as_mut()) {
        // Never render the leftover string of an erased legacy request.
        if h.subject().is_some() && (!pii || sealer.migrate_ingress_key(h).is_err()) {
            h.idempotency_key.clear();
        }
    }
    if let Some(i) = &mut t.input {
        redact_request(i);
    }
    match t.outcome.as_mut().and_then(|o| o.output.as_mut()) {
        Some(pb::outcome::Output::Http(h)) => redact_headers(&mut h.headers, None),
        Some(pb::outcome::Output::Accept(a)) => redact_headers(&mut a.headers, None),
        _ => {}
    }
    kronik_proto::sealables::turn_mut(t, &mut |s| redact(s, sealer, pii));
    if !pii {
        kronik_proto::blobs::turn_mut(t, &mut |r| r.subject = None);
        if let Some(pb::outcome::Output::Accept(a)) =
            t.outcome.as_mut().and_then(|o| o.output.as_mut())
        {
            a.subject = None;
        }
    }
}

/// [`redact`] for every value of an input.
pub fn redact_input(i: &mut pb::Input, sealer: &Sealer, pii: bool) {
    redact_request(i);
    kronik_proto::sealables::input_mut(Some(i), &mut |s| redact(s, sealer, pii));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_values_show_as_recorded_and_sealed_ones_need_pii_read() {
        let sealer = Sealer::plain();
        let plain = pb::Sealable::new_plain(Some("user:1".into()), b"alice");
        assert_eq!(
            render_sealable(&plain, &sealer, false),
            Rendered::Value(b"alice".to_vec())
        );
        let sealed = pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed {
                key_version: 1,
                nonce: vec![0; 24],
                ciphertext: vec![1, 2, 3],
            })),
        };
        assert_eq!(
            render_sealable(&sealed, &sealer, false).into_bytes(),
            b"[sealed]"
        );
        // Without pii:read no subject id is left, sealed or plain.
        for v in [&sealed, &plain] {
            let mut v = v.clone();
            redact(&mut v, &sealer, false);
            assert_eq!(v.subject, None);
        }
        // A tombstone is erased for everyone.
        let tomb = pb::Sealable {
            subject: Some("user:1".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed {
                key_version: 1,
                nonce: Vec::new(),
                ciphertext: Vec::new(),
            })),
        };
        assert_eq!(render_sealable(&tomb, &sealer, true), Rendered::Erased);
        let mut v = sealed.clone();
        redact(&mut v, &sealer, true);
        assert_eq!(
            v.value,
            Some(pb::sealable::Value::Plain(b"[unreadable:user:1]".to_vec()))
        );
    }

    /// A blob reference keeps its hash and size for every caller, and its
    /// subject only for one with `pii:read` (M26 §9.5).
    #[test]
    fn a_blob_reference_shows_its_subject_only_with_pii_read() {
        let blob = pb::BlobRef {
            hash: format!("b3s:{}", "ab".repeat(32)),
            size: 7,
            subject: Some("user:1".into()),
            key_version: 1,
        };
        let turn = pb::TurnRecord {
            outcome: Some(pb::Outcome {
                output: Some(pb::outcome::Output::Http(pb::HttpResponse {
                    status: 200,
                    body: Some(pb::Body {
                        value: Some(pb::body::Value::Blob(blob.clone())),
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            messages: vec![pb::OutboundMessage {
                msg: Some(pb::Message {
                    blobs: vec![blob.clone()],
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let shown = |pii| {
            let mut t = turn.clone();
            redact_turn(&mut t, &Sealer::plain(), pii);
            let mut refs = Vec::new();
            kronik_proto::blobs::turn(&t, &mut refs);
            refs.into_iter().cloned().collect::<Vec<_>>()
        };
        assert_eq!(shown(true), [blob.clone(), blob.clone()]);
        let hidden = pb::BlobRef {
            subject: None,
            ..blob
        };
        assert_eq!(shown(false), [hidden.clone(), hidden]);
    }
}
