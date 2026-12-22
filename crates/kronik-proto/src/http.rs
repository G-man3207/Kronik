//! Reading the request line and ingress key of a [`pb::HttpInput`].
//!
//! A request with a subject keeps them in sealable fields (`sealed_path`,
//! `sealed_query`, `Param.sealed_value`, I9); older records and requests
//! without a subject keep them in the plain fields. These helpers read
//! whichever is set. A value still sealed reads as `[sealed]`: callers that
//! need the plaintext unseal the input first (the host for the guest, the
//! API's redaction for callers allowed to see it).

use crate::Record;
use crate::log::v1 as pb;

/// Keystore owner for credentials without an application subject (ADR 0231).
/// The space is outside the subject alphabet.
pub const CREDENTIAL_OWNER: &str = "kronik:credential headers";

/// An application subject, never the installation's credential key.
pub fn header_subject(headers: &[pb::Header]) -> Option<&str> {
    headers.iter().find_map(|h| {
        h.value
            .as_ref()?
            .subject
            .as_deref()
            .filter(|s| *s != CREDENTIAL_OWNER)
    })
}

impl Record {
    /// A gateway request, including an open turn or a staged rebase.
    pub fn http_input(&self) -> Option<&pb::HttpInput> {
        let input = match self {
            Record::TurnBegin(t) => t.input.as_ref()?,
            _ => self.turn()?.input.as_ref()?,
        };
        match input.kind.as_ref()? {
            pb::input::Kind::Http(h) => Some(h),
            _ => None,
        }
    }

    /// Mutable counterpart of [`Record::http_input`] for segment rewrites.
    pub fn http_input_mut(&mut self) -> Option<&mut pb::HttpInput> {
        let input = match self {
            Record::TurnBegin(t) => t.input.as_mut()?,
            _ => self.turn_mut()?.input.as_mut()?,
        };
        match input.kind.as_mut()? {
            pb::input::Kind::Http(h) => Some(h),
            _ => None,
        }
    }

    /// A plain ingress key that an older writer left outside the header.
    /// Legal on read, never on a new append.
    pub fn plain_ingress_subject(&self) -> Option<&str> {
        let h = self.http_input()?;
        if h.idempotency_key.is_empty() {
            return None;
        }
        h.subject()
    }
}

/// What a still-sealed value reads as.
pub const SEALED: &str = "[sealed]";

fn text(s: &pb::Sealable) -> String {
    match &s.value {
        Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
        Some(pb::sealable::Value::Sealed(_)) => SEALED.to_owned(),
        None => String::new(),
    }
}

impl pb::HttpInput {
    /// The gateway tags the entire request, including an empty body.
    pub fn subject(&self) -> Option<&str> {
        let body = match self.body.as_ref().and_then(|b| b.value.as_ref()) {
            Some(pb::body::Value::Inline(s)) => s.subject.as_deref(),
            Some(pb::body::Value::Blob(b)) => b.subject.as_deref(),
            None => None,
        };
        body.or_else(|| header_subject(&self.headers))
            .or_else(|| self.sealed_path.as_ref()?.subject.as_deref())
            .or_else(|| self.sealed_query.as_ref()?.subject.as_deref())
            .or_else(|| {
                self.params
                    .iter()
                    .find_map(|p| p.sealed_value.as_ref()?.subject.as_deref())
            })
    }

    /// The selected header, not a header of the same name on a connection
    /// open, preview, or request for which deduplication was not requested.
    pub fn ingress_header(&self) -> Option<&pb::Sealable> {
        self.headers
            .get(self.idempotency_header? as usize)?
            .value
            .as_ref()
    }

    /// The ingress key for display after the headers have been redacted.
    pub fn idempotency_key_text(&self) -> String {
        self.ingress_header()
            .map_or_else(|| self.idempotency_key.clone(), text)
    }

    /// The request path.
    pub fn path_text(&self) -> String {
        self.sealed_path
            .as_ref()
            .map_or_else(|| self.path.clone(), text)
    }

    /// The query string (without `?`).
    pub fn query_text(&self) -> String {
        self.sealed_query
            .as_ref()
            .map_or_else(|| self.query.clone(), text)
    }

    /// The route parameters as (name, value), in pattern order.
    pub fn param_values(&self) -> Vec<(String, String)> {
        self.params
            .iter()
            .map(|p| {
                let value = p
                    .sealed_value
                    .as_ref()
                    .map_or_else(|| p.value.clone(), text);
                (p.name.clone(), value)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use prost::Message as _;

    /// A record written before the sealable fields existed (path, query and
    /// params plain): the committed bytes decode, the readers return the
    /// plain fields, and the encoder still writes exactly them (I16).
    /// Fixture: `tests/fixtures/http-input-v1.hex`.
    #[test]
    fn records_from_before_sealable_fields_read_their_plain_fields() {
        let bytes =
            crate::unhex(include_str!("../tests/fixtures/http-input-v1.hex").trim()).unwrap();
        let h = pb::HttpInput::decode(bytes.as_slice()).unwrap();
        assert_eq!(h.path_text(), "/counter/a/increment");
        assert_eq!(h.query_text(), "email=a%40example.com");
        assert_eq!(
            h.param_values(),
            vec![
                ("key".to_owned(), "a".to_owned()),
                ("op".to_owned(), "increment".to_owned())
            ]
        );
        assert!(h.sealed_path.is_none() && h.sealed_query.is_none());
        assert_eq!(h.encode_to_vec(), bytes);
    }

    #[test]
    fn sealable_fields_win_and_sealed_values_stay_hidden() {
        let mut h = pb::HttpInput {
            path: String::new(),
            sealed_path: Some(pb::Sealable::new_plain(
                Some("user:1".into()),
                "/notes/carol%40example.com",
            )),
            sealed_query: Some(pb::Sealable::new_plain(
                Some("user:1".into()),
                "reset_token=rt-5f3a9c",
            )),
            params: vec![pb::Param {
                name: "key".into(),
                value: String::new(),
                sealed_value: Some(pb::Sealable::new_plain(
                    Some("user:1".into()),
                    "carol@example.com",
                )),
            }],
            ..Default::default()
        };
        assert_eq!(h.path_text(), "/notes/carol%40example.com");
        assert_eq!(h.query_text(), "reset_token=rt-5f3a9c");
        assert_eq!(h.param_values()[0].1, "carol@example.com");
        if let Some(s) = h.sealed_query.as_mut() {
            s.value = Some(pb::sealable::Value::Sealed(pb::Sealed::default()));
        }
        assert_eq!(h.query_text(), SEALED);
    }
}
