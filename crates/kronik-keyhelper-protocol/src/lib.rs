//! The `kronik.pkcs11/v1` messages between the daemon and `kronik-keyhelper`
//! (ADR 0093): one bounded JSON request, one bounded JSON response. Both
//! processes build, write and check them with this crate only.
use std::borrow::Cow;
use std::io::{Cursor, Write};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SCHEMA: &str = "kronik.pkcs11/v1";
/// The largest request and the largest response, in bytes.
pub const LIMIT: usize = 4096;
pub const PURPOSE: &str = "kronik master v1";
/// What an enrollment probe seals, and what a wrap first unseals it to.
pub const PROBE_PLAINTEXT: [u8; 32] = [0x4b; 32];

/// The code of a refused request: the helper's answer, the daemon's `PKCS11_*` error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Protocol,
    Resource,
    Pin,
    Module,
    Token,
    Key,
    Attributes,
    Authentication,
    Provider,
}

/// The enrolled key-possession probe: an AES-GCM nonce and ciphertext.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe<'a> {
    pub nonce: &'a str,
    pub ciphertext: &'a str,
}

impl Probe<'_> {
    pub fn is_valid(&self) -> bool {
        is_hex(self.nonce, 12) && is_hex(self.ciphertext, 48)
    }
}

/// Canonical hex is borrowed from the input, so an escaped one fails to parse;
/// the public identity strings are decoded from escapes only as needed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request<'a> {
    pub schema: &'a str,
    pub op: &'a str,
    #[serde(borrow)]
    pub module: Cow<'a, str>,
    pub module_sha256: &'a str,
    #[serde(borrow)]
    pub manufacturer: Cow<'a, str>,
    #[serde(borrow)]
    pub model: Cow<'a, str>,
    #[serde(borrow)]
    pub serial: Cow<'a, str>,
    pub key_id: &'a str,
    #[serde(borrow)]
    pub key_version: Cow<'a, str>,
    #[serde(borrow)]
    pub purpose: Cow<'a, str>,
    #[serde(borrow, skip_serializing_if = "Option::is_none")]
    pub probe: Option<Probe<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<&'a str>,
}

impl Request<'_> {
    /// The schema, the purpose, the module and the token and key identity
    /// that every operation carries.
    pub fn identity_is_valid(&self) -> bool {
        self.schema == SCHEMA
            && self.purpose == PURPOSE
            && is_path(&self.module)
            && is_hex(self.module_sha256, 32)
            && text(&self.manufacturer, 32)
            && text(&self.model, 16)
            && text(&self.serial, 16)
            && text(&self.key_version, 128)
            && !self.key_id.is_empty()
            && self.key_id.len() <= 128
            && self.key_id.len().is_multiple_of(2)
            && is_hex(self.key_id, self.key_id.len() / 2)
    }

    /// The identity, and exactly the fields of the request's operation.
    pub fn is_valid(&self) -> bool {
        self.identity_is_valid()
            && match self.op {
                "enroll" => {
                    self.probe.is_none()
                        && self.plaintext.is_none()
                        && self.nonce.is_none()
                        && self.ciphertext.is_none()
                }
                "wrap" => {
                    self.probe.as_ref().is_some_and(Probe::is_valid)
                        && self.plaintext.is_some_and(|p| is_hex(p, 32))
                        && self.nonce.is_none()
                        && self.ciphertext.is_none()
                }
                "unwrap" => {
                    self.probe.is_none()
                        && self.plaintext.is_none()
                        && self.nonce.is_some_and(|n| is_hex(n, 12))
                        && self.ciphertext.is_some_and(|c| is_hex(c, 48))
                }
                _ => false,
            }
    }
}

/// One whole, valid request of at most [`LIMIT`] bytes.
pub fn parse(input: &[u8]) -> Result<Request<'_>, Error> {
    if input.is_empty() || input.len() > LIMIT {
        return Err(Error::Protocol);
    }
    let request: Request<'_> = serde_json::from_slice(input).map_err(|_| Error::Protocol)?;
    if !request.is_valid() {
        return Err(Error::Protocol);
    }
    Ok(request)
}

/// Missing is allowed; an explicit null is not part of the schema.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response<'a> {
    pub schema: &'a str,
    pub ok: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub code: Option<Error>,
    #[serde(
        borrow,
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub probe: Option<Probe<'a>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub nonce: Option<&'a str>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub ciphertext: Option<&'a str>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub plaintext: Option<&'a str>,
}

impl<'a> Response<'a> {
    pub fn success(op: &str, nonce: &'a str, data: &'a str) -> Self {
        Self {
            schema: SCHEMA,
            ok: true,
            code: None,
            probe: (op == "enroll").then_some(Probe {
                nonce,
                ciphertext: data,
            }),
            nonce: (op == "wrap").then_some(nonce),
            ciphertext: (op == "wrap").then_some(data),
            plaintext: (op == "unwrap").then_some(data),
        }
    }

    pub fn failure(code: Error) -> Self {
        Self {
            schema: SCHEMA,
            ok: false,
            code: Some(code),
            probe: None,
            nonce: None,
            ciphertext: None,
            plaintext: None,
        }
    }

    /// The successful answer to `op`, with exactly its fields; a refusal is
    /// its code, and anything else [`Error::Protocol`].
    pub fn parse(bytes: &'a [u8], op: &str) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > LIMIT || bytes.contains(&b'\\') {
            return Err(Error::Protocol);
        }
        let response: Self = serde_json::from_slice(bytes).map_err(|_| Error::Protocol)?;
        if response.schema != SCHEMA {
            return Err(Error::Protocol);
        }
        if !response.ok {
            if response.probe.is_some()
                || response.nonce.is_some()
                || response.ciphertext.is_some()
                || response.plaintext.is_some()
            {
                return Err(Error::Protocol);
            }
            return Err(response.code.unwrap_or(Error::Protocol));
        }
        let valid = response.code.is_none()
            && match op {
                "enroll" => {
                    response.probe.as_ref().is_some_and(Probe::is_valid)
                        && response.nonce.is_none()
                        && response.ciphertext.is_none()
                        && response.plaintext.is_none()
                }
                "wrap" => {
                    response.probe.is_none()
                        && response.plaintext.is_none()
                        && response.nonce.is_some_and(|n| is_hex(n, 12))
                        && response.ciphertext.is_some_and(|c| is_hex(c, 48))
                }
                "unwrap" => {
                    response.probe.is_none()
                        && response.nonce.is_none()
                        && response.ciphertext.is_none()
                        && response.plaintext.is_some_and(|p| is_hex(p, 32))
                }
                _ => false,
            };
        if !valid {
            return Err(Error::Protocol);
        }
        Ok(response)
    }
}

/// Writes `message` whole, as at most [`LIMIT`] bytes of JSON, or writes
/// nothing. The fixed buffer cannot reallocate and abandon a copy of a secret.
pub fn write(message: &impl Serialize, mut output: impl Write) -> Result<(), Error> {
    let mut bytes = Zeroizing::new([0u8; LIMIT]);
    let mut cursor = Cursor::new(bytes.as_mut_slice());
    serde_json::to_writer(&mut cursor, message).map_err(|_| Error::Protocol)?;
    let len = cursor.position() as usize;
    output
        .write_all(&bytes[..len])
        .map_err(|_| Error::Protocol)?;
    output.flush().map_err(|_| Error::Protocol)
}

fn text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.chars().all(|c| !c.is_control())
        && value.trim() == value
}

/// Lowercase hex of exactly `bytes` bytes.
pub fn is_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An absolute path to a file, with no `..` component.
pub fn is_path(value: &str) -> bool {
    let path = Path::new(value);
    text(value, 1024)
        && path.is_absolute()
        && path.file_name().is_some()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

#[cfg(test)]
mod tests;
