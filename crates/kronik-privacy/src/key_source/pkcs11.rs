//! Trusted PKCS#11 configuration goes only to the isolated, one-shot helper.
use std::path::Path;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kronik_core::env::{Env, ProcessSpec, SensitiveProcessRequest, Stdio};
use kronik_keyhelper_protocol::{self as protocol, LIMIT, PURPOSE, Request, SCHEMA, is_hex};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    Wrapped,
    config::{Pkcs11, Probe},
};

const PAYLOAD_SCHEMA: &str = "kronik.pkcs11/envelope/v1";
const CONFIG: &str = "PKCS11_CONFIG";
const PROTOCOL: &str = "PKCS11_PROTOCOL";

fn path(value: &Path) -> bool {
    value.to_str().is_some_and(protocol::is_path)
}

fn probe(value: &Probe) -> protocol::Probe<'_> {
    protocol::Probe {
        nonce: &value.nonce,
        ciphertext: &value.ciphertext,
    }
}

/// The fields every request carries; the caller adds its operation's own.
fn identity<'a>(cfg: &'a Pkcs11, op: &'a str) -> Option<Request<'a>> {
    Some(Request {
        schema: SCHEMA,
        op,
        module: cfg.module.to_str()?.into(),
        module_sha256: &cfg.module_sha256,
        manufacturer: cfg.manufacturer.as_str().into(),
        model: cfg.model.as_str().into(),
        serial: cfg.serial.as_str().into(),
        key_id: &cfg.key_id,
        key_version: cfg.key_version.as_str().into(),
        purpose: PURPOSE.into(),
        probe: None,
        plaintext: None,
        nonce: None,
        ciphertext: None,
    })
}

pub(crate) fn check(cfg: &Pkcs11, require_probe: bool) -> Result<(), String> {
    if !path(&cfg.helper_path)
        || !path(&cfg.pin_file)
        || !identity(cfg, "enroll").is_some_and(|r| r.identity_is_valid())
        || (require_probe && cfg.probe.is_none())
        || cfg.probe.as_ref().is_some_and(|p| !probe(p).is_valid())
    {
        return Err(CONFIG.into());
    }
    Ok(())
}

pub(crate) fn key_ref(cfg: &Pkcs11) -> Result<String, String> {
    check(cfg, true)?;
    let probe = cfg.probe.as_ref().ok_or(CONFIG)?;
    let mut hash = blake3::Hasher::new();
    hash.update(b"kronik.pkcs11/identity/v1\0");
    // Deployment integrity changes must not change cryptographic key identity.
    for field in [
        &cfg.manufacturer,
        &cfg.model,
        &cfg.serial,
        &cfg.key_id,
        &cfg.key_version,
        &probe.nonce,
        &probe.ciphertext,
    ] {
        hash.update(&(field.len() as u32).to_be_bytes());
        hash.update(field.as_bytes());
    }
    Ok(format!("pkcs11:b3:{}", hash.finalize().to_hex()))
}

fn response<'a>(bytes: &'a [u8], op: &str) -> Result<protocol::Response<'a>, String> {
    protocol::Response::parse(bytes, op).map_err(|code| {
        match code {
            protocol::Error::Protocol => PROTOCOL,
            protocol::Error::Resource => "PKCS11_RESOURCE",
            protocol::Error::Pin => "PKCS11_PIN",
            protocol::Error::Module => "PKCS11_MODULE",
            protocol::Error::Token => "PKCS11_TOKEN",
            protocol::Error::Key => "PKCS11_KEY",
            protocol::Error::Attributes => "PKCS11_ATTRIBUTES",
            protocol::Error::Authentication => "PKCS11_AUTHENTICATION",
            protocol::Error::Provider => "PKCS11_PROVIDER",
        }
        .into()
    })
}

fn request<'a>(cfg: &'a Pkcs11, op: &'a str) -> Result<Request<'a>, String> {
    check(cfg, op != "enroll")?;
    identity(cfg, op).ok_or_else(|| CONFIG.into())
}

fn serialize(request: &Request<'_>) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(LIMIT));
    protocol::write(request, &mut *bytes).map_err(|_| CONFIG)?;
    Ok(bytes)
}

async fn exchange(
    env: &Env,
    cfg: &Pkcs11,
    request: &Request<'_>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let stdin = serialize(request)?;
    // ProcessRunner returns only after exit AND reap; never parse a live child's output.
    env.procs
        .exchange(SensitiveProcessRequest {
            spec: ProcessSpec {
                program: cfg.helper_path.clone(),
                args: Vec::new(),
                env: Vec::new(),
                cwd: None,
                stdout: Stdio::Null,
                stderr: Stdio::Null,
            },
            stdin,
            pin_file: cfg.pin_file.clone(),
            timeout: Duration::from_secs(10),
        })
        .await
        .map_err(|_| "PKCS11_UNAVAILABLE".into())
}

fn decode_seed(value: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if !is_hex(value, 32) {
        return Err(PROTOCOL.into());
    }
    let mut output = Zeroizing::new(vec![0u8; 32]);
    for (out, pair) in output.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let nibble = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *out = nibble(pair[0]) * 16 + nibble(pair[1]);
    }
    Ok(output)
}

pub(crate) async fn enroll(env: &Env, cfg: &Pkcs11) -> Result<Probe, String> {
    check(cfg, false)?;
    if let Some(enrolled) = &cfg.probe {
        // A wrap verifies the enrollment-domain probe inside the helper before encrypting.
        // Never replace a configured probe with a new key's successful enrollment.
        let public = Zeroizing::new(crate::hex(&protocol::PROBE_PLAINTEXT));
        let mut req = request(cfg, "wrap")?;
        req.probe = Some(probe(enrolled));
        req.plaintext = Some(&public);
        let bytes = exchange(env, cfg, &req).await?;
        response(&bytes, "wrap")?;
        return Ok(enrolled.clone());
    }
    let req = request(cfg, "enroll")?;
    let bytes = exchange(env, cfg, &req).await?;
    let sealed = response(&bytes, "enroll")?.probe.ok_or(PROTOCOL)?;
    Ok(Probe {
        nonce: sealed.nonce.into(),
        ciphertext: sealed.ciphertext.into(),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload<'a> {
    schema: &'a str,
    nonce: &'a str,
    ciphertext: &'a str,
}

fn payload(bytes: &[u8]) -> Result<Payload<'_>, String> {
    if bytes.contains(&b'\\') {
        return Err(PROTOCOL.into());
    }
    let p: Payload<'_> = serde_json::from_slice(bytes).map_err(|_| PROTOCOL)?;
    if p.schema != PAYLOAD_SCHEMA || !is_hex(p.nonce, 12) || !is_hex(p.ciphertext, 48) {
        return Err(PROTOCOL.into());
    }
    Ok(p)
}

fn ciphertext(cfg: &Pkcs11, wrapped: &Wrapped) -> Result<Vec<u8>, String> {
    check(cfg, true)?;
    if wrapped.schema != "kronik.wrapped-key/v1"
        || wrapped.source != "pkcs11"
        || wrapped.key != key_ref(cfg)?
        || wrapped.key_version != cfg.key_version
        || wrapped.aad != PURPOSE
        || wrapped.ciphertext.len() > LIMIT
    {
        return Err(PROTOCOL.into());
    }
    let bytes = STANDARD.decode(&wrapped.ciphertext).map_err(|_| PROTOCOL)?;
    if STANDARD.encode(&bytes) != wrapped.ciphertext {
        return Err(PROTOCOL.into());
    }
    payload(&bytes)?;
    Ok(bytes)
}

pub(crate) fn validate_wrapped(cfg: &Pkcs11, wrapped: &Wrapped) -> Result<(), String> {
    ciphertext(cfg, wrapped).map(|_| ())
}

pub(crate) async fn encrypt(
    env: &Env,
    cfg: &Pkcs11,
    seed: &[u8; 32],
    aad: &[u8],
) -> Result<Wrapped, String> {
    check(cfg, true)?;
    if aad != PURPOSE.as_bytes() {
        return Err(PROTOCOL.into());
    }
    let enrolled = cfg.probe.as_ref().ok_or(CONFIG)?;
    let plaintext = Zeroizing::new(crate::hex(seed));
    let mut req = request(cfg, "wrap")?;
    req.probe = Some(probe(enrolled));
    req.plaintext = Some(&plaintext);
    let bytes = exchange(env, cfg, &req).await?;
    let result = response(&bytes, "wrap")?;
    let payload = Payload {
        schema: PAYLOAD_SCHEMA,
        nonce: result.nonce.ok_or(PROTOCOL)?,
        ciphertext: result.ciphertext.ok_or(PROTOCOL)?,
    };
    let encoded = serde_json::to_vec(&payload).map_err(|_| PROTOCOL)?;
    Ok(Wrapped {
        schema: "kronik.wrapped-key/v1".into(),
        source: "pkcs11".into(),
        key: key_ref(cfg)?,
        key_version: cfg.key_version.clone(),
        ciphertext: STANDARD.encode(encoded),
        aad: PURPOSE.into(),
        created_wall_ms: env.clock.wall_ms(),
    })
}

pub(crate) async fn decrypt(
    env: &Env,
    cfg: &Pkcs11,
    wrapped: &Wrapped,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let decoded = ciphertext(cfg, wrapped)?;
    let payload = payload(&decoded)?;
    let mut req = request(cfg, "unwrap")?;
    req.nonce = Some(payload.nonce);
    req.ciphertext = Some(payload.ciphertext);
    let bytes = exchange(env, cfg, &req).await?;
    decode_seed(response(&bytes, "unwrap")?.plaintext.ok_or(PROTOCOL)?)
}

#[cfg(test)]
pub(super) mod tests;
