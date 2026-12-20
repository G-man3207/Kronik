use super::*;

pub(crate) fn config() -> Pkcs11 {
    Pkcs11 {
        helper_path: "/opt/kronik/bin/kronik-keyhelper".into(),
        module: "/opt/hsm/module.so".into(),
        module_sha256: "a1".repeat(32),
        pin_file: "/opt/kronik/private/pin".into(),
        manufacturer: "Example HSM".into(),
        model: "AES model".into(),
        serial: "123456789".into(),
        key_id: "0001".into(),
        key_version: "v1".into(),
        probe: Some(Probe {
            nonce: "ab".repeat(12),
            ciphertext: "cd".repeat(48),
        }),
    }
}

fn envelope(cfg: &Pkcs11) -> Wrapped {
    Wrapped {
        schema: "kronik.wrapped-key/v1".into(),
        source: "pkcs11".into(),
        key: key_ref(cfg).unwrap(),
        key_version: cfg.key_version.clone(),
        ciphertext: STANDARD.encode(include_bytes!(
            "../../../tests/fixtures/pkcs11-envelope-v1.json"
        )),
        aad: PURPOSE.into(),
        created_wall_ms: 1,
    }
}

/// `config()` with an owned PIN file at `dir/pin` (0600) and the shell
/// script `script` as the helper at `dir/helper` (0700).
#[cfg(target_os = "linux")]
fn script_helper(dir: &Path, script: &str) -> Pkcs11 {
    use std::os::unix::fs::PermissionsExt as _;
    let mut cfg = config();
    cfg.helper_path = dir.join("helper");
    cfg.pin_file = dir.join("pin");
    std::fs::write(&cfg.pin_file, b"owned-test-pin\n").unwrap();
    std::fs::set_permissions(&cfg.pin_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&cfg.helper_path, script).unwrap();
    std::fs::set_permissions(&cfg.helper_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    cfg
}

#[test]
fn identity_survives_module_and_helper_security_updates() {
    let cfg = config();
    let expected = key_ref(&cfg).unwrap();
    let mut patched = cfg;
    patched.helper_path = "/new/kronik-keyhelper".into();
    patched.module = "/new/module.so".into();
    patched.module_sha256 = "b2".repeat(32);
    patched.pin_file = "/new/pin".into();
    assert_eq!(key_ref(&patched).unwrap(), expected);
}

#[test]
fn every_trusted_identity_component_and_probe_is_bound() {
    let cfg = config();
    let expected = key_ref(&cfg).unwrap();
    for field in 0..7 {
        let mut changed = config();
        match field {
            0 => changed.manufacturer.push('x'),
            1 => changed.model.push('x'),
            2 => changed.serial.push('x'),
            3 => changed.key_id.push_str("02"),
            4 => changed.key_version.push('x'),
            5 => changed.probe.as_mut().unwrap().nonce = "ef".repeat(12),
            6 => changed.probe.as_mut().unwrap().ciphertext = "ef".repeat(48),
            _ => unreachable!(),
        }
        assert_ne!(key_ref(&changed).unwrap(), expected);
        assert!(validate_wrapped(&changed, &envelope(&cfg)).is_err());
    }
    let mut left = config();
    left.manufacturer = "ab".into();
    left.model = "c".into();
    let mut right = config();
    right.manufacturer = "a".into();
    right.model = "bc".into();
    assert_ne!(key_ref(&left).unwrap(), key_ref(&right).unwrap());
}

#[test]
fn enrollment_is_the_only_operation_allowing_a_missing_probe() {
    let mut cfg = config();
    cfg.probe = None;
    assert!(check(&cfg, false).is_ok());
    assert!(check(&cfg, true).is_err());
    assert!(key_ref(&cfg).is_err());
    assert!(request(&cfg, "enroll").is_ok());
    assert!(request(&cfg, "wrap").is_err());
    assert!(request(&cfg, "unwrap").is_err());
}

#[test]
fn configuration_rejects_noncanonical_hex_and_invalid_public_fields() {
    for field in 0..10 {
        let mut cfg = config();
        match field {
            0 => cfg.module_sha256 = "AB".repeat(32),
            1 => cfg.module_sha256.pop().map(|_| ()).unwrap(),
            2 => cfg.key_id = "001".into(),
            3 => cfg.key_id = "AA".into(),
            4 => cfg.model = "long".repeat(5),
            5 => cfg.serial = " padded".into(),
            6 => cfg.manufacturer.push('\n'),
            7 => cfg.module = "relative.so".into(),
            8 => cfg.helper_path = "/opt/../helper".into(),
            9 => cfg.probe.as_mut().unwrap().nonce = "00".repeat(11),
            _ => unreachable!(),
        }
        assert_eq!(check(&cfg, false).unwrap_err(), CONFIG);
    }
}

#[test]
fn request_preserves_utf8_and_escaped_public_identity_without_secret_transports() {
    let mut cfg = config();
    cfg.manufacturer = "Example \"HSM\" é".into();
    cfg.module = "/opt/hsm/a\"b.so".into();
    let bytes = serialize(&request(&cfg, "unwrap").unwrap()).unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded["manufacturer"], cfg.manufacturer);
    assert_eq!(decoded["module"], cfg.module.to_str().unwrap());
    assert_eq!(decoded["purpose"], PURPOSE);
    assert!(decoded.get("pin_file").is_none());
    assert!(decoded.get("helper_path").is_none());
}

#[test]
fn request_writer_rejects_overflow_without_reallocating_plaintext() {
    let cfg = config();
    let mut req = request(&cfg, "wrap").unwrap();
    let oversized = Zeroizing::new("00".repeat(LIMIT));
    req.plaintext = Some(&oversized);
    assert_eq!(serialize(&req).unwrap_err(), CONFIG);
}

#[test]
fn stable_helper_failures_never_contain_response_data() {
    for (code, expected) in [
        ("protocol", PROTOCOL),
        ("resource", "PKCS11_RESOURCE"),
        ("pin", "PKCS11_PIN"),
        ("module", "PKCS11_MODULE"),
        ("token", "PKCS11_TOKEN"),
        ("key", "PKCS11_KEY"),
        ("attributes", "PKCS11_ATTRIBUTES"),
        ("authentication", "PKCS11_AUTHENTICATION"),
        ("provider", "PKCS11_PROVIDER"),
        ("private-needle", PROTOCOL),
    ] {
        let bytes = format!(r#"{{"schema":"{SCHEMA}","ok":false,"code":"{code}"}}"#);
        assert_eq!(
            response(bytes.as_bytes(), "unwrap").err().unwrap(),
            expected
        );
        let extra = bytes.replace("false", "false,\"plaintext\":\"private-needle\"");
        assert_eq!(
            response(extra.as_bytes(), "unwrap").err().unwrap(),
            PROTOCOL
        );
    }
}

#[test]
fn seed_decode_is_exact_and_zeroizing() {
    let encoded = Zeroizing::new(crate::hex(&[0xa5; 32]));
    let decoded = decode_seed(&encoded).unwrap();
    assert_eq!(decoded.as_slice(), &[0xa5; 32]);
    for invalid in [
        "AA".repeat(32),
        "00".repeat(31),
        "00".repeat(33),
        "zz".repeat(32),
    ] {
        assert!(decode_seed(&invalid).is_err());
    }
}

#[test]
fn envelope_metadata_and_typed_payload_cannot_select_a_different_key() {
    let cfg = config();
    let good = envelope(&cfg);
    validate_wrapped(&cfg, &good).unwrap();
    for field in 0..6 {
        let mut bad = good.clone();
        match field {
            0 => bad.schema.push('x'),
            1 => bad.source = "aws".into(),
            2 => bad.key.push('x'),
            3 => bad.key_version = "v2".into(),
            4 => bad.aad = "other purpose".into(),
            5 => bad.ciphertext.push('\n'),
            _ => unreachable!(),
        }
        assert!(validate_wrapped(&cfg, &bad).is_err());
    }
    let raw = String::from_utf8(STANDARD.decode(&good.ciphertext).unwrap()).unwrap();
    for altered in [
        raw.replace(PAYLOAD_SCHEMA, "kronik.pkcs11/envelope/v2"),
        raw.replace("\"nonce\":", "\"module\":\"/evil.so\",\"nonce\":"),
        raw.replace("\"nonce\":", "\"nonce\":\"00\",\"nonce\":"),
        raw.replace("1010", "AAAA"),
        raw.replace("2020", "20"),
        raw.replace("1010", "\\u0031\\u003010"),
        format!("{raw} {{}}"),
    ] {
        let mut bad = good.clone();
        bad.ciphertext = STANDARD.encode(altered);
        assert!(validate_wrapped(&cfg, &bad).is_err());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn real_owned_failure_process_is_reaped_before_classification() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    let env = Env::real(tokio::runtime::Handle::current());
    for (body, expected) in [
        (
            format!(r#"{{"schema":"{SCHEMA}","ok":false,"code":"authentication"}}"#),
            "PKCS11_AUTHENTICATION",
        ),
        (
            format!(
                r#"{{"schema":"{SCHEMA}","ok":false,"code":"authentication","extra":"private-needle"}}"#
            ),
            PROTOCOL,
        ),
        ("malformed-private-needle".into(), PROTOCOL),
    ] {
        let script = format!(
            "#!/bin/sh\nprintf '%s' \"$$\" > '{}'\ncat >/dev/null\nprintf '%s' '{}'\nexit 0\n",
            pid_file.display(),
            body
        );
        let cfg = script_helper(dir.path(), &script);
        let failure = decrypt(&env, &cfg, &envelope(&cfg)).await.unwrap_err();
        assert_eq!(failure, expected);
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "failure child remains live or unreaped"
        );
        assert!(!failure.contains("needle"));
        assert!(!failure.contains("owned-test-pin"));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn malformed_metadata_and_missing_probe_never_start_the_helper() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("started");
    let mut cfg = script_helper(
        dir.path(),
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    );
    let env = Env::real(tokio::runtime::Handle::current());
    let mut wrapped = envelope(&cfg);
    wrapped.key_version = "untrusted".into();
    assert!(decrypt(&env, &cfg, &wrapped).await.is_err());
    assert!(
        encrypt(&env, &cfg, &[0u8; 32], b"wrong purpose")
            .await
            .is_err()
    );
    cfg.probe = None;
    assert!(
        encrypt(&env, &cfg, &[0u8; 32], PURPOSE.as_bytes())
            .await
            .is_err()
    );
    assert!(decrypt(&env, &cfg, &wrapped).await.is_err());
    assert!(!marker.exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn existing_probe_enrollment_cannot_silently_replace_a_rejected_key() {
    let dir = tempfile::tempdir().unwrap();
    // A failure-process fixture, not an HSM or a successful-crypto substitute.
    let script = format!(
        "#!/bin/sh\ncat >/dev/null\nprintf '%s' '{{\"schema\":\"{SCHEMA}\",\"ok\":false,\"code\":\"authentication\"}}'\n"
    );
    let cfg = script_helper(dir.path(), &script);
    let env = Env::real(tokio::runtime::Handle::current());
    let expected = cfg.probe.as_ref().unwrap().ciphertext.clone();
    assert_eq!(
        enroll(&env, &cfg).await.err().unwrap(),
        "PKCS11_AUTHENTICATION"
    );
    assert_eq!(cfg.probe.as_ref().unwrap().ciphertext, expected);
}

/// What the helper reads from its stdin is the shared crate's fixture for
/// each operation, byte for byte, and the helper's parser accepts it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_helper_reads_exactly_the_shared_fixture_of_each_operation() {
    let dir = tempfile::tempdir().unwrap();
    let sent = dir.path().join("request");
    let script = format!(
        "#!/bin/sh\ncat > '{}'\nprintf '%s' '{{\"schema\":\"{SCHEMA}\",\"ok\":false,\"code\":\"key\"}}'\n",
        sent.display()
    );
    let mut cfg = script_helper(dir.path(), &script);
    cfg.module = "/usr/lib/softhsm/libsofthsm2.so".into();
    cfg.module_sha256 = "00".repeat(32);
    cfg.manufacturer = "SoftHSM project".into();
    cfg.model = "SoftHSM v2".into();
    cfg.serial = "244b62a631d0dce3".into();
    cfg.key_id = "58809dacd6a0a338e60c233610601d75".into();
    cfg.key_version = "fixture-v1".into();
    let env = Env::real(tokio::runtime::Handle::current());
    let received = |op: &str, expected: &[u8]| {
        let bytes = std::fs::read(&sent).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            String::from_utf8_lossy(expected.trim_ascii_end())
        );
        assert_eq!(protocol::parse(&bytes).unwrap().op, op);
    };
    let failure = encrypt(&env, &cfg, &[0x5a; 32], PURPOSE.as_bytes()).await;
    assert_eq!(failure.unwrap_err(), "PKCS11_KEY");
    received(
        "wrap",
        include_bytes!("../../../../kronik-keyhelper-protocol/fixtures/wrap-v1.json"),
    );
    let failure = decrypt(&env, &cfg, &envelope(&cfg)).await;
    assert_eq!(failure.unwrap_err(), "PKCS11_KEY");
    received(
        "unwrap",
        include_bytes!("../../../../kronik-keyhelper-protocol/fixtures/unwrap-v1.json"),
    );
    cfg.probe = None;
    assert_eq!(enroll(&env, &cfg).await.unwrap_err(), "PKCS11_KEY");
    received(
        "enroll",
        include_bytes!("../../../../kronik-keyhelper-protocol/fixtures/enroll-v1.json"),
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn startup_pin_failure_is_not_retried_and_never_persists_a_seed() {
    use crate::key_source::{
        KeySource, KeySourceError,
        config::{Keys, Source},
    };
    let dir = tempfile::tempdir().unwrap();
    let attempts = dir.path().join("attempts");
    // Repeating a rejected PIN could lock the token; this child never claims crypto success.
    let script = format!(
        "#!/bin/sh\nprintf 'x' >> '{}'\ncat >/dev/null\nprintf '%s' '{{\"schema\":\"{SCHEMA}\",\"ok\":false,\"code\":\"pin\"}}'\n",
        attempts.display()
    );
    let cfg = script_helper(dir.path(), &script);
    let keys = Keys {
        source: Source::Pkcs11,
        pkcs11: Some(cfg),
        ..Default::default()
    };
    let result = KeySource::load(
        Env::real(tokio::runtime::Handle::current()),
        keys,
        dir.path(),
        true,
    )
    .await;
    assert!(matches!(result, Err(KeySourceError::Pkcs11(code)) if code == "PKCS11_PIN"));
    assert_eq!(std::fs::read(attempts).unwrap(), b"x");
    assert!(!dir.path().join("keys/master.wrapped").exists());
    assert!(!dir.path().join("keys/master.key").exists());
    assert!(!dir.path().join("keys/keystore.db").exists());
}
