use std::borrow::Cow;

use super::*;
use kronik_keyhelper_protocol::{LIMIT, parse};
use serde_json::{Value, json};

const ENROLL: &[u8] = include_bytes!("../../../kronik-keyhelper-protocol/fixtures/enroll-v1.json");

fn fixture() -> Value {
    serde_json::from_slice(ENROLL).unwrap()
}

#[test]
fn input_limit_and_overflow_stop_without_module_loading() {
    let mut exact = ENROLL.to_vec();
    exact.resize(LIMIT, b' ');
    assert_eq!(read_bounded(exact.as_slice(), LIMIT).unwrap().len(), LIMIT);
    exact.push(b' ');
    assert!(matches!(
        read_bounded(exact.as_slice(), LIMIT),
        Err(Error::Protocol)
    ));

    struct Endless(usize);
    impl Read for Endless {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            output.fill(b'x');
            self.0 += output.len();
            assert!(self.0 <= LIMIT + 1);
            Ok(output.len())
        }
    }
    let mut endless = Endless(0);
    assert!(matches!(
        read_bounded(&mut endless, LIMIT),
        Err(Error::Protocol)
    ));
    assert_eq!(endless.0, LIMIT + 1);
}

#[test]
fn escaped_utf8_trusted_identity_roundtrips_and_preserves_canonical_aad() {
    let mut value = fixture();
    value["module"] = json!("/trusted/模块/quoted\"back\\slash.so");
    value["manufacturer"] = json!("厂商\"\\");
    value["model"] = json!("模型\"\\");
    value["serial"] = json!("序列\"\\");
    value["key_version"] = json!("version-版本\"\\");
    let input = serde_json::to_vec(&value).unwrap();
    let request = parse(&input).unwrap();
    assert_eq!(request.module, "/trusted/模块/quoted\"back\\slash.so");
    assert_eq!(request.manufacturer, "厂商\"\\");
    assert_eq!(request.model, "模型\"\\");
    assert_eq!(request.serial, "序列\"\\");
    assert_eq!(request.key_version, "version-版本\"\\");
    assert!(matches!(request.module, Cow::Owned(_)));
    assert!(matches!(request.key_version, Cow::Owned(_)));
    assert!(matches!(request.purpose, Cow::Borrowed(_)));

    let mut escaped = String::from_utf8(input.clone()).unwrap();
    escaped = escaped.replace("版本", "\\u7248\\u672c");
    escaped = escaped.replace("kronik master v1", "kronik master \\u00761");
    let decoded = parse(escaped.as_bytes()).unwrap();
    assert_eq!(aad(&request, false), aad(&decoded, false));
    assert_eq!(aad(&request, true), aad(&decoded, true));
    assert!(matches!(decoded.purpose, Cow::Owned(_)));
    let mut different = decoded;
    different.key_version = "version-另一个".into();
    assert_ne!(aad(&request, false), aad(&different, false));
}

#[test]
fn canonical_aad_binds_each_identity_field_and_separates_probe_from_seed() {
    let request = parse(ENROLL).unwrap();
    let seed = aad(&request, false);
    assert_ne!(seed, aad(&request, true));
    let mut expected = b"kronik.pkcs11/seed/v1\0".to_vec();
    for field in [
        "SoftHSM project",
        "SoftHSM v2",
        "244b62a631d0dce3",
        "58809dacd6a0a338e60c233610601d75",
        "fixture-v1",
        "kronik master v1",
    ] {
        expected.extend_from_slice(&(field.len() as u32).to_be_bytes());
        expected.extend_from_slice(field.as_bytes());
    }
    assert_eq!(seed.as_slice(), expected);
    for field in ["manufacturer", "model", "serial", "key_id", "key_version"] {
        let mut changed = fixture();
        changed[field] = json!(if field == "key_id" { "aa" } else { "different" });
        let bytes = serde_json::to_vec(&changed).unwrap();
        assert_ne!(seed, aad(&parse(&bytes).unwrap(), false), "unbound {field}");
    }
    let mut changed = parse(ENROLL).unwrap();
    changed.purpose = "different".into();
    assert_ne!(seed, aad(&changed, false));
}

#[test]
fn canonical_lengths_prevent_field_concatenation_collisions() {
    let mut left = parse(ENROLL).unwrap();
    left.manufacturer = "ab".into();
    left.model = "c".into();
    let mut right = parse(ENROLL).unwrap();
    right.manufacturer = "a".into();
    right.model = "bc".into();
    assert_ne!(aad(&left, false), aad(&right, false));
}

#[test]
fn trusted_module_upgrade_does_not_change_cryptographic_identity() {
    let original = parse(ENROLL).unwrap();
    let mut updated = parse(ENROLL).unwrap();
    updated.module = "/usr/lib/updated-module.so".into();
    updated.module_sha256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    assert_eq!(aad(&original, false), aad(&updated, false));
    assert_eq!(aad(&original, true), aad(&updated, true));
}

#[test]
fn hex_is_canonical_and_roundtrips_all_bytes() {
    let bytes: Vec<_> = (0..=255).collect();
    assert_eq!(decode(&encode(&bytes)).unwrap().as_slice(), bytes);
    for invalid in ["0", "AA", "0g", " a", "\n0"] {
        assert!(matches!(decode(invalid), Err(Error::Protocol)));
    }
}
