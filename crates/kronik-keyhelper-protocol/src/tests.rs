use super::*;
use serde_json::{Value, json};

const ENROLL: &[u8] = include_bytes!("../fixtures/enroll-v1.json");
const WRAP: &[u8] = include_bytes!("../fixtures/wrap-v1.json");
const UNWRAP: &[u8] = include_bytes!("../fixtures/unwrap-v1.json");

fn fixture() -> Value {
    serde_json::from_slice(ENROLL).unwrap()
}

fn accepted(value: &Value) -> bool {
    let bytes = serde_json::to_vec(value).unwrap();
    parse(&bytes).is_ok()
}

#[test]
fn every_operation_fixture_parses_and_writes_back_byte_for_byte() {
    for (bytes, op) in [(ENROLL, "enroll"), (WRAP, "wrap"), (UNWRAP, "unwrap")] {
        let request = parse(bytes).unwrap();
        assert_eq!(request.op, op);
        let mut written = Vec::new();
        write(&request, &mut written).unwrap();
        assert_eq!(written, bytes.trim_ascii_end(), "{op}");
    }
}

#[test]
fn enrollment_fixture_and_one_request_only() {
    assert_eq!(parse(ENROLL).unwrap().op, "enroll");
    let mut multiple = ENROLL.to_vec();
    multiple.extend_from_slice(ENROLL);
    assert!(matches!(parse(&multiple), Err(Error::Protocol)));
    for input in [b"".as_slice(), b"null", b"[]", b"{", b"{\"op\":\"enroll\"}"] {
        assert!(matches!(parse(input), Err(Error::Protocol)));
    }
}

#[test]
fn exact_input_limit_and_overflow_fail_closed() {
    let mut exact = ENROLL.to_vec();
    exact.resize(LIMIT, b' ');
    assert!(parse(&exact).is_ok());
    exact.push(b' ');
    assert!(matches!(parse(&exact), Err(Error::Protocol)));
}

#[test]
fn duplicate_unknown_and_secret_channels_are_rejected() {
    let duplicate =
        String::from_utf8(ENROLL.to_vec())
            .unwrap()
            .replacen("{", "{\"op\":\"wrap\",", 1);
    assert!(matches!(parse(duplicate.as_bytes()), Err(Error::Protocol)));
    for field in ["pin", "password", "slot", "label", "aad", "provider_error"] {
        let mut request = fixture();
        request[field] = json!("secret-needle");
        assert!(!accepted(&request));
    }
}

#[test]
fn required_identity_and_purpose_are_strict() {
    for field in [
        "schema",
        "module",
        "module_sha256",
        "manufacturer",
        "model",
        "serial",
        "key_id",
        "key_version",
        "purpose",
    ] {
        let mut request = fixture();
        request.as_object_mut().unwrap().remove(field);
        assert!(!accepted(&request), "missing {field}");
        request = fixture();
        request[field] = json!("");
        assert!(!accepted(&request), "empty {field}");
    }
    for (field, value) in [
        ("schema", "kronik.pkcs11/v2"),
        ("purpose", "another purpose"),
        ("module", "relative.so"),
        ("module", "/tmp/../module.so"),
        ("module", "/usr/lib/softhsm/.."),
        ("module", "/"),
        ("module", "/usr/lib/\nmodule.so"),
        ("serial", " serial"),
        ("key_id", "abc"),
        ("key_id", "ABCD"),
        ("key_id", "gg"),
        ("key_version", "v1\n"),
    ] {
        let mut request = fixture();
        request[field] = json!(value);
        assert!(!accepted(&request), "invalid {field}: {value:?}");
    }
}

#[test]
fn module_paths_are_absolute_files_without_parent_components() {
    for valid in [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/opt/hsm/a\"b.so",
        "/模块.so",
    ] {
        assert!(is_path(valid), "{valid}");
    }
    for invalid in [
        "",
        "/",
        "module.so",
        "./module.so",
        "/tmp/../module.so",
        "/opt/hsm/..",
        " /opt/hsm/module.so",
    ] {
        assert!(!is_path(invalid), "{invalid}");
    }
    assert!(!is_path(&format!("/{}", "a".repeat(1024))));
}

#[test]
fn wrap_requires_an_explicit_complete_enrolled_probe() {
    let mut request = fixture();
    request["op"] = json!("wrap");
    request["plaintext"] = json!("11".repeat(32));
    assert!(!accepted(&request));
    request["probe"] = json!({"nonce":"22".repeat(12),"ciphertext":"33".repeat(48)});
    assert!(accepted(&request));
    for field in ["nonce", "ciphertext"] {
        let saved = request["probe"][field].clone();
        request["probe"].as_object_mut().unwrap().remove(field);
        assert!(!accepted(&request));
        request["probe"][field] = saved;
    }
    request["probe"]["pin"] = json!("forbidden");
    assert!(!accepted(&request));
}

#[test]
fn operations_reject_cross_operation_fields_and_wrong_sizes() {
    for field in ["plaintext", "nonce", "ciphertext", "probe"] {
        let mut request = fixture();
        request[field] = json!("11");
        assert!(!accepted(&request));
    }
    let mut request = fixture();
    request["op"] = json!("unwrap");
    request["nonce"] = json!("11".repeat(12));
    request["ciphertext"] = json!("22".repeat(48));
    assert!(accepted(&request));
    for (field, size) in [("nonce", 12), ("ciphertext", 48)] {
        for wrong in [size - 1, size + 1] {
            let mut wrong_request = request.clone();
            wrong_request[field] = json!("11".repeat(wrong));
            assert!(!accepted(&wrong_request));
        }
    }
    request["probe"] = json!({"nonce":"11".repeat(12),"ciphertext":"22".repeat(48)});
    assert!(!accepted(&request));
    request["op"] = json!("export");
    request.as_object_mut().unwrap().remove("probe");
    assert!(!accepted(&request));
}

#[test]
fn response_overflow_never_partially_writes_and_errors_have_no_body() {
    let oversized = "secret-needle".repeat(LIMIT);
    let response = Response::success("unwrap", "", &oversized);
    let mut output = Vec::new();
    assert_eq!(write(&response, &mut output), Err(Error::Protocol));
    assert!(output.is_empty());
    for error in [
        Error::Protocol,
        Error::Resource,
        Error::Pin,
        Error::Module,
        Error::Token,
        Error::Key,
        Error::Attributes,
        Error::Authentication,
        Error::Provider,
    ] {
        let mut output = Vec::new();
        write(&Response::failure(error), &mut output).unwrap();
        let value: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 3);
        assert_eq!(value["ok"], false);
        assert!(value["code"].is_string());
        assert!(output.len() <= LIMIT);
        for op in ["enroll", "wrap", "unwrap"] {
            assert_eq!(Response::parse(&output, op).err(), Some(error));
        }
    }
}

#[test]
fn every_written_result_parses_only_as_its_own_operation() {
    for op in ["enroll", "wrap", "unwrap"] {
        let nonce = "11".repeat(12);
        let data = "22".repeat(if op == "unwrap" { 32 } else { 48 });
        let mut output = Vec::new();
        write(&Response::success(op, &nonce, &data), &mut output).unwrap();
        let value: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["schema"], SCHEMA);
        assert!(value.get("code").is_none());
        assert!(output.len() < LIMIT);
        if op == "unwrap" {
            assert_eq!(value["plaintext"], data);
            assert!(value.get("ciphertext").is_none());
        } else if op == "enroll" {
            assert_eq!(value["probe"]["ciphertext"], data);
        } else {
            assert_eq!(value["nonce"], nonce);
            assert_eq!(value["ciphertext"], data);
        }
        for other in ["enroll", "wrap", "unwrap"] {
            assert_eq!(Response::parse(&output, other).is_ok(), other == op);
        }
    }
}

#[test]
fn malformed_duplicate_unknown_trailing_null_and_escaped_responses_fail_closed() {
    let good = format!(
        r#"{{"schema":"{SCHEMA}","ok":true,"plaintext":"{}"}}"#,
        "12".repeat(32)
    );
    assert!(Response::parse(good.as_bytes(), "unwrap").is_ok());
    let cases = [
        good.replace("true", "true,\"ok\":true"),
        good.replace("true", "true,\"module\":\"/evil/module.so\""),
        good.replace("true", "true,\"code\":null"),
        good.replace("true", "true,\"code\":\"protocol\""),
        good.replace("1212", "\\u0031\\u003212"),
        format!("{good} {{}}"),
        good.replace(SCHEMA, "kronik.pkcs11/v2"),
        good.replace("1212", "ABCD"),
        good.replace("1212", "12"),
        good.replace("true", "false"),
        "{}".into(),
        "x".repeat(LIMIT + 1),
    ];
    for bytes in cases {
        assert_eq!(
            Response::parse(bytes.as_bytes(), "unwrap").err(),
            Some(Error::Protocol),
            "{bytes}"
        );
    }
    assert!(Response::parse(&[0xff], "unwrap").is_err());
    let unknown = format!(r#"{{"schema":"{SCHEMA}","ok":false,"code":"private-needle"}}"#);
    assert_eq!(
        Response::parse(unknown.as_bytes(), "unwrap").err(),
        Some(Error::Protocol)
    );
}
