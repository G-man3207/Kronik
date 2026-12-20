//! The testkit's `api` against a real test host (`kronik test-host`), with
//! the cases every SDK's testkit runs (sdk/testdata/testhost-api.json). It
//! needs a kronik binary in `KRONIK_BIN`, so it is ignored by default:
//! scripts/ci.sh sdks runs it with `--ignored` after it builds one.

use kronik_sdk::testkit::TestHost;
use serde_json::{Value, json};

#[test]
#[ignore = "needs a kronik binary in KRONIK_BIN"]
fn api_requests_answer_as_the_shared_fixture_says() {
    let cases = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/testhost-api.json");
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(cases).unwrap()).unwrap();
    let mut host = TestHost::with_components(&[] as &[&str]).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let request = &case["request"];
        let (status, body) = host
            .api_with_query(
                request["method"].as_str().unwrap(),
                request["path"].as_str().unwrap(),
                request["query"].as_str().unwrap_or_default(),
                request.get("body").cloned(),
            )
            .unwrap();
        assert_eq!(
            json!({ "status": status, "body": body }),
            case["answer"],
            "{request}"
        );
    }
}
