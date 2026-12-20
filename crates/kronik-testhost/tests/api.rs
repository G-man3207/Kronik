//! The `api` operation against the cases every SDK's testkit runs
//! (sdk/testdata/testhost-api.json): each request, sent as a protocol line,
//! gets the answer the fixture has.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kronik_testhost::{Options, TestHost};
use serde_json::{Value, json};

const CASES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../sdk/testdata/testhost-api.json"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_requests_answer_as_the_sdk_fixture_says() {
    let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
    let host = TestHost::start(env.spawner.clone(), Options::default())
        .await
        .unwrap();
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(CASES).unwrap()).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let mut request = case["request"].clone();
        request["op"] = json!("api");
        let answer: Value =
            serde_json::from_str(&host.handle_line(&request.to_string()).await).unwrap();
        let mut want = case["answer"].clone();
        want["ok"] = json!(true);
        assert_eq!(answer, want, "{request}");
    }
}
