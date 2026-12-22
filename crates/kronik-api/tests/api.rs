//! API service-function tests on the real environment.

// Test helpers outside #[test] functions may unwrap too, and tests poll
// with tokio's sleep.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::sync::Arc;

use base64::Engine as _;
use kronik_api::{Api, ApiRequest};
use serde_json::{Value, json};

mod common;

use common::{call, start_node, wasm};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node));

    let (s, v) = call(&api, "GET", "/v1/health", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(v["status"], "ok");

    // No router serves these, also under a prefix a later router owns.
    for path in ["/v1/nothing", "/v1/simulators/a/b", "/v1/blobs/a/b/c"] {
        let (s, v) = call(&api, "GET", path, Value::Null).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (501, Some("NOT_IMPLEMENTED")),
            "{path}: {v}"
        );
    }

    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r", "dry_run": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["dry_run"], true);
    let (_, v) = call(&api, "GET", "/v1/deployments", Value::Null).await;
    assert_eq!(v["deployments"].as_array().unwrap().len(), 0);

    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "first deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["deployment"]["kind"], "counter");
    assert_eq!(
        v["deployment"]["routes"][0]["pattern"],
        "/counter/{key}/{op}"
    );
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("notes"), "reason": "notes"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    let (s, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "increment", "reason": "test"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["outcome"]["kind"], "committed");
    assert_eq!(v["reply"]["text"], "1");
    let turn_id = v["turn_id"].as_str().unwrap().to_owned();

    let (s, v) = call(
        &api,
        "POST",
        "/v1/actors/notes/n/messages",
        json!({"name": "add", "text": "hello", "subject": "user:9", "reason": "test"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    let (_, v) = call(&api, "GET", "/v1/actors", Value::Null).await;
    let names: Vec<String> = v["actors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            format!(
                "{}/{}",
                a["kind"].as_str().unwrap(),
                a["key"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(names, ["counter/a", "notes/n"]);

    let (s, v) = call(&api, "GET", "/v1/actors/counter/a", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(v["state"][0]["key"], "n");
    assert_eq!(v["state"][0]["text"], "1");
    let (_, v) = call(&api, "GET", "/v1/actors/notes/n", Value::Null).await;
    assert_eq!(v["sql"]["tables"][0], json!({"name": "notes", "rows": 1}));

    let (_, v) = call(&api, "GET", "/v1/actors/notes/n/history", Value::Null).await;
    let turns = v["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 2);
    assert_eq!(turns[0]["input"]["summary"], "add from operator");
    assert_eq!(turns[1]["input"]["type"], "migrate");

    let (s, v) = call(&api, "GET", &format!("/v1/turns/{turn_id}"), Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(v["actor"], "counter/a");
    assert_eq!(v["writes"][0]["value"]["value"]["text"], "1");
    assert_eq!(v["input"]["reason"], "test");

    let (_, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "fail", "reason": "test"}),
    )
    .await;
    assert_eq!(v["outcome"]["error_code"], "TURN_FAILED");
    let failed = v["turn_id"].as_str().unwrap().to_owned();
    let (_, v) = call(&api, "GET", "/v1/dead-letters", Value::Null).await;
    assert_eq!(v["dead_letters"][0]["id"], failed.as_str());
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/dead-letters/{failed}/resend"),
        json!({"reason": "retry", "dry_run": true}),
    )
    .await;
    assert_eq!((s, &v["dry_run"]), (200, &json!(true)));
    let (s, _) = call(
        &api,
        "POST",
        &format!("/v1/dead-letters/{failed}/resend"),
        json!({"reason": "retry"}),
    )
    .await;
    assert_eq!(s, 200);
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/dead-letters/{failed}/resend"),
        json!({"reason": "retry"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("DEAD_LETTER_ALREADY_RESENT"))
    );

    let (s, v) = call(&api, "GET", "/v1/actors/counter/zzz", Value::Null).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("ACTOR_NOT_FOUND"))
    );
    assert_eq!(v["error"]["docs"], "kronik explain ACTOR_NOT_FOUND");
}

/// A list whose length is a multiple of the page has no `next` on its last
/// page, so no empty page follows it (#1362): actors, dead letters and
/// history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_is_set_only_when_another_row_follows() {
    let dir = tempfile::tempdir().unwrap();
    let api = Arc::new(Api::new(start_node(dir.path()).await));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    for key in ["a", "b"] {
        for name in ["increment", "fail"] {
            let path = format!("/v1/actors/counter/{key}/messages");
            let (s, v) = call(&api, "POST", &path, json!({"name": name, "reason": "t"})).await;
            assert_eq!(s, 200, "{v}");
        }
    }
    let get = |path: String| {
        let api = api.clone();
        async move { call(&api, "GET", &path, Value::Null).await.1 }
    };
    let ids = |v: &Value, list: &str, field: &str| -> Vec<String> {
        v[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r[field].as_str().unwrap().to_owned())
            .collect()
    };

    let v = get("/v1/actors?limit=2".into()).await;
    assert_eq!(ids(&v, "actors", "key"), ["a", "b"]);
    assert_eq!(v["next"], Value::Null, "{v}");
    let v = get("/v1/actors?limit=1".into()).await;
    assert_eq!(v["next"], "counter/a", "{v}");
    let v = get("/v1/actors?limit=1&after=counter/a".into()).await;
    assert_eq!(ids(&v, "actors", "key"), ["b"]);
    assert_eq!(v["next"], Value::Null, "{v}");

    let v = get("/v1/dead-letters".into()).await;
    let letters = ids(&v, "dead_letters", "id");
    assert_eq!((letters.len(), &v["next"]), (2, &Value::Null), "{v}");
    let v = get("/v1/dead-letters?limit=2".into()).await;
    assert_eq!(v["next"], Value::Null, "{v}");
    let v = get("/v1/dead-letters?limit=1".into()).await;
    assert_eq!(ids(&v, "dead_letters", "id"), letters[..1]);
    assert_eq!(v["next"], letters[0].as_str(), "{v}");
    let v = get(format!("/v1/dead-letters?limit=1&after={}", letters[0])).await;
    assert_eq!(ids(&v, "dead_letters", "id"), letters[1..]);
    assert_eq!(v["next"], Value::Null, "{v}");
    let from = get(format!("/v1/dead-letters?from={}", letters[1])).await;
    assert_eq!(from, v);
    let from = get("/v1/dead-letters?from=main%3A1&limit=1".into()).await;
    assert_eq!(ids(&from, "dead_letters", "id"), letters[..1]);
    assert_eq!(from["next"], letters[0].as_str());
    let past = get(format!("/v1/dead-letters?from=main:{}", u64::MAX)).await;
    assert_eq!(past["dead_letters"], json!([]));
    assert_eq!(past["next"], Value::Null);
    for query in ["from=invalid", "from=main:1&after=main:2"] {
        let v = get(format!("/v1/dead-letters?{query}")).await;
        assert_eq!(v["error"]["code"], "BAD_REQUEST", "{v}");
    }

    let v = get("/v1/actors/counter/a/history".into()).await;
    let turns = ids(&v, "turns", "turn_id");
    let n = turns.len();
    assert!(n >= 2, "{v}");
    assert_eq!(v["next"], Value::Null, "{v}");
    let v = get(format!("/v1/actors/counter/a/history?limit={n}")).await;
    assert_eq!(ids(&v, "turns", "turn_id"), turns);
    assert_eq!(v["next"], Value::Null, "{v}");
    let v = get(format!("/v1/actors/counter/a/history?limit={}", n - 1)).await;
    assert_eq!(ids(&v, "turns", "turn_id"), turns[..n - 1]);
    let before = v["next"].as_u64().expect("an older turn follows");
    let v = get(format!("/v1/actors/counter/a/history?before={before}")).await;
    assert_eq!(ids(&v, "turns", "turn_id"), turns[n - 1..]);
    assert_eq!(v["next"], Value::Null, "{v}");
}

/// A log read that fails with an I/O error is `INTERNAL` with the log's
/// message, not `STORAGE_CORRUPT` and its hint to stop the daemon; a record
/// that fails its check is still `STORAGE_CORRUPT`. History, the turn route
/// (#1619) and both reads of the integrity hash (#1715) make the same split.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_read_is_corrupt_only_when_the_record_is() {
    fn segments(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                segments(&path, out);
            } else if path.extension().is_some_and(|x| x == "seg") {
                out.push(path);
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node.clone()));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "increment", "reason": "t"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let history = "/v1/actors/counter/a/history".to_owned();
    let (s, v) = call(&api, "GET", &history, Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let turn = format!("/v1/turns/{}", v["turns"][0]["turn_id"].as_str().unwrap());
    // A healthy log's integrity hash. `api` keeps it, so its `through=1`
    // reads the log again from the empty prefix; a new API's walk reads the
    // whole log.
    let (s, v) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["log_hash"].as_str().unwrap().starts_with("b3:"), "{v}");
    let reads = || {
        [
            (history.as_str(), api.clone()),
            (turn.as_str(), api.clone()),
            ("/v1/integrity", Arc::new(Api::new(node.clone()))),
            ("/v1/integrity?through=1", api.clone()),
        ]
    };
    let mut segs = Vec::new();
    segments(dir.path(), &mut segs);
    assert!(!segs.is_empty());

    // The segments are gone under the daemon: opening one fails. A dangling
    // link keeps each listed, so the integrity hash opens it too.
    for seg in &segs {
        std::fs::rename(seg, seg.with_extension("moved")).unwrap();
        std::os::unix::fs::symlink(seg.with_extension("gone"), seg).unwrap();
    }
    for (path, api) in reads() {
        let (s, v) = call(&api, "GET", path, Value::Null).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (500, Some("INTERNAL")),
            "{path}: {v}"
        );
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.starts_with("log I/O failed"), "{path}: {v}");
        assert!(!v.to_string().contains("Stop the daemon"), "{path}: {v}");
    }

    for seg in &segs {
        let mut bytes = std::fs::read(seg.with_extension("moved")).unwrap();
        bytes.iter_mut().for_each(|b| *b = !*b);
        std::fs::remove_file(seg).unwrap();
        std::fs::write(seg, bytes).unwrap();
    }
    for (path, api) in reads() {
        let (s, v) = call(&api, "GET", path, Value::Null).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (500, Some("STORAGE_CORRUPT")),
            "{path}: {v}"
        );
        let hint = v["error"]["hint"].as_str().unwrap();
        assert!(hint.starts_with("Stop the daemon"), "{path}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(
        Api::new(node).with_http_listen("0.0.0.0:443".into(), Some("https://app.example".into())),
    );
    let (_, v) = call(&api, "GET", "/v1/health", Value::Null).await;
    assert_eq!(v["http_listen"], "0.0.0.0:443");
    assert_eq!(v["gateway_url"], "https://app.example");
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r"}),
    )
    .await;

    // Denied effect: history shows the exact grant command.
    let (_, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "fetch-ok", "text": "GET http://127.0.0.1:9/x", "reason": "t"}),
    )
    .await;
    assert!(
        v["reply"]["text"]
            .as_str()
            .unwrap()
            .contains("CAPABILITY_NOT_GRANTED"),
        "{v}"
    );
    let (_, v) = call(&api, "GET", "/v1/actors/counter/a/history", Value::Null).await;
    let e = &v["turns"][0]["effects"][0];
    assert_eq!(e["status"], "denied");
    assert_eq!(
        e["hint"],
        "kronik grant counter http:127.0.0.1 --reason '...'"
    );

    let (s, v) = call(
        &api,
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "http:*.Example.com",
        "delivery": "idempotency-keyed", "rate": "2/s", "reason": "r", "dry_run": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["grant"]["lsn"], 0);
    let (_, v) = call(&api, "GET", "/v1/grants", Value::Null).await;
    assert_eq!(v["grants"].as_array().unwrap().len(), 0);
    let (s, v) = call(
        &api,
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "http:*.Example.com",
        "delivery": "idempotency-keyed", "rate": "2/s", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["grant"]["capability"], "http:*.example.com");
    let (_, v) = call(&api, "GET", "/v1/grants?kind=counter", Value::Null).await;
    assert_eq!(v["grants"][0]["rate"], "2/s");
    assert_eq!(v["grants"][0]["delivery"], "idempotency-keyed");
    assert!(v["grants"][0]["lsn"].as_u64().unwrap() > 0);
    let (s, v) = call(
        &api,
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "ftp:x", "reason": "r"}),
    )
    .await;
    assert_eq!((s, v["error"]["code"].as_str()), (400, Some("BAD_REQUEST")));
    // A window keeps the last N send times, so N is bounded (#1331).
    let (s, v) = call(
        &api,
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "http:*.example.com",
        "rate": "4294967295/s", "reason": "r"}),
    )
    .await;
    assert_eq!((s, v["error"]["code"].as_str()), (400, Some("BAD_REQUEST")));
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("N from 1 to 10000"),
        "{v}"
    );
    let (s, _) = call(
        &api,
        "POST",
        "/v1/grants/revoke",
        json!({"kind": "counter", "capability": "http:*.example.com", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200);
    let (s, v) = call(
        &api,
        "POST",
        "/v1/grants/revoke",
        json!({"kind": "counter", "capability": "http:*.example.com", "reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (403, Some("CAPABILITY_NOT_GRANTED"))
    );

    let (s, v) = call(
        &api,
        "POST",
        "/v1/limits",
        json!({"kind": "counter", "fuel": 1000000, "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["limits"]["fuel"], 1_000_000);
    assert_eq!(v["limits"]["memory_bytes"], 64 << 20);
    let (_, v) = call(&api, "GET", "/v1/limits?kind=counter", Value::Null).await;
    assert_eq!(v["limits"][0]["fuel"], 1_000_000);
    // The blob limits (M25): defaults, set, and a threshold above the
    // message size refused, also when the message size moves below it.
    assert_eq!(v["limits"][0]["blob_threshold_bytes"], 1 << 20);
    assert_eq!(v["limits"][0]["upload_bytes"], 64 << 20);
    assert_eq!(v["limits"][0]["blob_bytes_per_actor"], 1u64 << 30);
    let (s, v) = call(
        &api,
        "POST",
        "/v1/limits",
        json!({"kind": "counter", "blob_threshold_bytes": 65536, "upload_bytes": 1u64 << 29,
               "blob_bytes_per_actor": 1u64 << 31, "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (
            &v["limits"]["blob_threshold_bytes"],
            &v["limits"]["upload_bytes"],
            &v["limits"]["blob_bytes_per_actor"],
            &v["limits"]["fuel"]
        ),
        (
            &json!(65536),
            &json!(1u64 << 29),
            &json!(1u64 << 31),
            &json!(1_000_000)
        )
    );
    for body in [
        json!({"kind": "counter", "blob_threshold_bytes": (1 << 20) + 1, "reason": "r",
               "dry_run": true}),
        json!({"kind": "counter", "blob_threshold_bytes": 4096, "message_bytes": 1000,
               "reason": "r", "dry_run": true}),
    ] {
        let (s, v) = call(&api, "POST", "/v1/limits", body).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (400, Some("BAD_REQUEST")),
            "{v}"
        );
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("blob_threshold_bytes"),
            "{v}"
        );
    }
    // Lowering only the message size is accepted: the effective threshold
    // follows it.
    let (s, v) = call(
        &api,
        "POST",
        "/v1/limits",
        json!({"kind": "counter", "message_bytes": 1000, "reason": "r", "dry_run": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "spin", "text": "x", "reason": "t"}),
    )
    .await;
    assert_eq!(v["outcome"]["error_code"], "FUEL_EXHAUSTED");

    // Secrets: values are never returned.
    let (s, v) = call(
        &api,
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": "s3cr3t-value", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["secret"]["version"], 1);
    let (_, v) = call(&api, "GET", "/v1/secrets", Value::Null).await;
    assert_eq!(v["secrets"][0]["name"], "api-key");
    assert!(!v.to_string().contains("s3cr3t-value"));
    let (s, v) = call(
        &api,
        "DELETE",
        "/v1/secrets/api-key",
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!((s, v["deleted"]["versions"].as_u64()), (200, Some(1)));
    let (s, v) = call(
        &api,
        "DELETE",
        "/v1/secrets/api-key",
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("SECRET_NOT_FOUND"))
    );

    call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "call-fail", "text": "counter/b increment", "reason": "t"}),
    )
    .await;
    let (_, v) = call(&api, "GET", "/v1/orphans", Value::Null).await;
    assert_eq!(v["orphans"][0]["actor"], "counter/b");
    assert_eq!(v["orphans"][0]["caller"], "counter/a");
    assert!(v["orphans"][0]["compensation"].is_null());
    call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "schedule", "text": "100000 increment", "reason": "t"}),
    )
    .await;
    let (_, v) = call(&api, "GET", "/v1/actors/counter/a/timers", Value::Null).await;
    assert_eq!(v["timers"][0]["name"], "increment");
}

async fn raw(api: &Api, method: &str, path: &str) -> (u16, &'static str, Vec<u8>) {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let r = api
        .handle(ApiRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            body: vec![],
            token_id: "unix:uid=0".into(),
            bearer: None,
        })
        .await;
    (r.status, r.content_type, r.body)
}

#[test]
fn old_partial_approvals_do_not_acquire_cluster_coverage() {
    let body = include_str!("../../../docs/design/fixtures/proposal-partial.json");
    let proposal: kronik_api::types::ProposalInfo = serde_json::from_str(body).unwrap();
    let status = serde_json::to_value(proposal).unwrap();
    assert!(
        status["warnings"][0]
            .as_str()
            .unwrap()
            .contains("covers only shard 0")
    );
    assert_eq!(status["approvals"][0]["verified_through_lsn"], 18);
    assert_eq!(status["approvals"][0]["diff_hash"], status["diff_hash"]);
    assert!(status.get("cluster").is_none());
    assert!(status["approvals"][0].get("cluster").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_policies_are_refused_before_diff_lookup_or_storage() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let proposals =
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap();
    let reader = Api::new(node.clone())
        .with_authenticator(Arc::new(common::Reader(node.clone())))
        .with_proposals(Arc::new(proposals));
    let admin = Api::new(node.clone());
    let guards: String = (0..=kronik_policy::MAX_POLICY_ENTRIES)
        .map(|i| format!("[[guard]]\nname = 'g{i}'\nwhen = 'true'\naction = 'alert'\n"))
        .collect();
    let oversized = " ".repeat(kronik_policy::MAX_POLICY_BYTES + 1);
    for text in [&guards, &oversized] {
        let test = json!({"proposal": "missing", "rules_toml": text});
        let set = json!({"reason": "replace", "rules_toml": text});
        for (s, v) in [
            call(&reader, "POST", "/v1/policy/test", test).await,
            call(&admin, "PUT", "/v1/policy", set).await,
        ] {
            assert_eq!(
                (s, &v["error"]["code"]),
                (400, &json!("BAD_REQUEST")),
                "{v}"
            );
        }
    }
    let (_, v) = call(&admin, "GET", "/v1/policy", Value::Null).await;
    assert_eq!(v["default"], true, "{v}");

    node.set_policy(
        &guards,
        Default::default(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let test = json!({"proposal": "missing"});
    for (s, v) in [
        call(&reader, "GET", "/v1/policy", Value::Null).await,
        call(&reader, "POST", "/v1/policy/test", test).await,
    ] {
        assert_eq!(
            (s, &v["error"]["code"]),
            (400, &json!("BAD_REQUEST")),
            "{v}"
        );
        assert!(v["error"]["hint"].as_str().unwrap().contains("policy set"));
    }
}

/// The M3 endpoints (m3-fork §9): forks, replay, diffs, proposals,
/// approval, promote, rollback and policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_endpoints() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let node = start_node(dir.path()).await;
    let proposals =
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap();
    let api = Arc::new(Api::new(node.clone()).with_proposals(Arc::new(proposals)));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    for _ in 0..3 {
        let (s, v) = call(
            &api,
            "POST",
            "/v1/actors/counter/a/messages",
            json!({"name": "increment", "reason": "r"}),
        )
        .await;
        assert_eq!(s, 200, "{v}");
    }

    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks",
        json!({"at": 1, "name": "try", "reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, &v["fork"]["name"], &v["fork"]["fork_lsn"]),
        (200, &json!("try"), &json!(1)),
        "{v}"
    );
    assert!(v["fork"].get("cluster").is_none());
    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks/try/deployments",
        json!({"wasm_base64": wasm("counter-step2"), "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["deployment"]["kind"], "counter");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks/try/replay",
        json!({"reason": "r", "threads": 2}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["summary"]["root_inputs"], 3);
    assert_eq!(v["summary"]["changed"], true);
    assert!(v.get("cluster").is_none());
    let (s, ct, body) = raw(&api, "GET", "/v1/forks/try/diff?format=md").await;
    assert_eq!((s, ct), (200, "text/markdown; charset=utf-8"));
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("# Behavior diff: try")
    );
    let (s, v) = call(&api, "GET", "/v1/forks/try/diff", Value::Null).await;
    assert_eq!((s, &v["schema"]), (200, &json!("kronik.diff/v1")));
    // The diff's isolated sample turns can be traced, also after a restart
    // (a fresh Proposals over the same data directory).
    let sample = v["samples"]["origins"][0].as_str().unwrap().to_owned();
    assert!(sample.starts_with("try:r"), "{sample}");
    let restarted = Api::new(node.clone()).with_proposals(Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap(),
    ));
    for a in [&api, &restarted] {
        let (s, t) = call(a, "GET", &format!("/v1/turns/{sample}"), Value::Null).await;
        assert_eq!((s, &t["turn_id"]), (200, &json!(sample)), "{t}");
        let (s, t) = call(a, "GET", &format!("/v1/turns/{sample}/trace"), Value::Null).await;
        assert_eq!((s, &t["turn"]["turn_id"]), (200, &json!(sample)), "{t}");
        assert_eq!(t["actor"], "counter/a");
    }
    let (s, _) = call(&restarted, "GET", "/v1/turns/try:r999.0", Value::Null).await;
    assert_eq!(s, 404);
    let (_, v) = call(&api, "GET", "/v1/forks", Value::Null).await;
    assert_eq!(v["forks"][0]["name"], "try");
    assert!(v["forks"][0].get("cluster").is_none());
    assert!(v["forks"][0].get("diff_hash").is_none());
    let (s, v) = call(&api, "GET", "/v1/forks/nope/diff", Value::Null).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("FORK_NOT_FOUND"))
    );

    // A message into the fork runs on its continuous state (3 x 2 = 6).
    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks/try/actors/counter/a/messages",
        json!({"name": "increment", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["reply"]["text"], "8", "{v}");
    let fork_turn = v["turn_id"].as_str().unwrap().to_owned();
    assert!(fork_turn.starts_with("try:"));
    let (s, v) = call(&api, "GET", &format!("/v1/turns/{fork_turn}"), Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["turn_id"], fork_turn.as_str());
    let (s, v) = call(
        &api,
        "GET",
        &format!("/v1/turns/{fork_turn}/trace"),
        Value::Null,
    )
    .await;
    assert_eq!((s, &v["turn"]["turn_id"]), (200, &json!(fork_turn)), "{v}");
    let (s, _) = call(&api, "GET", "/v1/turns/try:999999", Value::Null).await;
    assert_eq!(s, 404);
    let (_, v) = call(&api, "GET", "/v1/actors/counter/a", Value::Null).await;
    let n = v["state"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["key"] == "n")
        .unwrap()["text"]
        .clone();
    assert_eq!(n, "3");

    let (s, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/t/messages",
        json!({"name": "forward", "text": "u", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let root = v["turn_id"].as_str().unwrap().to_owned();
    let mut child = None;
    for _ in 0..200 {
        let (_, h) = call(&api, "GET", "/v1/actors/counter/u/history", Value::Null).await;
        if let Some(t) = h["turns"].as_array().and_then(|t| t.first()) {
            child = Some(t["turn_id"].as_str().unwrap().to_owned());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let child = child.expect("the forwarded increment ran");
    let (s, v) = call(&api, "GET", &format!("/v1/turns/{root}/trace"), Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["ancestors"].as_array().unwrap().len(), 0);
    assert_eq!(v["descendants"][0]["turn_id"], child.as_str());
    assert_eq!(v["descendants"][0]["actor"], "counter/u");
    let (_, v) = call(
        &api,
        "GET",
        &format!("/v1/turns/{child}/trace"),
        Value::Null,
    )
    .await;
    assert_eq!(v["ancestors"][0]["turn_id"], root.as_str());
    assert_eq!(v["root"]["lsn"], v["ancestors"][0]["lsn"]);

    let (_, v) = call(&api, "GET", "/v1/policy", Value::Null).await;
    assert_eq!(v["default"], true);
    assert_eq!(v["default_guards"], true, "{v}");
    assert_eq!(v["guards"][0]["name"], "error-rate-up", "{v}");
    assert_eq!(v["guards"][0]["action"], "rollback", "{v}");
    let (s, v) = call(&api, "POST", "/v1/policy/test", json!({"proposal": "try"})).await;
    assert_eq!((s, &v["outcome"]), (200, &json!("allow")), "{v}");
    let strict = "[[rule]]\nname = \"any-change\"\nwhen = \"diff.summary.changed\"\naction = \"require_approval\"\n";
    let (s, v) = call(
        &api,
        "POST",
        "/v1/policy/test",
        json!({"proposal": "try", "rules_toml": strict}),
    )
    .await;
    assert_eq!((s, &v["outcome"]), (200, &json!("require_approval")), "{v}");
    let (s, v) = call(
        &api,
        "PUT",
        "/v1/policy",
        json!({"rules_toml": "[[rule]]\nname = 1", "reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("BAD_REQUEST")),
        "{v}"
    );
    let (s, v) = call(
        &api,
        "PUT",
        "/v1/policy",
        json!({"rules_toml": strict, "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(&api, "GET", "/v1/policy", Value::Null).await;
    assert_eq!(
        (&v["default"], &v["rules_toml"]),
        (&json!(false), &json!(strict))
    );
    // Rules only: the default guards still apply. `guard = []`: none.
    assert_eq!(
        (&v["default_guards"], v["guards"].as_array().map(Vec::len)),
        (&json!(true), Some(2))
    );
    let no_guards = format!("guard = []\n\n{strict}");
    let (s, v) = call(
        &api,
        "PUT",
        "/v1/policy",
        json!({"rules_toml": no_guards, "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(&api, "GET", "/v1/policy", Value::Null).await;
    assert_eq!(
        (&v["default_guards"], &v["guards"]),
        (&json!(false), &json!([])),
        "{v}"
    );

    let (s, v) = call(
        &api,
        "POST",
        "/v1/proposals",
        json!({"wasm_base64": [wasm("counter-step2")], "reason": "r", "threads": 2}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let id = v["proposal"]["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("p-"));
    assert_eq!(v["proposal"]["policy"]["outcome"], "require_approval");
    assert!(v["proposal"].get("cluster").is_none());
    let hash = v["proposal"]["diff_hash"].as_str().unwrap();
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/proposals/{id}/request-approval"),
        json!({"reason": "please"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["request"]["diff_hash"], hash);
    assert_eq!(
        v["request"]["command"],
        format!("kronik approve {id} --diff-hash {hash} --reason '...'")
    );
    let (_, v) = call(&api, "GET", &format!("/v1/proposals/{id}"), Value::Null).await;
    assert_eq!(v["approval_requests"][0]["pending"], true, "{v}");
    assert_eq!(v["approval_requests"][0]["reason"], "please");
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/proposals/{id}/promote"),
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (403, Some("APPROVAL_REQUIRED")),
        "{v}"
    );
    // An approval names the diff its caller read (#1187): the hash of
    // another diff is refused, with the stable shape, and nothing is
    // recorded; the proposal's own `diff_hash` is approved.
    let (_, shown) = call(&api, "GET", &format!("/v1/proposals/{id}"), Value::Null).await;
    let hash = shown["diff_hash"].as_str().unwrap();
    assert!(hash.starts_with("b3:"), "{shown}");
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/proposals/{id}/approve"),
        json!({"reason": "r", "diff_hash": "b3:0000"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("APPROVAL_DIFF_MISMATCH")),
        "{v}"
    );
    assert_eq!(
        v["error"]["docs"], "kronik explain APPROVAL_DIFF_MISMATCH",
        "{v}"
    );
    let (_, after) = call(&api, "GET", &format!("/v1/proposals/{id}"), Value::Null).await;
    assert_eq!(after["status"], "evaluated", "{after}");
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/proposals/{id}/approve"),
        json!({"reason": "r", "diff_hash": hash}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["approval"]["lsn"].as_u64().unwrap() > 0);
    assert_eq!(v["approval"]["diff_hash"], hash, "{v}");
    assert!(v["approval"].get("cluster").is_none());
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/proposals/{id}/promote"),
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let epoch = v["deployment"]["epoch"].as_u64().unwrap();
    assert_eq!(v["deployment"]["kinds"][0]["kind"], "counter");
    assert!(v["deployment"].get("cluster").is_none());
    assert!(v["deployment"].get("diff_hash").is_none());
    let (_, v) = call(&api, "GET", &format!("/v1/proposals/{id}"), Value::Null).await;
    assert_eq!(v["status"], "promoted");
    assert_eq!(v["approval_requests"][0]["pending"], false);
    let (_, v) = call(&api, "GET", "/v1/proposals", Value::Null).await;
    assert_eq!(v["proposals"].as_array().unwrap().len(), 1);
    let (s, v) = call(&api, "GET", "/v1/proposals/p-000000000000", Value::Null).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("PROPOSAL_NOT_FOUND"))
    );

    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/deployments/{epoch}/rollback"),
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["deployment"]["epoch"].as_u64().unwrap(), epoch + 1);
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments/99/rollback",
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("DEPLOYMENT_NOT_FOUND"))
    );
    let (_, v) = call(&api, "GET", "/v1/deployments", Value::Null).await;
    let causes: Vec<&str> = v["deployments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["cause"].as_str().unwrap())
        .collect();
    assert_eq!(causes.last(), Some(&"rollback"), "{causes:?}");

    let (s, v) = call(&api, "DELETE", "/v1/forks/try", json!({"reason": "r"})).await;
    assert_eq!((s, &v["deleted"]), (200, &json!("try")));
}

/// Review H6 (v0.1): API scrubbing covers the `base64` twin of every
/// payload, not only its `text`: a stored value equal to a Kronik secret is
/// shown as the placeholder in both, in inspect and turn views.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_values_are_scrubbed_from_base64_payloads_too() {
    const SECRET: &str = "hunter2-db-password";
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node));
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r"}),
    )
    .await;
    call(
        &api,
        "PUT",
        "/v1/secrets/db-password",
        json!({"text": SECRET, "reason": "r"}),
    )
    .await;
    let (_, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "store", "text": SECRET, "reason": "r"}),
    )
    .await;
    let turn = v["turn_id"].as_str().unwrap().to_owned();
    let b64 = base64::engine::general_purpose::STANDARD.encode(SECRET);
    let placeholder = base64::engine::general_purpose::STANDARD.encode("[secret:db-password]");
    for path in [
        "/v1/actors/counter/a".to_owned(),
        format!("/v1/turns/{turn}"),
    ] {
        let (s, v) = call(&api, "GET", &path, Value::Null).await;
        assert_eq!(s, 200, "{path}: {v}");
        let text = v.to_string();
        assert!(!text.contains(SECRET), "{path}: {text}");
        assert!(!text.contains(&b64), "{path}: {text}");
        assert!(text.contains(&placeholder), "{path}: {text}");
    }
}

/// Review M5: audit text is scrubbed when it is written, so secrets deleted
/// before an export reads the log are not in it: the new value of a
/// `secret.set` in its own reason, and stored values in the reasons of a
/// grant and of a `secret.delete`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_deleted_before_the_export_is_not_in_the_audit_log() {
    const SECRET: &str = "hunter2-db-password";
    const OTHER: &str = "sk-live-other-9931";
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node.clone()));
    for (method, path, body) in [
        (
            "PUT",
            "/v1/secrets/db-password",
            json!({"text": SECRET, "reason": format!("rotate to {SECRET}")}),
        ),
        (
            "PUT",
            "/v1/secrets/other",
            json!({"text": OTHER, "reason": "r"}),
        ),
        (
            "POST",
            "/v1/grants",
            json!({"kind": "counter", "capability": "http:example.com", "reason": format!("key {OTHER}")}),
        ),
        (
            "DELETE",
            "/v1/secrets/other",
            json!({"reason": format!("leaked {OTHER}")}),
        ),
        ("DELETE", "/v1/secrets/db-password", json!({"reason": "r"})),
    ] {
        let (s, v) = call(&api, method, path, body).await;
        assert_eq!(s, 200, "{method} {path}: {v}");
    }
    let mut text = String::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            text.push_str(&format!("{:?}\n", c.record));
            Ok(())
        })
        .await
        .unwrap();
    assert!(text.contains("[secret:other]"), "{text}");
    assert!(!text.contains(SECRET) && !text.contains(OTHER), "{text}");
}

/// Token secrets never reach the log (ADR 0082), and a scrub that cannot
/// load the stored secrets withholds the reason instead of writing it
/// unscrubbed: the reason of a `Grant`, and of a secret write's
/// `SecretVersion` ledger intent (the retired M28 `secret.set` event's
/// successor).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_secrets_are_scrubbed_and_an_unloadable_scrub_withholds_the_reason() {
    const SECRET: &str = "hunter2-db-password";
    let token = format!("kronik_{}", "Ab-_".repeat(10) + "xyz");
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node.clone()));
    let grant = |reason: String| json!({"kind": "counter", "capability": "http:example.com", "reason": reason});
    let log = || async {
        let mut text = String::new();
        node.reader()
            .read(1, node.applied_lsn(), |c| {
                text.push_str(&format!("{:?}\n", c.record));
                Ok(())
            })
            .await
            .unwrap();
        text
    };
    for (method, path, body) in [
        ("POST", "/v1/grants", grant(format!("leaked {token}"))),
        (
            "PUT",
            "/v1/secrets/db-password",
            json!({"text": SECRET, "reason": format!("was {token}")}),
        ),
    ] {
        let (s, v) = call(&api, method, path, body).await;
        assert_eq!(s, 200, "{method} {path}: {v}");
    }
    let text = log().await;
    assert!(!text.contains(&token), "{text}");

    // One unloadable retained value. Warm certified bytes survive ciphertext
    // damage (the scrub keeps serving the certified in-memory inventory), so
    // the physical identity is destroyed too and the inventory is refreshed:
    // the recertification then fails closed, and later disclosure gates
    // answer 503 SECRET_UNAVAILABLE until the store is repaired. The same
    // recipe as the fleet unit test in crates/kronik-api/src/fleet.rs
    // ("Warm certified bytes survive ciphertext damage").
    rusqlite::Connection::open(dir.path().join("keys/secrets.db"))
        .unwrap()
        .execute(
            "UPDATE secrets SET ciphertext = x'00', version_hash = x'00'",
            [],
        )
        .unwrap();
    node.refresh_secret_inventory(node.local_operator_authority().unwrap())
        .await
        .unwrap_err();
    // The grant is an unrelated mutation: it commits, answers 200, and its
    // response reason is the WITHHELD marker (the same field audit()'s own
    // scrub path withholds) instead of stalling the answer.
    let (s, v) = call(&api, "POST", "/v1/grants", grant(format!("key {SECRET}"))).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["grant"]["reason"], kronik_sched::scrub::WITHHELD, "{v}");
    // The secret write records its withheld intent in the ledger, but does
    // not answer 200: without a certified catalogue the change is not
    // reported as a published success.
    let (s, v) = call(
        &api,
        "PUT",
        "/v1/secrets/other",
        json!({"text": "v", "reason": format!("key {SECRET}")}),
    )
    .await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(v["error"]["code"], "SECRET_UNAVAILABLE", "{v}");
    let text = log().await;
    assert!(!text.contains(SECRET), "{text}");
    let (mut grant_reason, mut set_reasons) = (None, Vec::new());
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            match c.record {
                kronik_proto::Record::Grant(grant) => {
                    grant_reason = grant.audit.map(|audit| audit.reason);
                }
                // The M23 secret ledger carries a secret write's audit in its
                // `SecretVersion` rows; the retired M28 API-level `secret.set`
                // intent event no longer exists. The audit mapper exports the
                // rows as the `secret.version*` lines.
                kronik_proto::Record::SecretVersion(row) if row.name == "other" => {
                    set_reasons.push(row.audit.map(|audit| audit.reason));
                }
                _ => {}
            }
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(grant_reason.as_deref(), Some(kronik_sched::scrub::WITHHELD));
    assert!(
        set_reasons
            .iter()
            .all(|reason| reason.as_deref() == Some(kronik_sched::scrub::WITHHELD)),
        "a secret intent kept its reason: {set_reasons:?}"
    );
    assert!(
        !set_reasons.is_empty(),
        "the secret write left no audited ledger row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_audit_positions_do_not_become_free_secret_text() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node.clone());
    for (name, text) in [
        ("numeric-pin", "1234"),
        ("restore-key", "through_lsn"),
        ("gap-key", "from"),
    ] {
        let (status, response) = call(
            &api,
            "PUT",
            &format!("/v1/secrets/{name}"),
            json!({"text": text, "reason": "enroll"}),
        )
        .await;
        assert_eq!(status, 200, "{response}");
    }
    let audit = || kronik_proto::log::v1::Audit {
        token_id: "unix:uid=0".into(),
        reason: "operator pin 1234".into(),
        wall_time_ms: 1,
    };
    for (action, positions) in [
        ("restore", vec![("through_lsn", "1234")]),
        ("audit.gap", vec![("from", "1234"), ("to", "1235")]),
        ("operator.note", vec![("through_lsn", "1234")]),
    ] {
        let details = positions
            .into_iter()
            .chain([("note", "operator pin 1234")])
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        node.record_audit_event_authorized(
            action,
            "test",
            details,
            audit(),
            node.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
    }
    let (status, response) = call(&api, "GET", "/v1/audit", Value::Null).await;
    assert_eq!(status, 200, "{response}");
    let lines: Vec<kronik_otel::audit::Line> =
        serde_json::from_value(response["lines"].clone()).unwrap();
    for line in &lines {
        assert!(!line.reason.contains("1234"));
        if let Some(note) = line.details.get("note").and_then(Value::as_str) {
            assert!(!note.contains("1234"));
        }
        match line.action.as_str() {
            "restore" => {
                assert_eq!(line.details["through_lsn"].as_u64(), Some(1234));
                assert_eq!(
                    line.details.keys().map(String::as_str).collect::<Vec<_>>(),
                    ["note", "target", "through_lsn"],
                );
            }
            "audit.gap" => {
                assert_eq!(line.details["from"].as_u64(), Some(1234));
                assert_eq!(line.details["to"].as_u64(), Some(1235));
            }
            "operator.note" => {
                assert!(!line.details.contains_key("through_lsn"));
                assert!(
                    line.details
                        .values()
                        .all(|value| { value.as_str().is_some_and(|text| !text.contains("1234")) })
                );
            }
            _ => {}
        }
    }
    let mapper = kronik_otel::audit::Mapper {
        keys: kronik_otel::audit::Keys::Omit,
        sealer: node.sealer().clone(),
        branch: node.branch().to_owned(),
    };
    let mut expected = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |committed| {
            expected.extend(
                mapper
                    .expected_at(
                        kronik_core::ids::SourcePos::Actor {
                            shard: None,
                            lsn: committed.lsn,
                        },
                        &committed.record,
                    )
                    .expect("the audit mapper maps a committed record"),
            );
            Ok(())
        })
        .await
        .unwrap();
    let report = kronik_otel::audit::verify(&expected, &lines, 0, node.applied_lsn());
    assert!(report.complete, "{report:?}");
    for value in ["", "-1", "not-a-position", "18446744073709551616"] {
        let before = node.applied_lsn();
        let error = node
            .record_audit_event_authorized(
                "restore",
                "test",
                [("through_lsn".into(), value.into())].into(),
                audit(),
                node.local_operator_authority().unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, kronik_core::error::ErrorCode::BadRequest);
        assert_eq!(node.applied_lsn(), before);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_secret_inventory_blocks_disclosure_not_unrelated_turns() {
    const SECRET: &str = "retained-api-secret-c51b7093";
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node.clone());
    for (path, body) in [
        (
            "/v1/deployments",
            json!({"wasm_base64": wasm("counter"), "reason": "bootstrap"}),
        ),
        (
            "/v1/actors/counter/a/messages",
            json!({"name": "increment", "reason": "before failure"}),
        ),
        // A pending timer whose message name holds the value before it is
        // a secret (#44).
        (
            "/v1/actors/counter/a/messages",
            json!({"name": "schedule", "text": format!("3600000 run-{SECRET}"), "reason": "timer"}),
        ),
    ] {
        let (status, response) = call(&api, "POST", path, body).await;
        assert_eq!(status, 200, "{response}");
    }
    let (status, response) = call(
        &api,
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": SECRET, "reason": "enroll"}),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    // The timers view scrubs the name, as a turn's `timers[].name` is.
    let (status, response) = call(&api, "GET", "/v1/actors/counter/a/timers", Value::Null).await;
    assert_eq!(status, 200, "{response}");
    assert_eq!(
        response["timers"][0]["name"], "run-[secret:api-key]",
        "{response}"
    );
    // Warm certified bytes survive ciphertext damage, so the read path's
    // store-identity probe is what catches a damaged store: every active
    // ledger row's physical row must still carry the ledger's version hash,
    // and a mismatch retires the certificate (fail closed) without any
    // manual refresh (the fleet unit test in crates/kronik-api/src/fleet.rs
    // uses the same corruption recipe).
    rusqlite::Connection::open(dir.path().join("keys/secrets.db"))
        .unwrap()
        .execute(
            "UPDATE secrets SET ciphertext = x'00', version_hash = x'00'",
            [],
        )
        .unwrap();
    for path in [
        "/v1/audit",
        "/v1/actors/counter/a",
        "/v1/actors/counter/a/history",
        "/v1/actors/counter/a/timers",
    ] {
        let (status, response) = call(&api, "GET", path, Value::Null).await;
        assert_eq!(status, 503, "{path}: {response}");
        assert_eq!(response["error"]["code"], "SECRET_UNAVAILABLE");
        assert!(!response.to_string().contains(SECRET));
    }
    let (status, response) = call(&api, "GET", "/v1/health", Value::Null).await;
    assert_eq!(status, 200, "{response}");
    // The turn runs; only its reply, which is disclosure, waits for the
    // inventory: the answer says the turn has run (#1358).
    let before = node.applied_lsn();
    let (status, response) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "increment", "reason": "during inventory failure"}),
    )
    .await;
    assert_eq!(status, 503, "{response}");
    assert_eq!(response["error"]["code"], "SECRET_UNAVAILABLE");
    assert!(
        response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("has run"),
        "{response}"
    );
    assert!(node.applied_lsn() > before);
    let counter = node.store().db().kv_get("counter", "a", "n").unwrap();
    assert_eq!(counter.as_deref(), Some(b"2".as_slice()));
}

/// Re-review #6 (v0.1): with privacy mode on, a subject's failed turn after
/// a successful call leaves an orphan that still names the callee's turn
/// (the sealed reply is not read; the callee's delivery gives it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_orphan_of_a_sealed_call_keeps_the_callee_turn() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node));
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r"}),
    )
    .await;
    let (s, v) = call(
        &api,
        "POST",
        "/v1/privacy/mode",
        json!({"mode": "on", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = call(
        &api,
        "POST",
        "/v1/actors/counter/a/messages",
        json!({"name": "call-fail", "text": "counter/b increment", "subject": "user:1", "reason": "r"}),
    )
    .await;
    assert_eq!(v["outcome"]["kind"], "failed", "{v}");
    let (_, v) = call(&api, "GET", "/v1/orphans", Value::Null).await;
    let turn = v["orphans"][0]["turn_id"].as_str().unwrap_or_default();
    assert!(turn.starts_with("main:"), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_status_is_the_native_non_member_answer() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node));

    let (s, v) = call(&api, "GET", "/v1/cluster/status", Value::Null).await;
    assert_eq!(s, 200);
    assert_eq!(v, json!({"member": false}));
}
