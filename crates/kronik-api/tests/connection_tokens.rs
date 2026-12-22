//! M24 (docs/design/m24-connections.md §8, §5.13): browsers cannot set
//! `Authorization` on a WebSocket, so apps put bearer tokens in
//! `Sec-WebSocket-Protocol`. The offered subprotocols are recorded only as
//! that sealable header of the open's request, and the accept records only
//! the selected value's position. With privacy mode on and a request with a
//! subject, a token there, even the one the actor selects, appears in
//! plaintext nowhere in the data directory. Neither a reader nor the local
//! operator sees it in turn JSON, history or a trace (the endpoints behind
//! MCP's `trace_turn` and `query_history`).

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{Reader, start_node, wasm};
use kronik_api::{Api, ApiRequest};
use kronik_core::ids::ActorRef;
use kronik_proto::log::v1 as pb;
use serde_json::{Value, json};

const TOKEN: &str = "bearer.tok-7c1f0e6a5b2d4c39";

async fn call(api: &Api, method: &str, path: &str, body: Value, reader: bool) -> Value {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let r = api
        .handle(ApiRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            body: if body.is_null() {
                vec![]
            } else {
                body.to_string().into_bytes()
            },
            token_id: if reader { "token:reader" } else { "unix:uid=0" }.into(),
            bearer: reader.then(|| "not-checked-by-the-test-authenticator".into()),
        })
        .await;
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(r.status, 200, "{method} {path}: {v}");
    v
}

/// Tagged with the request's subject, as `privacy.subject_from` tags every
/// header and the body of a request (m8-privacy §11).
fn tagged(v: &[u8]) -> Option<pb::Sealable> {
    Some(pb::Sealable::new_plain(Some("user:ada".into()), v))
}

/// Every file under `dir` that holds `needle`.
fn files_containing(dir: &Path, needle: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = std::fs::read(&path)
                && bytes.windows(needle.len()).any(|w| w == needle)
            {
                found.push(path.display().to_string());
            }
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_in_the_subprotocols_stays_sealed_and_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node.clone());
    let reader = Api::new(node.clone()).with_authenticator(Arc::new(Reader(node.clone())));
    call(
        &api,
        "POST",
        "/v1/privacy/mode",
        json!({"mode": "on", "reason": "seal the subjects' data"}),
        false,
    )
    .await;
    call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("room"), "reason": "deploy"}),
        false,
    )
    .await;

    // The client offers `room.v1` and a token; the actor selects the last
    // one offered, the token.
    let request = pb::HttpInput {
        method: "GET".into(),
        path: "/room/lobby/ws".into(),
        query: "user=ada&pick=last".into(),
        params: vec![pb::Param {
            name: "key".into(),
            value: "lobby".into(),
            sealed_value: None,
        }],
        headers: vec![pb::Header {
            name: "sec-websocket-protocol".into(),
            value: tagged(format!("room.v1, {TOKEN}").as_bytes()),
        }],
        body: Some(pb::Body {
            value: Some(pb::body::Value::Inline(tagged(b"").unwrap())),
        }),
        route: "/room/{key}/ws".into(),
        ..Default::default()
    };
    let (_conn, waiter) = node
        .connection_open(
            ActorRef::parse("room/lobby").unwrap(),
            request,
            pb::ConnectionProtocol::Websocket,
            Some("user:ada".into()),
            None,
            false,
        )
        .unwrap();
    let r = waiter.wait().await.unwrap();
    let Some(pb::outcome::Output::Accept(accept)) = &r.outcome.output else {
        panic!("{r:?}")
    };
    assert_eq!(
        accept.subprotocol_index,
        Some(1),
        "the token, offered second"
    );
    let turn = r.turn_id.to_string();

    // (i) Nowhere in plaintext: log segments, state.db, its WAL, SQL.
    let found = files_containing(dir.path(), TOKEN.as_bytes());
    assert!(found.is_empty(), "the token is in plaintext in {found:?}");

    let path = format!("/v1/turns/{turn}");
    let trace = format!("{path}/trace");
    for (client, limited) in [(&reader, true), (&api, false)] {
        let get = |path| call(client, "GET", path, Value::Null, limited);
        let view = get(&path).await;
        let header = &view["input"]["request"]["headers"][0]["value"];
        assert_eq!(header["value"]["text"], "[redacted]", "{view}");
        assert_eq!(header["subject"].as_str(), (!limited).then_some("user:ada"));
        assert_eq!(view["output"]["accept"]["subprotocol_index"], 1, "{view}");
        assert_eq!(
            view["output"]["accept"]["subprotocol"],
            Value::Null,
            "{view}"
        );
        for v in [
            view,
            get("/v1/actors/room/lobby/history").await,
            get(&trace).await,
        ] {
            assert!(!v.to_string().contains(TOKEN), "{v}");
        }
    }
}
