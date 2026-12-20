//! An `operate` token is not `admin`. `POST /v1/keys/rewrap` and
//! `PUT /v1/secrets/{name}/link` are admin because their match arms say so;
//! the same match's default is `operate`. This test is the one that fails
//! if either arm is deleted. The same holds for the `propose` arm of
//! `POST /v1/deployments/{epoch}/rebase` and the `fork` arm of
//! `DELETE /v1/previews/{id}`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{call, start_node, wasm};
use kronik_api::auth::Scope;
use kronik_api::tokens::{Change, TokenStore};
use kronik_api::{Api, ApiRequest};
use kronik_proto::Record;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

async fn assert_scope_missing(
    api: &Api,
    bearer: &str,
    scope: &str,
    method: &str,
    path: &str,
    body: Value,
) {
    let response = api
        .handle(ApiRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            body: body.to_string().into_bytes(),
            // Not a local uid: a missing bearer must not become the all-scopes caller.
            token_id: "tcp:test".into(),
            bearer: Some(bearer.into()),
        })
        .await;
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    let what = format!("{method} {path}");
    assert_eq!(response.status, 403, "{what}: {body}");
    assert_eq!(body["error"]["code"], "SCOPE_MISSING", "{what}: {body}");
    let message = body["error"]["message"].as_str().unwrap_or("");
    assert!(
        message.contains(&format!("lacks scope {scope}")),
        "{what} message does not name {scope}: {body}"
    );
}

/// `keys.rewrap` audit actions and `SecretLink` records in main's log.
async fn key_write_records(node: &kronik_sched::Node) -> Vec<String> {
    let upto = node.applied_lsn();
    if upto == 0 {
        return Vec::new();
    }
    let mut found = Vec::new();
    node.reader()
        .read(1, upto, |committed| {
            match &committed.record {
                Record::AuditEvent(event)
                    if event.action == "keys.rewrap" || event.action == "keys.rewrap.failed" =>
                {
                    found.push(event.action.clone());
                }
                Record::SecretLink(_) => found.push("secret.link".into()),
                _ => {}
            }
            Ok(())
        })
        .await
        .unwrap();
    found
}

async fn api_with_operate_token(dir: &Path) -> (Arc<kronik_sched::Node>, Api, String) {
    let node = start_node(dir).await;
    let mut tokens = TokenStore::open_file(&dir.join("tokens.db")).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    let tokens = Arc::new(tokens);
    let api = Api::new(node.clone()).with_tokens(tokens.clone()).unwrap();
    let (_, secret) = tokens
        .create(
            "ops",
            [Scope::Operate].into(),
            [9; 32],
            &Change {
                wall_ms: node.env().clock.wall_ms(),
                by: "unix:uid=0",
                reason: "operate token",
            },
            false,
        )
        .unwrap();
    (node, api, secret.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operate_token_cannot_make_admin_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (node, api, secret) = api_with_operate_token(dir.path()).await;
    for (method, path, body) in [
        ("POST", "/v1/keys/rewrap", json!({"reason": "rotate"})),
        (
            "PUT",
            "/v1/secrets/stripe/link",
            json!({
                "backend": "vault",
                "ref": "secret/stripe#api_key",
                "reason": "point stripe at vault",
            }),
        ),
        ("DELETE", "/v1/secrets/x/link", json!({"reason": "unlink"})),
        ("POST", "/v1/fleet/revoke", json!({"reason": "revoke"})),
        (
            "POST",
            "/v1/events/webhooks/x/replay",
            json!({
                "reason": "replay",
                "cursor": {
                    "schema": "kronik.events-cursor/v1",
                    "identity": {"installation": "events", "branch": "main"},
                    "streams": {},
                },
            }),
        ),
    ] {
        assert_scope_missing(&api, &secret, "admin", method, path, body).await;
    }

    assert_eq!(
        key_write_records(&node).await,
        Vec::<String>::new(),
        "a refused key write recorded keys.rewrap or a secret link"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operate_token_cannot_deploy_roll_back_or_start_a_watch() {
    let dir = tempfile::tempdir().unwrap();
    let (node, api, secret) = api_with_operate_token(dir.path()).await;
    let before = node.committed_head();
    for (path, body) in [
        (
            "/v1/deployments",
            json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
        ),
        ("/v1/deployments/1/rollback", json!({"reason": "roll back"})),
        (
            "/v1/deployments/1/watch",
            json!({"reason": "watch", "for_ms": 1000, "async": true}),
        ),
    ] {
        assert_scope_missing(&api, &secret, "promote", "POST", path, body).await;
        assert_eq!(node.committed_head(), before, "{path} wrote to the log");
    }
    assert!(node.store().db().deployments().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operate_token_cannot_propose_a_rebase_or_delete_a_preview() {
    let dir = tempfile::tempdir().unwrap();
    let (node, api, secret) = api_with_operate_token(dir.path()).await;
    let proposals = Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap(),
    );
    let api = api.with_proposals(proposals.clone());
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let epoch = v["deployment"]["epoch"].as_u64().unwrap();
    let (s, v) = call(
        &api,
        "POST",
        "/v1/proposals",
        json!({"wasm_base64": [wasm("counter-step2")], "reason": "propose"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/previews",
        json!({"proposal": v["proposal"]["id"], "reason": "preview"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let preview = v["preview"]["id"].as_str().unwrap().to_owned();

    let before = node.committed_head();
    let listed = proposals.list().await;
    let previews = proposals.previews().await;
    assert_scope_missing(
        &api,
        &secret,
        "propose",
        "POST",
        &format!("/v1/deployments/{epoch}/rebase"),
        json!({"reason": "undo"}),
    )
    .await;
    assert_scope_missing(
        &api,
        &secret,
        "fork",
        "DELETE",
        &format!("/v1/previews/{preview}"),
        json!({"reason": "delete"}),
    )
    .await;
    assert_eq!(node.committed_head(), before, "a refusal wrote to the log");
    assert_eq!(proposals.list().await, listed, "a refusal wrote a proposal");
    assert_eq!(
        proposals.previews().await,
        previews,
        "a refusal deleted the preview"
    );
}
