//! Every mutation requires a non-blank reason and a dry run writes nothing
//! (I12). The table is checked against the OpenAPI operation list, so a new
//! POST, PUT or DELETE that is not classified here fails the test. Each row
//! also names the audited record the route writes in main's log (M28
//! §4.2), and a real run of every route checks it.
//!
//! `POST /v1/policy/test` evaluates rules and writes nothing, so it is not a
//! mutation. `POST /v1/forks/{name}/replay` requires a reason but has no
//! dry run: it writes only in the fork (docs/reference/cli.md). A message
//! into a fork rejects `dry_run` rather than planning one; the call still
//! must not move the applied LSN.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

#[path = "common/oidc_provider.rs"]
mod oidc_provider;

use std::net::Ipv4Addr;
use std::sync::Arc;

use base64::Engine as _;
use common::{GUESTS, call, start_node, wasm};
use kronik_api::openapi::OPERATIONS;
use kronik_api::{Api, ApiRequest};
use kronik_core::env::Env;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::{NodeConfig, start_local};
use serde_json::{Value, json};

/// Writes nothing. Not a mutation.
const NOT_A_MUTATION: &[(&str, &str)] = &[("POST", "/v1/policy/test")];

/// Requires a reason. No dry run: it writes only in its fork (and its
/// `AuditEvent` in main's log).
const NO_DRY_RUN: &[(&str, &str)] = &[("POST", "/v1/forks/{name}/replay")];
const NO_DRY_RUN_WRITES: &[&str] = &["fork.replay"];

struct Case {
    method: &'static str,
    path: &'static str,
    /// The audited records the call writes in main's log (M28 §4.2): a
    /// configuration record's kind, an `AuditEvent`'s action, a
    /// `SecretVersion` row's export action per ledger row, or `send` /
    /// `resend` for an operator message's `TurnRecord`. A secret write
    /// reserves its ledger row before the change, so its list has two
    /// entries in commit order.
    writes: &'static [&'static str],
    /// Fields other than `reason` and `dry_run`, so the body deserializes
    /// and `reason()` runs before any other check.
    extra: Value,
}

fn cases() -> Vec<Case> {
    let counter = wasm("counter");
    vec![
        Case {
            method: "POST",
            path: "/v1/deployments",
            writes: &["Deployment"],
            extra: json!({"wasm_base64": counter.clone()}),
        },
        Case {
            method: "POST",
            path: "/v1/deployments/{epoch}/rollback",
            writes: &["Deployment"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/deployments/{epoch}/rebase",
            writes: &["rebase.create"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/deployments/{epoch}/watch",
            writes: &["watch.start"],
            extra: json!({"for_ms": 60_000}),
        },
        Case {
            method: "POST",
            path: "/v1/watches/{id}/stop",
            writes: &["watch.stop"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/actors/{kind}/{key}/messages",
            writes: &["send"],
            extra: json!({"name": "increment"}),
        },
        Case {
            method: "POST",
            path: "/v1/dead-letters/{id}/resend",
            writes: &["resend"],
            extra: json!({}),
        },
        // M24: the AuditEvent, before the close; the close input that it
        // causes is the connection's own turn.
        Case {
            method: "POST",
            path: "/v1/connections/{id}/close",
            writes: &["connection.close"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/grants",
            writes: &["Grant"],
            extra: json!({"kind": "counter", "capability": "http:example.com"}),
        },
        Case {
            method: "POST",
            path: "/v1/grants/revoke",
            writes: &["Grant"],
            extra: json!({"kind": "counter", "capability": "http:example.com"}),
        },
        Case {
            method: "POST",
            path: "/v1/limits",
            writes: &["Limits"],
            extra: json!({"kind": "counter", "fuel": 1000}),
        },
        Case {
            method: "PUT",
            path: "/v1/secrets/{name}",
            // The M23 secret ledger audits a write in its rows, not in a
            // separate `secret.set` event: the reserved row is the intent
            // (M28 review M3), the active row the change. The audit mapper
            // exports the rows as `secret.version.reserved` /
            // `secret.version`; the M28 API-level intent event shape is
            // retired.
            writes: &["secret.version.reserved", "secret.version"],
            extra: json!({"text": "value"}),
        },
        Case {
            method: "DELETE",
            path: "/v1/secrets/{name}",
            // As the PUT: ledger rows, with `deleted` in the row.
            writes: &["secret.version.reserved", "secret.version"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/keys/rewrap",
            writes: &["keys.rewrap"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/tokens",
            writes: &["token.create"],
            extra: json!({"name": "agent-1"}),
        },
        Case {
            method: "POST",
            path: "/v1/tokens/{name}/revoke",
            writes: &["token.revoke"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/forks",
            writes: &["fork.create"],
            extra: json!({"at": "now"}),
        },
        Case {
            method: "DELETE",
            path: "/v1/forks/{name}",
            writes: &["fork.delete"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/forks/{name}/deployments",
            writes: &["fork.deploy"],
            extra: json!({"wasm_base64": counter.clone()}),
        },
        Case {
            method: "POST",
            path: "/v1/forks/{name}/actors/{kind}/{key}/messages",
            writes: &["fork.send"],
            extra: json!({"name": "increment"}),
        },
        Case {
            method: "POST",
            path: "/v1/previews",
            writes: &["preview.create"],
            extra: json!({"proposal": "p-000000000000"}),
        },
        Case {
            method: "DELETE",
            path: "/v1/previews/{id}",
            writes: &["preview.delete"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/proposals",
            writes: &["proposal.create"],
            extra: json!({"wasm_base64": [counter]}),
        },
        Case {
            method: "POST",
            path: "/v1/proposals/{id}/request-approval",
            writes: &["Approval"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/proposals/{id}/approve",
            writes: &["Approval"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/proposals/{id}/promote",
            writes: &["Deployment"],
            extra: json!({}),
        },
        Case {
            method: "PUT",
            path: "/v1/policy",
            writes: &["Policy"],
            extra: json!({"rules_toml": "[[rule]]\nname = \"quiet\"\nwhen = \"false\"\naction = \"allow\"\n"}),
        },
        Case {
            method: "POST",
            path: "/v1/foreign",
            writes: &["ForeignActor"],
            extra: json!({"name": "echo", "image": "not-an-image", "port": 8080}),
        },
        Case {
            method: "DELETE",
            path: "/v1/foreign/{name}",
            writes: &["ForeignActor"],
            extra: json!({}),
        },
        Case {
            method: "PUT",
            path: "/v1/simulators/{target}",
            writes: &["SimulatorConfig"],
            extra: json!({"neighbor": true}),
        },
        Case {
            method: "POST",
            path: "/v1/privacy/mode",
            writes: &["PrivacyMode"],
            extra: json!({"mode": "on"}),
        },
        Case {
            method: "POST",
            path: "/v1/privacy/erase",
            writes: &["Erasure"],
            extra: json!({"subject": "user:1"}),
        },
        Case {
            method: "POST",
            path: "/v1/privacy/reseal",
            // The reseal pins the mode in a `PrivacyMode` record
            // (`reseal_requested`, a new epoch) before its AuditEvent.
            writes: &["PrivacyMode", "privacy.reseal"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/snapshots",
            writes: &["snapshot.create"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/blobs/gc",
            writes: &["blobs.gc"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/export/{stream}/rewind",
            writes: &["export.rewind"],
            extra: json!({"to": 0}),
        },
        Case {
            method: "PUT",
            path: "/v1/secrets/{name}/link",
            writes: &["secret.link"],
            extra: json!({"backend": "external", "ref": "db"}),
        },
        Case {
            method: "DELETE",
            path: "/v1/secrets/{name}/link",
            writes: &["secret.unlink"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/secrets/{name}/refresh",
            writes: &["secret.refresh"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/secrets/{name}/restore",
            writes: &["secret.restore"],
            extra: json!({"version": 1, "text": "s3cr3t-value"}),
        },
        Case {
            method: "POST",
            path: "/v1/fleet/enroll",
            writes: &["fleet.enroll"],
            extra: json!({"url": "https://controller.test"}),
        },
        Case {
            method: "POST",
            path: "/v1/fleet/revoke",
            writes: &["fleet.revoke"],
            extra: json!({}),
        },
        Case {
            method: "POST",
            path: "/v1/events/webhooks/{name}/replay",
            writes: &["events.webhook.replay"],
            extra: json!({"cursor": {"schema": "kronik.events-cursor/v1",
                "identity": {"installation": "events", "branch": "main"}, "streams": {}}}),
        },
        Case {
            method: "POST",
            path: "/v1/auth/logout",
            writes: &["auth.logout"],
            extra: json!({}),
        },
        Case {
            method: "PUT",
            path: "/v1/auth/config",
            writes: &["auth.config"],
            extra: json!({"config": null}),
        },
    ]
}

fn concrete(path: &str) -> String {
    path.replace("{kind}", "counter")
        .replace("{key}", "a")
        .replace("{id}", "main:1")
        .replace("{name}", "try")
        .replace("{epoch}", "1")
        .replace("{target}", "http:example.com")
        .replace("{stream}", "audit")
}

fn with_reason(extra: &Value, reason: &str, dry_run: bool) -> Value {
    let mut body = extra.clone();
    body["reason"] = json!(reason);
    body["dry_run"] = json!(dry_run);
    body
}

struct BrowserSession {
    auth: Arc<kronik_api::oidc::BrowserAuth>,
    cookie: String,
    csrf: String,
    _provider: oidc_provider::OwnedOidc,
}

async fn browser_fixture(
    api: Api,
    node: &kronik_sched::Node,
    tokens: Arc<kronik_api::tokens::TokenStore>,
) -> (Arc<Api>, BrowserSession) {
    let api = api.with_tokens(tokens.clone()).unwrap();
    tokens
        .create(
            "ui-reviewer",
            kronik_api::auth::Scope::ALL.into_iter().collect(),
            [17; 32],
            &kronik_api::tokens::Change {
                wall_ms: node.env().clock.wall_ms(),
                by: "unix:uid=0",
                reason: "audit",
            },
            false,
        )
        .unwrap();
    let mut provider = oidc_provider::OwnedOidc::start("https://localhost:19444".into());
    let profile = provider.profile("ui-reviewer");
    let config = serde_json::from_value(profile.clone()).unwrap();
    let auth = kronik_api::oidc::BrowserAuth::open(
        node.env().clone(),
        tokens,
        Some(config),
        None,
        node.sealer().clone(),
        true,
    )
    .await
    .unwrap();
    let api = Arc::new(api.with_browser(auth.clone()));
    assert_eq!(
        call(
            &api,
            "PUT",
            "/v1/auth/config",
            json!({"config": profile, "reason": "audit", "dry_run": false})
        )
        .await
        .0,
        200
    );
    let request = |path: &str, query: String, bearer: Option<String>| ApiRequest {
        method: "GET".into(),
        path: path.into(),
        query,
        body: Vec::new(),
        token_id: "admin:browser".into(),
        bearer,
    };
    let start = auth
        .route(
            &request("/v1/auth/login", String::new(), None),
            Ipv4Addr::LOCALHOST.into(),
            None,
            &api,
            None,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(start.status, 303);
    let location = start
        .headers
        .iter()
        .find(|(name, _)| *name == "location")
        .unwrap()
        .1
        .clone();
    let login_cookie = start
        .headers
        .iter()
        .find(|(name, value)| *name == "set-cookie" && value.starts_with("__Host-kronik-login="))
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let authorize = provider.request("GET", &location, json!({}), None);
    assert_eq!(authorize["status"], 302);
    let callback = url::Url::parse(&oidc_provider::header(&authorize, "location")).unwrap();
    let callback = auth
        .route(
            &request(callback.path(), callback.query().unwrap().into(), None),
            Ipv4Addr::LOCALHOST.into(),
            Some(&login_cookie),
            &api,
            None,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(callback.status, 303);
    let cookie = callback
        .headers
        .iter()
        .find(|(name, value)| *name == "set-cookie" && value.starts_with("__Host-kronik-session="))
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let credential = auth
        .credential(None, Some(&cookie), "GET", false, None, None)
        .unwrap();
    let info = request("/v1/auth/session", String::new(), credential);
    let captured = auth.capture_protocol_request(&info, &api).unwrap();
    let info = auth
        .route(
            &info,
            Ipv4Addr::LOCALHOST.into(),
            Some(&cookie),
            &api,
            captured,
        )
        .await
        .unwrap()
        .unwrap();
    let info: Value = serde_json::from_slice(&info.body).unwrap();
    let csrf = info["csrf_token"].as_str().unwrap().to_owned();
    (
        api,
        BrowserSession {
            auth,
            cookie,
            csrf,
            _provider: provider,
        },
    )
}

async fn mutation_call(
    api: &Api,
    browser: &BrowserSession,
    method: &str,
    path: &str,
    body: Value,
) -> (u16, Value) {
    if path != "/v1/auth/logout" {
        return call(api, method, path, body).await;
    }
    let invoke = async {
        let credential = browser.auth.credential(
            None,
            Some(&browser.cookie),
            method,
            false,
            Some("https://localhost:19444"),
            Some(&browser.csrf),
        )?;
        let mut request = ApiRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            body: Vec::new(),
            token_id: "admin:browser".into(),
            bearer: credential,
        };
        let captured = browser.auth.capture_protocol_request(&request, api)?;
        request.body = body.to_string().into_bytes();
        browser
            .auth
            .route(
                &request,
                Ipv4Addr::LOCALHOST.into(),
                Some(&browser.cookie),
                api,
                captured,
            )
            .await
            .expect("published browser mutation")
    };
    match invoke.await {
        Ok(response) => (
            response.status,
            serde_json::from_slice(&response.body).unwrap(),
        ),
        Err(error) => (error.code.http_status(), error.to_json()),
    }
}

async fn applied(api: &Api) -> u64 {
    let (status, body) = call(api, "GET", "/v1/health", Value::Null).await;
    assert_eq!(status, 200, "{body}");
    body["applied_lsn"].as_u64().unwrap()
}

#[test]
fn mutation_schemas_require_a_reason_and_distinguish_fork_sends() {
    let mut doc = kronik_api::openapi::document();
    let paths = doc["paths"].take();
    let url = "file:///kronik/docs/reference/openapi.json";
    let mut compiler = boon::Compiler::new();
    compiler.set_default_draft(boon::Draft::V2020_12);
    compiler.add_resource(url, doc).unwrap();
    let mut schemas = boon::Schemas::new();

    let requests = cases()
        .into_iter()
        .map(|case| (case.method, case.path, case.extra))
        .chain(
            NO_DRY_RUN
                .iter()
                .map(|&(method, path)| (method, path, json!({}))),
        );
    for (method, path, mut body) in requests {
        let request = &paths[path][method.to_ascii_lowercase()]["requestBody"];
        let reference = request["content"]["application/json"]["schema"]["$ref"]
            .as_str()
            .unwrap();
        let index = compiler
            .compile(&format!("{url}{reference}"), &mut schemas)
            .unwrap();
        let valid = |body: &Value| schemas.validate(body, index).is_ok();
        assert!(!valid(&body), "{method} {path} accepts a missing reason");
        for blank in ["", " \t\n", "\u{85}\u{a0}\u{2003}"] {
            body["reason"] = json!(blank);
            assert!(!valid(&body), "{method} {path} accepts {blank:?}");
        }
        body["reason"] = json!(" review \n");
        assert!(valid(&body), "{method} {path} rejects a valid reason");
        if !NO_DRY_RUN.contains(&(method, path)) {
            body["dry_run"] = json!(false);
            assert!(valid(&body), "{method} {path} rejects dry_run: false");
            body["dry_run"] = json!(true);
            assert_eq!(
                valid(&body),
                path != "/v1/forks/{name}/actors/{kind}/{key}/messages",
                "{method} {path} dry_run: true"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_mutation_requires_a_reason_and_a_dry_run_writes_nothing() {
    let writes: Vec<(&str, &str)> = OPERATIONS
        .iter()
        .filter(|op| matches!(op.method, "POST" | "PUT" | "DELETE"))
        .map(|op| (op.method, op.path))
        .collect();
    let cases = cases();
    let covered: Vec<(&str, &str)> = cases
        .iter()
        .map(|c| (c.method, c.path))
        .chain(NO_DRY_RUN.iter().copied())
        .chain(NOT_A_MUTATION.iter().copied())
        .collect();
    for op in &writes {
        assert!(
            covered.contains(op),
            "{op:?} is a POST, PUT or DELETE and is not classified: add it to the mutation table, NO_DRY_RUN, or NOT_A_MUTATION"
        );
    }
    for op in &covered {
        assert!(
            writes.contains(op),
            "{op:?} is classified but is not an OpenAPI POST, PUT or DELETE"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let proposals = Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap(),
    );
    let watches = kronik_fork::watch::Watches::open(
        node.clone(),
        proposals.clone(),
        dir.path().to_path_buf(),
    )
    .unwrap()
    .start();
    let cursors = Arc::new(
        kronik_otel::cursor::Cursors::load(node.env().clone(), dir.path())
            .await
            .unwrap(),
    );
    let api = Api::new(node.clone())
        .with_proposals(proposals)
        .with_watches(watches)
        .with_exports(vec![kronik_otel::follow::Stream::new_audit(
            "audit",
            true,
            "file://".into(),
            0,
            cursors,
        )]);
    let mut tokens =
        kronik_api::tokens::TokenStore::open_file(&dir.path().join("tokens.db")).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    tokens
        .bind_execution_before_any_issuer(
            &node.publication_domain(),
            node.local_operator_authority().unwrap(),
        )
        .unwrap();
    let tokens = Arc::new(tokens);
    let (api, browser) = browser_fixture(api, &node, tokens).await;
    let start = applied(&api).await;

    for case in &cases {
        let (status, body) = mutation_call(
            &api,
            &browser,
            case.method,
            &concrete(case.path),
            with_reason(&case.extra, " ", false),
        )
        .await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (400, Some("REASON_REQUIRED")),
            "{} {} blank reason: {body}",
            case.method,
            case.path
        );
        assert_eq!(
            applied(&api).await,
            start,
            "blank reason wrote {}",
            case.path
        );
    }
    // Replay requires a reason too, and has no dry run.
    let (status, body) = call(&api, "POST", "/v1/forks/try/replay", json!({"reason": ""})).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (400, Some("REASON_REQUIRED")),
        "{body}"
    );
    assert_eq!(applied(&api).await, start);

    for case in &cases {
        let before = applied(&api).await;
        let files = tree_snapshot(dir.path());
        let (status, body) = mutation_call(
            &api,
            &browser,
            case.method,
            &concrete(case.path),
            with_reason(&case.extra, "dry run", true),
        )
        .await;
        assert_eq!(
            applied(&api).await,
            before,
            "dry_run wrote {} {} (HTTP {status}): {body}",
            case.method,
            case.path
        );
        let after = tree_snapshot(dir.path());
        let changed: Vec<_> = after
            .iter()
            .filter(|(p, b)| !files.contains(&(p.clone(), b.clone())))
            .map(|(p, _)| p)
            .chain(
                files
                    .iter()
                    .filter(|(p, b)| !after.contains(&(p.clone(), b.clone())))
                    .map(|(p, _)| p),
            )
            .collect();
        assert!(
            changed.is_empty(),
            "dry_run wrote {changed:?} for {} {} (HTTP {status}): {body}",
            case.method,
            case.path
        );
        if case.path.starts_with("/v1/auth/") {
            assert_eq!(status, 200, "real authenticated auth mutation dry run");
            assert!(
                browser
                    .auth
                    .credential(None, Some(&browser.cookie), "GET", false, None, None)
                    .unwrap()
                    .is_some()
            );
        }
        if status == 200 {
            assert_eq!(
                body["dry_run"], true,
                "{} {} answered 200 without dry_run: {body}",
                case.method, case.path
            );
        }
    }
}

/// A dry-run deploy compiles and describes the candidate without storing it
/// (I12, m1-core §4). The real deploy of the same bytes afterwards still
/// stores both the component and its precompiled cache, as a restart needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_deploy_writes_nothing_and_the_real_one_still_does() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node));

    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "fixture"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    let before = tree_snapshot(dir.path());
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter-body-v2"), "reason": "validate", "dry_run": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["dry_run"], true, "{v}");
    assert_eq!(tree_snapshot(dir.path()), before, "the dry run wrote files");

    let bad = base64::engine::general_purpose::STANDARD.encode(b"not a component");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": bad, "reason": "validate", "dry_run": true}),
    )
    .await;
    assert_eq!(s, 400, "{v}");
    assert_eq!(
        tree_snapshot(dir.path()),
        before,
        "the refused dry run wrote files"
    );

    // Compiles, then is refused because a connection route lacks the export.
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("room-bare"), "reason": "validate", "dry_run": true}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("BAD_REQUEST")),
        "{v}"
    );
    assert_eq!(
        tree_snapshot(dir.path()),
        before,
        "the compiled, refused dry run wrote files"
    );

    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter-body-v2"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let hash = v["deployment"]["code_hash"]
        .as_str()
        .unwrap()
        .trim_start_matches("b3:");
    let code: Vec<String> = std::fs::read_dir(dir.path().join("code"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().into_string().unwrap())
        .collect();
    assert!(
        code.iter()
            .any(|n| n.starts_with(hash) && n.ends_with(".wasm")),
        "the real deploy stored the component: {code:?}"
    );
    assert!(
        code.iter()
            .any(|n| n.starts_with(hash) && n.ends_with(".cwasm")),
        "the real deploy stored the precompiled cache: {code:?}"
    );
}

/// Issue #1176: once a kind has run a turn, `POST /v1/deployments` of new
/// code for it is refused with 409 `VERIFY_REQUIRED` and a hint that names
/// `kronik propose`, as a dry run and for real, and the deployments stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deploy_over_a_kind_with_history_answers_verify_required() {
    let dir = tempfile::tempdir().unwrap();
    let api = Api::new(start_node(dir.path()).await);
    for (path, body) in [
        ("/v1/deployments", json!({"wasm_base64": wasm("counter")})),
        (
            "/v1/actors/counter/a/messages",
            json!({"name": "increment"}),
        ),
    ] {
        let (s, v) = call(&api, "POST", path, with_reason(&body, "r", false)).await;
        assert_eq!(s, 200, "{path}: {v}");
    }
    let (s, before) = call(&api, "GET", "/v1/deployments", Value::Null).await;
    assert_eq!(s, 200, "{before}");
    for dry_run in [true, false] {
        let body = with_reason(&json!({"wasm_base64": wasm("counter-step2")}), "r", dry_run);
        let (s, v) = call(&api, "POST", "/v1/deployments", body).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (409, Some("VERIFY_REQUIRED")),
            "dry run {dry_run}: {v}"
        );
        assert!(
            v["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("kronik propose"),
            "{v}"
        );
        let (s, after) = call(&api, "GET", "/v1/deployments", Value::Null).await;
        assert_eq!((s, &after), (200, &before));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linking_to_an_unconfigured_secret_backend_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Api::new(node.clone());
    let link = json!({"backend": "vault", "ref": "secret/db"});
    let before = node.committed_head();
    for dry_run in [true, false] {
        let body = with_reason(&link, "link db", dry_run);
        let (status, v) = call(&api, "PUT", "/v1/secrets/db/link", body).await;
        assert_eq!(
            (status, v["error"]["code"].as_str()),
            (400, Some("SECRET_BACKEND_UNKNOWN")),
            "dry_run={dry_run}: {v}"
        );
        assert!(
            v["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("kronik secret backends"),
            "dry_run={dry_run}: {v}"
        );
        assert_eq!(
            node.committed_head(),
            before,
            "dry_run={dry_run} wrote to the log"
        );
    }
}

/// The relative paths and bytes under `dir`, recursively, so a rejected or
/// dry-run call can be proven to have written nothing.
fn tree_snapshot(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn walk(
        root: &std::path::Path,
        dir: &std::path::Path,
        out: &mut Vec<(std::path::PathBuf, Vec<u8>)>,
    ) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if p.is_file() {
                // SQLite's read marks in the -shm index move when a reader
                // checks the WAL; that is not a write to the directory.
                let name = p.file_name().unwrap().to_string_lossy();
                if name.ends_with("-shm") {
                    continue;
                }
                out.push((
                    p.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(&p).unwrap(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// A message into a fork rejects `dry_run` outright — a fork has no live
/// effects to plan — and the rejection writes nothing: not to main, and not
/// to the fork's log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_message_rejects_dry_run_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let proposals =
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap();
    let api = Arc::new(Api::new(node).with_proposals(Arc::new(proposals)));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks",
        json!({"at": "now", "name": "try", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    // One real message opens the fork's log.
    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks/try/actors/counter/a/messages",
        json!({"name": "increment", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let fork_log = dir.path().join("branches/try/log");
    let before = tree_snapshot(&fork_log);
    assert!(!before.is_empty(), "the fork's log exists");
    let applied_before = applied(&api).await;

    let (s, v) = call(
        &api,
        "POST",
        "/v1/forks/try/actors/counter/a/messages",
        json!({"name": "increment", "reason": "r", "dry_run": true}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("BAD_REQUEST")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("dry_run is not supported for fork messages"),
        "{v}"
    );
    assert_eq!(applied(&api).await, applied_before, "main moved");
    assert_eq!(tree_snapshot(&fork_log), before, "the fork's log moved");
}

/// The audited record of `record` (M28 §4.1), labelled as the table's
/// `writes` column names it; None for records the audit export skips.
fn audited(record: &Record) -> Option<String> {
    Some(match record {
        Record::Deployment(_) => "Deployment".into(),
        Record::Grant(_) => "Grant".into(),
        Record::Limits(_) => "Limits".into(),
        Record::Policy(_) => "Policy".into(),
        Record::Approval(_) => "Approval".into(),
        Record::PrivacyMode(_) => "PrivacyMode".into(),
        Record::ForeignActor(_) => "ForeignActor".into(),
        Record::Erasure(_) => "Erasure".into(),
        Record::EngineUpgrade(_) => "EngineUpgrade".into(),
        Record::SimulatorConfig(_) => "SimulatorConfig".into(),
        Record::GuardTriggered(_) => "GuardTriggered".into(),
        Record::StateRebase(r) if matches!(r.part, Some(pb::state_rebase::Part::Switch(_))) => {
            "StateRebase".into()
        }
        Record::AuditEvent(e) => e.action.clone(),
        Record::SecretLink(link) if link.backend.is_empty() => "secret.unlink".into(),
        Record::SecretLink(_) => "secret.link".into(),
        // The secret ledger's rows export as the mapper's `secret.version*`
        // actions (crates/kronik-otel/src/audit.rs); each ledger row is one
        // audited fact in commit order.
        Record::SecretVersion(row) => match pb::secret_version::Phase::try_from(row.phase) {
            Ok(pb::secret_version::Phase::Reserved) => "secret.version.reserved".into(),
            Ok(pb::secret_version::Phase::Active) => "secret.version".into(),
            Ok(pb::secret_version::Phase::Failed) => "secret.version.failed".into(),
            Ok(pb::secret_version::Phase::Fence) => "secret.range".into(),
            _ => return None,
        },
        Record::TurnRecord(t) => match t.input.as_ref().and_then(|i| i.kind.as_ref()) {
            Some(pb::input::Kind::Message(m)) if m.source == pb::MessageSource::Operator as i32 => {
                "send".into()
            }
            Some(pb::input::Kind::Message(m))
                if m.source == pb::MessageSource::DeadLetterResend as i32 =>
            {
                "resend".into()
            }
            _ => return None,
        },
        _ => return None,
    })
}

/// The audited records main's log gained after `after`.
async fn audited_since(node: &kronik_sched::Node, after: u64) -> Vec<String> {
    let mut out = Vec::new();
    node.reader()
        .read(after + 1, node.applied_lsn(), |c| {
            out.extend(audited(&c.record));
            Ok(())
        })
        .await
        .unwrap();
    out
}

/// Routes this harness cannot run to success: `foreign add` needs runsc
/// and an image (`crates/kronik/tests/foreign.rs` covers the records and
/// exported lines of an add and a remove). They are still called, and a
/// failed call must write nothing.
// This file-source fixture also proves unsupported rewrap writes nothing.
// Provider-backed rewrap and its audit use real KMS in scripts/e2e-keys.py.
// The external secret link needs a configured provider backend; the fleet
// routes need an enrolled controller; the event replay needs a published
// event feed; a secret restore needs a node that lacks a recorded version's
// value (crates/kronik/tests/master_key.rs restores one). Each is refused
// before it writes.
fn expected_refusal(method: &str, template: &str) -> Option<(u16, &'static str)> {
    Some(match (method, template) {
        ("POST", "/v1/foreign") => (503, "FOREIGN_UNAVAILABLE"),
        ("DELETE", "/v1/foreign/{name}") => (404, "FOREIGN_NOT_FOUND"),
        ("POST", "/v1/keys/rewrap") => (400, "BAD_REQUEST"),
        ("PUT", "/v1/secrets/{name}/link") => (400, "SECRET_BACKEND_UNKNOWN"),
        ("DELETE", "/v1/secrets/{name}/link") => (404, "SECRET_NOT_FOUND"),
        ("POST", "/v1/secrets/{name}/refresh") => (404, "SECRET_NOT_FOUND"),
        ("POST", "/v1/secrets/{name}/restore") => (400, "BAD_REQUEST"),
        ("POST", "/v1/fleet/enroll" | "/v1/fleet/revoke") => (503, "UNAVAILABLE"),
        ("POST", "/v1/events/webhooks/{name}/replay") => (503, "UNAVAILABLE"),
        // No connection is open here: tests/connections.rs closes a real one.
        ("POST", "/v1/connections/{id}/close") => (404, "CONNECTION_NOT_FOUND"),
        _ => return None,
    })
}

/// Every mutating route, run once for real, writes exactly the audited
/// records its `writes` column names in main's log (M28 §4.2), and neither
/// the AuditEvents nor the secret ledger holds a secret value or a token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_mutation_writes_its_audited_record() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let proposals = Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap(),
    );
    let watches = kronik_fork::watch::Watches::open(
        node.clone(),
        proposals.clone(),
        dir.path().to_path_buf(),
    )
    .unwrap()
    .start();
    let mut tokens =
        kronik_api::tokens::TokenStore::open_file(&dir.path().join("tokens.db")).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    let cursors = Arc::new(
        kronik_otel::cursor::Cursors::load(node.env().clone(), dir.path())
            .await
            .unwrap(),
    );
    let api = Api::new(node.clone())
        .with_proposals(proposals)
        .with_watches(watches)
        // A stream without a follower: the rewind is only requested.
        .with_exports(vec![kronik_otel::follow::Stream::new_audit(
            "audit",
            true,
            "file://".into(),
            0,
            cursors,
        )]);
    let (api, browser) = browser_fixture(api, &node, Arc::new(tokens)).await;
    let step2 = wasm("counter-step2");
    let mut writes: std::collections::BTreeMap<(&str, &str), &'static [&'static str]> = cases()
        .iter()
        .map(|c| ((c.method, c.path), c.writes))
        .collect();
    writes.insert(NO_DRY_RUN[0], NO_DRY_RUN_WRITES);

    let steps: Vec<(&str, &str, &str, Value)> = vec![
        (
            "POST",
            "/v1/deployments",
            "/v1/deployments",
            json!({"wasm_base64": wasm("counter")}),
        ),
        // A failing turn, so that there is a dead letter to resend.
        (
            "POST",
            "/v1/actors/{kind}/{key}/messages",
            "/v1/actors/counter/a/messages",
            json!({"name": "fail"}),
        ),
        (
            "POST",
            "/v1/dead-letters/{id}/resend",
            "/v1/dead-letters/{id}/resend",
            json!({}),
        ),
        (
            "POST",
            "/v1/connections/{id}/close",
            "/v1/connections/c-00000000000000000000000000000000/close",
            json!({}),
        ),
        (
            "POST",
            "/v1/grants",
            "/v1/grants",
            json!({"kind": "counter", "capability": "http:example.com"}),
        ),
        (
            "POST",
            "/v1/grants/revoke",
            "/v1/grants/revoke",
            json!({"kind": "counter", "capability": "http:example.com"}),
        ),
        (
            "POST",
            "/v1/limits",
            "/v1/limits",
            json!({"kind": "counter", "fuel": 100_000_000}),
        ),
        (
            "PUT",
            "/v1/policy",
            "/v1/policy",
            json!({"rules_toml": "[[rule]]\nname = \"quiet\"\nwhen = \"false\"\naction = \"allow\"\n"}),
        ),
        (
            "PUT",
            "/v1/secrets/{name}",
            "/v1/secrets/db",
            json!({"text": "s3cr3t-value"}),
        ),
        ("DELETE", "/v1/secrets/{name}", "/v1/secrets/db", json!({})),
        (
            "PUT",
            "/v1/secrets/{name}/link",
            "/v1/secrets/db/link",
            json!({"backend": "external", "ref": "db"}),
        ),
        (
            "DELETE",
            "/v1/secrets/{name}/link",
            "/v1/secrets/db/link",
            json!({}),
        ),
        (
            "POST",
            "/v1/secrets/{name}/refresh",
            "/v1/secrets/db/refresh",
            json!({}),
        ),
        (
            "POST",
            "/v1/secrets/{name}/restore",
            "/v1/secrets/db/restore",
            json!({"version": 1, "text": "s3cr3t-value"}),
        ),
        (
            "POST",
            "/v1/tokens",
            "/v1/tokens",
            json!({"name": "agent-1"}),
        ),
        (
            "POST",
            "/v1/tokens/{name}/revoke",
            "/v1/tokens/agent-1/revoke",
            json!({}),
        ),
        (
            "POST",
            "/v1/forks",
            "/v1/forks",
            json!({"at": 1, "name": "try"}),
        ),
        (
            "POST",
            "/v1/forks/{name}/deployments",
            "/v1/forks/try/deployments",
            json!({"wasm_base64": step2.clone()}),
        ),
        (
            "POST",
            "/v1/forks/{name}/actors/{kind}/{key}/messages",
            "/v1/forks/try/actors/counter/a/messages",
            json!({"name": "increment"}),
        ),
        (
            "POST",
            "/v1/forks/{name}/replay",
            "/v1/forks/try/replay",
            json!({}),
        ),
        ("DELETE", "/v1/forks/{name}", "/v1/forks/try", json!({})),
        (
            "POST",
            "/v1/proposals",
            "/v1/proposals",
            json!({"wasm_base64": [step2], "threads": 2}),
        ),
        (
            "POST",
            "/v1/previews",
            "/v1/previews",
            json!({"proposal": "{id}"}),
        ),
        (
            "DELETE",
            "/v1/previews/{id}",
            "/v1/previews/{preview}",
            json!({}),
        ),
        (
            "POST",
            "/v1/proposals/{id}/request-approval",
            "/v1/proposals/{id}/request-approval",
            json!({}),
        ),
        (
            "POST",
            "/v1/proposals/{id}/approve",
            "/v1/proposals/{id}/approve",
            json!({}),
        ),
        (
            "POST",
            "/v1/proposals/{id}/promote",
            "/v1/proposals/{id}/promote",
            json!({}),
        ),
        (
            "POST",
            "/v1/deployments/{epoch}/watch",
            "/v1/deployments/{epoch}/watch",
            json!({"for_ms": 60_000, "async": true}),
        ),
        (
            "POST",
            "/v1/watches/{id}/stop",
            "/v1/watches/{watch}/stop",
            json!({}),
        ),
        // Before the rollback: a rollback via replay undoes main's newest
        // deployment only.
        (
            "POST",
            "/v1/deployments/{epoch}/rebase",
            "/v1/deployments/{epoch}/rebase",
            json!({}),
        ),
        (
            "POST",
            "/v1/deployments/{epoch}/rollback",
            "/v1/deployments/{epoch}/rollback",
            json!({}),
        ),
        (
            "PUT",
            "/v1/simulators/{target}",
            "/v1/simulators/http:example.com",
            json!({"neighbor": true}),
        ),
        (
            "POST",
            "/v1/privacy/mode",
            "/v1/privacy/mode",
            json!({"mode": "on"}),
        ),
        (
            "POST",
            "/v1/privacy/erase",
            "/v1/privacy/erase",
            json!({"subject": "user:1"}),
        ),
        (
            "POST",
            "/v1/privacy/reseal",
            "/v1/privacy/reseal",
            json!({}),
        ),
        ("POST", "/v1/snapshots", "/v1/snapshots", json!({})),
        // This test node has no blob store: the pass has nothing to do, and
        // is still audited.
        ("POST", "/v1/blobs/gc", "/v1/blobs/gc", json!({})),
        (
            "POST",
            "/v1/export/{stream}/rewind",
            "/v1/export/audit/rewind",
            json!({"to": 0}),
        ),
        (
            "POST",
            "/v1/foreign",
            "/v1/foreign",
            json!({"name": "echo", "image": "not-an-image", "port": 8080}),
        ),
        (
            "DELETE",
            "/v1/foreign/{name}",
            "/v1/foreign/echo",
            json!({}),
        ),
        ("POST", "/v1/keys/rewrap", "/v1/keys/rewrap", json!({})),
        ("POST", "/v1/auth/logout", "/v1/auth/logout", json!({})),
        (
            "PUT",
            "/v1/auth/config",
            "/v1/auth/config",
            json!({"config": null}),
        ),
        (
            "POST",
            "/v1/fleet/enroll",
            "/v1/fleet/enroll",
            json!({"url": "https://controller.test"}),
        ),
        ("POST", "/v1/fleet/revoke", "/v1/fleet/revoke", json!({})),
        (
            "POST",
            "/v1/events/webhooks/{name}/replay",
            "/v1/events/webhooks/audit/replay",
            json!({"cursor": {"schema": "kronik.events-cursor/v1",
                "identity": {"installation": "events", "branch": "main"}, "streams": {}}}),
        ),
    ];
    let run: std::collections::BTreeSet<(&str, &str)> =
        steps.iter().map(|(m, t, _, _)| (*m, *t)).collect();
    let all: std::collections::BTreeSet<(&str, &str)> = writes.keys().copied().collect();
    assert_eq!(run, all, "every mutating route runs once");

    let (mut dead_letter, mut proposal, mut epoch) = (String::new(), String::new(), String::new());
    let (mut preview, mut watch) = (String::new(), String::new());
    for (method, template, path, mut extra) in steps {
        if extra["proposal"] == "{id}" {
            extra["proposal"] = json!(proposal);
        }
        let path = path
            .replace("{preview}", &preview)
            .replace("{watch}", &watch)
            .replace(
                "{id}",
                if template.contains("dead-letters") {
                    &dead_letter
                } else {
                    &proposal
                },
            )
            .replace("{epoch}", &epoch);
        let before = node.applied_lsn();
        let (status, v) = mutation_call(
            &api,
            &browser,
            method,
            &path,
            with_reason(&extra, "audit", false),
        )
        .await;
        let got = audited_since(&node, before).await;
        if let Some((expected_status, code)) = expected_refusal(method, template) {
            assert_eq!(
                (status, v["error"]["code"].as_str()),
                (expected_status, Some(code)),
                "{method} {path}: {v}"
            );
            assert_eq!(got, Vec::<String>::new(), "a failed {method} {path} wrote");
            continue;
        }
        assert_eq!(status, 200, "{method} {path}: {v}");
        assert_eq!(
            got,
            writes[&(method, template)].to_vec(),
            "{method} {path}: {v}"
        );
        match template {
            "/v1/actors/{kind}/{key}/messages" => {
                dead_letter = v["turn_id"].as_str().unwrap().into()
            }
            "/v1/proposals" => proposal = v["proposal"]["id"].as_str().unwrap().into(),
            "/v1/proposals/{id}/promote" => epoch = v["deployment"]["epoch"].to_string(),
            "/v1/previews" => preview = v["preview"]["id"].as_str().unwrap().into(),
            "/v1/deployments/{epoch}/watch" => watch = v["watch"]["id"].as_str().unwrap().into(),
            _ => {}
        }
    }

    // What the AuditEvents hold: never the secret value or the token.
    let mut events = Vec::new();
    // What the secret ledger holds: the same facts the retired M28
    // `secret.set` intent event carried (name, version, caller, scrubbed
    // reason, never the value), as `secret.version*` export lines.
    let mut versions = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            match &c.record {
                Record::AuditEvent(e) => events.push(e.clone()),
                Record::SecretVersion(row) if !row.name.is_empty() => versions.push(row.clone()),
                _ => {}
            }
            Ok(())
        })
        .await
        .unwrap();
    let text = format!("{events:?}");
    assert!(!text.contains("s3cr3t-value"), "{text}");
    assert!(!text.contains("kronik_"), "a token leaked: {text}");
    let token = events.iter().find(|e| e.action == "token.create").unwrap();
    assert_eq!(token.target, "agent-1");
    assert_eq!(token.details["token_id"], "token:agent-1");
    let send = events.iter().find(|e| e.action == "fork.send").unwrap();
    assert_eq!(
        (send.target.as_str(), send.details["actor"].as_str()),
        ("try", "counter/a")
    );
    assert!(events.iter().all(|e| e.audit.as_ref().unwrap().reason
        == if e.action == "auth.oidc.login" {
            "verified OIDC authorization-code login"
        } else {
            "audit"
        }));
    let version_text = format!("{versions:?}");
    assert!(
        !version_text.contains("s3cr3t-value"),
        "a secret value leaked into the ledger: {version_text}"
    );
    let set = versions
        .iter()
        .find(|row| row.name == "db" && !row.deleted)
        .unwrap();
    assert_eq!(set.version, 1);
    let set_audit = set.audit.as_ref().unwrap();
    assert_eq!(set_audit.reason, "audit");
    assert_eq!(set_audit.token_id, "unix:uid=0");
    let deleted = versions
        .iter()
        .find(|row| row.name == "db" && row.deleted)
        .unwrap();
    assert!(deleted.audit.as_ref().unwrap().reason == "audit");
}

/// Tokens write their `AuditEvent` intent before the change, and a change
/// that fails after it adds `<action>.failed` with the error code (M28
/// review M3); a secret write reserves its ledger row first, the same
/// intent in `SecretVersion` form. The token store is opened read-only, so
/// the validation passes and the insert fails.
/// A mutation that begins while the secret inventory is being rebuilt waits
/// for it (as an audit event does) and records the operator's reason, not
/// the placeholder. A read in the same window still answers 503 at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mutation_in_a_rebuild_window_waits_and_records_the_operators_reason() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node.clone()));
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        node.secret_cycle_settled(),
    )
    .await
    .unwrap();
    let window = node.hold_secret_rebuild_window().await.unwrap();
    let (status, body) = call(&api, "GET", "/v1/audit", Value::Null).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (503, Some("SECRET_UNAVAILABLE")),
        "{body}"
    );
    let mut mutation = {
        let api = api.clone();
        tokio::spawn(async move {
            call(
                &api,
                "POST",
                "/v1/grants",
                with_reason(
                    &json!({"kind": "counter", "capability": "http:example.com"}),
                    "operator reason",
                    false,
                ),
            )
            .await
        })
    };
    // It waits for the inventory; one that did not would be done long before
    // this, with the placeholder as the reason of its record.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), &mut mutation)
            .await
            .is_err(),
        "the mutation did not wait for the inventory"
    );
    drop(window);
    let (status, body) = mutation.await.unwrap();
    assert_eq!(status, 200, "{body}");
    let mut reasons = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            if let Record::Grant(grant) = &c.record {
                reasons.push(grant.audit.as_ref().unwrap().reason.clone());
            }
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(reasons, ["operator reason"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_token_create_writes_its_intent_and_failed() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let path = dir.path().join("tokens.db");
    drop(kronik_api::tokens::TokenStore::open_file(&path).unwrap());
    let read_only =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut tokens = kronik_api::tokens::TokenStore::open(read_only).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    let api = Api::new(node.clone())
        .with_tokens(Arc::new(tokens))
        .unwrap();
    let before = node.applied_lsn();
    let (status, v) = call(
        &api,
        "POST",
        "/v1/tokens",
        json!({"name": "agent-1", "reason": "audit"}),
    )
    .await;
    assert_eq!(status, 500, "{v}");
    let mut events = Vec::new();
    node.reader()
        .read(before + 1, node.applied_lsn(), |c| {
            if let Record::AuditEvent(e) = &c.record {
                events.push(e.clone());
            }
            Ok(())
        })
        .await
        .unwrap();
    let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions, ["token.create", "token.create.failed"]);
    assert_eq!(events[1].details["code"], "INTERNAL");
    assert_eq!(events[1].details["token_id"], "token:agent-1");
    assert_eq!(events[1].target, "agent-1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_a_token_during_blob_gc_stops_deletion_and_records_failure() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use kronik_core::env::test_fs::{FsCall, Then, hooked};
    use tokio::sync::Notify;

    let dir = tempfile::tempdir().unwrap();
    let mut env = Env::real(tokio::runtime::Handle::current());
    let armed = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    env.fs = hooked(env.fs.clone(), {
        let objects = dir.path().join("blobs/objects");
        let armed = armed.clone();
        let paused = paused.clone();
        let resume = resume.clone();
        move |call| match call {
            FsCall::Len(path)
                if path.starts_with(&objects) && armed.swap(false, Ordering::SeqCst) =>
            {
                paused.notify_one();
                let resume = resume.clone();
                Then::Wait(Box::pin(async move {
                    resume.notified().await;
                    Ok(())
                }))
            }
            _ => Then::Forward,
        }
    });
    let config = NodeConfig {
        blobs: Some(kronik_sched::BlobsConfig {
            gc_interval: Duration::ZERO,
            ..Default::default()
        }),
        ..Default::default()
    };
    let node = start_local(env, dir.path(), config).await.unwrap();
    let mut tokens =
        kronik_api::tokens::TokenStore::open_file(&dir.path().join("tokens.db")).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    let api = Api::new(node.clone())
        .with_tokens(Arc::new(tokens))
        .unwrap();
    let (status, token) = call(
        &api,
        "POST",
        "/v1/tokens",
        json!({"name": "collector", "scopes": ["operate"], "reason": "allow GC"}),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    let deploy = json!({"wasm_base64": wasm("media"), "reason": "deploy"});
    let (status, value) = call(&api, "POST", "/v1/deployments", deploy).await;
    assert_eq!(status, 200, "{value}");
    let (status, value) = call(
        &api,
        "POST",
        "/v1/actors/media/a/messages",
        json!({"name": "write-discard?size=1000", "reason": "leave a loose blob"}),
    )
    .await;
    assert_eq!(status, 200, "{value}");

    let path = "/v1/blobs/gc";
    let body = json!({"immediate": true, "reason": "collect loose blobs"});
    let request = ApiRequest {
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        body: body.to_string().into_bytes(),
        token_id: "tcp:test".into(),
        bearer: Some(token["secret"].as_str().unwrap().into()),
    };
    armed.store(true, Ordering::SeqCst);
    let (response, intent) = tokio::join!(api.handle(request), async {
        tokio::time::timeout(Duration::from_secs(10), paused.notified())
            .await
            .unwrap();
        let events = events_of(&node, "blobs.gc").await;
        assert_eq!(events.len(), 1);
        let (_, intent) = events.into_iter().next().unwrap();
        assert_eq!(intent.details["immediate"], "true");
        let audit = intent.audit.as_ref().unwrap();
        assert_eq!(audit.token_id, "token:collector");
        assert_eq!(audit.reason, "collect loose blobs");
        let (status, value) = call(
            &api,
            "POST",
            "/v1/tokens/collector/revoke",
            json!({"reason": "stop GC"}),
        )
        .await;
        assert_eq!(status, 200, "{value}");
        resume.notify_one();
        intent
    });
    let error: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(response.status, 401, "{error}");
    assert_eq!(error["error"]["code"], "UNAUTHENTICATED");
    let failures = events_of(&node, "blobs.gc.failed").await;
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].1.audit, intent.audit);
    assert_eq!(failures[0].1.details["code"], "UNAUTHENTICATED");

    let (status, collected) = call(&api, "POST", path, body).await;
    assert_eq!(status, 200, "{collected}");
    assert_eq!(collected["deleted"], 1, "{collected}");
}

/// The `AuditEvent`s of `action` in main's log, with their LSNs.
async fn events_of(node: &kronik_sched::Node, action: &str) -> Vec<(u64, pb::AuditEvent)> {
    let mut out = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |c| {
            if let Record::AuditEvent(e) = &c.record
                && e.action == action
            {
                out.push((c.lsn, e.clone()));
            }
            Ok(())
        })
        .await
        .unwrap();
    out
}

/// Perf review P3: a synchronous watch writes `watch.start` before it
/// waits, so the event precedes the rollback its guard makes (and a caller
/// that stops waiting cannot lose it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_synchronous_watch_is_audited_before_its_guard_rolls_back() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let proposals = Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf()).unwrap(),
    );
    let watches = kronik_fork::watch::Watches::open(
        node.clone(),
        proposals.clone(),
        dir.path().to_path_buf(),
    )
    .unwrap()
    .with_interval(std::time::Duration::from_millis(50))
    .start();
    let api = Api::new(node.clone())
        .with_proposals(proposals)
        .with_watches(watches);
    let post = |path: &'static str, body: Value| {
        let api = &api;
        async move {
            let (s, v) = call(api, "POST", path, with_reason(&body, "r", false)).await;
            assert_eq!(s, 200, "{path}: {v}");
            v
        }
    };
    post("/v1/deployments", json!({"wasm_base64": wasm("counter")})).await;
    for _ in 0..20 {
        post(
            "/v1/actors/counter/a/messages",
            json!({"name": "increment"}),
        )
        .await;
    }
    let v = post(
        "/v1/proposals",
        json!({"wasm_base64": [wasm("counter-fail-get")]}),
    )
    .await;
    let id = v["proposal"]["id"].as_str().unwrap().to_owned();
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/proposals/{id}/promote"),
        with_reason(&json!({}), "r", false),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let epoch = v["deployment"]["epoch"].as_u64().unwrap();
    // Every `get` fails in the new build.
    for _ in 0..25 {
        post("/v1/actors/counter/a/messages", json!({"name": "get"})).await;
    }
    let (s, v) = call(
        &api,
        "POST",
        &format!("/v1/deployments/{epoch}/watch"),
        with_reason(&json!({"for_ms": 60_000}), "r", false),
    )
    .await;
    assert_eq!(
        (s, &v["watch"]["status"]),
        (200, &json!("rolled_back")),
        "{v}"
    );
    let (rollback_lsn, d) = node.store().db().deployments().unwrap().pop().unwrap();
    assert_eq!(d.cause, pb::DeploymentCause::Rollback as i32);
    let [(start_lsn, start)] = events_of(&node, "watch.start").await.try_into().unwrap();
    assert_eq!(start.target, v["watch"]["id"].as_str().unwrap());
    assert!(
        start_lsn < rollback_lsn,
        "watch.start at {start_lsn}, the rollback at {rollback_lsn}"
    );
}

/// Perf review P3: a synchronous propose writes `proposal.create` before
/// it waits for the replay, so a request dropped while waiting (a client
/// timeout, MCP's `propose_change`) still leaves it in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_synchronous_propose_dropped_while_waiting_is_still_audited() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    // The test gate holds the job's replay at its first root input.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let proposals = Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf())
            .unwrap()
            .with_test_gate(gate.clone()),
    );
    let api = Api::new(node.clone()).with_proposals(proposals.clone());
    for (path, body) in [
        ("/v1/deployments", json!({"wasm_base64": wasm("counter")})),
        (
            "/v1/actors/counter/a/messages",
            json!({"name": "increment"}),
        ),
    ] {
        let (s, v) = call(&api, "POST", path, with_reason(&body, "r", false)).await;
        assert_eq!(s, 200, "{path}: {v}");
    }
    let body = with_reason(&json!({"wasm_base64": [wasm("counter-step2")]}), "r", false);
    let id = {
        let request = call(&api, "POST", "/v1/proposals", body);
        tokio::pin!(request);
        tokio::select! {
            biased;
            result = &mut request => panic!("the proposal did not wait: {result:?}"),
            id = async {
                loop {
                    for p in proposals.list().await {
                        if proposals.progress(&p.id).is_some_and(|progress| {
                            progress.isolated_total > 0 && progress.isolated_done == 0
                        }) {
                            return p.id;
                        }
                    }
                    tokio::task::yield_now().await;
                }
            } => id,
        }
        // The request is dropped only after its published replay is gated.
    };
    gate.add_permits(1000);
    let p = proposals.wait(&id).await.unwrap();
    assert_eq!(p.status, "evaluated", "{p:?}");
    let [(_, event)] = events_of(&node, "proposal.create")
        .await
        .try_into()
        .unwrap();
    assert_eq!(event.target, p.id);
}

/// Cancellation after a durable intent but before apply must not abandon
/// the daemon-owned publication and replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proposal_dropped_during_its_audit_apply_still_starts() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(dir.path()).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let proposals = Arc::new(
        kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf())
            .unwrap()
            .with_test_gate(gate.clone()),
    );
    let api = Api::new(node.clone()).with_proposals(proposals.clone());
    for (path, body) in [
        ("/v1/deployments", json!({"wasm_base64": wasm("counter")})),
        (
            "/v1/actors/counter/a/messages",
            json!({"name": "increment"}),
        ),
    ] {
        let (s, v) = call(&api, "POST", path, with_reason(&body, "r", false)).await;
        assert_eq!(s, 200, "{path}: {v}");
    }
    let before = node.applied_lsn();
    // WAL readers and the log writer continue, but the applier cannot commit.
    let state = rusqlite::Connection::open(dir.path().join("branches/main/state.db")).unwrap();
    state.execute_batch("BEGIN IMMEDIATE").unwrap();
    let body = with_reason(
        &json!({"wasm_base64": [wasm("counter-step2")]}),
        "cancel during apply",
        false,
    );
    let id = {
        let request = call(&api, "POST", "/v1/proposals", body);
        tokio::pin!(request);
        tokio::select! {
            biased;
            result = &mut request => panic!("the proposal did not wait for apply: {result:?}"),
            id = async {
                loop {
                    let mut intent = None;
                    node.reader().read(before + 1, u64::MAX, |c| {
                        if let Record::AuditEvent(event) = c.record
                            && event.action == "proposal.create"
                        {
                            intent = Some((c.lsn, c.pos.segment, event.target));
                        }
                        Ok(())
                    }).await.unwrap();
                    if let Some((lsn, segment, id)) = intent {
                        assert_eq!(lsn, before + 1);
                        // Reading bytes alone does not prove fsync completed.
                        std::fs::File::open(dir.path().join("branches/main/log")
                            .join(format!("{segment:020}.seg")))
                            .unwrap()
                            .sync_all()
                            .unwrap();
                        assert_eq!(node.applied_lsn(), before);
                        return id;
                    }
                    tokio::task::yield_now().await;
                }
            } => id,
        }
    };
    state.execute_batch("ROLLBACK").unwrap();
    let running = proposals.get(&id).await.unwrap();
    assert_eq!(running.status, "running");
    assert!(proposals.progress(&id).is_some());
    gate.add_permits(1000);
    assert_eq!(proposals.wait(&id).await.unwrap().status, "evaluated");
    let [(_, event)] = events_of(&node, "proposal.create")
        .await
        .try_into()
        .unwrap();
    assert_eq!(event.target, id);
}

/// A real log-roll failure must gate every out-of-log lifecycle effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_audit_failure_prevents_publication_stop_and_job_spawn() {
    for action in [
        "preview.create",
        "preview.delete",
        "watch.stop",
        "proposal.create",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let node = start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir.path(),
            NodeConfig {
                segment_max_bytes: Some(1),
                ..NodeConfig::default()
            },
        )
        .await
        .unwrap();
        // The deployment's wall time starts the watch's window: a time in
        // 1970 would end the 60 s window at the watch's first look, racing
        // the status this test expects to stay `watching`.
        let audit = pb::Audit {
            token_id: "operator".into(),
            reason: "before fault".into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        let deployed = node
            .deploy(
                &std::fs::read(format!("{GUESTS}/counter.wasm")).unwrap(),
                audit.clone(),
                false,
                node.local_operator_authority().unwrap(),
            )
            .await
            .unwrap();
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let proposals = Arc::new(
            kronik_fork::proposal::Proposals::open(node.clone(), dir.path().to_path_buf())
                .unwrap()
                .with_test_gate(gate),
        );
        let watches = Arc::new(
            kronik_fork::watch::Watches::open(
                node.clone(),
                proposals.clone(),
                dir.path().to_path_buf(),
            )
            .unwrap(),
        );
        let api = Api::new(node.clone())
            .with_proposals(proposals.clone())
            .with_watches(watches.clone());
        let (method, path, body, watch_id) = match action {
            "watch.stop" => {
                let watch = watches
                    .watch(
                        deployed.epoch,
                        60_000,
                        audit.clone(),
                        false,
                        false,
                        node.local_operator_authority().unwrap(),
                    )
                    .await
                    .unwrap();
                (
                    "POST",
                    format!("/v1/watches/{}/stop", watch.id),
                    json!({}),
                    Some(watch.id),
                )
            }
            "proposal.create" => (
                "POST",
                "/v1/proposals".into(),
                json!({"wasm_base64": [wasm("counter-step2")], "async": true}),
                None,
            ),
            _ => {
                let (s, value) = call(
                    &api,
                    "POST",
                    "/v1/proposals",
                    with_reason(
                        &json!({"wasm_base64": [wasm("counter-step2")]}),
                        "prepare",
                        false,
                    ),
                )
                .await;
                assert_eq!(s, 200, "{value}");
                let proposal = value["proposal"]["id"].as_str().unwrap();
                if action == "preview.create" {
                    (
                        "POST",
                        "/v1/previews".into(),
                        json!({"proposal": proposal}),
                        None,
                    )
                } else {
                    let (preview, _) = proposals
                        .create_preview(
                            proposal,
                            None,
                            false,
                            audit.clone(),
                            false,
                            node.local_operator_authority().unwrap(),
                        )
                        .await
                        .unwrap();
                    (
                        "DELETE",
                        format!("/v1/previews/{}", preview.id),
                        json!({}),
                        None,
                    )
                }
            }
        };
        let before = proposals.list().await;
        let previews = proposals.previews().await;
        let branch_names = || {
            let mut names: Vec<_> = std::fs::read_dir(dir.path().join("branches"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let persisted = branch_names();
        let log = dir.path().join("branches/main/log");
        // Block only the next writer creation. Readers stop at the applied
        // LSN, so every acknowledged segment remains readable by the watch.
        let next_segment = log.join(format!("{:020}.seg", node.applied_lsn() + 1));
        std::fs::create_dir(&next_segment).unwrap();
        let (s, value) = call(&api, method, &path, with_reason(&body, "attempt", false)).await;
        assert_eq!(s, 503, "{action}: {value}");
        assert!(node.fatal().is_some(), "{action}");
        assert_eq!(proposals.list().await, before, "{action}");
        assert_eq!(proposals.previews().await, previews, "{action}");
        assert_eq!(
            branch_names(),
            persisted,
            "{action}: manager persistence preceded audit"
        );
        assert!(before.iter().all(|p| proposals.progress(&p.id).is_none()));
        if let Some(id) = watch_id {
            assert_eq!(watches.get(&id).unwrap().status, "watching");
            let persisted: kronik_fork::watch::Watch = serde_json::from_slice(
                &std::fs::read(dir.path().join("watches").join(format!("{id}.json"))).unwrap(),
            )
            .unwrap();
            assert_eq!(persisted.status, "watching");
        }
    }
}
