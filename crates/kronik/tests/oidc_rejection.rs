//! Rejected OIDC ID tokens mint no browser session, and an accepted one's
//! session ends at its `exp`, at most an hour after login.
//!
//! `verify` turns off the JWT library's expiry and `nbf` checks and enforces
//! issuer, audience, `azp`, `nbf`, skew, expiry, nonce, algorithm and a header
//! without `jku` itself. The browser script covers that path, and no CI step
//! runs it. This test completes the code exchange against `kronik serve`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

#[path = "../../kronik-api/tests/common/oidc_provider.rs"]
mod oidc_provider;

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{Daemon, command};
use serde_json::{Value, json};

/// Modes the fixture can mint, and that the callback must reject. `signature`
/// is a key that is not the published one. `algorithm` is RS384. `azp` lists
/// this client and another audience and authorizes the other client. `nbf` is
/// still in the future. `jku` is a header on an otherwise valid token.
const REJECTED: [&str; 9] = [
    "expired",
    "issuer",
    "audience",
    "nonce",
    "signature",
    "algorithm",
    "azp",
    "nbf",
    "jku",
];

impl Daemon {
    /// `kronik serve` in `dir` with TLS and `provider` as the OIDC issuer,
    /// its admin listener on `admin`: the port the provider redirects to,
    /// which `Daemon::command`'s `--admin-listen` flag would override.
    fn start(dir: &Path, provider: &oidc_provider::OwnedOidc, admin: &str) -> Daemon {
        let data = dir.join("data");
        let socket = dir.join("api.sock");
        let config = dir.join("kronik.toml");
        let redirect = format!("{}/v1/auth/callback", provider.origin);
        std::fs::write(
            &config,
            format!(
                "[server]\ndata_dir = {data:?}\napi_socket = {socket:?}\n\
                 http_listen = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\n\n\
                 [tls]\nmode = \"files\"\ncert_file = {:?}\nkey_file = {:?}\n\
                 [oidc]\nissuer = {:?}\nclient_id = \"kronik-ui\"\n\
                 redirect_uri = {redirect:?}\nca_file = {:?}\n\
                 [[oidc.bindings]]\nsubject = \"fixture-reviewer\"\ntoken = \"ui-reviewer\"\n",
                provider.certificate(),
                provider.key(),
                provider.issuer,
                provider.ca(),
            ),
        )
        .unwrap();
        let mut serve = command();
        serve
            .arg("serve")
            .arg("--config")
            .arg(&config)
            .env("KRONIK_ADMIN_LISTEN", admin)
            .env("KRONIK_LOG", "warn")
            .stdout(Stdio::null());
        Daemon::spawn(dir, serve)
    }
}

fn json_body(response: &Value) -> Value {
    serde_json::from_str(response["body"].as_str().unwrap_or(""))
        .unwrap_or_else(|error| panic!("{error}: {response}"))
}

/// A refused sign-in is a redirect to the UI, with neither the authorization
/// code nor the state, and with no session cookie.
fn assert_refused(response: &Value) {
    assert_eq!(response["status"], 303, "{response}");
    let location = oidc_provider::header(response, "location");
    assert_eq!(location, "/ui/?sign_in=refused", "{response}");
    assert!(
        !location.contains("code=") && !location.contains("state="),
        "{location}"
    );
    assert!(!minted_session(response), "minted a session: {response}");
    assert!(
        !response["body"].as_str().unwrap_or("").contains('{'),
        "refusal returned an error document: {response}"
    );
}

fn sign_in_class(daemon: &Daemon, class: &str) -> bool {
    let log = daemon.log();
    log.lines()
        .any(|line| line.contains("OIDC sign-in refused") && line.contains(class))
}

fn minted_session(response: &Value) -> bool {
    response["headers"].as_array().unwrap().iter().any(|row| {
        row[0].as_str().unwrap().eq_ignore_ascii_case("set-cookie")
            && row[1]
                .as_str()
                .unwrap()
                .split(';')
                .next()
                .is_some_and(|cookie| {
                    cookie
                        .strip_prefix("__Host-kronik-session=")
                        .is_some_and(|value| !value.is_empty())
                })
    })
}

fn count(stats: &Value, name: &str) -> u64 {
    stats[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{name} missing from {stats}"))
}

/// A daemon whose admitted OIDC configuration maps the fixture's reviewer.
fn admitted() -> (oidc_provider::OwnedOidc, tempfile::TempDir, Daemon) {
    let port = common::free_port();
    let provider = oidc_provider::OwnedOidc::start(format!("https://localhost:{port}"));
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(dir.path(), &provider, &format!("127.0.0.1:{port}"));
    daemon.api(
        "POST",
        "/v1/tokens",
        json!({"name": "ui-reviewer", "scopes": ["read"], "reason": "map the fixture subject"}),
    );
    let admitted = daemon.api(
        "PUT",
        "/v1/auth/config",
        json!({
            "config": provider.profile("ui-reviewer"),
            "reason": "admit the fixture issuer",
            "dry_run": false
        }),
    );
    assert_eq!(admitted["active"], true, "{admitted}\n{}", daemon.log());
    assert_eq!(admitted["restart_required"], false, "{admitted}");
    (provider, dir, daemon)
}

#[test]
fn rejected_id_tokens_complete_the_exchange_and_mint_no_session() {
    let (mut provider, _dir, daemon) = admitted();
    let origin = provider.origin.clone();

    // No login cookie and no pending state: the callback is not a live login.
    let bare = provider.request(
        "GET",
        &format!("{origin}/v1/auth/callback?code=secret-code&state=secret-state"),
        json!({}),
        None,
    );
    assert_refused(&bare);
    assert!(
        sign_in_class(&daemon, "expired_or_reused"),
        "{}",
        daemon.log()
    );
    let page = provider.request(
        "GET",
        &format!("{origin}{}", oidc_provider::header(&bare, "location")),
        json!({}),
        None,
    );
    assert_eq!(page["status"], 200, "{page}");
    let html = page["body"].as_str().unwrap_or("");
    assert!(
        html.contains("id=\"error\"") && html.contains("Sign in with OIDC"),
        "the refusal did not land on the admin UI: {html}"
    );
    assert!(!html.contains("secret-code") && !html.contains("secret-state"));

    for mode in REJECTED {
        let before = provider.set_mode(mode);
        let callback = provider.exchange();
        assert_refused(&callback);
        assert!(
            sign_in_class(&daemon, "provider_error"),
            "{mode}: {}",
            daemon.log()
        );
        let after = provider.set_mode(mode);
        assert_eq!(
            count(&after, "authorizations"),
            count(&before, "authorizations") + 1,
            "{mode}"
        );
        assert_eq!(
            count(&after, "exchanges"),
            count(&before, "exchanges") + 1,
            "{mode}"
        );
        assert_eq!(
            count(&after, "pkce_verified"),
            count(&before, "pkce_verified") + 1,
            "{mode} did not complete the code exchange"
        );
        let actors = provider.request("GET", &format!("{origin}/v1/actors"), json!({}), None);
        assert_eq!(actors["status"], 401, "{mode}: {actors}");
        assert_eq!(json_body(&actors)["error"]["code"], "UNAUTHENTICATED");
    }

    assert_eq!(
        daemon
            .log()
            .lines()
            .filter(|line| line.contains("OIDC sign-in refused") && line.contains("provider_error"))
            .count(),
        REJECTED.len(),
        "{}",
        daemon.log()
    );

    provider.set_mode("unmapped");
    let unmapped = provider.exchange();
    assert_refused(&unmapped);
    assert!(
        sign_in_class(&daemon, "no_binding"),
        "a subject with no binding was not distinguished: {}",
        daemon.log()
    );

    provider.set_mode("valid");
    let login = provider.login();
    assert!(login.principal.starts_with("oidc:"), "{}", login.principal);
    let actors = provider.request(
        "GET",
        &format!("{origin}/v1/actors"),
        json!({"Cookie": login.cookie}),
        None,
    );
    assert_eq!(actors["status"], 200, "{actors}");
    assert!(json_body(&actors)["actors"].is_array());
}

#[test]
fn inactive_login_returns_the_reviewer_to_the_ui() {
    let port = common::free_port();
    let mut provider = oidc_provider::OwnedOidc::start(format!("https://localhost:{port}"));
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(dir.path(), &provider, &format!("127.0.0.1:{port}"));
    let origin = provider.origin.clone();
    let login = provider.request("GET", &format!("{origin}/v1/auth/login"), json!({}), None);
    assert_refused(&login);
    assert!(sign_in_class(&daemon, "unavailable"), "{}", daemon.log());
}

#[test]
fn browser_session_ends_at_the_id_token_expiry_and_within_an_hour() {
    let (mut provider, _dir, _daemon) = admitted();
    let origin = provider.origin.clone();
    let wall_ms = || {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    };

    provider.set_mode("long");
    let login = provider.login();
    let info = provider.request(
        "GET",
        &format!("{origin}/v1/auth/session"),
        json!({"Cookie": login.cookie}),
        None,
    );
    let expires = json_body(&info)["expires_at_ms"].as_u64().unwrap();
    assert!(
        expires <= wall_ms() + 3_600_000,
        "a two-hour ID token outlived the one-hour session cap: {info}"
    );

    // The ID token expires 2 to 3 s after it was minted.
    provider.set_mode("short");
    let login = provider.login();
    let mut actors = || {
        provider.request(
            "GET",
            &format!("{origin}/v1/actors"),
            json!({"Cookie": login.cookie}),
            None,
        )
    };
    let live = actors();
    assert_eq!(live["status"], 200, "{live}");
    std::thread::sleep(Duration::from_secs(3));
    let expired = actors();
    assert_eq!(expired["status"], 401, "{expired}");
    assert_eq!(json_body(&expired)["error"]["code"], "UNAUTHENTICATED");
    assert!(!minted_session(&expired), "re-minted a session: {expired}");
}
