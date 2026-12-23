//! Rejected OIDC ID tokens mint no browser session, and an accepted one's
//! session ends at its `exp`, at most an hour after login. A session cookie
//! opens the event WebSocket only from the configured Origin (#1366). A public
//! authentication request takes no body (#1522). One client cannot fill the
//! pending sign-ins and keep another from signing in (#1961).
//!
//! `verify` turns off the JWT library's expiry and `nbf` checks and enforces
//! issuer, audience, `azp`, `nbf`, skew, expiry, nonce, algorithm and a header
//! without `jku` itself. The browser script covers that path, and no CI step
//! runs it. This test completes the code exchange against `kronik serve`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

#[path = "../../kronik-api/tests/common/oidc_provider.rs"]
mod oidc_provider;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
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

/// A daemon whose admitted OIDC configuration maps the fixture's reviewer
/// to a token with `scopes`.
fn admitted(scopes: &[&str]) -> (oidc_provider::OwnedOidc, tempfile::TempDir, Daemon) {
    let port = common::free_port();
    let provider = oidc_provider::OwnedOidc::start(format!("https://localhost:{port}"));
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(dir.path(), &provider, &format!("127.0.0.1:{port}"));
    daemon.api(
        "POST",
        "/v1/tokens",
        json!({"name": "ui-reviewer", "scopes": scopes, "reason": "map the fixture subject"}),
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
    let (mut provider, _dir, daemon) = admitted(&["read"]);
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
    let response = provider.request(
        "GET",
        &format!("{origin}/v1/auth/login?view=turn%2Fmain%3A12"),
        json!({}),
        None,
    );
    assert_eq!(
        oidc_provider::header(&response, "location"),
        "/ui/?sign_in=refused#turn/main:12"
    );
    assert!(!minted_session(&response));
    assert!(sign_in_class(&daemon, "unavailable"), "{}", daemon.log());
}

#[test]
fn callback_ignores_extra_parameters_but_refuses_duplicate_names() {
    let (mut provider, _dir, _daemon) = admitted(&["read"]);
    let (url, cookie) = provider.authorize("/v1/auth/login");
    let issuer = kronik_core::http::percent_encode(&provider.issuer);
    let callback = format!("{url}&client_info=client&session_state=session&iss={issuer}");
    let mut visit = |url: &str| provider.request("GET", url, json!({"Cookie": cookie}), None);

    assert_refused(&visit(&format!("{callback}&%63ode=other")));
    assert_refused(&visit(&format!("{callback}&client_info=other")));

    let response = visit(&callback);
    assert_eq!(response["status"], 303);
    assert_eq!(oidc_provider::header(&response, "location"), "/ui/");
    assert!(minted_session(&response));
}

#[test]
fn only_a_successful_sign_in_returns_to_the_requested_proposal() {
    let (mut provider, _dir, _daemon) = admitted(&["read"]);
    let review = "/v1/auth/login?view=proposals%2Fp-012345abcdef";
    provider.set_mode("valid");
    for (path, expected) in [
        (review, "/ui/#proposals/p-012345abcdef"),
        ("/v1/auth/login", "/ui/"),
        ("/v1/auth/login?view=cluster", "/ui/#cluster"),
        ("/v1/auth/login?view=//example.com", "/ui/"),
        ("/v1/auth/login?view=proposals/p-012345abcdef%0d%0a", "/ui/"),
        ("/v1/auth/login?view=cluster&view=proposals", "/ui/"),
    ] {
        let response = provider.exchange_from(path);
        assert_eq!(response["status"], 303, "{path}");
        assert!(minted_session(&response), "{path}");
        assert_eq!(
            oidc_provider::header(&response, "location"),
            expected,
            "{path}"
        );
    }
    provider.set_mode("expired");
    assert_refused(&provider.exchange_from(review));
}

#[test]
fn turn_and_dead_letter_links_survive_refusal_and_a_fresh_sign_in() {
    let (mut provider, _dir, _daemon) = admitted(&["read"]);
    for view in ["turn/main:12", "deadletters/main:7:42"] {
        let path = format!(
            "/v1/auth/login?view={}",
            kronik_core::http::percent_encode(view)
        );
        let (unbound, _) = provider.authorize(&path);
        assert_refused(&provider.request("GET", &unbound, json!({}), None));
        provider.set_mode("expired");
        let (callback, cookie) = provider.authorize(&path);
        let callback = format!("{callback}&view=turn/main:999");
        let mut visit = || provider.request("GET", &callback, json!({"Cookie": cookie}), None);
        let refused = visit();
        assert_eq!(refused["status"], 303);
        assert_eq!(
            oidc_provider::header(&refused, "location"),
            format!("/ui/?sign_in=refused#{view}")
        );
        assert!(!minted_session(&refused));
        assert_refused(&visit());

        provider.set_mode("valid");
        let response = provider.exchange_from(&path);
        assert!(minted_session(&response));
        assert_eq!(
            oidc_provider::header(&response, "location"),
            format!("/ui/#{view}")
        );
    }
}

#[test]
fn browser_session_ends_at_the_id_token_expiry_and_within_an_hour() {
    let (mut provider, _dir, _daemon) = admitted(&["read"]);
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

/// A WebSocket handshake for `/v1/events/ws` over TLS to the admin listener
/// that `provider`'s origin names, with the extra request `headers`.
fn event_handshake(provider: &oidc_provider::OwnedOidc, headers: &str) -> common::Answer {
    admin_raw(
        provider,
        "GET /v1/events/ws HTTP/1.1",
        &format!(
            "{headers}connection: Upgrade\r\nupgrade: websocket\r\n\
             sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        ),
    )
}

/// `start`, the `host` header, then `rest` sent as they are over TLS to the
/// admin listener that `provider`'s origin names.
fn admin_raw(provider: &oidc_provider::OwnedOidc, start: &str, rest: &str) -> common::Answer {
    admin_raw_from("127.0.0.1", provider, start, rest)
}

/// [`admin_raw`] from the local address `source`, another client.
fn admin_raw_from(
    source: &str,
    provider: &oidc_provider::OwnedOidc,
    start: &str,
    rest: &str,
) -> common::Answer {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject as _};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(provider.ca()).unwrap())
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    let mut connection = rustls::ClientConnection::new(Arc::new(tls), name).unwrap();
    // The listener answers only the configured redirect_uri's authority.
    let host = provider.origin.strip_prefix("https://").unwrap();
    let port = host.rsplit(':').next().unwrap();
    let mut socket = common::connect_from(source, &format!("127.0.0.1:{port}"));
    socket
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut stream = rustls::Stream::new(&mut connection, &mut socket);
    write!(stream, "{start}\r\nhost: {host}\r\n{rest}").unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).unwrap();
    // An accepted socket stays open: its status line is the whole answer.
    if status.split_whitespace().nth(1) == Some("101") {
        return common::Answer {
            status: 101,
            headers: Vec::new(),
            body: Vec::new(),
        };
    }
    common::read_answer(status.as_bytes().chain(reader))
}

#[test]
fn a_cookie_event_websocket_needs_the_configured_origin() {
    let (mut provider, _dir, daemon) = admitted(&["read", "admin"]);
    let login = provider.login();
    let cookie = format!("cookie: {}\r\n", login.cookie);
    for origin in [
        "origin: https://localhost:1\r\n",
        "origin: https://evil\r\n",
        "",
    ] {
        let refused = event_handshake(&provider, &format!("{cookie}{origin}"));
        let text = String::from_utf8_lossy(&refused.body);
        assert_eq!(refused.status, 403, "{origin}: {text}");
        let body: Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(body["error"]["code"], "SCOPE_MISSING", "{origin}: {body}");
    }
    let allowed = format!("{cookie}origin: {}\r\n", provider.origin);
    assert_eq!(event_handshake(&provider, &allowed).status, 101);

    // A bearer still needs no Origin.
    let bearer = daemon.api(
        "POST",
        "/v1/tokens",
        json!({"name": "events", "scopes": ["admin"], "reason": "read the event feed"}),
    )["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let bearer = format!("authorization: Bearer {bearer}\r\n");
    assert_eq!(event_handshake(&provider, &bearer).status, 101);
}

/// Sign-in, callback and session are public and read no body, so the admin
/// listener refuses one instead of buffering up to the API's 64 MiB: a
/// declared length before any of it arrives, a chunked body at its first
/// bytes (#1522).
#[test]
fn a_public_authentication_request_takes_no_body() {
    let (provider, _dir, _daemon) = admitted(&["read"]);
    let refused = |answer: common::Answer, what: &str| {
        let text = String::from_utf8_lossy(&answer.body).into_owned();
        assert_eq!(answer.status, 413, "{what}: {text}");
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["error"]["code"], "PAYLOAD_TOO_LARGE", "{what}: {body}");
    };
    for (method, path) in [
        ("POST", "/v1/auth/login"),
        ("POST", "/v1/auth/callback"),
        ("GET", "/v1/auth/session"),
        ("PUT", "/v1/auth/logout"),
    ] {
        let start = format!("{method} {path} HTTP/1.1");
        refused(
            admin_raw(&provider, &start, "content-length: 67108864\r\n\r\n"),
            &start,
        );
        refused(
            admin_raw(
                &provider,
                &start,
                "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n",
            ),
            &start,
        );
    }
    // An empty body still starts the sign-in.
    let login = admin_raw(
        &provider,
        "GET /v1/auth/login HTTP/1.1",
        "content-length: 0\r\n\r\n",
    );
    assert_eq!(
        login.status,
        303,
        "{}",
        String::from_utf8_lossy(&login.body)
    );
}

/// A client that starts more sign-ins than the daemon keeps pending (256)
/// replaces its own, and another address still signs in while it goes on
/// (#1961).
#[test]
fn one_client_cannot_crowd_out_another_clients_sign_in() {
    let (mut provider, _dir, _daemon) = admitted(&["read"]);
    let issuer = format!("{}/", provider.issuer);
    let started = |source: &str, provider: &oidc_provider::OwnedOidc| {
        let answer = admin_raw_from(source, provider, "GET /v1/auth/login HTTP/1.1", "\r\n");
        let location = answer.header("location").unwrap_or("").to_owned();
        assert_eq!(answer.status, 303, "{location}");
        assert!(location.starts_with(&issuer), "{source}: {location}");
        let cookie = answer.header("set-cookie").unwrap().split(';').next();
        (location, cookie.unwrap().to_owned())
    };
    for _ in 0..=256 {
        started("127.0.0.1", &provider);
    }
    let (location, cookie) = started("127.0.0.2", &provider);
    for _ in 0..256 {
        started("127.0.0.1", &provider);
    }
    let authorize = provider.request("GET", &location, json!({}), None);
    assert_eq!(authorize["status"], 302, "{authorize}");
    let callback = oidc_provider::header(&authorize, "location");
    let callback = provider.request("GET", &callback, json!({"Cookie": cookie}), None);
    assert_eq!(callback["status"], 303, "{callback}");
    assert!(minted_session(&callback), "{callback}");
}
