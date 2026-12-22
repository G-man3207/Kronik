//! M24 with a real `kronik serve` and a real WebSocket client
//! (docs/design/m24-connections.md §5): `[connections]` from kronik.toml,
//! an accepted connection's 101 with the selected subprotocol, frames as
//! turns of the owner, the per-client cap (503 `CONNECTION_LIMIT`), the
//! actor's and the client's closes, a graceful stop's 1012 `kronik:
//! restart`, and after the restart the host close of every connection the
//! last process held.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use base64::Engine as _;
use common::Daemon;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message, WebSocket};

const ROOM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/room.wasm");

impl Daemon {
    fn start(dir: &Path) -> Daemon {
        let command = Daemon::command(
            env!("CARGO_BIN_EXE_kronik"),
            dir,
            Some("[connections]\nmax_per_client = 2\n"),
        );
        Daemon::spawn(dir, command)
    }

    /// A message to room/lobby; its reply text.
    fn ask(&self, name: &str) -> String {
        let v = self.api(
            "POST",
            "/v1/actors/room/lobby/messages",
            json!({"name": name, "text": "", "reason": "connections test"}),
        );
        v["reply"]["text"].as_str().unwrap_or_default().to_owned()
    }

    /// Opens a WebSocket to `path`; the handshake's error when it fails.
    fn connect(
        &self,
        path: &str,
        headers: &[(&'static str, &str)],
    ) -> Result<(WebSocket<TcpStream>, Option<String>), WsError> {
        let mut req = format!("ws://{}{path}", self.http)
            .into_client_request()
            .unwrap();
        for &(name, value) in headers {
            req.headers_mut().append(name, value.parse().unwrap());
        }
        let stream = TcpStream::connect(&self.http).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        match tokio_tungstenite::tungstenite::client(req, stream) {
            Ok((ws, response)) => {
                let selected = response
                    .headers()
                    .get("sec-websocket-protocol")
                    .map(|v| v.to_str().unwrap().to_owned());
                Ok((ws, selected))
            }
            Err(tokio_tungstenite::tungstenite::HandshakeError::Failure(e)) => Err(e),
            Err(e) => panic!("handshake: {e}"),
        }
    }
}

/// The next text or close message, skipping pings and pongs.
fn next(ws: &mut WebSocket<TcpStream>) -> Message {
    loop {
        match ws.read().unwrap() {
            Message::Ping(_) | Message::Pong(_) => continue,
            m => return m,
        }
    }
}

fn text(ws: &mut WebSocket<TcpStream>) -> String {
    match next(ws) {
        Message::Text(t) => t.as_str().to_owned(),
        other => panic!("expected text, got {other:?}"),
    }
}

#[test]
fn a_browser_token_without_a_subject_is_sealed_through_snapshot_and_replay() {
    use kronik_proto::connection;
    use kronik_proto::log::v1 as pb;

    const TOKEN: &str = "bearer.browser-test-2544";
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    d.api(
        "POST",
        "/v1/privacy/mode",
        json!({"mode": "on", "reason": "test"}),
    );
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(ROOM).unwrap());
    d.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "deploy the room"}),
    );
    let reader = d.api(
        "POST",
        "/v1/tokens",
        json!({"name":"reader", "scopes":["read"], "reason":"test"}),
    );
    let at = d.api("GET", "/v1/health", Value::Null)["applied_lsn"]
        .as_u64()
        .unwrap();
    let (mut ws, selected) = d
        .connect(
            "/room/lobby/ws?pick=last",
            &[
                ("origin", &format!("http://{}", d.http)),
                ("sec-websocket-protocol", &format!("room.v1, {TOKEN}")),
            ],
        )
        .unwrap();
    assert_eq!(selected.as_deref(), Some(TOKEN));
    assert!(text(&mut ws).contains("\"welcome\""));

    let records = common::log_records(dir.path());
    let open = records
        .iter()
        .find_map(|r| connection::input(r.turn()?.input.as_ref()))
        .unwrap();
    assert_eq!(connection::input_subject(open), None);
    let Some(pb::connection_input::Event::Open(o)) = &open.event else {
        panic!()
    };
    let h = o
        .request
        .as_ref()
        .unwrap()
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("sec-websocket-protocol"))
        .unwrap();
    assert!(
        matches!(&h.value.as_ref().unwrap().value, Some(pb::sealable::Value::Sealed(s)) if !s.ciphertext.is_empty())
    );
    let history = d.api("GET", "/v1/actors/room/lobby/history", Value::Null);
    let id = history["turns"][0]["turn_id"].as_str().unwrap();
    for token in [None, Some(reader["secret"].as_str().unwrap())] {
        let view = d.api_as("GET", &format!("/v1/turns/{id}"), Value::Null, token);
        assert_eq!(view["input"]["request"]["path"], "/room/lobby/ws");
        assert_eq!(view["input"]["request"]["query"], "pick=last");
        assert_eq!(view["output"]["accept"]["subprotocol_index"], 1);
        let json = view.to_string();
        assert!(
            json.contains("[redacted]") && !json.contains(TOKEN),
            "{view}"
        );
        assert!(!json.contains(kronik_proto::http::CREDENTIAL_OWNER));
    }

    let snapshot = d.api("POST", "/v1/snapshots", json!({"reason":"test"}));
    assert!(snapshot["lsn"].as_u64().unwrap() > at);
    for no_pii in [false, true] {
        let created = d.api(
            "POST",
            "/v1/forks",
            json!({"at": at, "no_pii": no_pii, "reason":"test"}),
        );
        let fork = created["fork"]["name"].as_str().unwrap();
        let replay = d.api(
            "POST",
            &format!("/v1/forks/{fork}/replay"),
            json!({"mode":"both", "reason":"test"}),
        );
        let summary = &replay["summary"];
        assert_eq!(summary["root_inputs"], 1, "{replay}");
        assert_eq!(summary["pii_masked"], u64::from(no_pii), "{replay}");
        assert_eq!(summary["changed"], false, "{replay}");
        assert!(
            dir.path()
                .join("data/branches")
                .join(fork)
                .join("log")
                .is_dir()
        );
    }
    let leaks = common::files_containing(&dir.path().join("data"), TOKEN.as_bytes());
    assert!(leaks.is_empty(), "{leaks:?}");
}

#[test]
fn a_cookie_authenticated_websocket_needs_a_trusted_page_origin() {
    let dir = tempfile::tempdir().unwrap();
    let command = Daemon::command(
        env!("CARGO_BIN_EXE_kronik"),
        dir.path(),
        Some("[gateway]\nwebsocket_origins = [\"https://app.example\"]\n"),
    );
    let d = Daemon::spawn(dir.path(), command);
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(ROOM).unwrap());
    d.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "deploy the room"}),
    );
    let path = "/room/lobby/ws?auth=cookie";
    let cookie = ("cookie", "session=room-test");
    let page = ("origin", "https://app.example");
    for headers in [
        vec![cookie, ("origin", "https://other.example")],
        vec![cookie, ("origin", "http://app.example")],
        vec![cookie, ("origin", "https://app.example:443")],
        vec![cookie, ("origin", "https://app.example.test")],
        vec![cookie, page, page],
    ] {
        let Err(WsError::Http(r)) = d.connect(path, &headers) else {
            panic!("expected a refused origin: {headers:?}");
        };
        assert_eq!(r.status(), 403);
        assert!(!r.headers().contains_key("kronik-turn-id"));
        let body: Value = serde_json::from_slice(r.body().as_deref().unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "WEBSOCKET_ORIGIN_REFUSED");
        assert!(
            body["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("websocket_origins")
        );
    }
    let Err(WsError::Http(r)) = d.connect(path, &[page]) else {
        panic!("the room must refuse a missing session");
    };
    assert_eq!(r.status(), 403);
    assert_eq!(r.body().as_deref().unwrap(), b"denied");
    assert!(r.headers().contains_key("kronik-turn-id"));
    let (mut ws, _) = d.connect(path, &[cookie, page]).unwrap();
    assert!(text(&mut ws).contains("\"welcome\""));
}

#[test]
fn websocket_connections_with_a_real_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let mut d = Daemon::start(dir.path());
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(ROOM).unwrap());
    d.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "deploy the room"}),
    );

    // Accepted after the open turn: 101 with the selected subprotocol, then
    // the welcome.
    let (mut ada, selected) = d
        .connect(
            "/room/lobby/ws?user=ada",
            &[("sec-websocket-protocol", "x.v0, room.v1")],
        )
        .unwrap();
    assert_eq!(selected.as_deref(), Some("room.v1"));
    assert!(text(&mut ada).contains("\"welcome\""));
    let (mut bob, _) = d.connect("/room/lobby/ws?user=bob", &[]).unwrap();
    assert!(text(&mut bob).contains("\"welcome\""));
    assert!(text(&mut ada).contains("\"joined\""));

    // [connections] max_per_client = 2: the third from this address is
    // refused before any turn.
    match d.connect("/room/lobby/ws?user=cid", &[]) {
        Err(WsError::Http(response)) => {
            assert_eq!(response.status(), 503);
            assert_eq!(response.headers().get("retry-after").unwrap(), "5");
            let body: Value = serde_json::from_slice(response.body().as_deref().unwrap()).unwrap();
            assert_eq!(body["error"]["code"], "CONNECTION_LIMIT");
        }
        other => panic!("expected 503, got {other:?}"),
    }

    // A frame is a turn of the owner; its broadcast reaches both.
    ada.send(Message::text("say hello")).unwrap();
    for ws in [&mut ada, &mut bob] {
        let m = text(ws);
        assert!(m.contains("\"seq\":1") && m.contains("\"hello\""), "{m}");
    }
    assert_eq!(d.ask("seq"), "1");

    bob.send(Message::text("echo goodbye")).unwrap();
    bob.send(Message::text("bye")).unwrap();
    assert_eq!(text(&mut bob), "goodbye");
    match next(&mut bob) {
        Message::Close(Some(f)) => {
            assert_eq!((u16::from(f.code), f.reason.as_str()), (1000, "bye"))
        }
        other => panic!("expected a close, got {other:?}"),
    }
    let _ = bob.close(None);
    assert!(text(&mut ada).contains("\"left\""));
    d.wait_until("bob's close", |_| {
        d.ask("closes").contains("actor 1000 bye")
    });

    let (mut cid, _) = d.connect("/room/lobby/ws?user=cid", &[]).unwrap();
    assert!(text(&mut cid).contains("\"welcome\""));
    assert!(text(&mut ada).contains("\"joined\""));
    cid.close(Some(CloseFrame {
        code: CloseCode::Away,
        reason: "tab closed".into(),
    }))
    .unwrap();
    while cid.read().is_ok() {}
    d.wait_until("cid's close", |_| {
        d.ask("closes").contains("client 1001 tab closed")
    });
    assert!(text(&mut ada).contains("\"left\""));

    d.term();
    match next(&mut ada) {
        Message::Close(Some(f)) => {
            assert_eq!(u16::from(f.code), 1012);
            assert_eq!(f.reason.as_str(), "kronik: restart");
        }
        other => panic!("expected a close, got {other:?}"),
    }
    drop(ada);

    // After the restart ada's connection gets its host close: `restart`,
    // 1012; the room keeps its messages, and new connections open.
    let d = Daemon::start(dir.path());
    d.wait_until("the restart close", |_| {
        d.ask("closes").contains("host 1012 restart")
    });
    assert_eq!(d.ask("members"), "");
    assert_eq!(d.ask("seq"), "1");
    let (mut again, _) = d.connect("/room/lobby/ws?user=ada", &[]).unwrap();
    let welcome = text(&mut again);
    assert!(welcome.contains("\"last\":1"), "{welcome}");
    let health = d.api("GET", "/v1/health", Value::Null);
    assert!(health.is_object());
}

/// The real CLI over the API socket (§12): `kronik connections list`,
/// `inspect`, `history --connection` and the operator's `close`, which
/// the WebSocket client receives as its close frame; and a failed frame
/// turn listed in `kronik dead-letters list` as a connection input.
#[test]
fn the_cli_lists_inspects_and_closes_connections() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(ROOM).unwrap());
    d.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "deploy the room"}),
    );
    let cli = |args: &[&str]| -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_kronik"))
            .arg("--socket")
            .arg(d.dir.join("api.sock"))
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.success(), text)
    };
    let json = |args: &[&str]| -> Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let (ok, text) = cli(&all);
        assert!(ok, "kronik {args:?}: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
    };

    let (mut ada, _) = d.connect("/room/lobby/ws?user=ada", &[]).unwrap();
    assert!(text(&mut ada).contains("\"welcome\""));
    ada.send(Message::text("echo hi")).unwrap();
    assert_eq!(text(&mut ada), "hi");

    let list = json(&["connections", "list", "--actor", "room/lobby"]);
    let id = list["connections"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(list["connections"][0]["state"], "open", "{list}");
    d.wait_until("ada's echo is counted", |_| {
        let v = json(&["connections", "inspect", &id]);
        v["frames"]["in"] == 1 && v["frames"]["written"] == 2
    });
    let (ok, table) = cli(&["connections", "list"]);
    assert!(
        ok && table.contains(&id) && table.contains("open"),
        "{table}"
    );
    // A full page that ends the list offers no next page (#1520).
    let (ok, table) = cli(&["connections", "list", "--limit", "1"]);
    assert!(
        ok && table.contains(&id) && !table.contains("--after"),
        "{table}"
    );
    let (ok, shown) = cli(&["connections", "inspect", &id]);
    assert!(
        ok && shown.contains("Frames     1 in; 2 out: 2 written"),
        "{shown}"
    );

    let h = json(&["history", "room/lobby", "--connection", &id]);
    let inputs: Vec<&str> = h["turns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["input"]["summary"].as_str().unwrap())
        .collect();
    assert!(
        inputs
            .iter()
            .any(|s| s.starts_with(&format!("frame {id} #0"))),
        "{h}"
    );
    assert!(
        inputs.iter().any(|s| s.starts_with(&format!("open {id}"))),
        "{h}"
    );

    let (ok, shown) = cli(&["history", "room/lobby", "--connection", &id]);
    assert!(ok, "{shown}");
    let inspect = shown
        .lines()
        .find_map(|line| line.strip_prefix("Next     kronik "))
        .unwrap();
    assert_eq!(inspect, "actors inspect room/lobby");
    let (ok, actor) = cli(&inspect.split_whitespace().collect::<Vec<_>>());
    assert!(ok && actor.starts_with("Actor    room/lobby "), "{actor}");

    // A frame turn that fails is a dead letter, listed as a connection
    // input.
    ada.send(Message::text("fail")).unwrap();
    d.wait_until("the dead letter", |_| {
        json(&["dead-letters", "list"])["dead_letters"]
            .as_array()
            .is_some_and(|d| !d.is_empty())
    });
    let dead = json(&["dead-letters", "list"]);
    assert_eq!(
        dead["dead_letters"][0]["input"]["type"], "connection",
        "{dead}"
    );

    // The operator's close: a dry run changes nothing, then the client gets
    // the code and the message.
    let (ok, text_out) = cli(&[
        "connections",
        "close",
        &id,
        "--code",
        "4001",
        "--message",
        "bye from ops",
        "--reason",
        "check",
        "--dry-run",
    ]);
    assert!(ok && text_out.contains("(dry run)"), "{text_out}");
    let (ok, text_out) = cli(&[
        "connections",
        "close",
        &id,
        "--code",
        "4001",
        "--message",
        "bye from ops",
        "--reason",
        "an operator test",
    ]);
    assert!(ok, "{text_out}");
    match next(&mut ada) {
        Message::Close(Some(f)) => {
            assert_eq!(
                (u16::from(f.code), f.reason.as_str()),
                (4001, "bye from ops")
            )
        }
        other => panic!("expected a close, got {other:?}"),
    }
    let _ = ada.close(None);
    d.wait_until("the operator's close", |_| {
        json(&["connections", "inspect", &id])["state"] == "closed"
    });
    let v = json(&["connections", "inspect", &id]);
    assert_eq!(
        (v["closed"]["cause"].as_str(), v["closed"]["code"].as_u64()),
        (Some("operator"), Some(4001)),
        "{v}"
    );
    let (ok, text_out) = cli(&["connections", "close", &id, "--reason", "again"]);
    assert!(
        !ok && text_out.contains("CONNECTION_NOT_FOUND"),
        "{text_out}"
    );
}
