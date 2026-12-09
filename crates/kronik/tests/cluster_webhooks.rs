//! Event webhooks on a cluster of several shards (#1392): a webhook delivers
//! the events of every shard's source that `GET /v1/events` lists, each
//! source with a cursor of its own. One member of the real binary, its own
//! cluster of two shards, and a receiver on loopback.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde_json::{Value, json};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";

/// A receiver that answers every POST with 200 and keeps its JSON body.
fn receiver() -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let kept = bodies.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    len = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            if reader.read_exact(&mut body).is_ok()
                && let Ok(body) = serde_json::from_slice(&body)
            {
                kept.lock().unwrap().push(body);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    (url, bodies)
}

/// `GET /v1/events?<query>`: its page is streamed, so it is read as one.
fn events(daemon: &common::Daemon, query: &str) -> Value {
    let mut socket = UnixStream::connect(daemon.socket()).unwrap();
    write!(
        socket,
        "GET /v1/events?{query} HTTP/1.1\r\nhost: kronik\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let answer = common::read_answer(socket);
    let page = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(answer.status, 200, "{page}");
    page
}

fn serve(dir: &Path) -> common::Daemon {
    let mut serve = common::command();
    serve
        .args(["serve", "--config"])
        .arg(dir.join("kronik.toml"))
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null());
    common::Daemon::spawn(dir, serve)
}

/// A dead letter on shard 1 is an event of `actor-1`. The webhook POSTs it
/// as `GET /v1/events` lists it, and it has a stream and a cursor for
/// shard 1 besides shard 0's.
#[test]
fn a_webhook_delivers_the_events_of_every_shard() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-webhooks-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = root.path();
    for sub in ["data", "keys"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("keys/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let config = format!(
        "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
         admin_listen = \"127.0.0.1:0\"\n\n[keys]\nmaster_key_file = {:?}\n",
        dir.join("data"),
        dir.join("api.sock"),
        common::free_port(),
        dir.join("keys/master.key"),
    );
    std::fs::write(dir.join("kronik.toml"), &config).unwrap();
    let address = format!("127.0.0.1:{}", common::free_port());
    let init = common::command()
        .args(["cluster", "init", "--config"])
        .arg(dir.join("kronik.toml"))
        .args(["--advertise", &address, "--listen", &address])
        .args(["--shards", "2", "--reason", "a cluster with webhooks"])
        .output()
        .unwrap();
    let init = common::Out::from(init);
    assert_eq!(init.code, 0, "cluster init: {init:?}");

    // The webhook's key is a secret, set before a webhook names it.
    let mut daemon = serve(dir);
    let set = daemon.api_as(
        "PUT",
        "/v1/secrets/webhook-key",
        json!({"text": "a-webhook-key-of-the-test", "reason": "test"}),
        None,
    );
    let version = set["secret"]["version"].as_u64().unwrap();
    daemon.term();
    let (url, bodies) = receiver();
    std::fs::write(
        dir.join("kronik.toml"),
        format!(
            "{config}\n[[events.webhook]]\nname = \"hook\"\nurl = \"{url}\"\n\
             secret = \"webhook-key\"\nversion = {version}\n"
        ),
    )
    .unwrap();
    let daemon = serve(dir);

    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    daemon.api_as(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    // Actors spread over both shards; the turn id names the shard.
    let failed = (0..32)
        .map(|i| {
            let path = format!("/v1/actors/counter/k{i}/messages");
            let body = json!({"name": "fail", "reason": "test"});
            let sent = daemon.api_as("POST", &path, body, None);
            sent["turn_id"].as_str().unwrap().to_owned()
        })
        .find(|turn| turn.starts_with("main:1:"))
        .expect("no actor on shard 1");
    let lsn: u64 = failed.rsplit(':').next().unwrap().parse().unwrap();

    // The feed lists its dead letter among shard 1's events.
    let page = events(&daemon, "source=actor-1&limit=256");
    let listed = page["events"].as_array().unwrap().clone();
    assert!(
        listed.iter().all(|e| e["source"]["shard"] == 1),
        "{listed:?}"
    );
    let letter = listed
        .iter()
        .find(|e| {
            e["source"]["lsn"] == lsn
                && e["data"]["kind"] == "deadletter"
                && e["data"]["action"] == "created"
        })
        .unwrap_or_else(|| panic!("GET /v1/events lacks the dead letter of {failed}: {listed:?}"))
        .clone();
    let through = listed
        .iter()
        .filter_map(|e| e["source"]["lsn"].as_u64())
        .max()
        .unwrap();

    // The webhook POSTs the same events, and shard 0's as before.
    let native = events(&daemon, "source=actor-native&limit=256");
    let native = native["events"].as_array().unwrap().clone();
    assert!(!native.is_empty(), "shard 0 has no events");
    daemon.wait_until("the webhook POSTs the events of both shards", |_| {
        let bodies = bodies.lock().unwrap();
        let posted = |e: &Value| bodies.iter().any(|b| b["id"] == e["id"] && b == e);
        listed.iter().chain(&native).all(posted)
    });

    // One stream per source, with a cursor of each shard.
    let status = daemon.api_as("GET", "/v1/events/webhooks", Value::Null, None);
    let webhooks = status["webhooks"].as_array().unwrap();
    let names: Vec<&str> = webhooks
        .iter()
        .map(|w| w["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["hook:actor-1", "hook:actor-native"], "{status}");
    assert_eq!(webhooks[0]["cursor"]["shard"], 1, "{status}");
    assert!(webhooks[1]["cursor"]["shard"].is_null(), "{status}");
    daemon.wait_until("shard 1's cursor passes the dead letter", |d| {
        let status = d.api_as("GET", "/v1/events/webhooks", Value::Null, None);
        status["webhooks"][0]["cursor"]["lsn"].as_u64() >= Some(through)
    });
    // The exports' lag is against shard 0's log, so they list its stream
    // only.
    let exports = daemon.api_as("GET", "/v1/export", Value::Null, None);
    let exports: Vec<&str> = exports["streams"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["name"].as_str().filter(|n| n.starts_with("events-")))
        .collect();
    assert_eq!(exports, ["events-hook:actor-native"]);

    // A replay of shard 1's stream starts at a position of shard 1's
    // source, and POSTs its dead letter again.
    let replay = |source: &str, position: &Value, dry_run: bool| {
        let cursor = json!({
            "schema": page["cursor"]["schema"],
            "identity": page["cursor"]["identity"],
            "streams": {source: {"source": position, "subindex": 0}},
        });
        let body = json!({"cursor": cursor, "reason": "test", "dry_run": dry_run});
        daemon.call("POST", "/v1/events/webhooks/hook%3Aactor-1/replay", body)
    };
    let (code, refused) = replay("actor-native", &json!({"kind": "actor", "lsn": 1}), true);
    assert_eq!(code, 400, "{refused}");
    assert_eq!(
        refused["error"]["message"], "replay cursor lacks the webhook source",
        "{refused}"
    );
    for dry_run in [true, false] {
        let (code, answer) = replay("actor-1", &letter["source"], dry_run);
        assert_eq!(
            (code, &answer["dry_run"]),
            (200, &json!(dry_run)),
            "{answer}"
        );
    }
    daemon.wait_until("the replay POSTs shard 1's dead letter again", |_| {
        let bodies = bodies.lock().unwrap();
        bodies.iter().filter(|b| b["id"] == letter["id"]).count() >= 2
    });
}
