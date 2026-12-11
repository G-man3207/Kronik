//! Event webhooks on a cluster of several shards (#1392): a webhook delivers
//! the events of every shard's source that `GET /v1/events` lists, each
//! source with a cursor of its own. One member of the real binary, its own
//! cluster of two shards, and a receiver on loopback; and two members, for a
//! record over 64 MiB on the shard the other one leads (#1516).

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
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
    receiver_while(Arc::new(AtomicBool::new(true)))
}

/// [`receiver`] that answers 503 and keeps nothing while `open` is false.
fn receiver_while(open: Arc<AtomicBool>) -> (String, Arc<Mutex<Vec<Value>>>) {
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
            if !open.load(Ordering::SeqCst) {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
                continue;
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

/// `s` with each byte other than an unreserved one percent-encoded.
fn query_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A member's directory under `root`: its configuration, keys and data.
/// Returns the directory and the configuration.
fn member_dir(root: &Path, name: &str) -> (std::path::PathBuf, String) {
    let dir = root.join(name);
    for sub in ["data", "keys"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let config = format!(
        "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
         admin_listen = \"127.0.0.1:0\"\n\n[keys]\nmaster_key_file = {:?}\n",
        dir.join("data"),
        dir.join("api.sock"),
        common::free_port(),
        dir.join("keys/master.key"),
    );
    std::fs::write(dir.join("kronik.toml"), &config).unwrap();
    (dir, config)
}

/// `kronik cluster <args[0]> --config <dir>/kronik.toml <args[1..]>`.
fn cluster(dir: &Path, args: &[&str]) -> common::Out {
    let out = common::command()
        .args(["cluster", args[0], "--config"])
        .arg(dir.join("kronik.toml"))
        .args(&args[1..])
        .output()
        .unwrap();
    common::Out::from(out)
}

/// #1516: a record larger than the 64 MiB that used to cap an answer
/// between members, on a shard that another member leads. Shard 0's leader
/// reads it for a page of events and for a webhook: the feed lists it, and
/// the webhook POSTs it and the record after it. Two members of the real
/// binary, two shards, shard 1 led by the member that does not serve the
/// feed.
#[test]
fn a_record_over_64_mib_on_another_members_shard_reaches_the_feed_and_the_webhook() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-large-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let (one, config) = member_dir(root.path(), "one");
    std::fs::write(one.join("keys/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let address = format!("127.0.0.1:{}", common::free_port());
    let init = cluster(
        &one,
        &[
            "init",
            "--advertise",
            &address,
            "--listen",
            &address,
            "--shards",
            "2",
            "--reason",
            "a cluster with a large record",
        ],
    );
    assert_eq!(init.code, 0, "cluster init: {init:?}");
    let mut first = serve(&one);
    let set = first.api_as(
        "PUT",
        "/v1/secrets/webhook-key",
        json!({"text": "a-webhook-key-of-the-test", "reason": "test"}),
        None,
    );
    let version = set["secret"]["version"].as_u64().unwrap();
    first.term();
    // Closed until the second member leads shard 1 with the large record:
    // the webhook stops at the first event of shard 1 before that record.
    let open = Arc::new(AtomicBool::new(false));
    let (url, bodies) = receiver_while(open.clone());
    std::fs::write(
        one.join("kronik.toml"),
        format!(
            "{config}\n[[events.webhook]]\nname = \"hook\"\nurl = \"{url}\"\n\
             secret = \"webhook-key\"\nversion = {version}\n"
        ),
    )
    .unwrap();
    let first = serve(&one);

    let (two, _) = member_dir(root.path(), "two");
    let token = cluster(&one, &["token"]);
    assert_eq!(token.code, 0, "cluster token: {token:?}");
    let address = format!("127.0.0.1:{}", common::free_port());
    let join = cluster(
        &two,
        &[
            "join",
            "--advertise",
            &address,
            "--listen",
            &address,
            "--reason",
            "a second member",
            token.stdout.trim(),
        ],
    );
    assert_eq!(join.code, 0, "cluster join: {join:?}");
    // A follower of shard 0 does not answer `/v1/health` with 200, so it is
    // started without waiting for that.
    let log = std::fs::File::create(two.join("serve.log")).unwrap();
    let second = common::command()
        .args(["serve", "--config"])
        .arg(two.join("kronik.toml"))
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let _second = common::Daemon {
        dir: two.clone(),
        child: Some(second),
        http: String::new(),
    };
    // Shard 1's preferred leader is the second member; shard 0 stays.
    let shard_1_led_by_the_second = |_: &common::Daemon| {
        let Ok(status) = serde_json::from_str::<Value>(&cluster(&one, &["status"]).stdout) else {
            return false;
        };
        let leader = |shard: u64| {
            status["shards"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|g| g["shard_id"] == shard)
                .and_then(|g| g["leader_member_id"].as_u64())
        };
        let me = status["local_member_id"].as_u64();
        leader(0) == me && leader(1).is_some_and(|l| Some(l) != me)
    };
    first.wait_until("the second member leads shard 1", shard_1_led_by_the_second);

    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    first.api_as(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    // Room for a reply of 100 MiB, the record of the turn that makes it.
    first.api_as(
        "POST",
        "/v1/limits",
        json!({
            "kind": "counter",
            "message_bytes": 120u64 << 20,
            "memory_bytes": 1u64 << 30,
            "fuel": 100_000_000_000u64,
            "reason": "test",
        }),
        None,
    );
    let send = |key: &str, name: &str, text: &str| {
        let path = format!("/v1/actors/counter/{key}/messages");
        let body = json!({"name": name, "text": text, "reason": "test"});
        common::try_api(&first.socket(), "POST", &path, &body, None).unwrap()
    };
    let sent = |answer: (u16, Value)| {
        assert_eq!(answer.0, 200, "{}", answer.1);
        let turn = answer.1["turn_id"].as_str().unwrap().to_owned();
        let lsn: u64 = turn.rsplit(':').next().unwrap().parse().unwrap();
        (turn, lsn)
    };
    let (key, before) = (0..64)
        .map(|i| format!("k{i}"))
        .find_map(|key| {
            let (turn, lsn) = sent(send(&key, "increment", ""));
            turn.starts_with("main:1:").then_some((key, lsn))
        })
        .expect("no actor on shard 1");
    // A reply of 100 MiB: the turn commits on shard 1, and its answer is
    // over the 64 MiB that `/run` answers between members still carry.
    let (status, answer) = send(&key, "big", &(100u64 << 20).to_string());
    assert_eq!(
        (status, &answer["error"]["code"]),
        (503, &json!("UNAVAILABLE")),
        "{answer}"
    );
    let (_, after) = sent(send(&key, "increment", ""));
    // Writing that record can cost its leader the shard for a moment; the
    // preferred leader takes it back.
    first.wait_until(
        "the second member leads shard 1 again",
        shard_1_led_by_the_second,
    );

    // The feed reads past the large record, page by page.
    let mut listed: Vec<Value> = Vec::new();
    let mut cursor = String::new();
    for _ in 0..1000 {
        if listed.iter().any(|e| e["source"]["lsn"] == after) {
            break;
        }
        let page = events(&first, &format!("source=actor-1&limit=256{cursor}"));
        listed.extend(page["events"].as_array().unwrap().iter().cloned());
        cursor = format!("&cursor={}", query_escape(&page["cursor"].to_string()));
    }
    // The operator's sends of that actor: before, the large one, after.
    let sends: Vec<Value> = listed
        .iter()
        .filter(|e| {
            e["data"]["action"] == "send"
                && e["source"]["lsn"]
                    .as_u64()
                    .is_some_and(|lsn| (before..=after).contains(&lsn))
        })
        .cloned()
        .collect();
    let lsns: Vec<u64> = sends
        .iter()
        .map(|e| e["source"]["lsn"].as_u64().unwrap())
        .collect();
    assert!(
        lsns.len() == 3 && lsns[0] == before && lsns[2] == after,
        "{listed:?}"
    );
    assert!(sends.iter().all(|e| e["source"]["shard"] == 1), "{sends:?}");

    open.store(true, Ordering::SeqCst);
    first.wait_until(
        "the webhook POSTs the large record and the one after it",
        |_| {
            let bodies = bodies.lock().unwrap();
            sends[1..]
                .iter()
                .all(|e| bodies.iter().any(|b| b["id"] == e["id"]))
        },
    );
}
