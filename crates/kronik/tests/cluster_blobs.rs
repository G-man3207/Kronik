//! Blobs on a cluster of two shards: two members of the real binary, shard 1
//! led by the member that does not serve the API and the gateway.
//! `kronik blobs inspect` and `kronik blobs get` (#1622), privacy mode on: a
//! subject's blob that an actor of shard 1 writes is in shard 1's stores
//! only. Shard 0's API inspects it as shard 1's leader does and reads its
//! bytes from a copy that leader sends, which leaves nothing in shard 0's
//! store. And a blob response too large to cross the cluster port (#1647).

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "support/blob_fixtures.rs"]
mod blob_fixtures;
mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde_json::{Value, json};

const MEDIA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/media.wasm");
const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";

/// A member's directory under `root`, with its configuration.
fn member_dir(root: &Path, name: &str) -> PathBuf {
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
    std::fs::write(dir.join("kronik.toml"), config).unwrap();
    dir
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

/// `kronik --socket <dir>/api.sock ARGS`.
fn kronik(dir: &Path, args: &[&str]) -> common::Out {
    let out = common::command()
        .arg("--socket")
        .arg(dir.join("api.sock"))
        .args(args)
        .output()
        .unwrap();
    common::Out::from(out)
}

/// The files below `dir` whose name contains `part`.
fn files(dir: &Path, part: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let path = e.unwrap().path();
        if path.is_dir() {
            files(&path, part, out);
        } else if path.to_string_lossy().contains(part) {
            out.push(path);
        }
    }
}

/// `POST <path>` to the gateway at `http`, with `Idempotency-Key: <key>`
/// when given.
fn post(http: &str, path: &str, key: Option<&str>) -> common::Answer {
    let mut s = std::net::TcpStream::connect(http).unwrap();
    let key = key.map_or(String::new(), |k| format!("idempotency-key: {k}\r\n"));
    write!(
        s,
        "POST {path} HTTP/1.1\r\nhost: x\r\n{key}content-length: 0\r\n\
         connection: close\r\n\r\n"
    )
    .unwrap();
    common::read_answer(s)
}

/// The first member, `one` under `root`: a new cluster of two shards,
/// serving. It leads both.
fn first_member(root: &Path) -> common::Daemon {
    let one = member_dir(root, "one");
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
            "a cluster with blobs",
        ],
    );
    assert_eq!(init.code, 0, "cluster init: {init:?}");
    let mut serve = common::command();
    serve
        .args(["serve", "--config"])
        .arg(one.join("kronik.toml"))
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null());
    common::Daemon::spawn(&one, serve)
}

/// The second member, `two` under `root`, joined to `first`'s cluster, once
/// it leads shard 1 and `first` still leads shard 0.
fn second_member(root: &Path, first: &common::Daemon) -> common::Daemon {
    let one = &first.dir;
    let two = member_dir(root, "two");
    let token = cluster(one, &["token"]);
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
    let second = common::Daemon {
        dir: two,
        child: Some(second),
        http: String::new(),
    };
    // Shard 1's preferred leader is the second member; shard 0 stays.
    first.wait_until("the second member leads shard 1", |_| {
        let Ok(status) = serde_json::from_str::<Value>(&cluster(one, &["status"]).stdout) else {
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
    });
    second
}

#[test]
fn a_blob_of_a_shard_another_member_leads_is_inspected_and_read() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-blobs-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let first = first_member(root.path());
    let one = first.dir.clone();
    let _second = second_member(root.path(), &first);

    let on = kronik(&one, &["privacy", "mode", "on", "--reason", "test"]);
    assert_eq!(on.code, 0, "privacy mode on: {on:?}");
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(MEDIA).unwrap());
    first.api_as(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    // An actor of shard 1 puts a subject's blob. Each size is another blob,
    // so the one of shard 1 is in no store of shard 0.
    let (key, size) = (0..64u64)
        .find_map(|i| {
            let size = 300_000 + i;
            let path = format!("/v1/actors/media/k{i}/messages");
            let body =
                json!({"name": format!("put?size={size}"), "subject": "user:1", "reason": "test"});
            let answer = first.api_as("POST", &path, body, None);
            let turn = answer["turn_id"].as_str().unwrap();
            turn.starts_with("main:1:").then(|| (format!("k{i}"), size))
        })
        .expect("no actor on shard 1");
    let held = first.api_as(
        "GET",
        &format!("/v1/actors/media/{key}/blobs"),
        Value::Null,
        None,
    );
    let hash = held["blobs"][0]["hash"].as_str().unwrap().to_owned();
    assert!(hash.starts_with("b3s:"), "{held}");
    let name = hash.replace(':', "-");
    let mut copies = Vec::new();
    files(&one.join("data/blobs"), &name, &mut copies);
    assert!(copies.is_empty(), "shard 0's store has {copies:?}");

    let o = kronik(&one, &["--json", "blobs", "inspect", &hash, "--verify"]);
    assert_eq!(o.code, 0, "{o:?}");
    let v = o.json();
    assert_eq!(
        (&v["state"], &v["size"], &v["subject"], &v["sealed"]),
        (&json!("live"), &json!(size), &json!("user:1"), &json!(true)),
        "{v}"
    );
    assert_eq!(v["verified"], true, "{v}");
    let held_by = format!("media/{key}");
    assert!(
        v["roots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "held" && r["actor"] == held_by.as_str()),
        "{v}"
    );

    let out = root.path().join("blob.bin");
    let o = kronik(&one, &["blobs", "get", &hash, "-o", out.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(std::fs::read(&out).unwrap() == blob_fixtures::pattern(size));
    // The copy it read is gone, and shard 0's store did not keep one.
    let mut left = Vec::new();
    files(&one.join("data/blobs/tmp"), "", &mut left);
    files(&one.join("data/blobs"), &name, &mut left);
    assert!(left.is_empty(), "{left:?}");

    let unknown = format!("b3:{}", "ab".repeat(32));
    for args in [
        vec!["--json", "blobs", "inspect", &unknown],
        vec!["--json", "blobs", "get", &unknown, "-o", "/dev/null"],
    ] {
        let o = kronik(&one, &args);
        assert_ne!(o.code, 0, "{o:?}");
        assert!(
            o.stdout.contains("BLOB_NOT_FOUND") || o.stderr.contains("BLOB_NOT_FOUND"),
            "{o:?}"
        );
    }
}

/// #1647: an actor of shard 1 answers with a blob of the default upload size
/// (64 MiB), which the cluster port does not carry back whole. While the
/// member that serves the gateway leads shard 1 too, the blob streams to the
/// client. Once the other member leads shard 1, that member answers the
/// forward with a small 413 `PAYLOAD_TOO_LARGE` that names the turn, without
/// reading the blob, and the gateway passes it on: before, it was
/// `NOT_LEADER` with "retry shortly", though the turn had run. The
/// `Idempotency-Key` replays the same answer, from the same turn.
#[test]
fn a_response_too_large_for_the_cluster_port_is_payload_too_large() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-answer-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let first = first_member(root.path());
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(MEDIA).unwrap());
    first.api_as(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    // Fuel for 64 MiB of the `write` pattern, made a byte at a time.
    first.api_as(
        "POST",
        "/v1/limits",
        json!({"kind": "media", "fuel": 40_000_000_000u64, "reason": "test"}),
        None,
    );
    let key = (0..64)
        .map(|i| format!("k{i}"))
        .find(|key| {
            let r = post(&first.http, &format!("/media/{key}/info"), None);
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            r.header("kronik-turn-id").unwrap().starts_with("main:1:")
        })
        .expect("no actor on shard 1");
    let size = 64u64 << 20;
    let path = format!("/media/{key}/write?size={size}");
    let r = post(&first.http, &path, Some("here"));
    assert_eq!(r.status, 200, "{}", first.log());
    assert!(r.body == blob_fixtures::pattern(size), "the blob, streamed");

    let _second = second_member(root.path(), &first);
    first.wait_until("the gateway forwards to shard 1's leader", |d| {
        post(&d.http, &format!("/media/{key}/info"), None).status == 200
    });
    let refused = post(&first.http, &path, Some("forwarded"));
    let text = String::from_utf8_lossy(&refused.body).into_owned();
    assert_eq!(refused.status, 413, "{text}");
    assert!(text.len() < 1024, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["error"]["code"], "PAYLOAD_TOO_LARGE", "{v}");
    assert!(!text.contains("retry"), "{v}");
    // The leader's own answer: it names the turn that ran.
    let turn = refused.header("kronik-turn-id").expect(&text).to_owned();
    assert!(turn.starts_with("main:1:"), "{turn}");
    let again = post(&first.http, &path, Some("forwarded"));
    let replayed = (again.status, again.header("kronik-turn-id"));
    assert_eq!(replayed, (413, Some(turn.as_str())));
}
