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
#[path = "support/two_shards.rs"]
mod two_shards;

use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use kronik_core::ids::{ActorRef, TurnId, shard_of};
use serde_json::{Value, json};
use two_shards::{first_member, second_member};

const MEDIA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/media.wasm");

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

#[test]
fn refused_opens_stream_the_blob_from_the_owners_shard() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-refusal-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let first = first_member(root.path());
    let guest = Path::new(MEDIA).with_file_name("room-refuse.wasm");
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(guest).unwrap());
    first.api_as(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    let room = (0..)
        .map(|i| ActorRef::new("room", format!("k{i}")).unwrap())
        .find(|a| shard_of(a, 2) == 1)
        .unwrap();
    let check = |route: &str, headers: &str| {
        let mut s = std::net::TcpStream::connect(&first.http).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        write!(
            s,
            "GET /room/{}/{route}?deny=blob HTTP/1.1\r\nhost: x\r\n{headers}\r\n",
            room.key
        )
        .unwrap();
        let r = common::read_answer(s);
        assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.body, b"<p>closed</p>");
        assert_eq!(r.header("content-type"), Some("text/html"));
        let turn = TurnId::parse(r.header(kronik_gateway::TURN_ID_HEADER).unwrap()).unwrap();
        assert_eq!(turn.shard, 1);
        let list = first.api("GET", "/v1/connections?kind=room", Value::Null);
        assert_eq!(list["connections"], json!([]));
    };
    check("events", "accept: text/event-stream\r\n");
    let _second = second_member(root.path(), &first);
    check(
        "ws",
        "connection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\n\
         sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    );
}

#[test]
fn a_blob_of_a_shard_another_member_leads_is_inspected_and_read() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-blobs-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let first = first_member(root.path());
    let one = first.dir.clone();
    let second = second_member(root.path(), &first);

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

    // Shard 1's leader and follower both have the sealed file. With two
    // voters the erasure cannot commit before the follower has deleted it.
    let copies = |dir: &Path| {
        let mut paths = Vec::new();
        files(&dir.join("data/shards/1/blobs/objects"), &name, &mut paths);
        paths
    };
    for member in [&first, &second] {
        assert_eq!(copies(&member.dir).len(), 1);
    }
    let erased = kronik(&one, &["privacy", "erase", "user:1", "--reason", "test"]);
    assert_eq!(erased.code, 0, "{erased:?}");
    for member in [&first, &second] {
        assert!(copies(&member.dir).is_empty());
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
    let turn = refused.header("kronik-turn-id").expect(&text).to_owned();
    assert!(turn.starts_with("main:1:"), "{turn}");
    let again = post(&first.http, &path, Some("forwarded"));
    let replayed = (again.status, again.header("kronik-turn-id"));
    assert_eq!(replayed, (413, Some(turn.as_str())));
}
