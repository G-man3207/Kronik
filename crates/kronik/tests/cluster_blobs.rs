//! `kronik blobs inspect` and `kronik blobs get` on a cluster of two shards
//! (#1622): two members of the real binary, shard 1 led by the member that
//! does not serve the API, privacy mode on. A subject's blob that an actor
//! of shard 1 writes is in shard 1's stores only. Shard 0's API inspects it
//! as shard 1's leader does and reads its bytes from a copy that leader
//! sends, which leaves nothing in shard 0's store.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "support/blob_fixtures.rs"]
mod blob_fixtures;
mod common;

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

#[test]
fn a_blob_of_a_shard_another_member_leads_is_inspected_and_read() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-blobs-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let one = member_dir(root.path(), "one");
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
    let first = common::Daemon::spawn(&one, serve);

    let two = member_dir(root.path(), "two");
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
    first.wait_until("the second member leads shard 1", |_| {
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
    });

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
