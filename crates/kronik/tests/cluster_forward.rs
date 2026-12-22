//! A follower's gateway forwards a request to the leader of shard 0 without
//! the client's hop-by-hop headers (#2141): two members of the real binary,
//! and the turn the request ran as the leader recorded it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test harness code"
)]

mod common;
#[path = "support/two_shards.rs"]
mod two_shards;

use std::io::{BufReader, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use base64::Engine as _;
use kronik_core::ids::{ActorRef, shard_of};
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use two_shards::{first_member, second_member};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);

fn cluster() -> (tempfile::TempDir, common::Daemon, common::Daemon) {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-forward-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let first = first_member(root.path());
    let mut second = second_member(root.path(), &first);
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    first.api_as(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    let config = std::fs::read_to_string(second.dir.join("kronik.toml")).unwrap();
    second.http = config
        .lines()
        .find_map(|l| l.strip_prefix("http_listen = "))
        .unwrap()
        .trim_matches('"')
        .to_owned();
    (root, first, second)
}

#[test]
fn sigterm_finishes_a_followers_request_and_snapshots_the_shard_it_leads() {
    let (_root, _first, mut second) = cluster();
    let actor = (0..)
        .map(|i| ActorRef::new("counter", format!("k{i}")).unwrap())
        .find(|a| shard_of(a, 2) == 1)
        .unwrap();
    let mut stream = TcpStream::connect(&second.http).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST /counter/{}/increment HTTP/1.1\r\nhost: x\r\n\
         expect: 100-continue\r\ncontent-length: 4\r\n\r\n",
        actor.key
    )
    .unwrap();
    let mut reader = BufReader::new(stream);
    assert_eq!(common::read_head(&mut reader).status, 100);
    kill_process(
        Pid::from_child(second.child.as_ref().unwrap()),
        Signal::TERM,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(&second.http).is_ok() {
        assert!(
            Instant::now() < deadline,
            "still accepting: {}",
            second.log()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    reader.get_mut().write_all(b"ping").unwrap();
    let answer = common::read_answer(reader);
    assert_eq!(answer.status, 200, "{}", second.log());
    let turn = answer.header("kronik-turn-id").unwrap();
    let lsn: u64 = turn.strip_prefix("main:1:").unwrap().parse().unwrap();
    let status = loop {
        if let Some(status) = second.child.as_mut().unwrap().try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "still running: {}", second.log());
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(status.success(), "{status}: {}", second.log());
    let snapshots = kronik_sched::snapshots::list(&second.data().join("shards/1"), "main");
    let (_, last) = snapshots.last().unwrap();
    assert_eq!(last.reason, "shutdown");
    assert!(last.lsn >= lsn, "{} < {lsn}", last.lsn);
}

/// `Proxy-*`, `Keep-Alive`, `TE` and the framing do not reach the leader;
/// the body does, chunked or with a length, and so does an ordinary header.
#[test]
fn a_followers_forward_drops_the_hop_by_hop_headers() {
    let (_root, first, second) = cluster();
    for framing in [
        "transfer-encoding: chunked\r\n\r\n4\r\nping\r\n0\r\n\r\n",
        "content-length: 4\r\n\r\nping",
    ] {
        let request = format!(
            "POST /counter/a/increment HTTP/1.1\r\nhost: x\r\nproxy-connection: keep-alive\r\n\
             proxy-authorization: Basic dXNlcjpzZWNyZXQ=\r\nproxy-custom: 1\r\n\
             keep-alive: timeout=5\r\nte: trailers\r\nx-kept: yes\r\n\
             connection: close, te\r\n{framing}"
        );
        let answer = (0..600)
            .find_map(|_| {
                let mut s = TcpStream::connect(&second.http).unwrap();
                s.write_all(request.as_bytes()).unwrap();
                let answer = common::read_answer(s);
                let text = String::from_utf8_lossy(&answer.body).into_owned();
                if answer.status == 200 {
                    return Some(answer);
                }
                assert!(text.contains("NOT_LEADER"), "{}: {text}", answer.status);
                std::thread::sleep(Duration::from_millis(50));
                None
            })
            .expect("the follower forwards");
        let turn = answer.header("kronik-turn-id").unwrap();
        let t = first.api_as("GET", &format!("/v1/turns/{turn}"), Value::Null, None);
        let http = &t["input"];
        assert_eq!(http["type"], "http", "{t}");
        let headers: Vec<(&str, &str)> = http["headers"]
            .as_array()
            .unwrap_or_else(|| panic!("{t}"))
            .iter()
            .map(|h| {
                (
                    h["name"].as_str().unwrap(),
                    h["value"]["value"]["text"].as_str().unwrap(),
                )
            })
            .collect();
        let hop: Vec<_> = headers
            .iter()
            .filter(|(name, _)| *name != "content-length" && kronik_core::http::hop_by_hop(name))
            .collect();
        assert!(hop.is_empty(), "{framing:?}: {hop:?} in {headers:?}");
        assert!(headers.contains(&("content-length", "4")), "{headers:?}");
        assert!(headers.contains(&("x-kept", "yes")), "{headers:?}");
        assert_eq!(http["body"]["value"]["text"], "ping", "{t}");
    }
}
