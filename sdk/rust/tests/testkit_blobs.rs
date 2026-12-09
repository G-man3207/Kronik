#![doc = "Rust SDK blob operations in an actor built and run by the test host."]

use kronik_sdk::testkit::{Response, Stub, TestError, TestHost};
use serde_json::{Value, json};

const FILES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/testdata/files-rs"
);
const FRAME: usize = 64 << 10;

fn pattern(size: usize, offset: usize) -> Vec<u8> {
    (offset..offset + size).map(|i| (i % 251) as u8).collect()
}

fn assert_blob(response: Response, expected: &[u8]) {
    assert_eq!(response.status, 200);
    assert_eq!(response.blob.map(|b| b.size), Some(expected.len() as u64));
    assert_eq!(response.body.len(), expected.len());
    assert_eq!(
        response.body.iter().zip(expected).position(|(a, b)| a != b),
        None,
        "first differing byte"
    );
}

fn assert_not_held(response: Response) {
    assert_eq!(response.status, 409);
    assert_eq!(response.body, b"BLOB_NOT_HELD");
}

#[test]
#[ignore = "needs a kronik binary in KRONIK_BIN"]
fn an_actor_reads_answers_writes_and_sends_blobs() -> Result<(), TestError> {
    let mut host = TestHost::start(FILES)?;
    host.grant("files", "http:store.test", None)?;

    let small = pattern(100, 0);
    let info = host.http("POST", "/files/a/info", &small)?;
    assert_eq!(
        info.json::<Value>()?,
        json!({"size": small.len(), "range": small[2..6], "stream": null})
    );

    let big = pattern((1 << 20) + FRAME + 17, 7);
    let info = host.http("POST", "/files/a/info", &big)?;
    assert_eq!(
        info.json::<Value>()?,
        json!({
            "size": big.len(), "range": big[2..6],
            "stream": {"stream_matches": true, "boundary": big[FRAME - 2..FRAME + 2], "past_end": 0}
        })
    );
    let echo = host.http_with_headers(
        "POST",
        "/files/a/echo",
        &[("content-type", "application/x-test")],
        &big,
    )?;
    assert_eq!(echo.header("content-type"), Some("application/x-test"));
    assert_blob(echo, &big);
    assert_blob(host.http("POST", "/files/a/write", &big)?, &big);

    let answer = pattern((1 << 20) + 1, 23);
    host.stub(Stub::url("http://store.test/up").body(answer.clone()))?;
    assert_blob(host.http("POST", "/files/a/relay", &big)?, &answer);
    let requests = host.requests()?;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, "POST");
    assert!(requests[0].body == big, "fetch body differs");
    assert_not_held(host.http("GET", "/files/a/forged", [])?);
    Ok(())
}

#[test]
#[ignore = "needs a kronik binary in KRONIK_BIN"]
fn an_actor_holds_blobs_across_turns_and_sends_them_in_messages() -> Result<(), TestError> {
    let mut host = TestHost::start(FILES)?;
    let small = pattern(5000, 3);
    let kept: Value = host.http("POST", "/files/a/keep", &small)?.json()?;
    assert!(kept["hash"].as_str().is_some_and(|s| s.starts_with("b3:")));
    assert_eq!(kept["size"], small.len());
    assert_blob(host.http("GET", "/files/a/kept", [])?, &small);
    assert_eq!(host.http("POST", "/files/a/share?to=b", [])?.status, 202);
    assert_eq!(host.http("POST", "/files/a/release", [])?.status, 204);
    assert_not_held(host.http("GET", "/files/a/kept", [])?);
    assert_not_held(host.http("POST", "/files/a/release", [])?);
    assert_blob(host.http("GET", "/files/b/kept", [])?, &small);

    let big = pattern((1 << 20) + 33, 11);
    for (key, op) in [("c", "keep"), ("d", "put")] {
        let saved: Value = host
            .http("POST", &format!("/files/{key}/{op}"), &big)?
            .json()?;
        assert_eq!(saved["size"], big.len());
        assert_blob(host.http("GET", &format!("/files/{key}/kept"), [])?, &big);
    }
    let tagged: Value = host
        .http("POST", "/files/e/put-for?subject=user:1", &small)?
        .json()?;
    assert!(
        tagged["hash"]
            .as_str()
            .is_some_and(|s| s.starts_with("b3s:"))
    );
    assert_blob(host.http("GET", "/files/e/kept", [])?, &small);
    Ok(())
}

/// A write that fails under the kind's blob quota takes none of the
/// caller's bytes, so a retry fails as well instead of answering `Ok(0)`;
/// finish fails, and puts that fail drop their writers (#1395).
#[test]
#[ignore = "needs a kronik binary in KRONIK_BIN"]
fn a_write_that_fails_under_the_quota_keeps_none_of_its_bytes() -> Result<(), TestError> {
    let mut host = TestHost::start(FILES)?;
    let limits = json!({"kind": "files", "blob_bytes_per_actor": 3 << 19, "reason": "test"});
    assert_eq!(host.api("POST", "/v1/limits", Some(limits))?.0, 200);
    let answer: Value = host.http("POST", "/files/a/quota", [])?.json()?;
    assert_eq!(
        answer,
        json!({"write": true, "again": true, "finish": true, "puts": 65})
    );
    Ok(())
}
