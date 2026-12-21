//! M25 slice B8: the gateway's body phase and blob responses
//! (docs/design/m25-streaming-bodies.md §6), with the test guest `media`
//! on a node with a blob store. Uploads above the kind's threshold become
//! blobs as they arrive; larger than `upload_bytes`, slow or interrupted
//! ones are refused and leave no part file; a retry of an answered request
//! is only hashed; a blob response streams with its length; a request for
//! another shard's actor gets the same body phase (#1327). The server test
//! runs through the hyper server (the `server` feature).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{audit, code};
use kronik_core::env::{BodySource, BoxFuture, Env};
use kronik_core::error::ApiError;
use kronik_core::ids::ActorRef;
use kronik_gateway::{
    Gateway, GatewayConfig, HttpRequest, HttpResponse, RequestBody, ResponseBody,
};
use kronik_proto::log::v1 as pb;
use kronik_sched::{BlobsConfig, Node, NodeConfig, start_local};

const MEDIA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/media.wasm");
const MIB: usize = 1 << 20;

async fn media_node(dir: &Path) -> Arc<Node> {
    let node = common::deployed(
        dir,
        MEDIA,
        NodeConfig {
            blobs: Some(BlobsConfig::default()),
            ..NodeConfig::default()
        },
    )
    .await;
    // The guest checksums and writes megabytes a byte at a time.
    set_limits(
        &node,
        pb::Limits {
            fuel: Some(2_000_000_000),
            ..Default::default()
        },
    )
    .await;
    node
}

async fn set_limits(node: &Node, limits: pb::Limits) {
    node.set_limits(
        pb::Limits {
            kind: "media".into(),
            ..limits
        },
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
}

fn request(op: &str, headers: &[(&str, &str)]) -> HttpRequest {
    HttpRequest {
        method: "POST".into(),
        path: format!("/media/a/{op}"),
        query: String::new(),
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body: Vec::new(),
        peer: None,
    }
}

/// `n` bytes of a pattern the test can check.
fn data(n: usize) -> Vec<u8> {
    (0..n as u64)
        .map(|i| (i.wrapping_mul(131) % 253) as u8)
        .collect()
}

/// The `media` guest's `write` pattern.
fn pattern(n: u64) -> Vec<u8> {
    (0..n)
        .map(|i| ((i.wrapping_mul(31) + 7) % 251) as u8)
        .collect()
}

/// The `media` guest's checksum (FNV-1a 64).
fn fnv(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// A body sent in `chunk`-byte pieces; with `stall_after`, it stops sending
/// (without ending) once that many bytes went out.
struct Chunks {
    data: Vec<u8>,
    at: usize,
    chunk: usize,
    stall_after: Option<usize>,
}

fn chunks(data: Vec<u8>, chunk: usize) -> RequestBody {
    RequestBody::Stream(Box::new(Chunks {
        data,
        at: 0,
        chunk,
        stall_after: None,
    }))
}

impl BodySource for Chunks {
    fn next(&mut self) -> BoxFuture<'_, std::io::Result<Option<Bytes>>> {
        Box::pin(async move {
            if self.stall_after.is_some_and(|n| self.at >= n) {
                std::future::pending::<()>().await;
            }
            if self.at >= self.data.len() {
                return Ok(None);
            }
            let end = (self.at + self.chunk).min(self.data.len());
            let out = Bytes::copy_from_slice(&self.data[self.at..end]);
            self.at = end;
            Ok(Some(out))
        })
    }
}

fn text(r: &HttpResponse) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() {
            out.extend(files(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// Waits until `blobs/tmp` is empty: part files of refused uploads are
/// deleted in the background.
async fn no_part_files(dir: &Path) {
    let tmp = dir.join("blobs/tmp");
    for _ in 0..200 {
        if files(&tmp).is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("part files left: {:?}", files(&tmp));
}

async fn send(gw: &Gateway, req: HttpRequest, body: RequestBody) -> HttpResponse {
    gw.respond(req, body).await.into_response().await
}

/// M25 §6.2: a body up to the threshold is held, a larger one becomes a
/// blob written as it arrives; the turn reads it whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_above_the_threshold_becomes_a_blob() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let at = data(MIB);
    let r = send(&gw, request("info", &[]), chunks(at.clone(), 16 << 10)).await;
    assert_eq!(text(&r), format!("inline {MIB}"));
    let over = data(MIB + 1);
    let r = send(&gw, request("info", &[]), chunks(over.clone(), 16 << 10)).await;
    assert_eq!(
        text(&r),
        format!("blob b3:{} {}", blake3::hash(&over).to_hex(), MIB + 1)
    );
    let big = data(3 * MIB + 5);
    let r = send(&gw, request("sum", &[]), chunks(big.clone(), 16 << 10)).await;
    assert_eq!(text(&r), format!("{} {}", big.len(), fnv(&big)));
    // The simulator's inline bodies take the same path.
    let r = gw
        .handle(HttpRequest {
            body: big.clone(),
            ..request("info", &[])
        })
        .await;
    assert_eq!(
        text(&r),
        format!("blob b3:{} {}", blake3::hash(&big).to_hex(), big.len())
    );
    no_part_files(dir.path()).await;
}

/// M25 §6.2: above `upload_bytes` the request is 413 with the hint, at once
/// for a `Content-Length` and when the bytes pass it otherwise; a body that
/// stops arriving is 400. Neither leaves a part file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_too_large_or_stalled_are_refused_and_leave_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    set_limits(
        &node,
        pb::Limits {
            upload_bytes: Some(2 * MIB as u64),
            ..Default::default()
        },
    )
    .await;
    let gw = Gateway::new(
        node.clone(),
        GatewayConfig {
            body_idle_timeout: Duration::from_millis(300),
            ..GatewayConfig::default()
        },
    );
    let declared = (3 * MIB).to_string();
    let r = send(
        &gw,
        request("info", &[("content-length", declared.as_str())]),
        chunks(data(3 * MIB), 64 << 10),
    )
    .await;
    assert_eq!((r.status, code(&r)), (413, "PAYLOAD_TOO_LARGE".into()));
    assert!(text(&r).contains("--upload-size"), "{}", text(&r));
    let r = send(&gw, request("info", &[]), chunks(data(3 * MIB), 64 << 10)).await;
    assert_eq!((r.status, code(&r)), (413, "PAYLOAD_TOO_LARGE".into()));
    let stalled = RequestBody::Stream(Box::new(Chunks {
        data: data(3 * MIB),
        at: 0,
        chunk: 64 << 10,
        stall_after: Some(MIB + (256 << 10)),
    }));
    let started = std::time::Instant::now();
    let r = send(&gw, request("info", &[]), stalled).await;
    assert_eq!((r.status, code(&r)), (400, "BAD_REQUEST".into()));
    assert!(text(&r).contains("stopped arriving"), "{}", text(&r));
    assert!(started.elapsed() < Duration::from_secs(10));
    no_part_files(dir.path()).await;
    assert!(files(&dir.path().join("blobs/objects")).is_empty());
}

/// #1587: with `upload_bytes` below the threshold, a body between the two
/// is 413 whether or not it declares its length, and never reaches a turn
/// or a saved answer; a body within both stays inline, and its retry gets
/// the saved answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_the_upload_size_under_the_threshold_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    set_limits(
        &node,
        pb::Limits {
            upload_bytes: Some(1024),
            ..Default::default()
        },
    )
    .await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let refused = |r: &HttpResponse| {
        assert_eq!(r.status, 413, "{}", text(r));
        assert_eq!(code(r), "PAYLOAD_TOO_LARGE");
        assert!(text(r).contains("--upload-size"), "{}", text(r));
    };
    let r = send(&gw, request("info", &[]), chunks(data(2048), 256)).await;
    refused(&r);
    let r = send(
        &gw,
        request("info", &[("content-length", "2048")]),
        chunks(data(2048), 256),
    )
    .await;
    refused(&r);
    let key = [("Idempotency-Key", "over")];
    for _ in 0..2 {
        let r = send(&gw, request("info", &key), chunks(data(2048), 256)).await;
        refused(&r);
    }
    let r = send(&gw, request("info", &[]), chunks(data(1024), 256)).await;
    assert_eq!(text(&r), "inline 1024");
    let key = [("Idempotency-Key", "within")];
    let first = send(&gw, request("info", &key), chunks(data(512), 128)).await;
    assert_eq!(text(&first), "inline 512");
    let retry = send(&gw, request("info", &key), chunks(data(512), 128)).await;
    assert_eq!((retry.status, text(&retry)), (first.status, text(&first)));
    let turn = |r: &HttpResponse| {
        r.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("kronik-turn-id"))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(turn(&retry), turn(&first));
    assert!(files(&dir.path().join("blobs/objects")).is_empty());
}

/// M25 §6.2: a retry of an answered request is only hashed: no new blob,
/// the saved answer; another body under the same key is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_of_an_answered_upload_is_only_hashed() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let body = data(2 * MIB);
    let key = [("Idempotency-Key", "upload-1")];
    let first = send(&gw, request("info", &key), chunks(body.clone(), 32 << 10)).await;
    assert!(text(&first).starts_with("blob "), "{}", text(&first));
    let objects = files(&dir.path().join("blobs/objects"));
    let lsn = |r: &HttpResponse| {
        r.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("kronik-turn-id"))
            .map(|(_, v)| v.clone())
    };
    let retry = send(&gw, request("info", &key), chunks(body.clone(), 32 << 10)).await;
    assert_eq!(text(&retry), text(&first));
    assert_eq!(lsn(&retry), lsn(&first));
    assert_eq!(files(&dir.path().join("blobs/objects")), objects);
    let mut other = body;
    other[MIB] ^= 1;
    let r = send(&gw, request("info", &key), chunks(other, 32 << 10)).await;
    assert_eq!((r.status, code(&r)), (422, "IDEMPOTENCY_KEY_REUSED".into()));
    assert_eq!(files(&dir.path().join("blobs/objects")), objects);
    no_part_files(dir.path()).await;
}

/// M25 §6.5: a blob response streams from the store with its length, a
/// frame at a time; an echoed upload comes back byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_response_streams_with_its_length() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let size = 3_000_000u64;
    let mut req = request("write", &[]);
    req.query = format!("size={size}");
    let answer = gw.respond(req, RequestBody::Inline(Vec::new())).await;
    assert_eq!(answer.status, 200);
    let ResponseBody::Blob(blob) = answer.body else {
        panic!("not a blob: {:?}", answer.body)
    };
    assert_eq!(blob.size(), size);
    assert_eq!(blob.collect().await.unwrap(), pattern(size));
    let upload = data(2 * MIB + 3);
    let r = send(&gw, request("echo", &[]), chunks(upload.clone(), 8 << 10)).await;
    assert_eq!(r.status, 200);
    assert!(r.body == upload, "the echo differs");
}

/// M25 §6.2: below the blob reserve an upload that would become a blob is
/// 503 BLOB_STORE_FULL; a small body still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_the_blob_reserve_uploads_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let store = node.blob_store().unwrap().clone();
    store.set_reserve(1 << 40);
    store.set_free(1 << 30);
    let r = send(&gw, request("info", &[]), chunks(data(2 * MIB), 64 << 10)).await;
    assert_eq!((r.status, code(&r)), (503, "BLOB_STORE_FULL".into()));
    let r = send(&gw, request("info", &[]), chunks(data(10), 64 << 10)).await;
    assert_eq!(text(&r), "inline 10");
}

/// Through the hyper server: a chunked 3 MiB upload is echoed back as a
/// blob response with its `content-length`.
#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_streams_uploads_and_blob_responses() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    let (addr, _) = common::serve(&node, None, 16).await;
    let upload = data(3 * MIB);
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"POST /media/a/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\
          Connection: close\r\n\r\n",
    )
    .await
    .unwrap();
    for part in upload.chunks(100_000) {
        s.write_all(format!("{:x}\r\n", part.len()).as_bytes())
            .await
            .unwrap();
        s.write_all(part).await.unwrap();
        s.write_all(b"\r\n").await.unwrap();
    }
    s.write_all(b"0\r\n\r\n").await.unwrap();
    let mut response = Vec::new();
    s.read_to_end(&mut response).await.unwrap();
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a head");
    let head = String::from_utf8_lossy(&response[..split]).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(
        head.contains(&format!("content-length: {}", upload.len())),
        "{head}"
    );
    assert!(response[split + 4..] == upload[..], "the echo differs");
}

/// Review R-2 (erasure): the upload's lease was never renewed, so an
/// upload whose turn waited longer than the lease TTL (here behind a slow
/// turn of the same actor) could be collected before its turn ran. It is
/// renewed until the turn's result arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_lease_outlives_its_ttl_while_its_turn_waits() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let config = NodeConfig {
        blobs: Some(BlobsConfig {
            lease_ttl: Duration::from_millis(200),
            ..BlobsConfig::default()
        }),
        ..NodeConfig::default()
    };
    let node = start_local(env, dir.path(), config).await.unwrap();
    let owner = node.local_operator_authority().unwrap();
    node.deploy(
        &std::fs::read(MEDIA).unwrap(),
        audit(),
        false,
        owner.clone(),
    )
    .await
    .unwrap();
    node.grant(
        "media",
        "http:127.0.0.1",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        owner,
    )
    .await
    .unwrap();
    // A server that answers after 1.5 s keeps media/a busy.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        use std::io::{BufRead as _, Write as _};
        for stream in listener.incoming().flatten() {
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                line.clear();
            }
            std::thread::sleep(Duration::from_millis(1500));
            let mut stream = stream;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let gw = Arc::new(Gateway::new(node.clone(), GatewayConfig::default()));
    let slow = {
        let gw = gw.clone();
        let url = format!("http://{addr}/slow");
        tokio::spawn(async move {
            send(
                &gw,
                request("fetch", &[]),
                RequestBody::Inline(url.into_bytes()),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    let body = data(2 * MIB);
    let id = kronik_blob::BlobId::parse(&format!("b3:{}", blake3::hash(&body).to_hex())).unwrap();
    let upload = {
        let gw = gw.clone();
        let body = body.clone();
        tokio::spawn(async move { send(&gw, request("info", &[]), chunks(body, 64 << 10)).await })
    };
    tokio::time::sleep(Duration::from_millis(900)).await;
    let store = node.blob_store().unwrap().clone();
    assert!(
        store.leases().is_leased(&id),
        "the queued upload is held past the lease TTL: {:?}",
        store.leases().holders()
    );
    let r = upload.await.unwrap();
    assert_eq!(
        text(&r),
        format!("blob b3:{} {}", blake3::hash(&body).to_hex(), body.len())
    );
    assert_eq!(slow.await.unwrap().status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_waves_cannot_grow_a_held_actors_http_queue() {
    let dir = tempfile::tempdir().unwrap();
    let hold = kronik_sched::TestHold {
        point: kronik_sched::HoldPoint::BlobFinished,
        armed: dir.path().join("armed"),
        reached: dir.path().join("reached"),
    };
    let node = common::deployed(
        dir.path(),
        MEDIA,
        NodeConfig {
            blobs: Some(BlobsConfig::default()),
            test_hold: Some(hold.clone()),
            ..NodeConfig::default()
        },
    )
    .await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let impatient = Gateway::new(
        node.clone(),
        GatewayConfig {
            timeout: Duration::ZERO,
            ..GatewayConfig::default()
        },
    );
    let keyed = |key| request("info", &[("Idempotency-Key", key)]);
    let saved = gw.handle(keyed("saved")).await;
    assert_eq!(saved.status, 200);
    std::fs::write(&hold.armed, b"armed").unwrap();
    let mut write = request("write", &[]);
    write.query = "size=64".into();
    assert_eq!(impatient.handle(write).await.status, 504);
    common::until("held writer", Duration::from_secs(5), async || {
        hold.reached.exists()
    })
    .await;

    let actor = ActorRef::parse("media/a").unwrap();
    for _ in 0..254 {
        assert_eq!(impatient.handle(request("info", &[])).await.status, 504);
    }
    assert_eq!(impatient.handle(keyed("last")).await.status, 504);
    for _ in 0..3 {
        for req in [keyed("excess"), request("info", &[])] {
            let refused = impatient.handle(req).await;
            assert_eq!(refused.status, 503);
            assert_eq!(code(&refused), "UNAVAILABLE");
            assert_eq!(common::header(&refused, "retry-after"), Some("1"));
        }
        let joined = impatient.handle(keyed("last")).await;
        assert_eq!(joined.status, 409);
        assert_eq!(code(&joined), "IDEMPOTENCY_IN_FLIGHT");
        let mut changed = keyed("last");
        changed.body = b"different".to_vec();
        assert_eq!(impatient.handle(changed).await.status, 422);
        assert_eq!(impatient.handle(keyed("saved")).await, saved);
        assert_eq!(node.queued_jobs(&actor), 255);
        assert!(!node.ingress_peek(&actor, "excess").unwrap());
    }
    let body = data(MIB + 1);
    let id = kronik_blob::BlobId::parse(&format!("b3:{}", blake3::hash(&body).to_hex())).unwrap();
    let refused = send(&gw, keyed("upload"), chunks(body, 64 << 10)).await;
    assert_eq!(refused.status, 503);
    assert!(!node.blob_store().unwrap().leases().is_leased(&id));
    let mut other = request("info", &[]);
    other.path = "/media/b/info".into();
    assert_eq!(gw.handle(other).await.status, 200);

    std::fs::remove_file(hold.armed).unwrap();
    assert_eq!(gw.handle(keyed("last")).await.status, 200);
    let row = node.store().db().actor("media", "a").unwrap().unwrap();
    assert_eq!(row.turns, 257);
    assert_eq!(gw.handle(keyed("excess")).await.status, 200);
}

/// A body sent `chunk` bytes at a time, `pause` apart: a client that drips.
struct Drip {
    data: Vec<u8>,
    at: usize,
    chunk: usize,
    pause: Duration,
}

impl BodySource for Drip {
    fn next(&mut self) -> BoxFuture<'_, std::io::Result<Option<Bytes>>> {
        Box::pin(async move {
            if self.at >= self.data.len() {
                return Ok(None);
            }
            if self.at > 0 {
                tokio::time::sleep(self.pause).await;
            }
            let end = (self.at + self.chunk).min(self.data.len());
            let out = Bytes::copy_from_slice(&self.data[self.at..end]);
            self.at = end;
            Ok(Some(out))
        })
    }
}

/// `[gateway] upload_min_rate` (review I-1): an upload that keeps sending
/// just inside the idle timeout, below the rate once the grace has passed,
/// is 408 UPLOAD_TOO_SLOW and leaves nothing; the same bytes at a steady
/// pace, and a slow one within the grace, become a blob as before. With
/// the rate at 0 the drip is only bound by the idle timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_below_the_minimum_rate_is_refused_after_the_grace() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    let paced = GatewayConfig {
        // Far above the drip's pauses: only the rate can stop it.
        body_idle_timeout: Duration::from_secs(5),
        upload_min_rate: 512 << 10,
        upload_rate_window: Duration::from_millis(600),
        upload_rate_grace: Duration::from_millis(600),
        ..GatewayConfig::default()
    };
    let gw = Gateway::new(node.clone(), paced.clone());
    // 2 MiB in 64 KiB pieces 200 ms apart: about 320 KiB/s.
    let drip = || {
        RequestBody::Stream(Box::new(Drip {
            data: data(2 * MIB),
            at: 0,
            chunk: 64 << 10,
            pause: Duration::from_millis(200),
        }))
    };
    let started = std::time::Instant::now();
    let r = send(&gw, request("info", &[]), drip()).await;
    assert_eq!(
        (r.status, code(&r)),
        (408, "UPLOAD_TOO_SLOW".into()),
        "{}",
        text(&r)
    );
    assert!(text(&r).contains("upload_min_rate"), "{}", text(&r));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    no_part_files(dir.path()).await;
    assert!(files(&dir.path().join("blobs/objects")).is_empty());

    let r = send(&gw, request("info", &[]), chunks(data(2 * MIB), 64 << 10)).await;
    assert!(text(&r).starts_with("blob "), "{}", text(&r));

    // Slow, but done within the grace.
    let lenient = Gateway::new(
        node.clone(),
        GatewayConfig {
            upload_rate_grace: Duration::from_secs(60),
            ..paced.clone()
        },
    );
    let r = send(&lenient, request("info", &[]), drip()).await;
    assert!(text(&r).starts_with("blob "), "{}", text(&r));

    let unpaced = Gateway::new(
        node,
        GatewayConfig {
            upload_min_rate: 0,
            ..paced
        },
    );
    let r = send(&unpaced, request("info", &[]), drip()).await;
    assert!(text(&r).starts_with("blob "), "{}", text(&r));
}

/// A router that puts `media/far` on shard 1 (#1327). With `local`, this
/// member runs shard 1 and `owner` is that shard's gateway; without it,
/// `forward` carries the request to `owner` as to another member, with at
/// most `limit` bytes of body.
struct OtherShard {
    owner: Arc<Gateway>,
    node: Arc<Node>,
    local: bool,
    limit: u64,
}

impl kronik_gateway::ShardRouter for OtherShard {
    fn remote(&self, actor: &ActorRef) -> Option<u32> {
        (actor.key == "far").then_some(1)
    }

    fn gateway(&self, _shard: u32) -> Option<Arc<Gateway>> {
        self.local.then(|| self.owner.clone())
    }

    fn forward_limit(&self) -> u64 {
        self.limit
    }

    fn response_blob(
        &self,
        _shard: u32,
        meta: kronik_blob::BlobMeta,
    ) -> BoxFuture<'static, Result<kronik_blob::BlobReader, ApiError>> {
        let node = self.node.clone();
        Box::pin(async move {
            let (_, reader) = node.blob_content(&meta.id.to_string()).await?;
            Ok(reader)
        })
    }

    fn forward(&self, _shard: u32, req: HttpRequest) -> BoxFuture<'static, HttpResponse> {
        let owner = self.owner.clone();
        Box::pin(async move { owner.handle(req).await })
    }
}

fn far(op: &str, headers: &[(&str, &str)]) -> HttpRequest {
    HttpRequest {
        path: format!("/media/far/{op}"),
        ..request(op, headers)
    }
}

/// #1327: a request for an actor of another shard gets its kind's body
/// phase (M25 §6.2), not `max_body` and the 30 s whole-body
/// timeout: from this member's node of that shard, or before it goes to
/// another member. A body between `max_body` and the upload size becomes a
/// blob, a larger one is 413 with the hint, one that stops arriving meets
/// the idle timeout and one that drips meets the upload pace. Another member
/// takes no more than the forward carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_for_another_shard_gets_the_kinds_body_phase() {
    let dir = tempfile::tempdir().unwrap();
    let node = media_node(dir.path()).await;
    set_limits(
        &node,
        pb::Limits {
            upload_bytes: Some(4 * MIB as u64),
            ..Default::default()
        },
    )
    .await;
    let cfg = GatewayConfig {
        body_idle_timeout: Duration::from_millis(300),
        ..GatewayConfig::default()
    };
    let owner = Arc::new(Gateway::new(node.clone(), cfg.clone()));
    let ingress = |cfg: &GatewayConfig, local: bool| {
        Gateway::new(node.clone(), cfg.clone()).with_shards(Arc::new(OtherShard {
            owner: owner.clone(),
            node: node.clone(),
            local,
            limit: 3 * MIB as u64,
        }))
    };
    for local in [true, false] {
        let gw = ingress(&cfg, local);
        let body = data(2 * MIB);
        let r = send(&gw, far("info", &[]), chunks(body.clone(), 64 << 10)).await;
        assert_eq!(
            text(&r),
            format!("blob b3:{} {}", blake3::hash(&body).to_hex(), body.len()),
            "local: {local}"
        );
        let declared = (5 * MIB).to_string();
        let r = send(
            &gw,
            far("info", &[("content-length", declared.as_str())]),
            chunks(data(5 * MIB), 64 << 10),
        )
        .await;
        assert_eq!((r.status, code(&r)), (413, "PAYLOAD_TOO_LARGE".into()));
        assert!(text(&r).contains("--upload-size"), "{}", text(&r));
        let stalled = RequestBody::Stream(Box::new(Chunks {
            data: data(2 * MIB),
            at: 0,
            chunk: 64 << 10,
            stall_after: Some(MIB + (256 << 10)),
        }));
        let started = std::time::Instant::now();
        let r = send(&gw, far("info", &[]), stalled).await;
        assert_eq!((r.status, code(&r)), (400, "BAD_REQUEST".into()));
        assert!(text(&r).contains("stopped arriving"), "{}", text(&r));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
    // To another member: the kind takes 4 MiB, the forward 3.
    let gw = ingress(&cfg, false);
    let over = (7 * MIB / 2).to_string();
    let r = send(
        &gw,
        far("info", &[("content-length", over.as_str())]),
        chunks(data(7 * MIB / 2), 64 << 10),
    )
    .await;
    assert_eq!((r.status, code(&r)), (413, "PAYLOAD_TOO_LARGE".into()));
    assert!(text(&r).contains("another member"), "{}", text(&r));
    assert!(
        text(&r).contains("Send at most 3145728 bytes"),
        "{}",
        text(&r)
    );
    let r = send(&gw, far("info", &[]), chunks(data(7 * MIB / 2), 64 << 10)).await;
    assert_eq!((r.status, code(&r)), (413, "PAYLOAD_TOO_LARGE".into()));
    assert!(text(&r).contains("another member"), "{}", text(&r));
    // The upload pace applies before the request goes there.
    let paced = GatewayConfig {
        body_idle_timeout: Duration::from_secs(5),
        upload_min_rate: 512 << 10,
        upload_rate_window: Duration::from_millis(600),
        upload_rate_grace: Duration::from_millis(600),
        ..GatewayConfig::default()
    };
    let drip = RequestBody::Stream(Box::new(Drip {
        data: data(2 * MIB),
        at: 0,
        chunk: 64 << 10,
        pause: Duration::from_millis(200),
    }));
    let r = send(&ingress(&paced, false), far("info", &[]), drip).await;
    assert_eq!(
        (r.status, code(&r)),
        (408, "UPLOAD_TOO_SLOW".into()),
        "{}",
        text(&r)
    );
    no_part_files(dir.path()).await;
}
