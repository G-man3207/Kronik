//! `GET /v1/blobs/{hash}/content` (`kronik blobs get`) maps a frame read
//! that fails before any byte is sent as the blob store's error: a frame
//! that fails its check is `STORAGE_CORRUPT`, a file that cannot be read is
//! `INTERNAL` without the hint to stop the daemon (#1620). A download uses
//! the matcher the node keeps for its inventory, and reads a frame once
//! when what it sends fits in one chunk (#1949).

#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use common::{call, wasm};
use http_body_util::BodyExt;
use kronik_api::{Api, ApiRequest};
use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_core::ids::ActorRef;
use kronik_proto::log::v1 as pb;
use kronik_sched::{BlobsConfig, Ingress, Node, NodeConfig, start_local};
use serde_json::{Value, json};

/// The status, the `Content-Length` and the body of a download of `hash`
/// with `query`.
async fn download(api: &Arc<Api>, hash: &str, query: &str) -> (u16, Option<u64>, Vec<u8>) {
    let request = ApiRequest {
        method: "GET".into(),
        path: format!("/v1/blobs/{hash}/content"),
        query: query.into(),
        body: vec![],
        token_id: "unix:uid=0".into(),
        bearer: None,
    };
    let captured = api.capture(&request).unwrap();
    let response = kronik_api::server::serve_blob_content(api.clone(), request, captured).await;
    let status = response.status().as_u16();
    let length = response
        .headers()
        .get("content-length")
        .map(|v| v.to_str().unwrap().parse().unwrap());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, length, body.to_vec())
}

/// A node with blob storage on `env`, and its API.
async fn start(env: Env, dir: &Path) -> (Arc<Node>, Arc<Api>) {
    let config = NodeConfig {
        blobs: Some(BlobsConfig::default()),
        ..NodeConfig::default()
    };
    let node = start_local(env, dir, config).await.unwrap();
    let api = Arc::new(Api::new(node.clone()));
    (node, api)
}

/// Deploys `media` and has `media/a` write a blob of `size` bytes of its
/// pattern.
async fn media_blob(node: &Arc<Node>, api: &Arc<Api>, size: u64) -> pb::BlobRef {
    let (s, v) = call(
        api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("media"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let input = pb::HttpInput {
        method: "POST".into(),
        path: "/media/a/write".into(),
        query: format!("size={size}&chunk=65536"),
        body: Some(pb::Body {
            value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                None,
                Vec::new(),
            ))),
        }),
        ..Default::default()
    };
    let turn = match node
        .ingress(ActorRef::parse("media/a").unwrap(), input, None)
        .unwrap()
    {
        Ingress::Started(w) | Ingress::Joined(w) => w.wait().await.unwrap(),
        Ingress::Done(r) => *r,
    };
    match turn.outcome.output {
        Some(pb::outcome::Output::Http(h)) => match h.body.and_then(|b| b.value) {
            Some(pb::body::Value::Blob(blob)) => blob,
            other => panic!("not a blob: {other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

/// The first eight bytes of the `media` pattern, byte `i` of which is
/// `(31 * i + 7) % 251`. The pattern repeats every 251 bytes and no byte
/// repeats within that, so these occur exactly at the multiples of 251.
const SECRET: [u8; 8] = [7, 38, 69, 100, 131, 162, 193, 224];

/// Makes [`SECRET`] the secret `word`.
async fn add_word(api: &Api) {
    let (s, v) = call(
        api,
        "PUT",
        "/v1/secrets/word",
        json!({
            "base64": base64::engine::general_purpose::STANDARD.encode(SECRET),
            "reason": "a value of the pattern"
        }),
    )
    .await;
    assert_eq!(s, 200, "{v}");
}

/// What a download of `size` bytes of the `media` pattern sends while
/// [`SECRET`] is the secret `word`.
fn scrubbed_pattern(size: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < size {
        if i % 251 == 0 && i + 8 <= size {
            out.extend_from_slice(b"[secret:word]");
            i += 8;
        } else {
            out.push(((31 * i + 7) % 251) as u8);
            i += 1;
        }
    }
    out
}

/// The blob files under `dir`.
fn objects(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            objects(&path, out);
        } else if path.components().any(|c| c.as_os_str() == "objects") {
            out.push(path);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_download_is_corrupt_only_when_a_frame_is() {
    let dir = tempfile::tempdir().unwrap();
    let fail = Arc::new(AtomicBool::new(false));
    let failing = fail.clone();
    let mut env = Env::real(tokio::runtime::Handle::current());
    // While `fail` is set, reading a frame of a blob file fails; its header
    // (offset 0) still reads, so the reader opens.
    env.fs = hooked(env.fs.clone(), move |call| match call {
        FsCall::ReadAt { path, offset, .. }
            if *offset > 0
                && failing.load(Ordering::SeqCst)
                && path.components().any(|c| c.as_os_str() == "objects") =>
        {
            Then::Fail(std::io::Error::other("injected EIO"))
        }
        _ => Then::Forward,
    });
    let (node, api) = start(env, dir.path()).await;
    let blob = media_blob(&node, &api, 200_000).await;

    let (s, _, body) = download(&api, &blob.hash, "").await;
    assert_eq!(s, 200);
    assert_eq!(body.len() as u64, blob.size);

    // The file cannot be read: INTERNAL with the store's message.
    fail.store(true, Ordering::SeqCst);
    let (s, _, body) = download(&api, &blob.hash, "").await;
    fail.store(false, Ordering::SeqCst);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (500, Some("INTERNAL")),
        "{v}"
    );
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("blob store I/O failed"), "{v}");
    assert!(message.contains("injected EIO"), "{v}");
    assert!(!v.to_string().contains("Stop the daemon"), "{v}");

    let mut files = Vec::new();
    objects(dir.path(), &mut files);
    assert_eq!(files.len(), 1, "{files:?}");
    let file = &files[0];
    let mut bytes = std::fs::read(file).unwrap();
    bytes[512 + 10] ^= 0xff;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(file, bytes).unwrap();
    let (s, _, body) = download(&api, &blob.hash, "").await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (500, Some("STORAGE_CORRUPT")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("frame 0 fails its check"),
        "{v}"
    );
    assert!(
        v["error"]["hint"]
            .as_str()
            .unwrap()
            .starts_with("Stop the daemon"),
        "{v}"
    );

    std::fs::remove_file(file).unwrap();
    let (s, _, body) = download(&api, &blob.hash, "").await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "BLOB_MISSING", "{s} {v}");
    let unknown = format!("b3:{}", "ab".repeat(32));
    let (s, _, body) = download(&api, &unknown, "").await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "BLOB_NOT_FOUND", "{s} {v}");
}

/// Records the offset of every frame read from a blob file on `env`'s file
/// system. A blob file's header is at offset 0; its frames follow.
fn frame_reads(env: &mut Env) -> Arc<Mutex<Vec<u64>>> {
    let reads = Arc::new(Mutex::new(Vec::new()));
    let seen = reads.clone();
    env.fs = hooked(env.fs.clone(), move |call| {
        if let FsCall::ReadAt { path, offset, .. } = call
            && *offset > 0
            && path.components().any(|c| c.as_os_str() == "objects")
        {
            seen.lock().unwrap().push(*offset);
        }
        Then::Forward
    });
    reads
}

/// Fifty downloads under one inventory build one matcher (#1949). Each
/// compiled the secret output matcher from the whole inventory, twice:
/// once to count what it would send and once to send it. Every tenth sends
/// more than a chunk, which takes a second pass over the blob.
#[tokio::test]
async fn fifty_downloads_under_one_inventory_compile_one_matcher() {
    use kronik_effects::http::output_compiles_on_thread;

    let dir = tempfile::tempdir().unwrap();
    let (node, api) = start(Env::real(tokio::runtime::Handle::current()), dir.path()).await;
    let blob = media_blob(&node, &api, 2_000_000).await;
    add_word(&api).await;
    let whole = scrubbed_pattern(2_000_000);

    let before = output_compiles_on_thread();
    for i in 0..50 {
        let len = if i % 10 == 0 { (1 << 20) + 1 } else { 16 };
        let (s, _, body) = download(&api, &blob.hash, &format!("len={len}")).await;
        assert_eq!(s, 200);
        assert!(body == whole[..len], "{len}: {} bytes", body.len());
    }
    assert_eq!(output_compiles_on_thread() - before, 1);
}

/// A part of a blob of 31 frames reads each frame it needs once (#1949). A
/// download read, checked and scrubbed every frame to count what it would
/// send, then read the frames it sent again: a few bytes of a large blob
/// cost two reads of all of it. The first 16 bytes need the first frame,
/// and at most the next for the matcher's lookahead; the last 16 need every
/// frame. The whole does not fit in a chunk and is not kept: each of its
/// frames is read again to be sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_of_a_blob_reads_each_frame_it_needs_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut env = Env::real(tokio::runtime::Handle::current());
    let reads = frame_reads(&mut env);
    let (node, api) = start(env, dir.path()).await;
    let blob = media_blob(&node, &api, 2_000_000).await;
    add_word(&api).await;
    let whole = scrubbed_pattern(2_000_000);
    let part = async |query: String| {
        reads.lock().unwrap().clear();
        let (s, length, body) = download(&api, &blob.hash, &query).await;
        assert_eq!(s, 200, "{query}");
        assert_eq!(length, Some(body.len() as u64), "{query}");
        let mut times = std::collections::BTreeMap::<u64, usize>::new();
        for offset in std::mem::take(&mut *reads.lock().unwrap()) {
            *times.entry(offset).or_default() += 1;
        }
        (body, times)
    };

    let (body, times) = part("offset=0&len=16".into()).await;
    assert_eq!(body, whole[..16]);
    assert!(
        times.len() <= 2 && times.values().all(|n| *n == 1),
        "{times:?}"
    );

    let tail = whole.len() - 16;
    let (body, times) = part(format!("offset={tail}")).await;
    assert_eq!(body, whole[tail..]);
    assert!(
        times.len() == 31 && times.values().all(|n| *n == 1),
        "{times:?}"
    );

    let (body, times) = part(String::new()).await;
    assert!(body == whole, "{} bytes", body.len());
    assert!(
        times.len() == 31 && times.values().all(|n| *n == 2),
        "{times:?}"
    );
}

/// Every part of a download is that part of the whole output, whether it
/// fits in one chunk or is sent by a second pass, as is the whole, which
/// does not fit: the blob holds 7,969 values of the secret, and each is five
/// bytes longer as a marker. The parts start in a marker, end in one, and
/// end past the output; the last two without `len` are the last 1,039,845
/// bytes, which fit in a chunk, and the last 1,539,845, which do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_part_of_a_download_is_that_part_of_the_whole() {
    const MIB: usize = 1 << 20;
    let dir = tempfile::tempdir().unwrap();
    let (node, api) = start(Env::real(tokio::runtime::Handle::current()), dir.path()).await;
    let blob = media_blob(&node, &api, 2_000_000).await;
    add_word(&api).await;
    let whole = scrubbed_pattern(2_000_000);
    assert_eq!(whole.len(), 2_039_845);

    for (offset, len) in [
        (0, None),
        (0, Some(16)),
        (0, Some(0)),
        (250, Some(10)),
        (65_530, Some(20)),
        (1_000_000, Some(100)),
        (0, Some(MIB)),
        (0, Some(MIB + 1)),
        (1_000_000, None),
        (500_000, None),
        (2_039_840, Some(100)),
        (2_039_845, None),
    ] {
        let query = match len {
            Some(len) => format!("offset={offset}&len={len}"),
            None => format!("offset={offset}"),
        };
        let end = len.map_or(whole.len(), |len| whole.len().min(offset + len));
        let (s, length, body) = download(&api, &blob.hash, &query).await;
        assert_eq!(s, 200, "{query}");
        assert_eq!(length, Some((end - offset) as u64), "{query}");
        assert!(body == whole[offset..end], "{query}: {} bytes", body.len());
    }

    let (s, _, body) = download(&api, &blob.hash, "offset=2039846").await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "BAD_REQUEST", "{s} {v}");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("2039845 bytes"), "{v}");
}

/// A part larger than a chunk is sent by a second pass after the response
/// has its `Content-Length`: a frame that fails there cuts the body short
/// of that length, which is a failed transfer, never a short success. The
/// 40th frame read fails: the first pass reads all 31 frames, and the
/// second fails at its ninth.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_pass_that_fails_sends_less_than_its_length() {
    let dir = tempfile::tempdir().unwrap();
    let failing = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let (fail, count) = (failing.clone(), reads.clone());
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs.clone(), move |call| match call {
        FsCall::ReadAt { path, offset, .. }
            if *offset > 0
                && fail.load(Ordering::SeqCst)
                && path.components().any(|c| c.as_os_str() == "objects")
                && count.fetch_add(1, Ordering::SeqCst) == 39 =>
        {
            Then::Fail(std::io::Error::other("injected EIO"))
        }
        _ => Then::Forward,
    });
    let (node, api) = start(env, dir.path()).await;
    let blob = media_blob(&node, &api, 2_000_000).await;
    add_word(&api).await;
    let whole = scrubbed_pattern(2_000_000);

    failing.store(true, Ordering::SeqCst);
    let (s, length, body) = download(&api, &blob.hash, "").await;
    failing.store(false, Ordering::SeqCst);
    assert_eq!((s, length), (200, Some(2_039_845)));
    assert!(body.len() < whole.len(), "{} bytes", body.len());
    assert!(whole.starts_with(&body), "{} bytes", body.len());
    assert!(reads.load(Ordering::SeqCst) >= 40);
}
