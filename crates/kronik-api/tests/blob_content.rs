//! `GET /v1/blobs/{hash}/content` (`kronik blobs get`) maps a frame read
//! that fails before any byte is sent as the blob store's error: a frame
//! that fails its check is `STORAGE_CORRUPT`, a file that cannot be read is
//! `INTERNAL` without the hint to stop the daemon (#1620).

#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{call, wasm};
use http_body_util::BodyExt;
use kronik_api::{Api, ApiRequest};
use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_core::ids::ActorRef;
use kronik_proto::log::v1 as pb;
use kronik_sched::{BlobsConfig, Ingress, NodeConfig, start_local};
use serde_json::{Value, json};

/// The status and the body of a download of `hash`.
async fn download(api: &Arc<Api>, hash: &str) -> (u16, Vec<u8>) {
    let request = ApiRequest {
        method: "GET".into(),
        path: format!("/v1/blobs/{hash}/content"),
        query: String::new(),
        body: vec![],
        token_id: "unix:uid=0".into(),
        bearer: None,
    };
    let captured = api.capture(&request).unwrap();
    let response = kronik_api::server::serve_blob_content(api.clone(), request, captured).await;
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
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
    let config = NodeConfig {
        blobs: Some(BlobsConfig::default()),
        ..NodeConfig::default()
    };
    let node = start_local(env, dir.path(), config).await.unwrap();
    let api = Arc::new(Api::new(node.clone()));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("media"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let input = pb::HttpInput {
        method: "POST".into(),
        path: "/media/a/write".into(),
        query: "size=200000&chunk=65536".into(),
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
    let blob = match turn.outcome.output {
        Some(pb::outcome::Output::Http(h)) => match h.body.and_then(|b| b.value) {
            Some(pb::body::Value::Blob(blob)) => blob,
            other => panic!("not a blob: {other:?}"),
        },
        other => panic!("{other:?}"),
    };

    // A normal download is the blob's bytes.
    let (s, body) = download(&api, &blob.hash).await;
    assert_eq!(s, 200);
    assert_eq!(body.len() as u64, blob.size);

    // The file cannot be read: INTERNAL with the store's message.
    fail.store(true, Ordering::SeqCst);
    let (s, body) = download(&api, &blob.hash).await;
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

    // A byte of frame 0 flipped: the frame fails its check.
    let mut files = Vec::new();
    objects(dir.path(), &mut files);
    assert_eq!(files.len(), 1, "{files:?}");
    let file = &files[0];
    let mut bytes = std::fs::read(file).unwrap();
    bytes[512 + 10] ^= 0xff;
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(file, bytes).unwrap();
    let (s, body) = download(&api, &blob.hash).await;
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

    // Before the reader opens, the codes are as they were.
    std::fs::remove_file(file).unwrap();
    let (s, body) = download(&api, &blob.hash).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "BLOB_MISSING", "{s} {v}");
    let unknown = format!("b3:{}", "ab".repeat(32));
    let (s, body) = download(&api, &unknown).await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], "BLOB_NOT_FOUND", "{s} {v}");
}
