//! The native audit page walks a sparse log once, even across segments (#1878).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::sync::{Arc, Mutex};

use common::call;
use kronik_api::Api;
use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_log::{encode_entry, segment_header, segment_name};
use kronik_proto::{Record, log::v1 as pb};
use kronik_sched::{NodeConfig, start_local};
use serde_json::Value;

#[tokio::test]
async fn a_sparse_audit_page_reads_each_segment_once() {
    let data = tempfile::tempdir().unwrap();
    let log = data.path().join("branches/main/log");
    std::fs::create_dir_all(&log).unwrap();
    // Each segment spans several of the old 1,024-record steps. Only its
    // last record has an audit line.
    let marker = Record::SnapshotMarker(pb::SnapshotMarker {
        snapshot_id: "m".repeat(64),
        ..Default::default()
    });
    let event = Record::AuditEvent(pb::AuditEvent {
        action: "test.audit".into(),
        audit: Some(pb::Audit::default()),
        ..Default::default()
    });
    for first in [1, 2501] {
        let mut image = segment_header("main", first);
        for lsn in first..first + 2499 {
            encode_entry(lsn, &marker, &mut image);
        }
        encode_entry(first + 2499, &event, &mut image);
        std::fs::write(log.join(segment_name(first)), image).unwrap();
    }

    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs.clone(), {
        let calls = calls.clone();
        move |call| {
            if matches!(call, FsCall::ReadDir(_) | FsCall::ReadAt { .. }) {
                calls.lock().unwrap().push(call.clone());
            }
            Then::Forward
        }
    });
    let node = start_local(env, data.path(), NodeConfig::default())
        .await
        .unwrap();
    node.secret_cycle_settled().await;
    let applied = node.applied_lsn();
    let api = Api::new(node);
    calls.lock().unwrap().clear();
    let (status, page) = call(&api, "GET", "/v1/audit", Value::Null).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["applied_lsn"], applied);
    assert_eq!(page["lines"][0]["lsn"], 2500);
    assert_eq!(page["lines"][1]["lsn"], 5000);
    assert!(page["next"].is_null());

    let reads = std::mem::take(&mut *calls.lock().unwrap());
    let listings = reads
        .iter()
        .filter(|c| matches!(c, FsCall::ReadDir(dir) if dir == &log))
        .count();
    assert_eq!(listings, 1);
    for first in [1, 2501] {
        let segment = log.join(segment_name(first));
        let mut end = 0;
        let mut count = 0;
        for call in &reads {
            if let FsCall::ReadAt { path, offset, len } = call
                && path == &segment
            {
                assert_eq!(*offset, end, "skipped or repeated bytes in {segment:?}");
                assert!(*len <= 64 << 10);
                end += *len as u64;
                count += 1;
            }
        }
        assert_eq!(end, segment.metadata().unwrap().len());
        // Header, then bounded chunks, not a blocking call per frame.
        let header = segment_header("main", first).len() as u64;
        assert_eq!(count, 1 + (end - header).div_ceil(64 << 10));
    }

    let (status, first) = call(&api, "GET", "/v1/audit?limit=1", Value::Null).await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["lines"][0], page["lines"][0]);
    assert_eq!(first["next"], 2501);
    assert!(!calls.lock().unwrap().iter().any(
        |c| matches!(c, FsCall::ReadAt { path, .. } if path == &log.join(segment_name(2501)))
    ));
    let (status, last) = call(&api, "GET", "/v1/audit?from=2501", Value::Null).await;
    assert_eq!(status, 200, "{last}");
    assert_eq!(
        last["lines"].as_array().unwrap(),
        &page["lines"].as_array().unwrap()[1..]
    );
    assert!(last["next"].is_null());

    // Both the default start and the range error use the retained listing.
    kronik_log::delete_segment(&log, 1).unwrap();
    let (status, gone) = call(&api, "GET", "/v1/audit?from=2500", Value::Null).await;
    assert_eq!(status, 410, "{gone}");
    assert_eq!(gone["error"]["code"], "AUDIT_RANGE_GONE");
    let (status, retained) = call(&api, "GET", "/v1/audit", Value::Null).await;
    assert_eq!(status, 200, "{retained}");
    assert_eq!(retained, last);
}
