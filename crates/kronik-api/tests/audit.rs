//! The native audit page walks a sparse log once, even across segments
//! (#1878), the next page starts where the last one stopped (#1948), and
//! audit scrubbing builds one secret-scrub matcher per secrets publication
//! (#1938).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::call;
use kronik_api::Api;
use kronik_api::events::Events;
use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_effects::http::output_compiles_on_thread;
use kronik_fleet::events::Identity;
use kronik_log::{encode_entry, segment_header, segment_name};
use kronik_proto::{Record, log::v1 as pb};
use kronik_sched::{Node, NodeConfig, start_local};
use serde_json::{Value, json};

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

/// The page after one that stopped 100,000 records into a segment starts
/// where that one stopped: after the segment's header, it reads nothing
/// before its first record, where every page from a later LSN read and
/// CRC-checked the whole prefix again (#1948). Nothing tells the first page
/// where its first record is, so it reads the segment from the start.
#[tokio::test]
async fn the_next_audit_page_starts_where_the_last_one_stopped() {
    const DEEP: u64 = 100_000;
    const LIMIT: u64 = 1000;
    let data = tempfile::tempdir().unwrap();
    let log = data.path().join("branches/main/log");
    std::fs::create_dir_all(&log).unwrap();
    let segment = log.join(segment_name(1));
    let mut image = segment_header("main", 1);
    let header = image.len();
    let mut offset_of = vec![0];
    for lsn in 1..=DEEP + 2 * LIMIT {
        offset_of.push(image.len() as u64);
        let event = Record::AuditEvent(pb::AuditEvent {
            action: "test.audit".into(),
            target: format!("t-{lsn}"),
            audit: Some(pb::Audit::default()),
            ..Default::default()
        });
        encode_entry(lsn, &event, &mut image);
    }
    std::fs::write(&segment, image).unwrap();

    let reads = Arc::new(Mutex::new(Vec::new()));
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs.clone(), {
        let (reads, segment) = (reads.clone(), segment.clone());
        move |call| {
            if let FsCall::ReadAt { path, offset, len } = call
                && path == &segment
            {
                reads.lock().unwrap().push((*offset, *len));
            }
            Then::Forward
        }
    });
    let node = start_local(env, data.path(), NodeConfig::default())
        .await
        .unwrap();
    node.secret_cycle_settled().await;
    let api = Api::new(node);
    let reads_of_page = async |from: u64| {
        reads.lock().unwrap().clear();
        let path = format!("/v1/audit?from={from}&limit={LIMIT}");
        let (status, page) = call(&api, "GET", &path, Value::Null).await;
        assert_eq!(status, 200, "{page}");
        let lines = page["lines"].as_array().unwrap();
        assert_eq!(lines.len() as u64, LIMIT);
        for (lsn, line) in (from..).zip(lines) {
            assert_eq!(line["lsn"], lsn);
            assert_eq!(line["details"]["target"], format!("t-{lsn}"));
        }
        assert_eq!(page["next"], from + LIMIT);
        std::mem::take(&mut *reads.lock().unwrap())
    };

    let first = reads_of_page(DEEP).await;
    assert!(first.iter().any(|&(offset, _)| offset == offset_of[1]));
    let start = offset_of[(DEEP + LIMIT) as usize];
    let next = reads_of_page(DEEP + LIMIT).await;
    let skipped: Vec<_> = next
        .iter()
        .filter(|&&(offset, len)| (offset, len) != (0, header) && offset < start)
        .collect();
    assert!(
        skipped.is_empty(),
        "read before offset {start}: {skipped:?}"
    );
    assert!(next.iter().any(|&(offset, _)| offset == start));
}

/// Sets the secret `needle` to `VALUE-NEEDLE` and waits until an inventory
/// that holds it is certified. Nothing here builds the node's output matcher
/// for that inventory: the first scrub after it does.
async fn set_needle(node: &Node) {
    let audit = pb::Audit {
        token_id: "unix:uid=0".into(),
        reason: "set the needle".into(),
        wall_time_ms: node.env().clock.wall_ms(),
    };
    let authority = node.local_operator_authority().unwrap();
    node.secret_set("needle", b"VALUE-NEEDLE".to_vec(), &audit, false, authority)
        .await
        .unwrap()
        .unwrap();
    let clock = &node.env().clock;
    let deadline = clock.monotonic() + Duration::from_secs(10);
    while !node
        .secret_values()
        .is_ok_and(|values| values.iter().any(|(name, _)| name == "needle"))
    {
        assert!(clock.monotonic() < deadline, "no certified inventory");
        clock.sleep(Duration::from_millis(10)).await;
    }
}

/// The `AuditEvent`s of `action` in the node's log.
async fn events(node: &Node, action: &str) -> Vec<pb::AuditEvent> {
    let mut events = Vec::new();
    node.reader()
        .read(1, node.applied_lsn(), |committed| {
            if let Record::AuditEvent(event) = committed.record
                && event.action == action
            {
                events.push(event);
            }
            Ok(())
        })
        .await
        .unwrap();
    events
}

#[tokio::test]
async fn audit_and_event_pages_share_one_matcher_across_records_and_pages() {
    const RECORDS: u64 = 100;
    let data = tempfile::tempdir().unwrap();
    let log = data.path().join("branches/main/log");
    std::fs::create_dir_all(&log).unwrap();
    let mut image = segment_header("main", 1);
    for lsn in 1..=RECORDS {
        let event = Record::AuditEvent(pb::AuditEvent {
            action: "test.audit".into(),
            target: format!("t-{lsn}"),
            details: BTreeMap::from([("state".into(), "ready VALUE-NEEDLE".into())]),
            audit: Some(pb::Audit::default()),
            ..Default::default()
        });
        encode_entry(lsn, &event, &mut image);
    }
    std::fs::write(log.join(segment_name(1)), image).unwrap();
    let node = start_local(
        Env::real(tokio::runtime::Handle::current()),
        data.path(),
        NodeConfig::default(),
    )
    .await
    .unwrap();
    set_needle(&node).await;
    let identity = Identity {
        installation: "11".repeat(32),
        branch: node.branch().to_owned(),
    };
    let feed = Events::native(identity, node.clone()).unwrap();
    let api = Api::new(node).with_event_feed(Arc::new(feed));

    let before = output_compiles_on_thread();
    let (status, page) = call(&api, "GET", "/v1/audit", Value::Null).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(output_compiles_on_thread() - before, 1);
    let lines = page["lines"].as_array().unwrap();
    assert_eq!(lines.len(), RECORDS as usize);
    for (lsn, line) in (1..).zip(lines) {
        assert_eq!(line["lsn"], lsn);
        assert_eq!(line["details"]["state"], "ready [secret:needle]", "{line}");
        assert_eq!(line["details"]["target"], format!("t-{lsn}"));
    }
    let mut path = "/v1/events?limit=10".to_owned();
    for batch in lines.chunks(10) {
        let (status, page) = call(&api, "GET", &path, Value::Null).await;
        assert_eq!(status, 200, "{page}");
        let events = page["events"].as_array().unwrap();
        assert_eq!(events.len(), batch.len());
        for (event, line) in events.iter().zip(batch) {
            assert_eq!(event["data"]["record_hash"], line["record_hash"]);
        }
        assert!(!page.to_string().contains("VALUE-NEEDLE"));
        path = format!(
            "/v1/events?limit=10&cursor={}",
            kronik_core::http::percent_encode(&page["cursor"].to_string())
        );
    }
    let (status, again) = call(&api, "GET", "/v1/audit", Value::Null).await;
    assert_eq!(status, 200, "{again}");
    assert_eq!(again, page);
    let next = format!("/v1/audit?from={}", page["next"]);
    let (status, rest) = call(&api, "GET", &next, Value::Null).await;
    assert_eq!(status, 200, "{rest}");
    assert!(!rest["lines"].as_array().unwrap().is_empty(), "{rest}");
    assert!(!rest.to_string().contains("VALUE-NEEDLE"), "{rest}");
    assert_eq!(output_compiles_on_thread() - before, 1);
}

#[tokio::test]
async fn an_audit_event_compiles_one_matcher_for_all_its_fields() {
    let data = tempfile::tempdir().unwrap();
    let node = common::start_node(data.path()).await;
    set_needle(&node).await;
    let record = || async {
        let details = BTreeMap::from([
            ("note".to_owned(), "note VALUE-NEEDLE".to_owned()),
            ("state".to_owned(), "state VALUE-NEEDLE".to_owned()),
            ("code".to_owned(), "code VALUE-NEEDLE".to_owned()),
        ]);
        let audit = pb::Audit {
            token_id: "unix:uid=0".into(),
            reason: "reason VALUE-NEEDLE".into(),
            wall_time_ms: node.env().clock.wall_ms(),
        };
        let authority = node.local_operator_authority().unwrap();
        node.record_audit_event_authorized(
            "test.audit",
            "target VALUE-NEEDLE",
            details,
            audit,
            authority,
        )
        .await
        .unwrap();
    };

    let before = output_compiles_on_thread();
    record().await;
    assert_eq!(output_compiles_on_thread() - before, 1);
    for _ in 1..50 {
        record().await;
    }
    assert_eq!(output_compiles_on_thread() - before, 1);

    let events = events(&node, "test.audit").await;
    assert_eq!(events.len(), 50);
    for event in events {
        assert_eq!(event.audit.unwrap().reason, "reason [secret:needle]");
        assert_eq!(event.target, "target [secret:needle]");
        assert_eq!(
            event.details,
            BTreeMap::from([
                ("note".to_owned(), "note [secret:needle]".to_owned()),
                ("state".to_owned(), "state [secret:needle]".to_owned()),
                ("code".to_owned(), "code [secret:needle]".to_owned()),
            ])
        );
    }
}

#[tokio::test]
async fn fifty_mutations_under_one_inventory_compile_one_matcher() {
    let data = tempfile::tempdir().unwrap();
    let node = common::start_node(data.path()).await;
    let mut tokens =
        kronik_api::tokens::TokenStore::open_file(&data.path().join("tokens.db")).unwrap();
    tokens
        .bind_before_any_issuer(node.publication_domain())
        .unwrap();
    let tokens = Arc::new(tokens);
    let api = Api::new(node.clone()).with_tokens(tokens.clone()).unwrap();
    set_needle(&node).await;

    let before = output_compiles_on_thread();
    for n in 0..50 {
        let body = json!({
            "name": format!("observer-{n}"),
            "scopes": ["read"],
            "reason": "grant VALUE-NEEDLE"
        });
        let (status, created) = call(&api, "POST", "/v1/tokens", body).await;
        assert_eq!(status, 200, "{created}");
    }
    assert_eq!(output_compiles_on_thread() - before, 1);

    let listed = tokens.list().unwrap();
    assert_eq!(listed.len(), 50);
    assert!(listed.iter().all(|t| t.reason == "grant [secret:needle]"));
    let events = events(&node, "token.create").await;
    assert_eq!(events.len(), 50);
    assert!(
        events
            .iter()
            .all(|e| e.audit.as_ref().unwrap().reason == "grant [secret:needle]")
    );
}
