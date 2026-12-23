//! The M6 storage endpoints: snapshots and integrity.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::sync::Arc;

use common::{call, start_node, wasm};
use kronik_api::Api;
use kronik_ship::{Remote, ShipState, ship_once};
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshots_and_integrity() {
    let dir = tempfile::Builder::new()
        .prefix("api-m6-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node.clone()));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    for _ in 0..3 {
        let (s, v) = call(
            &api,
            "POST",
            "/v1/actors/counter/a/messages",
            json!({"name": "increment", "reason": "r"}),
        )
        .await;
        assert_eq!(s, 200, "{v}");
    }

    let (s, v) = call(&api, "GET", "/v1/snapshots", Value::Null).await;
    assert_eq!((s, v["snapshots"].as_array().unwrap().len()), (200, 0));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/snapshots",
        json!({"reason": "r", "dry_run": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["snapshot"], Value::Null);
    let applied = node.applied_lsn();
    assert_eq!(v["lsn"], applied);

    let (_, at_applied) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(at_applied["through_lsn"], applied);
    let state = dir.path().join("ship.json");
    std::fs::write(
        &state,
        json!({"segments": [], "snapshots": [applied], "code": []}).to_string(),
    )
    .unwrap();
    let (s, v) = call(&api, "POST", "/v1/snapshots", json!({"reason": "r"})).await;
    assert_eq!(s, 200, "{v}");
    let snap = v["snapshot"].clone();
    assert_eq!(snap["lsn"], applied);
    assert_eq!(snap["reason"], "manual");
    assert_eq!(snap["shipped"], false);
    let (_, list) = call(&api, "GET", "/v1/snapshots", Value::Null).await;
    assert_eq!(list["snapshots"][0], snap);

    let bucket = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    ship_once(
        &kronik_core::env::Env::real(tokio::runtime::Handle::current()),
        &remote,
        dir.path(),
        "main",
        &mut ShipState::load(dir.path()).unwrap(),
    )
    .await
    .unwrap();
    let (_, list) = call(&api, "GET", "/v1/snapshots", Value::Null).await;
    assert_eq!(list["snapshots"][0]["shipped"], true);
    let (path, mut changed) = kronik_sched::snapshots::list(dir.path(), "main")
        .pop()
        .unwrap();
    changed.files[0].blake3 = blake3::hash(b"replacement").to_string();
    std::fs::write(
        path.join("manifest.json"),
        serde_json::to_vec(&changed).unwrap(),
    )
    .unwrap();
    let (_, list) = call(&api, "GET", "/v1/snapshots", Value::Null).await;
    assert_eq!(list["snapshots"][0]["shipped"], false);

    // The integrity hashes: the state hash equals the snapshot's at its
    // LSN; the snapshot marker and the `snapshot.create` AuditEvent (M28)
    // moved the applied LSN by two, and neither changed the state (applied
    // right after they are logged, so wait for them).
    for _ in 0..500 {
        if node.applied_lsn() >= applied + 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let (s, i) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 200, "{i}");
    assert_eq!(i["applied_lsn"], node.applied_lsn());
    assert_eq!(i["applied_lsn"], applied + 2);
    assert_eq!(i["state_hash"], snap["state_hash"]);
    assert_eq!(i["log_first_lsn"], 1);
    assert_eq!(i["retention_history_ms"], 7 * 86_400 * 1_000);
    assert!(i["newest_logical_time_ms"].as_u64().unwrap() > 0);
    assert!(i["retention_cutoff_ms"].as_u64().unwrap() > 0);
    let (_, again) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(again, i);
    // Through an earlier LSN: the hash the log had then, though records
    // followed (as a restored node's `restore` event follows the source's
    // last record).
    let (s, through) = call(
        &api,
        "GET",
        &format!("/v1/integrity?through={applied}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{through}");
    assert_eq!(through["through_lsn"], applied);
    assert_eq!(through["log_hash"], at_applied["log_hash"]);
    assert_ne!(through["log_hash"], i["log_hash"]);
    for bad in [0, applied + 3] {
        let (s, v) = call(
            &api,
            "GET",
            &format!("/v1/integrity?through={bad}"),
            Value::Null,
        )
        .await;
        assert_eq!(s, 400, "through {bad}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn integrity_respects_the_log_reserve_before_staging() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let node = kronik_sched::start_local(
        kronik_core::env::Env::real(tokio::runtime::Handle::current()),
        dir.path(),
        kronik_sched::NodeConfig {
            disk_reserve: u64::MAX,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let api = Api::new(node);
    let (s, v) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(v["error"]["code"], "UNAVAILABLE");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("[log] disk_reserve"), "{v}");
    assert!(!message.contains("STORAGE_CORRUPT"), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn integrity_distinguishes_an_unreadable_state_file_from_a_corrupt_one() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let node = start_node(dir.path()).await;
    node.store().db().checkpoint();
    let api = Api::new(node);
    let state = dir.path().join("branches/main/state.db");
    let saved = dir.path().join("saved.db");
    std::fs::rename(&state, &saved).unwrap();
    let (s, v) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(v["error"]["code"], "UNAVAILABLE");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("state hash copy"), "{v}");
    std::fs::write(&state, [0xff; 4096]).unwrap();
    let (s, v) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 500, "{v}");
    assert_eq!(v["error"]["code"], "STORAGE_CORRUPT");
    std::fs::rename(saved, state).unwrap();
    let (s, v) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 200, "{v}");
}

/// Issue #1459: an erasure whose deletes wait for an open SQL turn holds
/// back a snapshot and the state hash. Both answer a retryable
/// `UNAVAILABLE` that says to retry once the turn has ended, not
/// `INTERNAL` or `STORAGE_CORRUPT`, and both succeed after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_erasure_held_by_an_open_sql_turn_is_retryable() {
    let dir = tempfile::Builder::new()
        .prefix("api-m6-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let node = start_node(dir.path()).await;
    let api = Arc::new(Api::new(node.clone()));
    let (s, v) = call(
        &api,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("notes"), "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = call(
        &api,
        "POST",
        "/v1/actors/notes/n/messages",
        json!({"name": "add", "text": "of user:1", "subject": "user:1", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    // A turn between its statements, as one waiting on an effect.
    let db = node.store().sql.get("notes/n").unwrap();
    db.lock()
        .unwrap()
        .begin_turn(&kronik_store::sql::TurnOpts {
            seed: [7; 32],
            time_ms: 1,
            default_subject: None,
            migrate: false,
            sql_budget: 1_000_000,
            max_bytes: 0,
        })
        .unwrap();
    let (s, v) = call(
        &api,
        "POST",
        "/v1/privacy/erase",
        json!({"subject": "user:1", "reason": "r"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    for (method, path, body) in [
        ("POST", "/v1/snapshots", json!({"reason": "r"})),
        ("GET", "/v1/integrity", Value::Null),
    ] {
        let (s, v) = call(&api, method, path, body).await;
        assert_eq!(
            (s, &v["error"]["code"]),
            (503, &json!("UNAVAILABLE")),
            "{v}"
        );
        let text = v.to_string();
        assert!(text.contains("open SQL turn"), "{v}");
        assert!(text.contains("retry once that turn has ended"), "{v}");
        assert!(!text.contains("STORAGE_CORRUPT"), "{v}");
        assert!(!text.contains("This is a bug"), "{v}");
    }

    db.lock().unwrap().end_turn(false).unwrap();
    let (s, v) = call(&api, "POST", "/v1/snapshots", json!({"reason": "r"})).await;
    assert_eq!(s, 200, "{v}");
    let snap = kronik_sched::snapshots::snapshots_dir(dir.path(), node.branch())
        .join(format!("{:020}", v["lsn"].as_u64().unwrap()));
    assert!(!kronik_store::snapshot::holds_erased_sql(&snap).unwrap());
    let (s, v) = call(&api, "GET", "/v1/integrity", Value::Null).await;
    assert_eq!(s, 200, "{v}");
}
