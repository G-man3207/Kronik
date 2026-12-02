//! The API's lists on a cluster of several shards (M16, #1074): every
//! shard's actors, dead letters and events, and a resend on the dead
//! letter's own shard. Two local nodes stand in for the nodes of shards 0
//! and 1; `Shards` sends shard 0's requests to shard 1's node as the
//! cluster's members do over the cluster port.

// Test helpers outside #[test] functions may unwrap too, and tests poll
// with tokio's sleep.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kronik_api::events::{Events, ShardRecords, shard_records};
use kronik_api::{Api, ApiResponse, ApiShards, SecretInventory};
use kronik_core::env::{BoxFuture, Env};
use kronik_core::error::ApiError;
use kronik_core::ids::ActorRef;
use kronik_fleet::events::Identity;
use kronik_proto::log::v1 as pb;
use kronik_sched::{Node, NodeConfig, start_local};
use serde_json::{Value, json};

mod common;

use common::{call, start_node, wasm};

/// Shard `s`'s node is `nodes[s]`; the API runs on shard 0's.
struct Shards {
    nodes: Vec<Arc<Node>>,
    /// How often shard 0 asked a shard for its records.
    records: AtomicUsize,
}

impl ApiShards for Shards {
    fn count(&self) -> u32 {
        self.nodes.len() as u32
    }

    fn remote(&self, _actor: &ActorRef) -> Option<u32> {
        None
    }

    fn read(
        &self,
        shard: u32,
        path: String,
        query: String,
        pii: bool,
        secrets: SecretInventory,
    ) -> BoxFuture<'static, ApiResponse> {
        let node = self.nodes[shard as usize].clone();
        Box::pin(async move { Api::read_shard(node, &path, &query, pii, secrets).await })
    }

    fn resend(
        &self,
        shard: u32,
        id: String,
        audit: pb::Audit,
        dry_run: bool,
    ) -> BoxFuture<'static, ApiResponse> {
        let node = self.nodes[shard as usize].clone();
        Box::pin(async move { Api::resend_shard(node, &id, audit, dry_run).await })
    }

    fn records(
        &self,
        shard: u32,
        next: Option<u64>,
    ) -> BoxFuture<'static, Result<ShardRecords, ApiError>> {
        self.records.fetch_add(1, Ordering::SeqCst);
        let node = self.nodes[shard as usize].clone();
        Box::pin(async move { shard_records(&node, next).await })
    }

    fn committed(&self, shard: u32) -> Option<u64> {
        self.nodes[shard as usize].store().db().applied_lsn().ok()
    }
}

/// `method path` on `api`, again while the node is still publishing its
/// certified secret inventory (503 `SECRET_UNAVAILABLE`).
async fn settled(api: &Api, method: &str, path: &str, body: Value) -> (u16, Value) {
    for _ in 0..400 {
        let (s, v) = call(api, method, path, body.clone()).await;
        if v["error"]["code"] != "SECRET_UNAVAILABLE" {
            return (s, v);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{method} {path}: the secret inventory never published");
}

async fn send(api: &Api, actor: &str, name: &str) -> Value {
    let (s, v) = call(
        api,
        "POST",
        &format!("/v1/actors/{actor}/messages"),
        json!({"name": name, "reason": "test"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    v
}

fn ids(list: &Value, field: &str) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|v| match field {
            "actor" => format!(
                "{}/{}",
                v["kind"].as_str().unwrap(),
                v["key"].as_str().unwrap()
            ),
            _ => v[field].as_str().unwrap().to_owned(),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_and_resends_reach_every_shard() {
    let (dir0, dir1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let node0 = start_node(dir0.path()).await;
    let node1 = start_local(
        Env::real(tokio::runtime::Handle::current()),
        dir1.path(),
        NodeConfig {
            shard: 1,
            ..NodeConfig::default()
        },
    )
    .await
    .unwrap();
    // Each shard's node gets its actors' inputs directly, as the cluster's
    // routing would give them.
    let (local0, local1) = (Api::new(node0.clone()), Api::new(node1.clone()));
    for api in [&local0, &local1] {
        let (s, v) = call(
            api,
            "POST",
            "/v1/deployments",
            json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
        )
        .await;
        assert_eq!(s, 200, "{v}");
    }
    for actor in ["counter/a", "counter/c"] {
        send(&local0, actor, "increment").await;
    }
    for actor in ["counter/b", "counter/d"] {
        send(&local1, actor, "increment").await;
    }
    let failed0 = send(&local0, "counter/a", "fail").await;
    let failed1 = send(&local1, "counter/b", "fail").await;
    let failed2 = send(&local1, "counter/d", "fail").await;
    let [failed0, failed1, failed2] =
        [failed0, failed1, failed2].map(|v| v["turn_id"].as_str().unwrap().to_owned());
    assert!(failed1.starts_with("main:1:"), "{failed1}");

    let shards = Arc::new(Shards {
        nodes: vec![node0.clone(), node1.clone()],
        records: AtomicUsize::new(0),
    });
    let identity = Identity {
        installation: "11".repeat(32),
        branch: node0.branch().to_owned(),
    };
    let feed = Events::native(identity, node0.clone())
        .unwrap()
        .with_shards(shards.clone());
    let api = Api::new(node0.clone())
        .with_shards(shards.clone())
        .with_event_feed(Arc::new(feed));

    // Actors: one kind/key order over both shards, and one cursor.
    let (s, v) = call(&api, "GET", "/v1/actors", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        ids(&v["actors"], "actor"),
        ["counter/a", "counter/b", "counter/c", "counter/d"]
    );
    assert!(
        v["actors"][1]["last_turn_id"]
            .as_str()
            .unwrap()
            .starts_with("main:1:")
    );
    let (_, v) = call(&api, "GET", "/v1/actors?limit=3", Value::Null).await;
    assert_eq!(
        ids(&v["actors"], "actor"),
        ["counter/a", "counter/b", "counter/c"]
    );
    assert_eq!(v["next"], "counter/c");
    let (_, v) = call(
        &api,
        "GET",
        "/v1/actors?limit=3&after=counter/c",
        Value::Null,
    )
    .await;
    assert_eq!(ids(&v["actors"], "actor"), ["counter/d"]);
    assert_eq!(v["next"], Value::Null);

    // Dead letters: shard 0's, then shard 1's; a page goes on after the
    // last id it showed, on whichever shard that is.
    let (s, v) = settled(&api, "GET", "/v1/dead-letters", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        ids(&v["dead_letters"], "id"),
        [failed0.as_str(), &failed1, &failed2]
    );
    let (_, v) = settled(&api, "GET", "/v1/dead-letters?limit=2", Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed0.as_str(), &failed1]);
    let after = format!("/v1/dead-letters?limit=2&after={failed1}");
    let (_, v) = settled(&api, "GET", &after, Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed2.as_str()]);
    let after = format!("/v1/dead-letters?after={failed0}");
    let (_, v) = settled(&api, "GET", &after, Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed1.as_str(), &failed2]);
    let (s, v) = settled(&api, "GET", "/v1/dead-letters?after=main:2:1", Value::Null).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("TURN_NOT_FOUND")),
        "{v}"
    );

    // A resend of shard 1's dead letter runs on shard 1.
    let resend = format!("/v1/dead-letters/{failed1}/resend");
    let (s, v) = call(
        &api,
        "POST",
        &resend,
        json!({"reason": "retry", "dry_run": true}),
    )
    .await;
    assert_eq!((s, &v["dry_run"]), (200, &json!(true)), "{v}");
    let (s, v) = settled(&api, "POST", &resend, json!({"reason": "retry"})).await;
    assert_eq!(s, 200, "{v}");
    let resent = v["turn_id"].as_str().unwrap().to_owned();
    assert!(resent.starts_with("main:1:"), "{resent}");
    let (s, v) = call(&api, "POST", &resend, json!({"reason": "retry"})).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("DEAD_LETTER_ALREADY_RESENT")),
        "{v}"
    );
    let (_, v) = settled(&api, "GET", "/v1/dead-letters", Value::Null).await;
    assert_eq!(v["dead_letters"][1]["resent_as"], resent.as_str());
    let (s, v) = call(
        &api,
        "POST",
        "/v1/dead-letters/main:2:1/resend",
        json!({"reason": "r"}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("TURN_NOT_FOUND")),
        "{v}"
    );

    // Events: shard 1's source by name, and every source without one.
    let (s, v) = settled(
        &api,
        "GET",
        "/v1/events?source=actor-1&limit=256",
        Value::Null,
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let events = v["events"].as_array().unwrap();
    assert!(!events.is_empty(), "{v}");
    assert!(events.iter().all(|e| e["source"]["shard"] == 1), "{v}");
    assert!(v["cursor"]["streams"]["actor-1"].is_object(), "{v}");
    let mut cursor: Option<Value> = None;
    let mut seen = Vec::new();
    for _ in 0..20 {
        let path = match &cursor {
            Some(c) => format!(
                "/v1/events?limit=256&cursor={}",
                kronik_core::http::percent_encode(&c.to_string())
            ),
            None => "/v1/events?limit=256".to_owned(),
        };
        let (s, v) = settled(&api, "GET", &path, Value::Null).await;
        assert_eq!(s, 200, "{v}");
        seen.extend(
            v["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["source"]["shard"].clone()),
        );
        cursor = Some(v["cursor"].clone());
        if v["more"] == false {
            break;
        }
    }
    assert!(seen.contains(&Value::Null), "shard 0's events: {seen:?}");
    assert!(seen.contains(&json!(1)), "shard 1's events: {seen:?}");
    let cursor = cursor.unwrap();
    assert!(cursor["streams"]["actor-native"].is_object(), "{cursor}");
    assert!(cursor["streams"]["actor-1"].is_object(), "{cursor}");

    // Read up to its head, shard 1 is not asked again until it commits
    // more; then its new event is there.
    let asked = shards.records.load(Ordering::SeqCst);
    let path = format!(
        "/v1/events?limit=256&cursor={}",
        kronik_core::http::percent_encode(&cursor.to_string())
    );
    let (_, v) = settled(&api, "GET", &path, Value::Null).await;
    assert_eq!(v["events"], json!([]), "{v}");
    assert_eq!(v["more"], false, "{v}");
    assert_eq!(shards.records.load(Ordering::SeqCst), asked);
    send(&local1, "counter/e", "fail").await;
    let (_, v) = settled(&api, "GET", &path, Value::Null).await;
    assert!(shards.records.load(Ordering::SeqCst) > asked);
    let events = v["events"].as_array().unwrap();
    assert!(!events.is_empty(), "{v}");
    assert!(events.iter().all(|e| e["source"]["shard"] == 1), "{v}");
}
