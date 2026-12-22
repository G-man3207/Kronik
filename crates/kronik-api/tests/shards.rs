//! The API's lists on a cluster of several shards (M16, #1074): every
//! shard's actors, dead letters and events, and a resend on the dead
//! letter's own shard; the connections of every shard, with an operator's
//! close (#1075); the blobs an actor of another shard holds (#1621); a
//! blob that only another shard stores, inspected and read (#1622), and a
//! loose file that does not hide a shard without a leader (#1714); and a
//! sealed blob whose key is missing, reported without its subject (#1713);
//! and a send and a resend that another shard refuses once their token is
//! revoked (#1717). A turn and its causal tree come from the same shard
//! (#1809).
//! Two local nodes stand in for the nodes of shards 0 and 1; `Shards` sends
//! shard 0's requests to shard 1's node as the cluster's members do over the
//! cluster port, and `Leaderless` adds a shard 2 that has no leader.

// Test helpers outside #[test] functions may unwrap too, and tests poll
// with tokio's sleep.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use kronik_api::auth::Scope;
use kronik_api::events::{Events, ShardRecords, shard_records};
use kronik_api::tokens::{Change, TokenCopy, TokenStore};
use kronik_api::{Api, ApiRequest, ApiResponse, ApiShards, BlobReader, BlobRow, SecretInventory};
use kronik_core::env::{BoxFuture, Env};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::ActorRef;
use kronik_fleet::events::Identity;
use kronik_proto::log::v1 as pb;
use kronik_sched::connections::RecordingTransport;
use kronik_sched::{BlobsConfig, Node, NodeConfig, start_local};
use serde_json::{Value, json};

#[path = "shards/calls.rs"]
mod calls;
mod common;
#[path = "../../kronik-sched/tests/common/leader.rs"]
mod leader;
#[path = "../../kronik-sched/tests/common/shards.rs"]
mod two;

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

    fn remote(&self, actor: &ActorRef) -> Option<u32> {
        (actor.key.starts_with("one") || actor.key == "..").then_some(1)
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
        token: String,
    ) -> BoxFuture<'static, ApiResponse> {
        let node = self.nodes[shard as usize].clone();
        Box::pin(async move { Api::resend_shard(node, &id, audit, dry_run, &token).await })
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

    fn blob(
        &self,
        shard: u32,
        row: BlobRow,
    ) -> BoxFuture<'static, Result<(BlobRow, BlobReader), ApiError>> {
        let node = self.nodes[shard as usize].clone();
        Box::pin(async move { node.blob_content(&row.hash).await })
    }
}

/// The shards of `Shards` and one more after them, which has no leader now:
/// a read of it is `NOT_LEADER`, as a member answers it for such a shard.
struct Leaderless(Arc<Shards>);

impl ApiShards for Leaderless {
    fn count(&self) -> u32 {
        self.0.count() + 1
    }

    fn remote(&self, actor: &ActorRef) -> Option<u32> {
        self.0.remote(actor)
    }

    fn read(
        &self,
        shard: u32,
        path: String,
        query: String,
        pii: bool,
        secrets: SecretInventory,
    ) -> BoxFuture<'static, ApiResponse> {
        if shard < self.0.count() {
            return self.0.read(shard, path, query, pii, secrets);
        }
        let e = ApiError::new(
            ErrorCode::NotLeader,
            format!("shard {shard} has no leader now; retry shortly"),
        );
        Box::pin(async move {
            ApiResponse {
                status: e.code.http_status(),
                content_type: "application/json",
                turn_id: None,
                body: e.to_json().to_string().into_bytes(),
            }
        })
    }

    fn resend(
        &self,
        shard: u32,
        id: String,
        audit: pb::Audit,
        dry_run: bool,
        token: String,
    ) -> BoxFuture<'static, ApiResponse> {
        self.0.resend(shard, id, audit, dry_run, token)
    }

    fn records(
        &self,
        shard: u32,
        next: Option<u64>,
    ) -> BoxFuture<'static, Result<ShardRecords, ApiError>> {
        self.0.records(shard, next)
    }

    fn committed(&self, shard: u32) -> Option<u64> {
        self.0.committed(shard)
    }

    fn blob(
        &self,
        shard: u32,
        row: BlobRow,
    ) -> BoxFuture<'static, Result<(BlobRow, BlobReader), ApiError>> {
        self.0.blob(shard, row)
    }
}

/// `Shards`, whose next resend awaits `.1` once shard 0's API has handed
/// it over, before the shard's node has it.
struct BeforeResend(Arc<Shards>, Mutex<Option<BoxFuture<'static, ()>>>);

impl ApiShards for BeforeResend {
    fn count(&self) -> u32 {
        self.0.count()
    }

    fn remote(&self, actor: &ActorRef) -> Option<u32> {
        self.0.remote(actor)
    }

    fn read(
        &self,
        shard: u32,
        path: String,
        query: String,
        pii: bool,
        secrets: SecretInventory,
    ) -> BoxFuture<'static, ApiResponse> {
        self.0.read(shard, path, query, pii, secrets)
    }

    fn resend(
        &self,
        shard: u32,
        id: String,
        audit: pb::Audit,
        dry_run: bool,
        token: String,
    ) -> BoxFuture<'static, ApiResponse> {
        let before = self.1.lock().unwrap().take();
        let resend = self.0.resend(shard, id, audit, dry_run, token);
        Box::pin(async move {
            if let Some(before) = before {
                before.await;
            }
            resend.await
        })
    }

    fn records(
        &self,
        shard: u32,
        next: Option<u64>,
    ) -> BoxFuture<'static, Result<ShardRecords, ApiError>> {
        self.0.records(shard, next)
    }

    fn committed(&self, shard: u32) -> Option<u64> {
        self.0.committed(shard)
    }

    fn blob(
        &self,
        shard: u32,
        row: BlobRow,
    ) -> BoxFuture<'static, Result<(BlobRow, BlobReader), ApiError>> {
        self.0.blob(shard, row)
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

/// #1723: a browser cannot send a dot segment, even percent-encoded.
/// Read `.` locally and `..` through shard 0, with the original keys used
/// for the writes and the browser spellings for the reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dot_key_history_reaches_the_right_actor_and_shard() {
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
    let (local, remote) = (Api::new(node0.clone()), Api::new(node1.clone()));
    for api in [&local, &remote] {
        let deploy = json!({"wasm_base64": wasm("counter"), "reason": "deploy"});
        let (s, v) = call(api, "POST", "/v1/deployments", deploy).await;
        assert_eq!(s, 200, "{v}");
    }
    let api = Api::new(node0.clone()).with_shards(Arc::new(Shards {
        nodes: vec![node0, node1],
        records: AtomicUsize::new(0),
    }));
    for (owner, key, segment) in [
        (&local, "history", "history"),
        (&local, ".", "%2F."),
        (&remote, "..", "%2F.."),
        (&local, "%252F.", "%252F."), // literal `%2F.`, not `.`
        (&local, "a+b", "a%2Bb"),
    ] {
        let sent = send(owner, &format!("counter/{key}"), "increment").await;
        let path = format!("/v1/actors/counter/{segment}/history?limit=1");
        let (s, v) = call(&api, "GET", &path, Value::Null).await;
        assert_eq!(s, 200, "{path}: {v}");
        assert_eq!(v["turns"][0]["turn_id"], sent["turn_id"], "{path}: {v}");
    }

    // No general slash escape, and no new spelling on other routes.
    for path in ["/v1/actors/counter/%2Fa/history", "/v1/actors/counter/%2F."] {
        let (s, v) = call(&api, "GET", path, Value::Null).await;
        assert_eq!(s, 400, "{path}: {v}");
    }
}

/// #2127: shard 1's node stops under reads of its actor's history and of
/// its turn, as a member stops it when the shard's leadership moves, and
/// their file operations fail: its log's segments are gone. Each read is
/// `NOT_LEADER`, which the client asks again, not the `INTERNAL` of that
/// failure; while the node runs, such a failure stays `INTERNAL`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_whose_node_stops_under_it_is_not_leader() {
    fn segments(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                segments(&path, out);
            } else if path.extension().is_some_and(|x| x == "seg") {
                out.push(path);
            }
        }
    }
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
    let remote = Api::new(node1.clone());
    let deploy = json!({"wasm_base64": wasm("counter"), "reason": "deploy"});
    let (s, v) = call(&remote, "POST", "/v1/deployments", deploy).await;
    assert_eq!(s, 200, "{v}");
    let sent = send(&remote, "counter/one-read", "increment").await;
    let api = Api::new(node0.clone()).with_shards(Arc::new(Shards {
        nodes: vec![node0, node1.clone()],
        records: AtomicUsize::new(0),
    }));
    let history = "/v1/actors/counter/one-read/history".to_owned();
    let turn = format!("/v1/turns/{}", sent["turn_id"].as_str().unwrap());
    for path in [&history, &turn] {
        let (s, v) = settled(&api, "GET", path, Value::Null).await;
        assert_eq!(s, 200, "{path}: {v}");
    }
    let mut segs = Vec::new();
    segments(dir1.path(), &mut segs);
    assert!(!segs.is_empty());
    for seg in &segs {
        std::fs::rename(seg, seg.with_extension("moved")).unwrap();
        std::os::unix::fs::symlink(seg.with_extension("gone"), seg).unwrap();
    }
    for path in [&history, &turn] {
        let (s, v) = call(&api, "GET", path, Value::Null).await;
        let code = v["error"]["code"].as_str();
        assert_eq!((s, code), (500, Some("INTERNAL")), "{path}: {v}");
    }
    node1.halt("shard 1's leadership went".into());
    for path in [&history, &turn] {
        let (s, v) = call(&api, "GET", path, Value::Null).await;
        let code = v["error"]["code"].as_str();
        assert_eq!((s, code), (503, Some("NOT_LEADER")), "{path}: {v}");
    }
}

/// #1809: the caller and callee are both on shard 1. Follow the links
/// down from the caller and back up from the callee through shard 0's API.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_and_its_turn_links_stay_on_the_requested_shard() {
    let dir = tempfile::tempdir().unwrap();
    let two = two::Two::start(dir.path()).await;
    let api = Api::new(two.zero.clone()).with_shards(Arc::new(Shards {
        nodes: vec![two.zero.clone(), two.one.clone()],
        records: AtomicUsize::new(0),
    }));
    let counter = std::fs::read(format!("{}/counter.wasm", common::GUESTS)).unwrap();
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "trace a call".into(),
        ..Default::default()
    };
    let owner = || two.zero.local_operator_authority().unwrap();
    two.zero
        .deploy(&counter, audit.clone(), false, owner())
        .await
        .unwrap();
    two.copy().await;

    let (s, sent) = call(
        &api,
        "POST",
        "/v1/actors/counter/one-parent/messages",
        json!({"name": "call", "text": "counter/one-child increment", "reason": "test"}),
    )
    .await;
    assert_eq!(s, 200, "{sent}");
    let parent = sent["turn_id"].as_str().unwrap();
    assert!(parent.starts_with("main:1:"), "{sent}");

    // Only shard 0 knows this value, registered after both turns ran.
    two.zero
        .secret_set("op", b"increment".to_vec(), &audit, false, owner())
        .await
        .unwrap();
    let get = |path: String| {
        let api = &api;
        async move {
            let (s, v) = settled(api, "GET", &path, Value::Null).await;
            assert_eq!(s, 200, "{path}: {v}");
            v
        }
    };
    let root = get(format!("/v1/turns/{parent}")).await;
    assert_eq!(root["actor"], "counter/one-parent");
    let trace = get(format!("/v1/turns/{parent}/trace")).await;
    assert_eq!(trace["turn"]["turn_id"], parent);
    assert_eq!(trace["turn"]["lsn"], root["lsn"]);
    assert_eq!(trace["root"]["lsn"], root["lsn"]);
    assert_eq!(trace["root"]["root_id"], root["causal_key"]["root"]);
    let child = &trace["descendants"][0];
    assert_eq!(child["actor"], "counter/one-child", "{trace}");
    assert_eq!(
        child["input"]["summary"],
        "[secret:op] from counter/one-parent"
    );
    let id = child["turn_id"].as_str().unwrap();
    assert!(id.starts_with("main:1:"), "{child}");
    let turn = get(format!("/v1/turns/{id}")).await;
    assert_eq!(turn["actor"], child["actor"]);
    assert_eq!(turn["turn_id"], id);
    let trace = get(format!("/v1/turns/{id}/trace")).await;
    assert_eq!(trace["turn"]["turn_id"], id);
    assert_eq!(trace["turn"]["lsn"], turn["lsn"]);
    assert_eq!(trace["turn"]["input"], child["input"]);
    assert_eq!(trace["ancestors"][0]["turn_id"], parent);
    assert_eq!(trace["ancestors"][0]["lsn"], root["lsn"]);
    assert_eq!(trace["root"]["lsn"], root["lsn"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cross_shard_operator_send_retries_only_before_delivery() {
    use two::RunFault;

    let dir = tempfile::tempdir().unwrap();
    let two = two::Two::start(dir.path()).await;
    let api = Api::new(two.zero.clone()).with_shards(Arc::new(Shards {
        nodes: vec![two.zero.clone(), two.one.clone()],
        records: AtomicUsize::new(0),
    }));
    let counter = std::fs::read(format!("{}/counter.wasm", common::GUESTS)).unwrap();
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "deploy".into(),
        ..Default::default()
    };
    let authority = two.zero.local_operator_authority().unwrap();
    two.zero
        .deploy(&counter, audit, false, authority)
        .await
        .unwrap();
    two.copy().await;
    for (fault, key, code) in [
        (RunFault::LoseAnswer, "one-lost", Some("UNAVAILABLE")),
        (RunFault::Internal, "one-internal", Some("INTERNAL")),
        (RunFault::DuplicateAnswer, "one-duplicate", Some("INTERNAL")),
        (RunFault::NoLeader, "one-election", None),
    ] {
        let actor = format!("counter/{key}");
        *two.link.next_run_fault.lock().unwrap() = Some(fault);
        let (s, v) = call(
            &api,
            "POST",
            &format!("/v1/actors/{actor}/messages"),
            json!({"name": "increment", "reason": "test"}),
        )
        .await;
        let (hs, history) = settled(
            &api,
            "GET",
            &format!("/v1/actors/{actor}/history"),
            Value::Null,
        )
        .await;
        assert_eq!(hs, 200, "{history}");
        let turns = history["turns"].as_array().unwrap();
        assert_eq!(turns.len(), 1, "{actor}: {history}");
        assert_eq!(turns[0]["outcome"]["kind"], "committed");
        if let Some(code) = code {
            assert!(s >= 500, "{v}");
            assert_eq!(v["error"]["code"], code);
            assert!(
                v["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("may have run"),
                "{v}"
            );
            assert!(
                v["error"]["hint"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("kronik history {actor}")),
                "{v}"
            );
        } else {
            assert_eq!(s, 200, "{v}");
            assert_eq!(v["turn_id"], turns[0]["turn_id"]);
        }
        assert!(two.link.next_run_fault.lock().unwrap().is_none());
    }
}

/// #1237: a leader that refuses before enqueue did not run the turn. Its
/// `NOT_LEADER` is retried. A stopped node and a lookup failure are returned
/// as that error, not as "may have run".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_queue_refusal_is_not_reported_as_may_have_run() {
    use two::RunFault;

    let dir = tempfile::tempdir().unwrap();
    let two = two::Two::start(dir.path()).await;
    let api = Api::new(two.zero.clone()).with_shards(Arc::new(Shards {
        nodes: vec![two.zero.clone(), two.one.clone()],
        records: AtomicUsize::new(0),
    }));
    let counter = std::fs::read(format!("{}/counter.wasm", common::GUESTS)).unwrap();
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "deploy".into(),
        ..Default::default()
    };
    two.zero
        .deploy(
            &counter,
            audit,
            false,
            two.zero.local_operator_authority().unwrap(),
        )
        .await
        .unwrap();
    two.copy().await;

    let send = |key: &str| {
        let api = &api;
        let path = format!("/v1/actors/counter/{key}/messages");
        async move {
            call(
                api,
                "POST",
                &path,
                json!({"name": "increment", "reason": "test"}),
            )
            .await
        }
    };
    let absent = |node: &Arc<Node>, key: &str| {
        assert!(
            node.store().db().actor("counter", key).unwrap().is_none(),
            "{key} was queued"
        );
    };

    *two.link.next_run_fault.lock().unwrap() = Some(RunFault::NotOnShard);
    let (s, v) = send("one-moved").await;
    assert_eq!(s, 200, "{v}");
    assert!(two.link.next_run_fault.lock().unwrap().is_none());
    absent(&two.zero, "one-moved");
    let (hs, history) = settled(
        &api,
        "GET",
        "/v1/actors/counter/one-moved/history",
        Value::Null,
    )
    .await;
    assert_eq!(hs, 200, "{history}");
    assert_eq!(history["turns"].as_array().unwrap().len(), 1, "{history}");

    *two.link.next_run_fault.lock().unwrap() = Some(RunFault::NotQueued);
    let (s, v) = send("one-lookup").await;
    assert_eq!(s, 500, "{v}");
    assert_eq!(v["error"]["code"], "INTERNAL");
    assert_eq!(v["error"]["message"], "delivery lookup failed");
    assert!(
        !v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("may have run")
    );
    assert!(
        !v["error"]["hint"].as_str().unwrap().contains("history"),
        "{v}"
    );
    absent(&two.one, "one-lookup");

    // #1415: the blobs of the input could not be brought to the shard
    // before its turn was queued. Sending again runs the turn, once.
    *two.link.next_run_fault.lock().unwrap() = Some(RunFault::NotBrought);
    let (s, v) = send("one-blob").await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(v["error"]["code"], "UNAVAILABLE");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("bringing an input's blobs"), "{v}");
    assert!(!message.contains("may have run"), "{v}");
    assert!(
        !v["error"]["hint"].as_str().unwrap().contains("history"),
        "{v}"
    );
    absent(&two.one, "one-blob");
    let (s, v) = send("one-blob").await;
    assert_eq!(s, 200, "{v}");
    let (hs, history) = settled(
        &api,
        "GET",
        "/v1/actors/counter/one-blob/history",
        Value::Null,
    )
    .await;
    assert_eq!(hs, 200, "{history}");
    assert_eq!(history["turns"].as_array().unwrap().len(), 1, "{history}");

    two.one.halt("the log is full".into());
    let (s, v) = send("one-stopped").await;
    assert_eq!(s, 503, "{v}");
    assert_eq!(v["error"]["code"], "UNAVAILABLE");
    assert_eq!(v["error"]["message"], "the log is full");
    assert!(
        !v["error"]["hint"].as_str().unwrap().contains("history"),
        "{v}"
    );
    absent(&two.one, "one-stopped");
}

/// The status and the JSON answer of a request with the bearer `token`.
async fn call_as(api: &Api, token: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let r = api
        .handle(ApiRequest {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            body: body.to_string().into_bytes(),
            token_id: "tcp:test".into(),
            bearer: Some(token.into()),
        })
        .await;
    (r.status, serde_json::from_slice(&r.body).unwrap())
}

/// #1717: shard 0's API accepts an operator's send to an actor of shard 1,
/// and a resend of shard 1's dead letter, and the caller's token is revoked
/// before shard 1's node has the request. Shard 1 looks the token up before
/// it queues the turn: the request is `UNAUTHENTICATED`, and no turn runs.
/// A live token's send and resend still run there. A send revoked between
/// two tries is not tried again, even where shard 1's copy of the tokens
/// does not have the revocation yet. Nor is one revoked in shard 1's queue,
/// when the shard's leadership goes after that (#2029).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_revoked_before_another_shard_queues_its_request_stops_it() {
    let dir = tempfile::tempdir().unwrap();
    let two = two::Two::start(dir.path()).await;
    let counter = std::fs::read(format!("{}/counter.wasm", common::GUESTS)).unwrap();
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "deploy".into(),
        ..Default::default()
    };
    let authority = two.zero.local_operator_authority().unwrap();
    two.zero
        .deploy(&counter, audit, false, authority)
        .await
        .unwrap();
    two.copy().await;
    let path = dir.path().join("keys/tokens.db");
    let mut tokens = TokenStore::open_file(&path).unwrap();
    tokens
        .bind_before_any_issuer(two.zero.publication_domain())
        .unwrap();
    let tokens = Arc::new(tokens);
    // The member's copy, which shard 1's node checks the tokens in: the
    // leader of shard 0 reads it again before a change is answered.
    let copy = Arc::new(TokenCopy::new(path.clone()));
    let reload = copy.clone();
    tokens.replicate_with(Arc::new(move |_| {
        let read = reload.reload();
        Box::pin(async move { read })
    }));
    let operators = copy.clone();
    *two.link.operators.lock().unwrap() = Some(Arc::new(move |name, execution| {
        operators.authority(name, Scope::Operate, execution)
    }));
    let shards = Arc::new(BeforeResend(
        Arc::new(Shards {
            nodes: vec![two.zero.clone(), two.one.clone()],
            records: AtomicUsize::new(0),
        }),
        Mutex::new(None),
    ));
    let api = Arc::new(
        Api::new(two.zero.clone())
            .with_tokens(tokens.clone())
            .unwrap()
            .with_shards(shards.clone()),
    );
    let mut made = 0u8;
    let mut token = |name: &str| {
        made += 1;
        let change = Change {
            wall_ms: 0,
            by: "unix:uid=0",
            reason: "test",
        };
        let scopes = [Scope::Operate].into();
        let (_, secret) = tokens
            .create(name, scopes, [made; 32], &change, false)
            .unwrap();
        copy.reload().unwrap();
        secret.unwrap()
    };
    let revoke = |name: &str| -> BoxFuture<'static, ()> {
        let (api, path) = (api.clone(), format!("/v1/tokens/{name}/revoke"));
        Box::pin(async move {
            let (s, v) = call(&api, "POST", &path, json!({"reason": "revoked"})).await;
            assert_eq!(s, 200, "{v}");
        })
    };
    let message = json!({"name": "increment", "reason": "test"});
    let turns = |key: &str| two.one.store().db().actor("counter", key).unwrap();

    let live = token("live");
    let path = "/v1/actors/counter/one-live/messages";
    let (s, v) = call_as(&api, &live, "POST", path, message.clone()).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["turn_id"].as_str().unwrap().starts_with("main:1:"), "{v}");

    let send = token("send");
    *two.link.before_next_run.lock().unwrap() = Some(revoke("send"));
    let path = "/v1/actors/counter/one-send/messages";
    let (s, v) = call_as(&api, &send, "POST", path, message.clone()).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (401, Some("UNAUTHENTICATED")),
        "{v}"
    );
    assert!(two.link.before_next_run.lock().unwrap().is_none());
    assert!(turns("one-send").is_none(), "shard 1 ran the revoked send");

    // Shard 1's dead letter, resent with a token revoked on the way.
    let failed = send_fail(&api, "counter/one-dead").await;
    let dead = kronik_core::ids::TurnId::parse(&failed).unwrap().lsn;
    let resend = token("resend");
    *shards.1.lock().unwrap() = Some(revoke("resend"));
    let path = format!("/v1/dead-letters/{failed}/resend");
    let retry = json!({"reason": "retry"});
    let (s, v) = call_as(&api, &resend, "POST", &path, retry.clone()).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (401, Some("UNAUTHENTICATED")),
        "{v}"
    );
    assert!(shards.1.lock().unwrap().is_none());
    let letter = two.one.store().db().dead_letter(dead).unwrap().unwrap();
    assert_eq!(letter.resent_as, None, "shard 1 ran the revoked resend");
    assert_eq!(turns("one-dead").unwrap().turns, 1);

    let (s, v) = call_as(&api, &live, "POST", &path, retry).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["turn_id"].as_str().unwrap().starts_with("main:1:"), "{v}");

    // Shard 1's copy lags and takes every token; its leader does not take
    // the first try, after which the token is revoked.
    *two.link.operators.lock().unwrap() = Some(Arc::new(|_, execution| Ok(execution)));
    let retried = token("retried");
    *two.link.before_next_run.lock().unwrap() = Some(revoke("retried"));
    *two.link.next_run_fault.lock().unwrap() = Some(two::RunFault::NoLeader);
    let path = "/v1/actors/counter/one-retried/messages";
    let (s, v) = call_as(&api, &retried, "POST", path, message.clone()).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (401, Some("UNAUTHENTICATED")),
        "{v}"
    );
    assert!(two.link.next_run_fault.lock().unwrap().is_none());
    assert!(
        turns("one-retried").is_none(),
        "the revoked send went again"
    );

    let queued = token("queued");
    let drain = two.one.drain(std::time::Duration::from_secs(20));
    let _drain = drain.await.unwrap();
    let path = "/v1/actors/counter/one-queued/messages";
    let next_dir = tempfile::tempdir().unwrap();
    let next = two.another_one(next_dir.path()).await;
    let leadership_goes = async {
        let actor = ActorRef::parse("counter/one-queued").unwrap();
        two::until("the send is queued", || two.one.queued_jobs(&actor) == 1).await;
        revoke("queued").await;
        two.link.replace(1, &next);
        two.one.halt("shard 1's leadership went".into());
    };
    let sent = call_as(&api, &queued, "POST", path, message);
    let ((s, v), ()) = tokio::join!(sent, leadership_goes);
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (401, Some("UNAUTHENTICATED")),
        "{v}"
    );
    let ran = next.store().db().actor("counter", "one-queued").unwrap();
    assert!(ran.is_none(), "the next leader ran the revoked send");
}

/// Sends `fail` to `actor` as the local operator: its turn fails, and the
/// message is a dead letter. Returns the turn's id.
async fn send_fail(api: &Api, actor: &str) -> String {
    let v = send(api, actor, "fail").await;
    assert_eq!(v["outcome"]["kind"], "failed", "{v}");
    v["turn_id"].as_str().unwrap().to_owned()
}

/// #1427: shard 1's leader loses the shard with an operator's message
/// queued behind a turn whose record is in its log. The queued message did
/// not begin: it goes to the next leader and runs there once. The turn
/// ahead of it may have run, says so, and is not sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_queued_when_the_leadership_goes_runs_on_the_next_leader() {
    queued_when_the_leadership_goes(None).await;
}

/// #2029: the same when shard 1's log stops before the member halts the
/// node, as the leadership went or its storage failed. The worker of the turn
/// ahead answers that turn and takes the queued message, whose next try still
/// meets the stopped node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_taken_before_the_member_halts_the_node_runs_on_the_next_leader() {
    use kronik_log::Stop;

    for stop in [
        Stop::LostLeadership("shard 1's leadership went".into()),
        Stop::Failed("shard 1's disk failed".into()),
    ] {
        queued_when_the_leadership_goes(Some(stop)).await;
    }
}

/// `log_stops` is why shard 1's log stops before its member halts the node.
async fn queued_when_the_leadership_goes(log_stops: Option<kronik_log::Stop>) {
    let (leader, replication) = leader::Leader::new();
    let replication = log_stops.as_ref().map(|_| replication);
    let (dir, next_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (armed, reached) = (dir.path().join("armed"), dir.path().join("reached"));
    let hold = kronik_sched::TestHold {
        point: kronik_sched::HoldPoint::RecordAppended,
        armed: armed.clone(),
        reached: reached.clone(),
    };
    let two = two::Two::start_holding(dir.path(), None, Some(hold), replication).await;
    let api = Arc::new(Api::new(two.zero.clone()).with_shards(Arc::new(Shards {
        nodes: vec![two.zero.clone(), two.one.clone()],
        records: AtomicUsize::new(0),
    })));
    let counter = std::fs::read(format!("{}/counter.wasm", common::GUESTS)).unwrap();
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "deploy".into(),
        ..Default::default()
    };
    let authority = two.zero.local_operator_authority().unwrap();
    two.zero
        .deploy(&counter, audit, false, authority)
        .await
        .unwrap();
    two.copy().await;

    let actor = "counter/one-halt";
    let send = || {
        let api = api.clone();
        tokio::spawn(async move {
            let path = format!("/v1/actors/{actor}/messages");
            call(
                &api,
                "POST",
                &path,
                json!({"name": "increment", "reason": "test"}),
            )
            .await
        })
    };
    std::fs::write(&armed, b"").unwrap();
    let appended = send();
    two::until("the first turn's record is appended", || reached.exists()).await;
    let queued = send();
    let one = ActorRef::parse(actor).unwrap();
    two::until("the second message is queued", || {
        two.one.queued_jobs(&one) == 1
    })
    .await;

    let next = two.another_one(next_dir.path()).await;
    if let Some(stop) = log_stops {
        let next_run = &two.link.before_next_run;
        *next_run.lock().unwrap() = Some(Box::pin(async {}));
        leader.commits.send(Err(stop)).unwrap();
        for _ in 0..2 {
            let tried = || next_run.lock().unwrap().is_none();
            two::until("another try", || tried() || queued.is_finished()).await;
            *next_run.lock().unwrap() = Some(Box::pin(async {}));
        }
    }
    two.link.replace(1, &next);
    two.one.halt("shard 1's leadership went".into());

    let (s, v) = queued.await.unwrap();
    assert_eq!(s, 200, "{v}");
    let (s, v) = appended.await.unwrap();
    assert_eq!(s, 503, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("may have run"),
        "{v}"
    );
    assert!(
        v["error"]["hint"]
            .as_str()
            .unwrap()
            .contains(&format!("kronik history {actor}")),
        "{v}"
    );
    let after = Api::new(two.zero.clone()).with_shards(Arc::new(Shards {
        nodes: vec![two.zero.clone(), next.clone()],
        records: AtomicUsize::new(0),
    }));
    let path = format!("/v1/actors/{actor}/history");
    let (hs, history) = settled(&after, "GET", &path, Value::Null).await;
    assert_eq!(hs, 200, "{history}");
    let turns = history["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 1, "{history}");
    assert_eq!(turns[0]["outcome"]["kind"], "committed");
    std::fs::remove_file(&armed).unwrap();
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

/// The `--source` values that the CLI reference's synopses of
/// `kronik events list` and `kronik events tail` name, `actor-N` for a
/// shard above 0. The OpenAPI document names the same, and the event feed
/// serves those and only those (#2070).
fn documented_sources() -> Vec<&'static str> {
    const REFERENCE: &str = include_str!("../../../docs/reference/cli.md");
    let synopsis = |command: &str| -> Vec<&'static str> {
        let (_, after) = REFERENCE
            .split_once(&format!("`kronik events {command} [--source "))
            .unwrap();
        after.split_once(']').unwrap().0.split('|').collect()
    };
    let list = synopsis("list");
    assert_eq!(list, synopsis("tail"));
    list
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
    // A full last page has no `next` (#1362), and a shard with more than
    // its page gives one.
    let (_, v) = call(&api, "GET", "/v1/actors?limit=4", Value::Null).await;
    assert_eq!(ids(&v["actors"], "actor").len(), 4);
    assert_eq!(v["next"], Value::Null, "{v}");
    let (_, v) = call(&api, "GET", "/v1/actors?limit=1", Value::Null).await;
    assert_eq!(v["next"], "counter/a", "{v}");
    let path = "/v1/actors?kind=counter&after=counter/a&limit=2";
    let (_, v) = call(&api, "GET", path, Value::Null).await;
    assert_eq!(ids(&v["actors"], "actor"), ["counter/b", "counter/c"]);
    assert_eq!(v["next"], "counter/c");

    // Dead letters: shard 0's, then shard 1's; a page goes on after the
    // last id it showed, on whichever shard that is.
    let (s, v) = settled(&api, "GET", "/v1/dead-letters", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        ids(&v["dead_letters"], "id"),
        [failed0.as_str(), &failed1, &failed2]
    );
    assert_eq!(v["next"], Value::Null, "{v}");
    let (_, v) = settled(&api, "GET", "/v1/dead-letters?limit=2", Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed0.as_str(), &failed1]);
    assert_eq!(v["next"], failed1.as_str(), "{v}");
    let from = format!("/v1/dead-letters?limit=1&from={failed1}");
    let (_, page) = settled(&api, "GET", &from, Value::Null).await;
    assert_eq!(page["dead_letters"], json!([v["dead_letters"][1]]));
    assert_eq!(page["next"], failed1.as_str());
    let from = format!("/v1/dead-letters?from={failed2}");
    let (_, last) = settled(&api, "GET", &from, Value::Null).await;
    let after = format!("/v1/dead-letters?limit=2&after={failed1}");
    let (_, v) = settled(&api, "GET", &after, Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed2.as_str()]);
    assert_eq!(v["next"], Value::Null, "{v}");
    assert_eq!(last, v);
    // `next` follows a page that ends with the last of one shard's while a
    // later shard has more, and not a full page that ends the list (#1362).
    let (_, v) = settled(&api, "GET", "/v1/dead-letters?limit=1", Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed0.as_str()]);
    assert_eq!(v["next"], failed0.as_str(), "{v}");
    let (_, v) = settled(&api, "GET", "/v1/dead-letters?limit=3", Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id").len(), 3);
    assert_eq!(v["next"], Value::Null, "{v}");
    let after = format!("/v1/dead-letters?after={failed0}");
    let (_, v) = settled(&api, "GET", &after, Value::Null).await;
    assert_eq!(ids(&v["dead_letters"], "id"), [failed1.as_str(), &failed2]);
    for cursor in ["after=main:2:1", "from=main:2:1", "from=elsewhere:1:1"] {
        let path = format!("/v1/dead-letters?{cursor}");
        let (s, v) = settled(&api, "GET", &path, Value::Null).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (404, Some("TURN_NOT_FOUND")),
            "{v}"
        );
    }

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

    let documented = documented_sources();
    let (s, openapi) = call(&api, "GET", "/v1/openapi.json", Value::Null).await;
    assert_eq!(s, 200, "{openapi}");
    let described = openapi["paths"]["/v1/events"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "source")
        .and_then(|p| p["description"].as_str())
        .unwrap();
    let named: Vec<_> = described
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| w.starts_with("actor-") || *w == "metadata")
        .collect();
    assert_eq!(named, documented, "{described}");
    for source in ["actor-native", "actor-0", "actor-1", "metadata"] {
        let listed = documented.contains(&source)
            || documented.contains(&"actor-N")
                && source
                    .strip_prefix("actor-")
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| n > 0);
        let path = format!("/v1/events?source={source}&limit=1");
        let (s, v) = settled(&api, "GET", &path, Value::Null).await;
        if listed {
            assert_eq!(s, 200, "{source}: {v}");
        } else {
            assert_eq!(
                (s, v["error"]["code"].as_str()),
                (400, Some("BAD_REQUEST")),
                "{source}: {v}"
            );
        }
    }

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

/// A resend of another shard's dead letter answers with its outcome
/// message scrubbed of shard 0's secrets, the cluster's only secret store,
/// as a local resend does (#1358).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resend_on_another_shard_answers_scrubbed() {
    const SECRET: &str = "sesame-1358-shard";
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
    let local1 = Api::new(node1.clone());
    let (s, v) = call(
        &local1,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    // Rejected with "unknown operation <name>" before the name is a secret.
    let dead = send(&local1, "counter/b", SECRET).await;
    let dead = dead["turn_id"].as_str().unwrap();
    let api = Api::new(node0.clone()).with_shards(Arc::new(Shards {
        nodes: vec![node0.clone(), node1.clone()],
        records: AtomicUsize::new(0),
    }));
    let (s, v) = call(
        &api,
        "PUT",
        "/v1/secrets/word",
        json!({"text": SECRET, "reason": "register scrub value"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = settled(&api, "GET", "/v1/dead-letters", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let from = format!("/v1/dead-letters?from={dead}");
    let (s, page) = settled(&api, "GET", &from, Value::Null).await;
    assert_eq!(s, 200, "{page}");
    assert_eq!(page, v);
    assert!(!page.to_string().contains(SECRET), "{page}");
    let resend = format!("/v1/dead-letters/{dead}/resend");
    let (s, v) = call(&api, "POST", &resend, json!({"reason": "retry"})).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["turn_id"].as_str().unwrap().starts_with("main:1:"), "{v}");
    assert_eq!(
        v["outcome"]["message"], "unknown operation [secret:word]",
        "{v}"
    );
    assert!(!v.to_string().contains(SECRET), "{v}");
}

/// #2150: shard 1's node built an output matcher from the whole inventory
/// shard 0 sends, for every read of one of its actors. It keeps one while
/// the names and values sent are the same: fifty reads build at most one,
/// and none when a change leaves the inventory as it was, as the delete
/// does, whose value stays in it. A secret set, set again or deleted on
/// shard 0 is in the scrub of the next read, which is the scrub of shard
/// 0's own answer for the same bytes.
#[tokio::test]
async fn reads_of_another_shard_under_one_inventory_compile_one_matcher() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use kronik_effects::http::output_compiles_on_thread;

    fn stored(inspect: &Value) -> String {
        let state = inspect["state"].as_array().unwrap();
        let entry = state.iter().find(|e| e["key"] == "stored").unwrap();
        let bytes = STANDARD.decode(entry["base64"].as_str().unwrap()).unwrap();
        String::from_utf8(bytes).unwrap()
    }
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
    let (local, remote) = (Api::new(node0.clone()), Api::new(node1.clone()));
    for (owner, actor) in [(&local, "counter/zero"), (&remote, "counter/one")] {
        let deploy = json!({"wasm_base64": wasm("counter"), "reason": "deploy"});
        let (s, v) = call(owner, "POST", "/v1/deployments", deploy).await;
        assert_eq!(s, 200, "{v}");
        let store = json!({
            "name": "store",
            "base64": STANDARD.encode("alpha-2150 beta-2150 gamma-2150"),
            "reason": "retain the bytes"
        });
        let path = format!("/v1/actors/{actor}/messages");
        let (s, v) = call(owner, "POST", &path, store).await;
        assert_eq!(s, 200, "{v}");
    }
    let api = Api::new(node0.clone()).with_shards(Arc::new(Shards {
        nodes: vec![node0, node1],
        records: AtomicUsize::new(0),
    }));

    for (method, name, body, scrubbed) in [
        (
            "PUT",
            "first",
            json!({"text": "alpha-2150", "reason": "add"}),
            "[secret:first] beta-2150 gamma-2150",
        ),
        (
            "PUT",
            "second",
            json!({"text": "beta-2150", "reason": "add another"}),
            "[secret:first] [secret:second] gamma-2150",
        ),
        (
            "PUT",
            "first",
            json!({"text": "gamma-2150", "reason": "update"}),
            "[secret:first] [secret:second] [secret:first]",
        ),
        (
            "DELETE",
            "second",
            json!({"reason": "retire"}),
            "[secret:first] [secret:second] [secret:first]",
        ),
    ] {
        let (s, v) = call(&api, method, &format!("/v1/secrets/{name}"), body).await;
        assert_eq!(s, 200, "{method} {name}: {v}");
        let (s, own) = settled(&api, "GET", "/v1/actors/counter/zero", Value::Null).await;
        assert_eq!(s, 200, "{method} {name}: {own}");
        assert_eq!(stored(&own), scrubbed, "{method} {name}");

        let before = output_compiles_on_thread();
        for _ in 0..50 {
            let (s, v) = settled(&api, "GET", "/v1/actors/counter/one", Value::Null).await;
            assert_eq!(s, 200, "{method} {name}: {v}");
            assert_eq!(stored(&v), scrubbed, "{method} {name}");
        }
        let built = output_compiles_on_thread() - before;
        assert!(built <= 1, "{method} {name}: {built} matchers built");
    }
}

/// A resend of another shard's dead letter whose reply is over the JSON
/// output limit says that its turn has run, as a local resend does: the
/// shard's node answers so, and shard 0 passes the answer on (#1716).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resend_on_another_shard_over_the_output_limit_says_its_turn_has_run() {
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
    let local1 = Api::new(node1.clone());
    let (s, v) = call(
        &local1,
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm("counter"), "reason": "deploy"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    // Under the default limits the reply fails its turn: a dead letter.
    let big = json!({
        "name": "big",
        "text": common::OVER_OUTPUT_LIMIT.to_string(),
        "reason": "test",
    });
    let (s, v) = call(&local1, "POST", "/v1/actors/counter/b/messages", big).await;
    assert_eq!(s, 200, "{v}");
    assert_ne!(v["outcome"]["kind"], "committed", "{v}");
    let dead = v["turn_id"].as_str().unwrap().to_owned();
    common::room_for_big_replies(&local1).await;
    let api = Api::new(node0.clone()).with_shards(Arc::new(Shards {
        nodes: vec![node0.clone(), node1.clone()],
        records: AtomicUsize::new(0),
    }));
    let (s, v) = settled(&api, "GET", "/v1/dead-letters", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let resend = format!("/v1/dead-letters/{dead}/resend");
    let turn = common::resend_over_output_limit(&api, &resend).await;
    assert!(turn.starts_with("main:1:"), "{turn}");
    let (s, history) = call(&local1, "GET", "/v1/actors/counter/b/history", Value::Null).await;
    assert_eq!(s, 200, "{history}");
    let turns = history["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 2, "{history}");
    let listed = turns.iter().find(|t| t["turn_id"] == *turn);
    assert_eq!(listed.unwrap()["outcome"]["kind"], "committed", "{history}");
}

/// #1621: the blobs an actor of another shard holds are listed by that
/// shard's node, a page at a time, with the subject only for `pii:read`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_actor_of_another_shard_lists_its_blobs() {
    let (dir0, dir1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut nodes = Vec::new();
    for (shard, dir) in [(0, &dir0), (1, &dir1)] {
        let config = NodeConfig {
            shard,
            blobs: Some(BlobsConfig::default()),
            ..NodeConfig::default()
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let node = start_local(env, dir.path(), config).await.unwrap();
        let local = Api::new(node.clone());
        let deploy = json!({"wasm_base64": wasm("media"), "reason": "deploy"});
        let (s, v) = call(&local, "POST", "/v1/deployments", deploy).await;
        assert_eq!(s, 200, "{v}");
        nodes.push((node, local));
    }
    let put = |size: u32| {
        let name = format!("put?size={size}");
        json!({"name": name, "subject": "user:1", "reason": "put"})
    };
    let messages = "/v1/actors/media/one-a/messages";
    for size in [3000, 2000] {
        let (s, v) = call(&nodes[1].1, "POST", messages, put(size)).await;
        assert_eq!(s, 200, "{v}");
    }
    let (s, v) = call(
        &nodes[0].1,
        "POST",
        "/v1/actors/media/a/messages",
        put(1000),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let shards = Arc::new(Shards {
        nodes: nodes.iter().map(|(node, _)| node.clone()).collect(),
        records: AtomicUsize::new(0),
    });
    let node0 = nodes[0].0.clone();
    let api = Api::new(node0.clone()).with_shards(shards.clone());

    let (s, v) = settled(&api, "GET", "/v1/actors/media/one-a", Value::Null).await;
    assert_eq!((s, &v["blobs"]["held"]), (200, &json!(2)), "{v}");
    let list = "/v1/actors/media/one-a/blobs";
    let (s, all) = call(&api, "GET", list, Value::Null).await;
    assert_eq!(s, 200, "{all}");
    let (_, local) = call(&nodes[1].1, "GET", list, Value::Null).await;
    assert_eq!(all, local);
    assert_eq!(all["blobs"].as_array().unwrap().len(), 2, "{all}");
    assert_eq!(all["next"], Value::Null, "{all}");
    for b in all["blobs"].as_array().unwrap() {
        assert!(b["hash"].as_str().unwrap().starts_with("b3s:"), "{all}");
        assert_eq!(b["subject"], "user:1", "{all}");
    }
    let mut sizes: Vec<u64> = all["blobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["size"].as_u64().unwrap())
        .collect();
    sizes.sort();
    assert_eq!(sizes, [2000, 3000], "{all}");
    let (s, page) = call(&api, "GET", &format!("{list}?limit=1"), Value::Null).await;
    assert_eq!(s, 200, "{page}");
    let next = page["next"].as_str().unwrap();
    assert_eq!(ids(&page["blobs"], "hash"), [next], "{page}");
    let (_, rest) = call(&api, "GET", &format!("{list}?after={next}"), Value::Null).await;
    assert_eq!(rest["blobs"], json!([all["blobs"][1].clone()]), "{rest}");
    assert_eq!(rest["next"], Value::Null, "{rest}");

    // Without `pii:read` the holds come without their subject.
    let reader = Api::new(node0.clone())
        .with_shards(shards)
        .with_authenticator(Arc::new(common::Reader(node0.clone())));
    let (s, v) = call(&reader, "GET", list, Value::Null).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(ids(&v["blobs"], "hash"), ids(&all["blobs"], "hash"), "{v}");
    assert!(
        v["blobs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["subject"].is_null()),
        "{v}"
    );

    let (s, v) = call(&api, "GET", "/v1/actors/media/a/blobs", Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let (_, local) = call(&nodes[0].1, "GET", "/v1/actors/media/a/blobs", Value::Null).await;
    assert_eq!(v, local);
    assert_eq!(v["blobs"][0]["size"], 1000, "{v}");
}

/// #1622: a blob that only shard 1's store has is inspected and read
/// through shard 0's API, from shard 1's node; a subject's blob still needs
/// `pii:read` for its subject and bytes, a hash no shard knows is still
/// `BLOB_NOT_FOUND`, and shard 0's own blobs are read as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_only_another_shard_stores_is_inspected_and_read() {
    let (dir0, dir1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut nodes = Vec::new();
    for (shard, dir) in [(0, &dir0), (1, &dir1)] {
        let config = NodeConfig {
            shard,
            blobs: Some(BlobsConfig::default()),
            ..NodeConfig::default()
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let node = start_local(env, dir.path(), config).await.unwrap();
        let local = Arc::new(Api::new(node.clone()));
        let deploy = json!({"wasm_base64": wasm("media"), "reason": "deploy"});
        let (s, v) = call(&local, "POST", "/v1/deployments", deploy).await;
        assert_eq!(s, 200, "{v}");
        nodes.push((node, local));
    }
    for (i, actor, size) in [(1, "one-a", 3000), (0, "a", 1000)] {
        let name = format!("put?size={size}");
        let put = json!({"name": name, "subject": "user:1", "reason": "put"});
        let path = format!("/v1/actors/media/{actor}/messages");
        let (s, v) = call(&nodes[i].1, "POST", &path, put).await;
        assert_eq!(s, 200, "{v}");
    }
    let shards = Arc::new(Shards {
        nodes: nodes.iter().map(|(node, _)| node.clone()).collect(),
        records: AtomicUsize::new(0),
    });
    let node0 = nodes[0].0.clone();
    let api = Arc::new(Api::new(node0.clone()).with_shards(shards.clone()));
    let hash_of = |v: &Value| v["blobs"][0]["hash"].as_str().unwrap().to_owned();
    let (_, held) = settled(&api, "GET", "/v1/actors/media/one-a/blobs", Value::Null).await;
    let (hash, inspect) = (hash_of(&held), format!("/v1/blobs/{}", hash_of(&held)));

    // Shard 0's node alone does not know it; through the API, shard 1's
    // node answers.
    let (s, v) = call(&nodes[0].1, "GET", &inspect, Value::Null).await;
    assert_eq!(
        (s, &v["error"]["code"]),
        (404, &json!("BLOB_NOT_FOUND")),
        "{v}"
    );
    let (s, v) = call(&api, "GET", &inspect, Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let (_, local) = call(&nodes[1].1, "GET", &inspect, Value::Null).await;
    assert_eq!(v, local);
    assert_eq!(
        (&v["state"], &v["size"], &v["subject"]),
        (&json!("live"), &json!(3000), &json!("user:1")),
        "{v}"
    );
    assert!(
        v["roots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["kind"] == "held" && r["actor"] == "media/one-a"),
        "{v}"
    );
    let (s, v) = call(&api, "GET", &format!("{inspect}?verify=true"), Value::Null).await;
    assert_eq!((s, &v["verified"]), (200, &json!(true)), "{v}");

    let unknown = format!("b3:{}", "ab".repeat(32));
    let (s, v) = call(&api, "GET", &format!("/v1/blobs/{unknown}"), Value::Null).await;
    assert_eq!(
        (s, &v["error"]["code"]),
        (404, &json!("BLOB_NOT_FOUND")),
        "{v}"
    );

    let (_, mine) = call(&api, "GET", "/v1/actors/media/a/blobs", Value::Null).await;
    let own = hash_of(&mine);
    let (s, v) = call(&api, "GET", &format!("/v1/blobs/{own}"), Value::Null).await;
    let (_, local) = call(&nodes[0].1, "GET", &format!("/v1/blobs/{own}"), Value::Null).await;
    assert_eq!((s, &v), (200, &local));
    assert_eq!(v["size"], 1000, "{v}");

    // Without `pii:read` the subject stays null.
    let reader = Arc::new(
        Api::new(node0.clone())
            .with_shards(shards)
            .with_authenticator(Arc::new(common::Reader(node0.clone()))),
    );
    let (s, v) = call(&reader, "GET", &inspect, Value::Null).await;
    assert_eq!(
        (s, &v["subject"], &v["size"]),
        (200, &Value::Null, &json!(3000)),
        "{v}"
    );

    #[cfg(feature = "server")]
    {
        let (s, bytes) = download(&api, &hash).await;
        assert_eq!(s, 200, "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(bytes.len(), 3000);
        assert_eq!(bytes, download(&nodes[1].1, &hash).await.1);
        // A subject's bytes need `pii:read`.
        let (s, body) = download(&reader, &hash).await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (s, &v["error"]["code"]),
            (403, &json!("SCOPE_MISSING")),
            "{v}"
        );
        assert!(
            v["error"]["message"].as_str().unwrap().contains("pii:read"),
            "{v}"
        );
        // The refusal does not name the subject either (#1713).
        assert!(!v.to_string().contains("user:1"), "{v}");
        let (s, body) = download(&api, &unknown).await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (s, &v["error"]["code"]),
            (404, &json!("BLOB_NOT_FOUND")),
            "{v}"
        );
        let (s, bytes) = download(&api, &own).await;
        assert_eq!((s, bytes.len()), (200, 1000));
        assert_eq!(bytes, download(&nodes[0].1, &own).await.1);
    }
    #[cfg(not(feature = "server"))]
    let _ = hash;
}

/// #1714: a loose file on one shard does not hide a shard that has no
/// leader. Shard 1 has one blob's index row and another's loose file only,
/// and shard 2 has no leader. Inspect and get of the loose file's hash are
/// `NOT_LEADER`, since shard 2 may have its row; they answered with the
/// loose file and with `BLOB_NOT_FOUND`. The blob whose row shard 1 has is
/// still inspected and read. With every shard answering, inspect still
/// answers with the loose file, and get is still `BLOB_NOT_FOUND`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loose_file_does_not_hide_a_shard_without_a_leader() {
    let (dir0, dir1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut nodes = Vec::new();
    for (shard, dir) in [(0, &dir0), (1, &dir1)] {
        let config = NodeConfig {
            shard,
            blobs: Some(BlobsConfig::default()),
            ..NodeConfig::default()
        };
        let env = Env::real(tokio::runtime::Handle::current());
        let node = start_local(env, dir.path(), config).await.unwrap();
        let local = Arc::new(Api::new(node.clone()));
        let deploy = json!({"wasm_base64": wasm("media"), "reason": "deploy"});
        let (s, v) = call(&local, "POST", "/v1/deployments", deploy).await;
        assert_eq!(s, 200, "{v}");
        nodes.push((node, local));
    }
    // On shard 1, media/one-a puts a blob, which gets its index row, and
    // media/one-b writes one and fails its turn: a loose file, with no row.
    let one = &nodes[1].1;
    for (actor, name) in [("one-a", "put?size=3000"), ("one-b", "fail-after-write")] {
        let path = format!("/v1/actors/media/{actor}/messages");
        let body = json!({"name": name, "reason": "write"});
        call(one, "POST", &path, body).await;
    }
    let (_, held) = settled(one, "GET", "/v1/actors/media/one-a/blobs", Value::Null).await;
    let row = held["blobs"][0]["hash"].as_str().unwrap().to_owned();
    let (_, plan) = settled(one, "GET", "/v1/blobs/gc", Value::Null).await;
    let loose: Vec<&Value> = plan["blobs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["reason"] == "loose")
        .collect();
    assert_eq!(loose.len(), 1, "{plan}");
    let loose = loose[0]["hash"].as_str().unwrap().to_owned();
    let inspect = |hash: &str| format!("/v1/blobs/{hash}");

    // Shard 0's node knows neither hash; shard 1's has the loose file.
    let (s, v) = settled(&nodes[0].1, "GET", &inspect(&loose), Value::Null).await;
    assert_eq!(
        (s, &v["error"]["code"]),
        (404, &json!("BLOB_NOT_FOUND")),
        "{v}"
    );
    let (s, loose_on_one) = call(one, "GET", &inspect(&loose), Value::Null).await;
    assert_eq!(
        (s, &loose_on_one["state"]),
        (200, &json!("loose")),
        "{loose_on_one}"
    );

    let shards = Arc::new(Shards {
        nodes: nodes.iter().map(|(node, _)| node.clone()).collect(),
        records: AtomicUsize::new(0),
    });
    let node0 = nodes[0].0.clone();
    let answering = Arc::new(Api::new(node0.clone()).with_shards(shards.clone()));
    let leaderless = Arc::new(Api::new(node0).with_shards(Arc::new(Leaderless(shards))));

    // Every shard answered: the loose file is the inspection.
    let (s, v) = settled(&answering, "GET", &inspect(&loose), Value::Null).await;
    assert_eq!((s, &v), (200, &loose_on_one));
    // Shard 2 could not say whether it has the row.
    let (s, v) = settled(&leaderless, "GET", &inspect(&loose), Value::Null).await;
    assert_eq!((s, &v["error"]["code"]), (503, &json!("NOT_LEADER")), "{v}");
    // A row on a shard that answered is the answer all the same.
    let (s, v) = call(&leaderless, "GET", &inspect(&row), Value::Null).await;
    let (_, local) = call(one, "GET", &inspect(&row), Value::Null).await;
    assert_eq!((s, &v), (200, &local));
    assert_eq!(
        (&v["state"], &v["size"]),
        (&json!("live"), &json!(3000)),
        "{v}"
    );

    #[cfg(feature = "server")]
    {
        // get fails as inspect does, not with BLOB_NOT_FOUND.
        let (s, body) = download(&leaderless, &loose).await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!((s, &v["error"]["code"]), (503, &json!("NOT_LEADER")), "{v}");
        // Every shard answered: a loose file has no row to serve it with.
        let (s, body) = download(&answering, &loose).await;
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            (s, &v["error"]["code"]),
            (404, &json!("BLOB_NOT_FOUND")),
            "{v}"
        );
        let (s, bytes) = download(&leaderless, &row).await;
        assert_eq!((s, bytes.len()), (200, 3000));
        assert_eq!(bytes, download(one, &row).await.1);
    }
}

/// #1713: a sealed blob whose key the keystore lacks is `KEYSTORE_INCOMPLETE`
/// on inspect with `verify` and on a download, on its own shard and through
/// shard 0's API, with the code's hint; neither names the subject to a
/// caller without `pii:read`.
#[test]
fn a_sealed_blob_without_its_key_does_not_name_its_subject() {
    let (dir0, dir1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    };
    let start = |shard: u32, dir: std::path::PathBuf| async move {
        let config = NodeConfig {
            shard,
            blobs: Some(BlobsConfig::default()),
            ..NodeConfig::default()
        };
        let env = Env::real(tokio::runtime::Handle::current());
        start_local(env, &dir, config).await.unwrap()
    };
    // With privacy mode on, media/one-a seals a blob of user:1 on shard 1.
    // Dropping the runtime drops the node: a crash.
    let hash = runtime().block_on(async {
        let api = Api::new(start(1, dir1.path().to_path_buf()).await);
        for (path, body) in [
            (
                "/v1/deployments",
                json!({"wasm_base64": wasm("media"), "reason": "deploy"}),
            ),
            ("/v1/privacy/mode", json!({"mode": "on", "reason": "seal"})),
            (
                "/v1/actors/media/one-a/messages",
                json!({"name": "put?size=3000", "subject": "user:1", "reason": "put"}),
            ),
        ] {
            let (s, v) = settled(&api, "POST", path, body).await;
            assert_eq!(s, 200, "{path}: {v}");
        }
        let (_, held) = settled(&api, "GET", "/v1/actors/media/one-a/blobs", Value::Null).await;
        let hash = held["blobs"][0]["hash"].as_str().unwrap().to_owned();
        let (_, v) = settled(&api, "GET", &format!("/v1/blobs/{hash}"), Value::Null).await;
        assert_eq!(v["sealed"], true, "{v}");
        hash
    });
    // The keystore is lost (not erased): the subject's key is missing.
    for entry in std::fs::read_dir(dir1.path().join("keys")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("keystore.db"))
        {
            std::fs::remove_file(path).unwrap();
        }
    }
    runtime().block_on(async {
        let node0 = start(0, dir0.path().to_path_buf()).await;
        let node1 = start(1, dir1.path().to_path_buf()).await;
        let shards = Arc::new(Shards {
            nodes: vec![node0.clone(), node1.clone()],
            records: AtomicUsize::new(0),
        });
        let reader = |node: &Arc<Node>| {
            Arc::new(
                Api::new(node.clone())
                    .with_shards(shards.clone())
                    .with_authenticator(Arc::new(common::Reader(node.clone()))),
            )
        };
        let admin = Arc::new(Api::new(node0.clone()).with_shards(shards.clone()));
        let inspect = format!("/v1/blobs/{hash}?verify=true");
        for (who, api, pii) in [
            ("a reader on shard 1", reader(&node1), false),
            ("a reader through shard 0", reader(&node0), false),
            ("pii:read through shard 0", admin, true),
        ] {
            let (s, v) = settled(&api, "GET", &inspect, Value::Null).await;
            let subject = if pii { json!("user:1") } else { Value::Null };
            assert_eq!(
                (s, &v["subject"], &v["verified"]),
                (200, &subject, &json!(false)),
                "{who}: {v}"
            );
            let error = v["verify_error"].as_str().unwrap();
            assert!(error.starts_with("KEYSTORE_INCOMPLETE"), "{who}: {v}");
            assert!(pii || !v.to_string().contains("user:1"), "{who}: {v}");
            #[cfg(feature = "server")]
            {
                let (s, body) = download(&api, &hash).await;
                let v: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    (s, &v["error"]["code"], &v["error"]["hint"]),
                    (
                        409,
                        &json!("KEYSTORE_INCOMPLETE"),
                        &json!(kronik_core::error::ErrorCode::KeystoreIncomplete.hint())
                    ),
                    "{who}: {v}"
                );
                assert!(pii || !v.to_string().contains("user:1"), "{who}: {v}");
            }
        }
    });
}

/// The status and the body of `kronik blobs get <hash>` through `api`.
#[cfg(feature = "server")]
async fn download(api: &Arc<Api>, hash: &str) -> (u16, Vec<u8>) {
    use http_body_util::BodyExt as _;
    let request = kronik_api::ApiRequest {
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

/// Opens a connection to `room/<key>` and attaches a client to it.
async fn open(two: &two::Two, key: &str) -> (String, Arc<RecordingTransport>) {
    let actor = ActorRef {
        kind: "room".into(),
        key: key.into(),
    };
    let request = pb::HttpInput {
        method: "GET".into(),
        path: format!("/room/{key}/ws"),
        query: format!("user={key}"),
        params: vec![pb::Param {
            name: "key".into(),
            value: key.into(),
            sealed_value: None,
        }],
        route: "/room/{key}/ws".into(),
        ..Default::default()
    };
    let protocol = pb::ConnectionProtocol::Websocket;
    let (id, waiter) = two
        .zero
        .connection_open(actor, request, protocol, None, None, false)
        .unwrap();
    assert!(waiter.wait().await.unwrap().committed());
    let transport = RecordingTransport::attach(two.zero.hub(), &id).unwrap();
    (id, transport)
}

/// #1075: shard 0's API lists the connections of every shard, shows one and
/// closes one wherever its owner is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_of_every_shard_are_listed_and_closed() {
    let dir = tempfile::tempdir().unwrap();
    let two = two::Two::start(dir.path()).await;
    let room = std::fs::read(format!("{}/room.wasm", common::GUESTS)).unwrap();
    two.deploy_room(&room).await;
    let shards = Arc::new(Shards {
        nodes: vec![two.zero.clone(), two.one.clone()],
        records: AtomicUsize::new(0),
    });
    let api = Api::new(two.zero.clone()).with_shards(shards);
    let (here, _a) = open(&two, "zero").await;
    let (there, client) = open(&two, "one").await;
    two.zero.hub().incoming(&there, text("echo hi")).await;
    two::until("the echo", || client.recording().frames.len() == 2).await;

    let mut want = [here.clone(), there.clone()];
    want.sort();
    let (s, v) = call(&api, "GET", "/v1/connections", Value::Null).await;
    assert_eq!((s, ids(&v["connections"], "id")), (200, want.to_vec()));
    for c in v["connections"].as_array().unwrap() {
        assert_eq!(c["state"], "open", "{v}");
        assert!(c["live"].is_object(), "{v}");
    }
    let (_, v) = call(&api, "GET", "/v1/connections?limit=1", Value::Null).await;
    assert_eq!(v["next"], want[0].as_str(), "{v}");
    let next = format!("/v1/connections?limit=1&after={}", want[0]);
    let (_, v) = call(&api, "GET", &next, Value::Null).await;
    assert_eq!(ids(&v["connections"], "id"), [want[1].as_str()], "{v}");
    // The shards' connections fill the last page exactly: no next (#1520).
    assert_eq!(v["next"], Value::Null, "{v}");
    let (_, v) = call(&api, "GET", "/v1/connections?limit=2", Value::Null).await;
    assert_eq!(ids(&v["connections"], "id"), want.to_vec(), "{v}");
    assert_eq!(v["next"], Value::Null, "{v}");
    let path = "/v1/connections?actor=room/one";
    let (_, v) = call(&api, "GET", path, Value::Null).await;
    assert_eq!(ids(&v["connections"], "id"), [there.as_str()], "{v}");

    let one = format!("/v1/connections/{there}");
    let (s, v) = call(&api, "GET", &one, Value::Null).await;
    assert_eq!((s, &v["actor"]), (200, &json!("room/one")), "{v}");
    assert_eq!(v["frames"]["in"], 1, "{v}");
    assert_eq!(v["frames"]["written"], 2, "{v}");
    let opened = v["opened"]["turn_id"].as_str().unwrap();
    assert!(opened.starts_with("main:1:"), "{v}");
    let unknown = format!("/v1/connections/c-{}", "0".repeat(32));
    let (s, v) = call(&api, "GET", &unknown, Value::Null).await;
    assert_eq!(s, 404, "{v}");
    assert_eq!(v["error"]["code"], "CONNECTION_NOT_FOUND", "{v}");
    let history = "/v1/actors/room/one/history";
    let (s, v) = settled(&api, "GET", history, Value::Null).await;
    assert_eq!(s, 200, "{v}");
    let fates = &v["turns"][0]["connection_ops"][0]["fates"];
    assert_eq!(fates["written"], 1, "{v}");

    let close = format!("{one}/close");
    let body = json!({"reason": "spam", "message": "no", "dry_run": true});
    let (s, v) = call(&api, "POST", &close, body).await;
    assert_eq!((s, &v["connection"]["state"]), (200, &json!("open")), "{v}");
    let body = json!({"reason": "spam", "message": "no", "code": 4001});
    let (s, v) = call(&api, "POST", &close, body.clone()).await;
    assert_eq!((s, &v["connection"]["id"]), (200, &json!(there)), "{v}");
    let closed = client.recording().closed;
    assert_eq!(closed, Some((4001, "no".to_owned())));
    two::until("the close", || {
        let row = two.one.store().db().connection_any(&there);
        row.unwrap().unwrap().closed_lsn.is_some()
    })
    .await;
    let (_, v) = call(&api, "GET", &one, Value::Null).await;
    assert_eq!(v["closed"]["cause"], "operator", "{v}");
    let (s, v) = call(&api, "POST", &close, body).await;
    assert_eq!(s, 404, "{v}");
    let (_, v) = call(&api, "GET", "/v1/connections", Value::Null).await;
    assert_eq!(ids(&v["connections"], "id"), [here.as_str()], "{v}");
    let all = "/v1/connections?state=all";
    let (_, v) = call(&api, "GET", all, Value::Null).await;
    assert_eq!(ids(&v["connections"], "id"), want, "{v}");
    let path = format!("{all}&kind=room&limit=1&after={}", want[0]);
    let (_, v) = call(&api, "GET", &path, Value::Null).await;
    assert_eq!(ids(&v["connections"], "id"), [want[1].as_str()]);
    assert_eq!(v["next"], Value::Null);
}

fn text(s: &str) -> pb::Frame {
    pb::Frame {
        kind: pb::frame::Kind::Text as i32,
        data: Some(pb::Sealable::new_plain(None, s.as_bytes().to_vec())),
        ..Default::default()
    }
}
