// Recovery fixtures race admitted work directly: the spawned tasks are
// the harness, not daemon paths.
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::super::Scope;
use super::*;
use crate::Ingress;
use crate::secrets::certification_tests::{begin, config, env, install_file, plain, reveal, run};
use crate::test_support::COUNTER;
use kronik_core::env::{BoxFuture, HttpRequest, HttpResponse, Net, NetError, Spawner};
use kronik_privacy::{SecretMeta, secret_backend::config::Definition};
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn audit() -> pb::Audit {
    super::super::system_audit(&env(), "recorded secret recovery fixture")
}
fn message(name: &str) -> pb::Message {
    pb::Message {
        name: name.into(),
        content_type: "text/plain".into(),
        body: plain(b"canonical compensation body".to_vec()),
        blobs: Vec::new(),
        retained_compensation_source: None,
    }
}
fn message_begin(node: &Node) -> pb::TurnBegin {
    let mut begin = begin(node);
    begin.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(message("recover")),
            message_id: "recorded-root".into(),
            sent_logical_time_ms: begin.logical_time_ms,
            ..Default::default()
        })),
    });
    begin
}
fn call(begin: &pb::TurnBegin, ordinal: u32, with_compensation: bool) -> pb::EffectRecord {
    let key = begin.causal_key.as_ref().unwrap();
    let to = ActorRef::parse("counter/callee").unwrap();
    let request = pb::CallEffectRequest {
        to: Some(to.to_pb()),
        msg: Some(message("increment")),
        compensate: with_compensation.then(|| message("increment")),
        message_id: causal::message_id(key, ordinal),
        fingerprint_version: 2,
    };
    pb::EffectRecord {
        ordinal,
        kind: "actor.call".into(),
        status: pb::EffectStatus::Ok as i32,
        target: format!("actor:{to}"),
        request: plain(request.encode_to_vec()),
        response: plain(
            pb::CallEffectResponse {
                reply: Some(message("recorded-reply")),
                turn_id: "main:7".into(),
            }
            .encode_to_vec(),
        ),
        fingerprint: vec![7; 32],
        grounding: pb::Grounding::Exact as i32,
        duration_us: 117,
        offset_us: 31,
        ..Default::default()
    }
}
async fn node() -> (tempfile::TempDir, Arc<Node>) {
    let data = tempfile::tempdir().unwrap();
    let node = crate::start_local(env(), data.path(), config())
        .await
        .unwrap();
    (data, node)
}
async fn persist(node: &Node, begin: &pb::TurnBegin, effects: &[pb::EffectRecord]) -> Vec<u64> {
    node.commit(Record::TurnBegin(begin.clone())).await.unwrap();
    let mut positions = Vec::new();
    for effect in effects {
        positions.push(
            node.commit(Record::EffectResult(pb::EffectResult {
                execution_id: begin.execution_id.clone(),
                effect: Some(effect.clone()),
            }))
            .await
            .unwrap(),
        );
    }
    positions
}
async fn record(node: &Node, lsn: u64) -> Record {
    let mut result = None;
    node.reader()
        .read_while(lsn, lsn, |committed| {
            result = Some(committed.record);
            Ok(true)
        })
        .await
        .unwrap();
    result.unwrap()
}
/// Waits for the recovery under test to register its stall. The condition is
/// what ends the wait; the bound only turns a recovery that never stalls into
/// a failure, and is far above what a loaded machine needs.
async fn wait_stall(node: &Node) {
    node.env
        .timeout(Duration::from_secs(60), async {
            while *super::super::lock(&STALLED) == 0 {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn matched_http_crypto_and_unsuccessful_reveals_never_resolve_a_value() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    node.runtime()
        .unwrap()
        .initialized
        .store(false, Ordering::Release);
    let effects = ["http.fetch", "crypto.hmac-sha256", "crypto.sign-ed25519"]
        .into_iter()
        .map(|kind| pb::EffectRecord {
            kind: kind.into(),
            status: pb::EffectStatus::Ok as i32,
            request: plain(b"not a secret request protobuf".to_vec()),
            ..Default::default()
        })
        .chain([pb::EffectRecord {
            kind: "secret.reveal".into(),
            status: pb::EffectStatus::Denied as i32,
            request: plain(b"not an admitted reveal".to_vec()),
            ..Default::default()
        }])
        .collect::<Vec<_>>();
    let before = node.applied_lsn();
    node.env
        .timeout(
            Duration::from_secs(1),
            node.prepare_recorded_secrets(
                &begin(&node),
                &effects,
                &node.config_now(),
                node.local_operator_authority().unwrap(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(node.applied_lsn(), before);
    assert_eq!(*super::super::lock(&STALLED), 0);
}

#[tokio::test]
async fn recorded_hash_or_captured_epoch_mismatch_is_definitive_before_guest_execution() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let metadata = install_file(&node, b"immutable recorded value").await;
    let begin = begin(&node);
    let mut wrong = metadata.clone();
    wrong.version_hash[0] ^= 1;
    let bad_effect = reveal(wrong, 0);
    persist(&node, &begin, std::slice::from_ref(&bad_effect)).await;
    assert_eq!(
        node.prepare_recorded_secrets(
            &begin,
            &[bad_effect],
            &node.config_now(),
            node.local_operator_authority().unwrap()
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::SecretVersionGone
    );
    let mut different_epoch = (*node.config_now()).clone();
    different_epoch.epoch += 1;
    assert_eq!(
        node.prepare_recorded_secrets(
            &begin,
            &[reveal(metadata, 0)],
            &different_epoch,
            node.local_operator_authority().unwrap()
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::SecretVersionGone
    );
    assert_eq!(node.probe.turns_run.load(Ordering::Relaxed), 0);
    assert_eq!(*super::super::lock(&STALLED), 0);
}

struct Bao {
    status: AtomicUsize,
    gets: AtomicUsize,
    /// Every URL the node asked this, the only network it has.
    urls: Mutex<Vec<String>>,
    /// Answer 200 to a read of the secret with a body that has no version.
    invalid_body: AtomicBool,
    /// The headers of every request of a guest (to `/hook`), as they went out.
    hooks: Mutex<Vec<Vec<(String, String)>>>,
    require_begin: AtomicBool,
    node: Mutex<Option<std::sync::Weak<Node>>>,
}
impl Net for Bao {
    /// The simulated provider boundary is the same one `http` answers; the
    /// lease is admitted before the request future is built, as a real Net must.
    fn http_authorized(
        &self,
        request: HttpRequest,
        original: AuthLease,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        if let Err(error) = original.admit(&mut || Ok(())) {
            return Box::pin(async move { Err(NetError::Connect(error.to_string())) });
        }
        self.http(request)
    }
    fn http(&self, request: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        self.urls.lock().unwrap().push(request.url.clone());
        if request.url.contains("/hook") {
            // A guest's own request, not the node's business with the provider.
            self.hooks.lock().unwrap().push(request.headers.clone());
            return Box::pin(std::future::ready(Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: bytes::Bytes::from_static(b"ok"),
            })));
        }
        // The recorded recovery's own I/O is the *pinned* read. The inventory
        // certifies the current value of a linked name in the background, and
        // that read is neither the recorded version nor the turn's: it may ask
        // for no version and it may land before this turn's TurnBegin, so it is
        // not part of the rule below.
        if self.require_begin.load(Ordering::Acquire)
            && request.url.contains("/data/")
            && request.url.ends_with("?version=1")
        {
            let node = self
                .node
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .upgrade()
                .unwrap();
            assert!(
                node.store()
                    .db()
                    .open_turns()
                    .unwrap()
                    .iter()
                    .any(|turn| turn.execution_id == "0123456789abcdef0123456789abcdef"),
                "recorded recovery read its immutable version before its exact TurnBegin"
            );
        }
        let lookup = request.url.ends_with("/lookup-self");
        if !lookup {
            self.gets.fetch_add(1, Ordering::AcqRel);
        }
        let status = self.status.load(Ordering::Acquire) as u16;
        let body = if lookup {
            serde_json::json!({"data":{"ttl":0,"renewable":false}})
        } else if request.url.contains("/metadata/") {
            serde_json::json!({"data":{"current_version":1,"oldest_version":1,"versions":{"1":{"destroyed":false,"deletion_time":""}}}})
        } else {
            assert!(
                request.url.ends_with("/data/token")
                    || request.url.ends_with("/data/token?version=1")
            );
            if self.invalid_body.load(Ordering::Acquire) {
                serde_json::json!({"data":{"data":{"token":"immutable-provider-value"},"metadata":{"destroyed":false,"deletion_time":""}}})
            } else {
                serde_json::json!({"data":{"data":{"token":"immutable-provider-value"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}})
            }
        };
        Box::pin(async move {
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
            })
        })
    }
}
fn new_bao(status: usize) -> Arc<Bao> {
    Arc::new(Bao {
        status: AtomicUsize::new(status),
        gets: AtomicUsize::new(0),
        urls: Mutex::new(Vec::new()),
        invalid_body: AtomicBool::new(false),
        hooks: Mutex::new(Vec::new()),
        require_begin: AtomicBool::new(false),
        node: Mutex::new(None),
    })
}
/// A node over `data` whose only network is the fake provider `bao`.
async fn provider_node(data: &std::path::Path, bao: &Arc<Bao>) -> Arc<Node> {
    provider_node_with(data, bao, kronik_effects::foreign::ForeignSlot::default()).await
}
/// [`provider_node`] with the foreign host `foreign`.
async fn provider_node_with(
    data: &std::path::Path,
    bao: &Arc<Bao>,
    foreign: kronik_effects::foreign::ForeignSlot,
) -> Arc<Node> {
    use std::os::unix::fs::PermissionsExt;
    let token = data.join("provider.token");
    if !token.exists() {
        std::fs::write(&token, "fixture-bao-token").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut environment = env();
    environment.net = bao.clone();
    let mut config = config();
    config.foreign = foreign;
    // `link_token`'s link waits for its inventory publication for up to the
    // fetch timeout, which a loaded machine can exceed at the default 2 s.
    config.secret_settings.fetch_timeout = Duration::from_secs(30);
    config.secret_settings.backends.insert(
        "bao".into(),
        Definition::Openbao {
            address: "http://127.0.0.1:8200".into(),
            allowed_refs: vec!["secret/".into()],
            auth: "token".into(),
            token_file: Some(token),
            role_id_file: None,
            secret_id_file: None,
            cert_file: None,
            key_file: None,
            ca_file: None,
            auth_mount: None,
            role: None,
        },
    );
    let node = crate::start_local(environment, data, config).await.unwrap();
    *bao.node.lock().unwrap() = Some(Arc::downgrade(&node));
    node
}
async fn provider(recovery_status: usize) -> (tempfile::TempDir, Arc<Node>, Arc<Bao>, SecretMeta) {
    let data = tempfile::tempdir().unwrap();
    let bao = new_bao(200);
    let node = provider_node(data.path(), &bao).await;
    let metadata = link_token(&node, &bao, recovery_status).await;
    (data, node, bao, metadata)
}
/// Links `token` to the provider, observes its first version, then makes the
/// provider answer `recovery_status` and forgets the cached value.
async fn link_token(node: &Arc<Node>, bao: &Arc<Bao>, recovery_status: usize) -> SecretMeta {
    let runtime = node.runtime().unwrap();
    // Settle the startup inventory before the fixture takes over the name: the
    // background refresh must not race this link's single observation. The
    // condition ends the wait; the bound is far above a loaded machine's need.
    // The wait wakes the rebuild as a reader's demand does: a first pass that
    // failed while a loaded machine's applier lagged would otherwise wait out
    // its backoff, the fetch timeout (30 s here) and then twice that, and pass
    // the bound (seen once in a full run on a loaded machine).
    node.env
        .timeout(Duration::from_secs(60), async {
            let mut polls = 0u32;
            while !runtime.cache.complete(node.epoch()) {
                if polls.is_multiple_of(100) {
                    node.wake_rebuild();
                }
                polls = polls.wrapping_add(1);
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    let original = node.local_operator_authority().unwrap();
    node.secret_link(
        "token",
        "bao",
        "secret/token#token",
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    let observed = node
        .resolve_secret("token", None, &node.config_now(), original)
        .await
        .unwrap()
        .unwrap();
    let metadata = observed.meta;
    // Drain both operational warms and retained-inventory fetches before the outage.
    let _inventory = runtime.inventory.lock().await;
    let _name = runtime.name_lock("token").lock_owned().await;
    bao.status.store(recovery_status, Ordering::Release);
    {
        let mut state = runtime.cache.state.lock().unwrap();
        state.values.clear();
        state.bytes = 0;
    }
    drop(_name);
    drop(_inventory);
    metadata
}

#[tokio::test]
async fn unavailable_recorded_reveal_waits_on_env_backoff_while_an_unrelated_actor_runs() {
    let _serial = TESTS.lock().await;
    let (_data, node, bao, metadata) = provider(503).await;
    node.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let begin = begin(&node);
    let effects = vec![reveal(metadata, 1)];
    persist(&node, &begin, &effects).await;
    bao.require_begin.store(true, Ordering::Release);
    let runner = node.clone();
    let captured = node.config_now();
    let original = begin.clone();
    let authority = node.local_operator_authority().unwrap();
    assert_eq!(captured.epoch, begin.config_epoch);
    let pending = tokio::spawn(async move {
        runner
            .prepare_recorded_secrets(&original, &effects, &captured, authority)
            .await
    });
    wait_stall(&node).await;
    let actor = ActorRef::parse("counter/free").unwrap();
    let input = pb::HttpInput {
        method: "POST".into(),
        path: "/counter/free/increment".into(),
        body: Some(pb::Body {
            value: Some(pb::body::Value::Inline(plain(Vec::new()).unwrap())),
        }),
        params: vec![
            pb::Param {
                name: "op".into(),
                value: "increment".into(),
                sealed_value: None,
            },
            pb::Param {
                name: "key".into(),
                value: "free".into(),
                sealed_value: None,
            },
        ],
        ..Default::default()
    };
    let outcome = node
        .env
        .timeout(Duration::from_secs(2), async {
            match node.ingress(actor, input, None).unwrap() {
                Ingress::Started(waiter) | Ingress::Joined(waiter) => waiter.wait().await.unwrap(),
                Ingress::Done(result) => *result,
            }
        })
        .await
        .unwrap();
    assert!(outcome.committed());
    assert_eq!(
        node.store()
            .db()
            .kv_get("counter", "free", "n")
            .unwrap()
            .unwrap(),
        b"1"
    );
    assert!(!pending.is_finished());
    bao.status.store(200, Ordering::Release);
    node.env
        .timeout(Duration::from_secs(12), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(*super::super::lock(&STALLED), 0);
}

#[tokio::test]
async fn definitive_gone_does_not_retry_and_cancellation_releases_the_owned_stall_gauge() {
    let _serial = TESTS.lock().await;
    let (_data, node, bao, metadata) = provider(404).await;
    let begin = begin(&node);
    let effects = vec![reveal(metadata.clone(), 1)];
    persist(&node, &begin, &effects).await;
    bao.require_begin.store(true, Ordering::Release);
    // The staging swap's delta republish observes the link's immutable
    // version (replay-legal: ?version=1, never CURRENT). That is the I/O this
    // test is about: count the pinned reads, not every request the provider
    // sees, because an inventory pass may read CURRENT in the background and
    // is not this call's doing.
    let pinned = |bao: &Bao| {
        bao.urls
            .lock()
            .unwrap()
            .iter()
            .filter(|url| url.ends_with("/data/token?version=1"))
            .count()
    };
    let before = pinned(&bao);
    let asked = bao.gets.load(Ordering::Acquire);
    assert_eq!(
        node.prepare_recorded_secrets(
            &begin,
            &effects,
            &node.config_now(),
            node.local_operator_authority().unwrap()
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::SecretVersionGone
    );
    // One attempt is one verdict: however many pinned reads it took - zero when
    // a negative entry was already there (the setup links and observes this
    // version, and a background certification can have probed it), two when
    // both deltas, the effect's and the staging swap's, republished before the
    // entry was filled - it is bounded by the attempt's own probes. The verdict
    // itself comes from the recorded hash comparison, not from the count.
    let reads = pinned(&bao) - before;
    assert!(
        reads <= 2,
        "one attempt made {reads} pinned reads for one effect ({asked} provider requests before it): {}",
        bao.urls.lock().unwrap().join(", ")
    );
    // What "does not retry" means, and what is deterministic: the verdict is
    // remembered as negative, so the next attempt for the same recorded version
    // is answered without the provider. The test clears it below to make the
    // point again from a cold cache.
    let runtime = node.runtime().unwrap();
    let scope = Scope::config("token", &node.config_now());
    assert!(
        runtime.cache.negative_version(&scope, Some("1")).is_some(),
        "a definitive gone was not remembered as negative"
    );
    assert_eq!(*super::super::lock(&STALLED), 0);
    // Both entries: a pinned lookup falls back to the name-level one
    // (`negative_version`), and the background inventory's CURRENT read can
    // have cached `NotFound` there. Clearing only the version entry left the
    // definitive verdict behind often enough that this test never observed
    // the stall it is named for.
    runtime.cache.clear_negative(&scope);
    runtime.cache.clear_negative_version(&scope, Some("1"));
    bao.status.store(503, Ordering::Release);
    let runner = node.clone();
    let captured = node.config_now();
    let original = begin.clone();
    let authority = node.local_operator_authority().unwrap();
    let pending = tokio::spawn(async move {
        runner
            .prepare_recorded_secrets(&original, &effects, &captured, authority)
            .await
    });
    wait_stall(&node).await;
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(*super::super::lock(&STALLED), 0);
    assert_eq!(
        node.store().db().open_effects(&begin.execution_id).unwrap(),
        vec![reveal(metadata, 1)]
    );
}

#[tokio::test]
async fn terminal_failure_preserves_original_identity_and_effects_without_running_guest_code() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let metadata = install_file(&node, b"recorded value").await;
    let mut begin = message_begin(&node);
    begin.engine_version = "retired-engine-version".into();
    let effects = vec![reveal(metadata, 0)];
    let positions = persist(&node, &begin, &effects).await;
    let source_before = record(&node, positions[0]).await.encode();
    let result = node
        .fail_recorded_secret(
            begin.clone(),
            effects.clone(),
            ErrorCode::SecretVersionGone,
            crate::erasure::Born::Gen(0),
        )
        .await
        .unwrap();
    let Record::TurnRecord(terminal) = record(&node, result.turn_id.lsn).await else {
        panic!("missing terminal record")
    };
    assert_eq!(terminal.execution_id, begin.execution_id);
    assert_eq!(terminal.code_hash, begin.code_hash);
    assert_eq!(terminal.engine_version, begin.engine_version);
    assert_eq!(terminal.random_seed, begin.random_seed);
    assert_eq!(terminal.logical_time_ms, begin.logical_time_ms);
    assert_eq!(terminal.config_epoch, begin.config_epoch);
    assert_eq!(terminal.input, begin.input);
    assert_eq!(terminal.effects, effects);
    assert!(
        terminal.writes.is_empty()
            && terminal.sql_changes.is_empty()
            && terminal.messages.is_empty()
    );
    assert_eq!(terminal.fuel_used, 0);
    assert_eq!(node.probe.turns_run.load(Ordering::Relaxed), 0);
    assert_eq!(record(&node, positions[0]).await.encode(), source_before);
    assert!(node.store().db().open_turns().unwrap().is_empty());
    assert_eq!(
        node.store()
            .db()
            .dead_letter(result.turn_id.lsn)
            .unwrap()
            .unwrap()
            .error_code,
        "SECRET_VERSION_GONE"
    );
}

#[tokio::test]
async fn transient_failure_cannot_be_committed_as_a_new_terminal_guest_outcome() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let begin = begin(&node);
    persist(&node, &begin, &[]).await;
    let before = node.applied_lsn();
    assert_eq!(
        node.fail_recorded_secret(
            begin,
            Vec::new(),
            ErrorCode::SecretUnavailable,
            crate::erasure::Born::Gen(0)
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::Internal
    );
    assert_eq!(node.applied_lsn(), before);
    assert_eq!(node.store().db().open_turns().unwrap().len(), 1);
}

#[tokio::test]
async fn unreadable_or_malformed_successful_call_never_silently_drops_compensation() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let begin = begin(&node);
    let mut effect = call(&begin, 2, true);
    effect.request = plain(b"invalid canonical call".to_vec());
    persist(&node, &begin, std::slice::from_ref(&effect)).await;
    let before = node.applied_lsn();
    assert_eq!(
        node.fail_recorded_secret(
            begin.clone(),
            vec![effect.clone()],
            ErrorCode::SecretVersionGone,
            crate::erasure::Born::Gen(0),
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::StorageCorrupt
    );
    effect.request = Some(pb::Sealable {
        subject: Some("missing-subject".into()),
        value: Some(pb::sealable::Value::Sealed(pb::Sealed {
            key_version: 1,
            nonce: vec![1; 24],
            ciphertext: vec![1; 32],
        })),
    });
    assert_eq!(
        node.fail_recorded_secret(
            begin,
            vec![effect],
            ErrorCode::SecretVersionGone,
            crate::erasure::Born::Gen(0)
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::SecretUnavailable
    );
    assert_eq!(node.applied_lsn(), before);
}

struct HoldActors {
    real: Arc<dyn Spawner>,
    held: Mutex<Vec<BoxFuture<'static, ()>>>,
}
impl Spawner for HoldActors {
    fn spawn(&self, name: &'static str, future: BoxFuture<'static, ()>) {
        if name == "actor" {
            self.held.lock().unwrap().push(future);
        } else {
            self.real.spawn(name, future);
        }
    }
    fn spawn_blocking(&self, name: &'static str, run: Box<dyn FnOnce() + Send + 'static>) {
        self.real.spawn_blocking(name, run);
    }
}

#[test]
fn terminal_compensation_is_durable_before_dispatch_and_survives_restart_exactly_once() {
    let data = tempfile::tempdir().unwrap();
    let terminal_lsn;
    {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        terminal_lsn = runtime.block_on(async {
            let mut environment = env();
            let held = Arc::new(HoldActors {
                real: environment.spawner.clone(),
                held: Mutex::new(Vec::new()),
            });
            environment.spawner = held.clone();
            let node = crate::start_local(environment, data.path(), config())
                .await
                .unwrap();
            node.deploy(
                &std::fs::read(COUNTER).unwrap(),
                audit(),
                false,
                node.local_operator_authority().unwrap(),
            )
            .await
            .unwrap();
            let begin = message_begin(&node);
            let effect = call(&begin, 3, true);
            persist(&node, &begin, std::slice::from_ref(&effect)).await;
            let result = node
                .fail_recorded_secret(
                    begin.clone(),
                    vec![effect.clone()],
                    ErrorCode::SecretVersionGone,
                    crate::erasure::Born::Gen(0),
                )
                .await
                .unwrap();
            let Record::TurnRecord(terminal) = record(&node, result.turn_id.lsn).await else {
                panic!("missing terminal")
            };
            let expected = compensation(
                &ActorRef::from_pb(begin.actor.as_ref().unwrap()),
                begin.causal_key.as_ref().unwrap(),
                3,
                &ActorRef::parse("counter/callee").unwrap(),
                message("increment"),
            );
            assert_eq!(terminal.effects, vec![effect]);
            assert_eq!(terminal.compensations, vec![expected.clone()]);
            let mailbox = node.store().db().mailbox().unwrap();
            assert_eq!(mailbox.len(), 1);
            assert_eq!(mailbox[0].message_id, expected.message_id);
            assert!(terminal.released_logical_time_ms >= terminal.logical_time_ms);
            assert_eq!(
                mailbox[0].released_ms,
                Some(terminal.released_logical_time_ms)
            );
            assert_eq!(node.probe.turns_run.load(Ordering::Relaxed), 0);
            assert_eq!(held.held.lock().unwrap().len(), 1);
            held.held.lock().unwrap().clear();
            result.turn_id.lsn
        });
    }
    for _ in 0..2 {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data.path(), config())
                .await
                .unwrap();
            node.env
                .timeout(Duration::from_secs(5), async {
                    while node
                        .store()
                        .db()
                        .kv_get("counter", "callee", "n")
                        .unwrap()
                        .as_deref()
                        != Some(b"1")
                    {
                        node.env.clock.sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            assert_eq!(
                node.store()
                    .db()
                    .kv_get("counter", "callee", "n")
                    .unwrap()
                    .unwrap(),
                b"1"
            );
            assert!(node.store().db().mailbox().unwrap().is_empty());
            assert!(
                node.store()
                    .db()
                    .dead_letter(terminal_lsn)
                    .unwrap()
                    .is_some()
            );
            let original = record(&node, terminal_lsn).await;
            let Record::TurnRecord(original) = original else {
                panic!("missing original terminal")
            };
            assert_eq!(original.outcome.unwrap().error_code, "SECRET_VERSION_GONE");
            assert_eq!(original.compensations.len(), 1);
        });
    }
}

#[tokio::test]
async fn current_privacy_seals_only_the_new_copy_without_rewriting_recorded_logical_outcomes() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let begin = begin(&node);
    let mut effect = call(&begin, 4, false);
    effect.request.as_mut().unwrap().subject = Some("person:1".into());
    effect.response.as_mut().unwrap().subject = Some("person:1".into());
    let positions = persist(&node, &begin, std::slice::from_ref(&effect)).await;
    let source = record(&node, positions[0]).await.encode();
    node.set_privacy_mode(
        pb::PrivacyState::On,
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    )
    .await
    .unwrap();
    let result = node
        .fail_recorded_secret(
            begin,
            vec![effect.clone()],
            ErrorCode::SecretVersionGone,
            crate::erasure::Born::Gen(0),
        )
        .await
        .unwrap();
    let Record::TurnRecord(terminal) = record(&node, result.turn_id.lsn).await else {
        panic!("missing terminal")
    };
    let copied = &terminal.effects[0];
    assert_eq!(copied.status, effect.status);
    assert_eq!(copied.fingerprint, effect.fingerprint);
    assert_eq!(
        node.sealer().open(copied.request.as_ref().unwrap()).bytes(),
        node.sealer().open(effect.request.as_ref().unwrap()).bytes()
    );
    assert_eq!(
        node.sealer()
            .open(copied.response.as_ref().unwrap())
            .bytes(),
        node.sealer()
            .open(effect.response.as_ref().unwrap())
            .bytes()
    );
    assert!(matches!(
        copied.request.as_ref().unwrap().value,
        Some(pb::sealable::Value::Sealed(_))
    ));
    assert_eq!(record(&node, positions[0]).await.encode(), source);
}

#[tokio::test]
async fn an_erased_committed_call_contributes_its_compensation_on_close() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let begin = begin(&node);
    let mut erased = call(&begin, 4, true);
    erased.status = pb::EffectStatus::Failed as i32;
    erased.error = kronik_proto::ERASED_CALL_ERROR.into();
    erased.response = None;
    erased.callee_source = Some(pb::ActorSource {
        shard: None,
        lsn: 7,
        branch: "main".into(),
    });
    erased.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
    persist(&node, &begin, std::slice::from_ref(&erased)).await;
    let result = node
        .fail_recorded_secret(
            begin,
            vec![erased.clone()],
            ErrorCode::SecretVersionGone,
            crate::erasure::Born::Gen(0),
        )
        .await
        .unwrap();
    let Record::TurnRecord(terminal) = record(&node, result.turn_id.lsn).await else {
        panic!("missing terminal")
    };
    assert_eq!(terminal.effects, vec![erased]);
    assert_eq!(terminal.compensations.len(), 1, "{terminal:?}");
    assert_eq!(terminal.compensations[0].ordinal, 4);
    assert!(
        terminal.compensations[0].msg.is_some(),
        "the call's compensation survives the close: {terminal:?}"
    );
    assert_eq!(node.probe.turns_run.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn only_successful_calls_with_a_recorded_compensation_generate_a_message() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let begin = begin(&node);
    let successful = call(&begin, 2, false);
    let mut failed = call(&begin, 3, true);
    failed.status = pb::EffectStatus::Failed as i32;
    failed.request = plain(b"failed calls need no compensation decoding".to_vec());
    let effects = vec![successful, failed];
    persist(&node, &begin, &effects).await;
    let result = node
        .fail_recorded_secret(
            begin,
            effects.clone(),
            ErrorCode::SecretVersionGone,
            crate::erasure::Born::Gen(0),
        )
        .await
        .unwrap();
    let Record::TurnRecord(terminal) = record(&node, result.turn_id.lsn).await else {
        panic!("missing terminal")
    };
    assert_eq!(terminal.effects, effects);
    assert!(terminal.compensations.is_empty());
    assert!(node.store().db().mailbox().unwrap().is_empty());
    assert_eq!(node.probe.turns_run.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn unavailable_recorded_reference_itself_waits_and_cancellation_drops_its_stall_owner() {
    let _serial = TESTS.lock().await;
    let (_data, node) = node().await;
    let begin = begin(&node);
    let effect = pb::EffectRecord {
        kind: "secret.reveal".into(),
        status: pb::EffectStatus::Ok as i32,
        target: "secret-reveal:token".into(),
        grounding: pb::Grounding::Live as i32,
        request: Some(pb::Sealable {
            subject: Some("missing".into()),
            value: Some(pb::sealable::Value::Sealed(pb::Sealed {
                key_version: 1,
                nonce: vec![2; 24],
                ciphertext: vec![3; 32],
            })),
        }),
        ..Default::default()
    };
    persist(&node, &begin, std::slice::from_ref(&effect)).await;
    let runner = node.clone();
    let captured = node.config_now();
    let authority = node.local_operator_authority().unwrap();
    let pending = tokio::spawn(async move {
        runner
            .prepare_recorded_secrets(&begin, &[effect], &captured, authority)
            .await
    });
    wait_stall(&node).await;
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());
    assert_eq!(*super::super::lock(&STALLED), 0);
    assert_eq!(node.probe.turns_run.load(Ordering::Relaxed), 0);
}

fn text_message(name: &str, text: &str) -> pb::Message {
    pb::Message {
        name: name.into(),
        content_type: "text/plain".into(),
        body: plain(text.as_bytes().to_vec()),
        blobs: Vec::new(),
        retained_compensation_source: None,
    }
}
async fn counter_with_grants(node: &Node) {
    counter_with_http_delivery(node, None).await;
}
/// `counter_with_grants`, with the delivery class of the grant for HTTP:
/// `None` is the method's default, which for a POST is `unsafe`.
async fn counter_with_http_delivery(
    node: &Node,
    delivery: Option<kronik_effects::config::Delivery>,
) {
    let authority = node.local_operator_authority().unwrap();
    node.deploy(
        &std::fs::read(COUNTER).unwrap(),
        audit(),
        false,
        authority.clone(),
    )
    .await
    .unwrap();
    for capability in ["secret:token", "secret-reveal:token", "http:127.0.0.1"] {
        let delivery = if capability.starts_with("http:") {
            delivery
        } else {
            None
        };
        node.grant(
            "counter",
            capability,
            delivery,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            authority.clone(),
        )
        .await
        .unwrap();
    }
}
/// The turn ends the wait; the bound only turns a hang into a failure, and is
/// far above what a loaded machine needs.
async fn send_text(node: &Node, actor: &str, name: &str, text: &str) -> crate::TurnResult {
    node.env
        .timeout(
            Duration::from_secs(60),
            node.send(
                ActorRef::parse(actor).unwrap(),
                text_message(name, text),
                audit(),
                false,
                node.local_operator_authority().unwrap(),
            ),
        )
        .await
        .expect("the turn did not finish: it is waiting for the backend")
        .unwrap()
        .expect("a turn")
}
async fn turn_of(node: &Node, result: &crate::TurnResult) -> pb::TurnRecord {
    match record(node, result.turn_id.lsn).await {
        Record::TurnRecord(turn) => turn,
        other => panic!("not a turn record: {other:?}"),
    }
}
/// The effects of the cases below: the message, its text, the kind of the
/// effect it makes, the recorded status and error, and whether the guest
/// handles the error (`fetch-ok` replies with it) or fails with it.
const UNAVAILABLE_CASES: [(&str, &str, &str, pb::EffectStatus, &str, bool); 3] = [
    (
        "hmac",
        "token\npayload",
        "crypto.hmac-sha256",
        pb::EffectStatus::Denied,
        "SECRET_UNAVAILABLE: token",
        false,
    ),
    (
        "reveal",
        "token",
        "secret.reveal",
        pb::EffectStatus::Denied,
        "SECRET_UNAVAILABLE: token",
        false,
    ),
    (
        "fetch-ok",
        "POST http://127.0.0.1:9/hook\nS x-api-key token {}\n\nbody",
        "http.fetch",
        pb::EffectStatus::Network,
        "SECRET_UNAVAILABLE",
        true,
    ),
];

/// Each kind of effect, asked in a fresh actor of a live node whose secret it
/// cannot get: one effect is recorded with the error, the guest decides, the
/// turn ends, no `TurnBegin` is left open, and the request that needed the
/// secret is never sent.
async fn assert_live_effects_record_the_error(node: &Node, bao: &Bao, actors: &str) {
    for (index, (name, text, kind, status, error, handled)) in UNAVAILABLE_CASES.iter().enumerate()
    {
        let result = send_text(node, &format!("counter/{actors}{index}"), name, text).await;
        let turn = turn_of(node, &result).await;
        assert_eq!(turn.effects.len(), 1, "{name}: {turn:?}");
        let effect = &turn.effects[0];
        assert_eq!(effect.kind, *kind, "{name}");
        assert_eq!(effect.status, *status as i32, "{name}: {effect:?}");
        assert_eq!(effect.error, *error, "{name}");
        // The guest got the error: it handled it (and the turn committed with
        // its answer) or it failed with it (and the turn is recorded as failed,
        // with the error in its message).
        assert_eq!(result.committed(), *handled, "{name}: {:?}", result.outcome);
        let outcome = turn.outcome.as_ref().expect("an outcome");
        if *handled {
            assert!(outcome.output.is_some(), "{name}: {outcome:?}");
        } else {
            assert!(
                outcome.message.contains("SECRET_UNAVAILABLE"),
                "{name}: {outcome:?}"
            );
        }
        assert!(
            node.store().db().open_turns().unwrap().is_empty(),
            "{name}: a TurnBegin is still open"
        );
    }
    let urls = bao.urls.lock().unwrap().clone();
    assert!(
        urls.iter().any(|url| url.contains("/data/token")),
        "{urls:?}"
    );
    assert!(urls.iter().all(|url| !url.contains("/hook")), "{urls:?}");
}

#[tokio::test]
async fn a_live_effect_whose_secret_is_unavailable_is_recorded_as_an_error_and_the_turn_completes()
{
    let _serial = TESTS.lock().await;
    let (_data, node, bao, _metadata) = provider(503).await;
    counter_with_grants(&node).await;
    assert_live_effects_record_the_error(&node, &bao, "u").await;
}

/// A refusal ends the same way as an outage: the old mapping closed the turn
/// as failed with `SECRET_VERSION_GONE` and no effect, before the guest could
/// decide, under a text about a recorded reveal.
#[tokio::test]
async fn a_live_effect_whose_secret_is_refused_is_recorded_as_an_error_and_the_turn_completes() {
    let _serial = TESTS.lock().await;
    let (_data, node, bao, _metadata) = provider(403).await;
    counter_with_grants(&node).await;
    assert_live_effects_record_the_error(&node, &bao, "d").await;
}

/// The provider answers, but not with anything Kronik can use.
#[tokio::test]
async fn a_live_effect_whose_secret_comes_back_unusable_is_recorded_as_an_error_too() {
    let _serial = TESTS.lock().await;
    let (_data, node, bao, _metadata) = provider(200).await;
    bao.invalid_body.store(true, Ordering::Release);
    counter_with_grants(&node).await;
    assert_live_effects_record_the_error(&node, &bao, "i").await;
}

/// The delivery class of the grant for HTTP that a case needs so that a re-run
/// makes its effect again: a fetch of an `unsafe` grant (the default for a POST)
/// is never made again by a re-run (I17), so the tests that expect the effect
/// to be made use a keyed grant for the fetch.
fn delivery_for(
    case: &(&str, &str, &str, pb::EffectStatus, &str, bool),
) -> Option<kronik_effects::config::Delivery> {
    (case.2 == "http.fetch").then_some(kronik_effects::config::Delivery::IdempotencyKeyed)
}

/// What the node's life leaves of the turn of `case`: its record, and the
/// position of the first record that the kill takes away.
struct FirstLife {
    turn: pb::TurnRecord,
    effect_result_at: kronik_log::Position,
    turn_record_at: kronik_log::Position,
}

/// A node over `data` whose provider is down when the turn of `case` asks for
/// its secret; the node is then gone (the runtime is dropped with it).
fn first_life(
    data: &std::path::Path,
    bao: &Arc<Bao>,
    case: &(&str, &str, &str, pb::EffectStatus, &str, bool),
    delivery: Option<kronik_effects::config::Delivery>,
) -> FirstLife {
    let (name, text, ..) = *case;
    run(async {
        let node = provider_node(data, bao).await;
        link_token(&node, bao, 503).await;
        counter_with_http_delivery(&node, delivery).await;
        let result = send_text(&node, "counter/h", name, text).await;
        let turn = turn_of(&node, &result).await;
        let (mut effect_result_at, mut turn_record_at) = (None, None);
        node.reader()
            .read_while(1, result.turn_id.lsn, |committed| {
                match &committed.record {
                    Record::EffectResult(r) if r.execution_id == turn.execution_id => {
                        effect_result_at.get_or_insert(committed.pos);
                    }
                    Record::TurnRecord(t) if t.execution_id == turn.execution_id => {
                        turn_record_at = Some(committed.pos);
                    }
                    _ => {}
                }
                Ok(true)
            })
            .await
            .unwrap();
        FirstLife {
            turn,
            effect_result_at: effect_result_at.expect("an effect result"),
            turn_record_at: turn_record_at.expect("a turn record"),
        }
    })
}

/// The kill: the log ends at `at` (the records from there on never reached the
/// disk), and the state is rebuilt from the log at the next start.
fn kill_at(data: &std::path::Path, at: &kronik_log::Position) {
    let branch = data.join("branches/main");
    std::fs::OpenOptions::new()
        .write(true)
        .open(
            branch
                .join("log")
                .join(kronik_log::segment_name(at.segment)),
        )
        .unwrap()
        .set_len(at.offset)
        .unwrap();
    for name in ["state.db", "state.db-wal", "state.db-shm"] {
        let _ = std::fs::remove_file(branch.join(name));
    }
    let _ = std::fs::remove_dir_all(branch.join("sql"));
    let _ = std::fs::remove_dir_all(data.join("snapshots"));
}

/// The last turn record of `counter/h`.
async fn last_turn_of_h(node: &Node) -> pb::TurnRecord {
    let last = node
        .store()
        .db()
        .actor("counter", "h")
        .unwrap()
        .expect("the actor")
        .last_lsn;
    let Record::TurnRecord(turn) = record(node, last).await else {
        panic!("the last record of the actor is not a turn");
    };
    turn
}

fn shape(turn: &pb::TurnRecord) -> (Vec<(String, i32, String)>, Option<pb::Outcome>) {
    (
        turn.effects
            .iter()
            .map(|e| (e.kind.clone(), e.status, e.error.clone()))
            .collect(),
        turn.outcome.clone(),
    )
}

/// Waits up to 60 s until the node has no open turn; panics with `what`.
async fn wait_no_open_turn(node: &Node, what: &str) {
    node.env
        .timeout(Duration::from_secs(60), async {
            while !node.store().db().open_turns().unwrap().is_empty() {
                node.env.clock.sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

#[test]
fn a_recorded_reveal_survives_restart_at_a_deployment_only_epoch() {
    let _serial = TESTS.blocking_lock();
    let (data, first, at) = run(async {
        let (data, node) = node().await;
        let auth = node.local_operator_authority().unwrap();
        node.secret_set(
            "token",
            b"recorded value".to_vec(),
            &audit(),
            false,
            auth.clone(),
        )
        .await
        .unwrap();
        node.grant(
            "counter",
            "secret-reveal:token",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            auth.clone(),
        )
        .await
        .unwrap();
        let deployed = node
            .deploy(&std::fs::read(COUNTER).unwrap(), audit(), false, auth)
            .await
            .unwrap();
        let result = send_text(&node, "counter/h", "reveal", "token").await;
        assert!(result.committed(), "{:?}", result.outcome);
        let turn = turn_of(&node, &result).await;
        assert_eq!(turn.config_epoch, deployed.epoch);
        assert_eq!(turn.effects[0].kind, "secret.reveal");
        assert_eq!(turn.effects[0].status, pb::EffectStatus::Ok as i32);
        let at = node.store().db().turn(result.turn_id.lsn).unwrap().unwrap();
        (data, turn, at.pos)
    });
    kill_at(data.path(), &at);

    run(async {
        let node = crate::start_local(env(), data.path(), config())
            .await
            .unwrap();
        wait_no_open_turn(&node, "the reveal did not finish").await;
        let second = last_turn_of_h(&node).await;
        assert_eq!(second.execution_id, first.execution_id);
        assert_eq!(second.config_epoch, first.config_epoch);
        assert_eq!(shape(&second), shape(&first));
        assert_eq!(node.config_at(first.config_epoch).epoch, first.config_epoch);
    });
}

/// A node that dies after the error result of an effect and before the turn
/// record leaves an open turn that holds the recorded error. The start runs it
/// again while the provider is still down: the guest gets the very error it
/// got the first time, whatever kind of effect it was, and the turn ends the
/// way the first life's guest ended it, without waiting for the provider.
#[test]
fn a_crash_after_the_recorded_error_replays_it_while_the_backend_is_still_down() {
    let _serial = TESTS.blocking_lock();
    for case in &UNAVAILABLE_CASES {
        let data = tempfile::tempdir().unwrap();
        let bao = new_bao(200);
        let first = first_life(data.path(), &bao, case, None);
        kill_at(data.path(), &first.turn_record_at);

        let second = run(async {
            let node = provider_node(data.path(), &bao).await;
            wait_no_open_turn(
                &node,
                &format!("{}: the open turn waits for the provider", case.0),
            )
            .await;
            last_turn_of_h(&node).await
        });
        assert_eq!(second.execution_id, first.turn.execution_id, "{}", case.0);
        assert_eq!(shape(&second), shape(&first.turn), "{}", case.0);
    }
}

/// The other order: the node dies after the `TurnBegin` and before any result
/// of the effect. The guest never saw anything, and the re-run has no recorded
/// result: the effect is still to be made, and the secret it needs is
/// unavailable. The re-run waits for the provider, records nothing and holds
/// only its own actor; when the provider answers, the effect is made for real.
#[test]
fn a_crash_before_the_error_result_makes_the_re_run_wait_and_then_run_the_effect() {
    let _serial = TESTS.blocking_lock();
    for case in &UNAVAILABLE_CASES {
        let data = tempfile::tempdir().unwrap();
        let bao = new_bao(200);
        let first = first_life(data.path(), &bao, case, delivery_for(case));
        kill_at(data.path(), &first.effect_result_at);
        assert!(bao.hooks.lock().unwrap().is_empty(), "{}", case.0);

        let second = run(async {
            let node = provider_node(data.path(), &bao).await;
            // The provider is down: the turn stays open, and its re-run is the
            // one thing that waits.
            node.env.clock.sleep(Duration::from_secs(2)).await;
            let open = node.store().db().open_turns().unwrap();
            assert_eq!(open.len(), 1, "{}: the re-run is waiting: {open:?}", case.0);
            assert!(
                node.store()
                    .db()
                    .open_effects(&open[0].execution_id)
                    .unwrap()
                    .is_empty(),
                "{}: the waiting re-run recorded an effect",
                case.0
            );
            // Other actors are not held by it.
            let free = send_text(&node, "counter/free", "increment", "").await;
            assert!(free.committed(), "{}: {:?}", case.0, free.outcome);
            bao.status.store(200, Ordering::Release);
            wait_no_open_turn(&node, &format!("{}: the re-run never finished", case.0)).await;
            last_turn_of_h(&node).await
        });
        assert_eq!(second.execution_id, first.turn.execution_id, "{}", case.0);
        assert_eq!(second.effects.len(), 1, "{}", case.0);
        assert_eq!(
            second.effects[0].status,
            pb::EffectStatus::Ok as i32,
            "{}: {:?}",
            case.0,
            second.effects[0]
        );
        assert_eq!(
            second.outcome.as_ref().map(|outcome| outcome.kind),
            Some(pb::OutcomeKind::Committed as i32),
            "{}",
            case.0
        );
        // The fetch went out once, now, with the provider's value in its header
        // and the turn's idempotency key; the first life sent nothing.
        let hooks = bao.hooks.lock().unwrap().clone();
        if case.2 == "http.fetch" {
            assert_eq!(hooks.len(), 1, "{}: {hooks:?}", case.0);
            let header = |name: &str| {
                hooks[0]
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.as_str())
            };
            assert_eq!(header("x-api-key"), Some("immutable-provider-value"));
            assert!(header("idempotency-key").is_some(), "{hooks:?}");
        } else {
            assert!(hooks.is_empty(), "{}: {hooks:?}", case.0);
        }
    }
}

/// A re-run whose effect has no recorded result, and whose secret the provider
/// refuses, does not wait as it does for an outage: a refusal does not pass
/// while a turn waits, and waiting for ever holds the actor. It records the
/// error and ends the way the first life's guest ended.
#[test]
fn a_crash_before_the_error_result_makes_a_re_run_record_a_refusal_instead_of_waiting() {
    let _serial = TESTS.blocking_lock();
    for case in &UNAVAILABLE_CASES {
        let data = tempfile::tempdir().unwrap();
        let bao = new_bao(200);
        // The first life meets an outage and records the error; the kill takes
        // the error away again.
        let first = first_life(data.path(), &bao, case, delivery_for(case));
        kill_at(data.path(), &first.effect_result_at);

        bao.status.store(403, Ordering::Release);
        let second = run(async {
            let node = provider_node(data.path(), &bao).await;
            wait_no_open_turn(
                &node,
                &format!("{}: the re-run waits for a provider that refuses", case.0),
            )
            .await;
            last_turn_of_h(&node).await
        });
        assert_eq!(second.execution_id, first.turn.execution_id, "{}", case.0);
        assert_eq!(shape(&second), shape(&first.turn), "{}", case.0);
        assert!(bao.hooks.lock().unwrap().is_empty(), "{}: sent", case.0);
    }
}

/// An effect of an `unsafe` grant that has no recorded result is not made
/// again by a re-run (I17): it ends as outcome unknown, at once, whatever the
/// secret does. The wait of the crash-before test above is for the other
/// delivery classes.
#[test]
fn a_crash_before_the_result_of_an_unsafe_fetch_ends_as_outcome_unknown_whatever_the_secret_does() {
    let _serial = TESTS.blocking_lock();
    let case = UNAVAILABLE_CASES
        .iter()
        .find(|case| case.2 == "http.fetch")
        .unwrap();
    for provider in [503, 200] {
        let data = tempfile::tempdir().unwrap();
        let bao = new_bao(200);
        let first = first_life(data.path(), &bao, case, None);
        kill_at(data.path(), &first.effect_result_at);
        bao.status.store(provider, Ordering::Release);

        let second = run(async {
            let node = provider_node(data.path(), &bao).await;
            wait_no_open_turn(&node, &format!("{provider}: the re-run waits")).await;
            last_turn_of_h(&node).await
        });
        assert_eq!(second.execution_id, first.turn.execution_id, "{provider}");
        assert_eq!(second.effects.len(), 1, "{provider}");
        assert_eq!(
            second.effects[0].status,
            pb::EffectStatus::OutcomeUnknown as i32,
            "{provider}: {:?}",
            second.effects[0]
        );
        assert!(
            second.effects[0].error.starts_with("outcome unknown"),
            "{provider}: {:?}",
            second.effects[0]
        );
        assert_eq!(
            second.outcome.as_ref().map(|outcome| outcome.kind),
            Some(pb::OutcomeKind::Committed as i32),
            "{provider}"
        );
        assert!(bao.hooks.lock().unwrap().is_empty(), "{provider}: sent");
    }
}

#[test]
fn a_re_run_waits_for_a_secret_for_ever_and_for_other_unavailability_a_few_times() {
    use super::{RERUN_UNAVAILABLE_ATTEMPTS, rerun_waits_with_limit};
    let waits = |code, waited, failed| {
        rerun_waits_with_limit(code, waited, failed, RERUN_UNAVAILABLE_ATTEMPTS)
    };
    for waited in [0, 1, 1_000, u32::MAX] {
        assert!(waits(ErrorCode::SecretUnavailable, waited, false));
        // The recovery fixture's zero attempts reach the cross-start bound
        // at once; it never bounds the secret wait.
        assert!(rerun_waits_with_limit(
            ErrorCode::SecretUnavailable,
            waited,
            false,
            0
        ));
    }
    assert!(!rerun_waits_with_limit(ErrorCode::Unavailable, 0, false, 0));
    assert!(waits(ErrorCode::Unavailable, 0, false));
    assert!(waits(
        ErrorCode::Unavailable,
        RERUN_UNAVAILABLE_ATTEMPTS - 1,
        false
    ));
    assert!(!waits(
        ErrorCode::Unavailable,
        RERUN_UNAVAILABLE_ATTEMPTS,
        false
    ));
    // A node that has failed is not waited for; nothing else is retried.
    assert!(!waits(ErrorCode::Unavailable, 0, true));
    for code in [
        ErrorCode::SecretVersionGone,
        ErrorCode::StorageCorrupt,
        ErrorCode::Internal,
        ErrorCode::SubjectErased,
    ] {
        assert!(!waits(code, 0, false), "{code}");
    }
}

#[tokio::test]
async fn a_failed_certification_names_the_version_it_could_not_get() {
    let _serial = TESTS.lock().await;
    let (_data, node, _bao, _metadata) = provider(404).await;
    let runtime = node.runtime().unwrap();
    let original = node.local_operator_authority().unwrap();
    // A version without a scrub-only copy, as one that an earlier release
    // recorded: with its copy the rebuild would hold version 1 without the
    // provider (ADR 0142).
    assert!(runtime.file.delete_scrub_copy("token", 1).unwrap());
    runtime.copies.lock().unwrap().clear();
    // The node's own cycle retries the same rebuild and takes what it noted
    // for its warning, so try until this call's note is the one read.
    let mut named = String::new();
    for _ in 0..100 {
        assert!(
            node.refresh_secret_inventory(original.clone())
                .await
                .is_err()
        );
        named = runtime.take_failed_row();
        if !named.is_empty() {
            break;
        }
    }
    assert_eq!(
        named,
        "token@v1 on bao: the immutable secret version is no longer available"
    );
    assert!(!named.contains("immutable-provider-value"));
}

/// A recorded version that the provider no longer serves comes from its
/// scrub-only copy (ADR 0142): the certification succeeds without asking the
/// provider for it, the value is among the values the views scrub, and it is
/// not an operational value. An effect's read of the name does not get it,
/// and the provider's 404 is what the effect sees.
#[tokio::test]
async fn a_certification_takes_a_lost_version_from_its_copy_and_never_uses_it() {
    let _serial = TESTS.lock().await;
    let (_data, node, bao, _metadata) = provider(404).await;
    let runtime = node.runtime().unwrap();
    let original = node.local_operator_authority().unwrap();
    assert!(
        runtime
            .copies
            .lock()
            .unwrap()
            .contains(&("token".to_owned(), 1))
    );
    let versions_before = bao
        .urls
        .lock()
        .unwrap()
        .iter()
        .filter(|url| url.ends_with("?version=1"))
        .count();
    node.env
        .timeout(Duration::from_secs(60), async {
            while node
                .refresh_secret_inventory(original.clone())
                .await
                .is_err()
            {
                node.env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    assert_eq!(
        bao.urls
            .lock()
            .unwrap()
            .iter()
            .filter(|url| url.ends_with("?version=1"))
            .count(),
        versions_before,
        "the provider was asked for the version its copy holds"
    );
    // The node's own secret cycle may be in a pass meanwhile (the link and
    // the refresh's own window wake it). The pass asks the provider for
    // `token`, whose 404 retires the certificate the refresh installed (fail
    // closed), and the pass's rebuild certifies again. Read as readers do:
    // once the inventory is certified.
    let values = node
        .env
        .timeout(Duration::from_secs(60), async {
            loop {
                if let Ok(values) = node.secret_values() {
                    return values;
                }
                node.env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    assert!(values
        .iter()
        .any(|(name, value)| name == "token" && value.as_slice() == b"immutable-provider-value"));
    let config = node.config_now();
    assert!(matches!(
        runtime.cache.cached("token", None, &config),
        Ok(None) | Err(_)
    ));
    // An effect's resolution gets no value: the provider's answer (no such
    // secret) is what it sees, never the copy.
    let resolved = node.resolve_secret("token", None, &config, original).await;
    assert!(!matches!(resolved, Ok(Some(_))), "{resolved:?}");
}

/// #1569: a scrub-only copy that does not open (a damaged store) is not a
/// kept copy, neither for the sweep at a start nor once a read finds it so.
/// The rebuild then fetches the version from the provider, which serves it
/// again, and its value replaces the copy; a later start whose provider no
/// longer serves the version scrubs it from that copy.
#[test]
fn a_copy_that_does_not_open_is_replaced_once_the_provider_serves_the_version() {
    let _serial = TESTS.blocking_lock();
    let data = tempfile::tempdir().unwrap();
    let bao = new_bao(200);
    let key = ("token".to_owned(), 1);
    run(async {
        let node = provider_node(data.path(), &bao).await;
        // The provider stops answering: nothing in the background keeps a
        // copy until it answers again.
        link_token(&node, &bao, 404).await;
        let runtime = node.runtime().unwrap();
        let identities = runtime.file.scrub_copy_identities().unwrap();
        let [copy] = identities.as_slice() else {
            panic!("{identities:?}")
        };
        rusqlite::Connection::open(data.path().join("keys/secrets.db"))
            .unwrap()
            .execute(
                "UPDATE external_scrub_copies SET ciphertext = zeroblob(length(ciphertext))",
                [],
            )
            .unwrap();
        assert!(runtime.file.scrub_copy(copy).is_err());
        let rows = node.secret_rows(None).await.unwrap();
        runtime.sweep_scrub_copies(&rows).await;
        assert!(!runtime.copies.lock().unwrap().contains(&key));
        // Known from before the damage, it is forgotten when read.
        runtime.copies.lock().unwrap().insert(key.clone());
        let row = rows
            .iter()
            .find(|row| (&row.name, row.version) == (&key.0, key.1))
            .unwrap();
        assert!(runtime.scrub_copy(row).await.is_none());
        assert!(!runtime.copies.lock().unwrap().contains(&key));

        bao.status.store(200, Ordering::Release);
        let original = node.local_operator_authority().unwrap();
        node.env
            .timeout(Duration::from_secs(60), async {
                while node
                    .refresh_secret_inventory(original.clone())
                    .await
                    .is_err()
                {
                    node.env.clock.sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        assert_eq!(
            &**runtime.file.scrub_copy(copy).unwrap().unwrap(),
            b"immutable-provider-value"
        );
        assert!(runtime.copies.lock().unwrap().contains(&key));
    });

    // The provider no longer serves the version: the next start scrubs it
    // from the replaced copy.
    bao.status.store(404, Ordering::Release);
    run(async {
        let node = provider_node(data.path(), &bao).await;
        let values = node
            .env
            .timeout(Duration::from_secs(60), async {
                loop {
                    if let Ok(values) = node.secret_values() {
                        return values;
                    }
                    node.env.clock.sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        assert!(values.iter().any(
            |(name, value)| name == "token" && value.as_slice() == b"immutable-provider-value"
        ));
    });
}

/// #1161, ADR 0177: a recorded external version that the provider no longer
/// serves and that has no scrub-only copy, as on a node restored from a
/// snapshot older than the version, leaves the inventory uncertified.
/// `secret restore` with the exact value writes the version's copy, and the
/// inventory certifies without the provider. As for a built-in version, a
/// value is checked only for a version the node lacks, and each value it
/// checks leaves an audit event. The copy is for scrubbing only: no read of
/// the name and no effect gets it.
#[tokio::test]
async fn a_restore_puts_back_the_scrub_only_copy_of_a_lost_external_version() {
    let _serial = TESTS.lock().await;
    let (_data, node, _bao, _metadata) = provider(404).await;
    let runtime = node.runtime().unwrap();
    let original = node.local_operator_authority().unwrap();
    let restore = async |value: &str, dry_run: bool| {
        node.secret_restore(
            "token",
            1,
            value.as_bytes().to_vec(),
            &audit(),
            dry_run,
            original.clone(),
        )
        .await
    };
    // The node holds the version's copy, so no value is checked against it.
    let held = restore("not-the-value", false).await.unwrap_err();
    assert_eq!(held.code, ErrorCode::BadRequest);
    assert!(held.message.contains("holds"), "{}", held.message);

    assert!(runtime.file.delete_scrub_copy("token", 1).unwrap());
    runtime.copies.lock().unwrap().clear();
    assert!(
        node.refresh_secret_inventory(original.clone())
            .await
            .is_err()
    );
    assert_eq!(
        node.secret_values().unwrap_err().code,
        ErrorCode::SecretUnavailable
    );
    // A dry run checks that the version qualifies, not the value.
    let (planned, complete) = restore("not-the-value", true).await.unwrap();
    assert_eq!((planned.version, complete), (1, false));
    let wrong = restore("not-the-value", false).await.unwrap_err();
    assert_eq!(wrong.code, ErrorCode::BadRequest);
    assert!(
        wrong.message.contains("does not match"),
        "{}",
        wrong.message
    );
    assert!(runtime.file.scrub_copy_identities().unwrap().is_empty());

    let (restored, complete) = restore("immutable-provider-value", false).await.unwrap();
    assert_eq!((restored.version, complete), (1, true));
    let copies = runtime.file.scrub_copy_identities().unwrap();
    assert_eq!(
        copies
            .iter()
            .map(|copy| (copy.name.as_str(), copy.version, copy.backend.as_str()))
            .collect::<Vec<_>>(),
        [("token", 1, "bao")]
    );
    // Read as readers do, once the inventory is certified: the node's own
    // cycle retires it whenever the provider's 404 meets the current value.
    let values = node
        .env
        .timeout(Duration::from_secs(60), async {
            loop {
                if let Ok(values) = node.secret_values() {
                    return values;
                }
                node.env.clock.sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    assert!(values
        .iter()
        .any(|(name, value)| name == "token" && value.as_slice() == b"immutable-provider-value"));
    // Scrub-only: neither a read of the name nor an effect gets the copy, by
    // the current version or by the restored one.
    let config = node.config_now();
    assert!(matches!(
        runtime.cache.cached("token", None, &config),
        Ok(None) | Err(_)
    ));
    for version in [None, Some(1)] {
        let resolved = node
            .resolve_secret("token", version, &config, original.clone())
            .await;
        assert!(
            !matches!(resolved, Ok(Some(_))),
            "{version:?}: {resolved:?}"
        );
    }
    let again = restore("immutable-provider-value", false)
        .await
        .unwrap_err();
    assert!(again.message.contains("holds"), "{}", again.message);

    // An event for each value checked, none for a refusal before the check.
    let reader = node.capture_system_export_reader().await.unwrap();
    let page = reader.page(0, 1024, 1024 * 1024).await.unwrap();
    let events = page
        .records
        .iter()
        .filter_map(|(_, committed)| match &committed.record {
            Record::AuditEvent(event) if event.action.starts_with("secret.restore") => Some(event),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        events
            .iter()
            .map(|event| event.action.as_str())
            .collect::<Vec<_>>(),
        ["secret.restore.failed", "secret.restore"]
    );
    for event in &events {
        assert_eq!(event.target, "token");
        assert_eq!(event.details["version"], "1");
    }
    assert_eq!(events[0].details["code"], "BAD_REQUEST");
}

/// A foreign host that keeps the resolver the node gives it.
#[derive(Default)]
struct SourceHost {
    source: Mutex<Option<kronik_effects::foreign::SecretSource>>,
}
impl kronik_effects::foreign::ForeignHost for SourceHost {
    fn reconcile(
        &self,
        _declared: kronik_effects::foreign::Declarations,
        secrets: Option<kronik_effects::foreign::SecretSource>,
    ) -> BoxFuture<'static, ()> {
        *self.source.lock().unwrap() = secrets;
        Box::pin(async {})
    }
    fn http(
        &self,
        name: &str,
        _req: HttpRequest,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let error = kronik_effects::foreign::unavailable(name, "a test host");
        Box::pin(async move { Err(error) })
    }
}

/// What a foreign actor's start reads its secrets from (m23 §6): the node's
/// resolver, with the configuration of the moment, not of the reconcile. A
/// name is the built-in store's until it is linked; a link made after the
/// hand-over serves the backend's value through the cache (and records the
/// version it observed), an unlink makes the name the store's again, and a
/// name that has no value is `None`.
#[tokio::test]
async fn the_resolver_of_the_foreign_host_follows_the_nodes_links() {
    let _serial = TESTS.lock().await;
    let host = Arc::new(SourceHost::default());
    let data = tempfile::tempdir().unwrap();
    let bao = new_bao(200);
    let node = provider_node_with(
        data.path(),
        &bao,
        kronik_effects::foreign::ForeignSlot(Some(host.clone())),
    )
    .await;
    let source = host
        .source
        .lock()
        .unwrap()
        .clone()
        .expect("no resolver at the reconcile");
    let runtime = node.runtime().unwrap();
    node.env
        .timeout(Duration::from_secs(60), async {
            while !runtime.cache.complete(node.epoch()) {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    let original = node.local_operator_authority().unwrap();
    node.secret_set(
        "token",
        b"built-in-value".to_vec(),
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    let value = |name: &'static str| {
        let source = source.clone();
        async move {
            source
                .current(name)
                .await
                .unwrap()
                .map(|value| value.to_vec())
        }
    };
    assert_eq!(
        value("token").await.as_deref(),
        Some(&b"built-in-value"[..])
    );
    assert_eq!(value("never-set").await, None);
    node.secret_link(
        "token",
        "bao",
        "secret/token#token",
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    let gets = bao.gets.load(Ordering::SeqCst);
    assert_eq!(
        value("token").await.as_deref(),
        Some(&b"immutable-provider-value"[..]),
        "a link made after the hand-over"
    );
    assert!(
        node.secret_history("token").await.unwrap().iter().any(
            |row| row.backend == "bao" && row.phase == pb::secret_version::Phase::Active as i32
        ),
        "the version the start used is recorded"
    );
    let gets = bao.gets.load(Ordering::SeqCst).max(gets);
    assert_eq!(
        value("token").await.as_deref(),
        Some(&b"immutable-provider-value"[..])
    );
    assert_eq!(
        bao.gets.load(Ordering::SeqCst),
        gets,
        "a cached value was fetched again"
    );
    node.secret_unlink("token", &audit(), false, original)
        .await
        .unwrap();
    assert_eq!(
        value("token").await.as_deref(),
        Some(&b"built-in-value"[..]),
        "an unlink"
    );
}

/// An open turn that cannot run again - its input belongs to a subject erased
/// while it was open, or its kind is gone - is closed once, under its own
/// execution id: its open_turns row goes, the next start runs nothing, and
/// there is one dead letter each. Before, the closing record got a new
/// execution id, so the row survived, every start added another dead letter,
/// and the row kept the log from being compacted.
#[test]
fn an_open_turn_that_cannot_run_again_is_closed_once() {
    let data = tempfile::tempdir().unwrap();
    {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data.path(), config())
                .await
                .unwrap();
            let authority = node.local_operator_authority().unwrap();
            node.deploy(
                &std::fs::read(COUNTER).unwrap(),
                audit(),
                false,
                authority.clone(),
            )
            .await
            .unwrap();
            node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority.clone())
                .await
                .unwrap();
            // counter/a, its input sealed for user:1 when it is committed.
            let mut erased = message_begin(&node);
            erased.execution_id = "fedcba9876543210fedcba9876543210".into();
            erased.actor = Some(ActorRef::parse("counter/a").unwrap().to_pb());
            erased.causal_key = Some(causal::root("erased-root".into()));
            erased.code_hash = node.store().db().kinds().unwrap()[0]
                .version
                .code_hash
                .clone();
            if let Some(pb::input::Kind::Message(m)) =
                erased.input.as_mut().and_then(|i| i.kind.as_mut())
            {
                m.message_id = "erased-root".into();
                if let Some(body) = m.msg.as_mut().and_then(|m| m.body.as_mut()) {
                    body.subject = Some("user:1".into());
                }
            }
            persist(&node, &erased, &[]).await;
            // recover/blocked: a kind that is not deployed.
            persist(&node, &message_begin(&node), &[]).await;
            assert_eq!(node.store().db().open_turns().unwrap().len(), 2);
            node.erase_subject("user:1", audit(), false, authority)
                .await
                .unwrap();
        });
    }
    for start in ["the first start", "the second start"] {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data.path(), config())
                .await
                .unwrap();
            let letters = || node.store().db().dead_letters(0, 10).unwrap();
            node.env
                .timeout(Duration::from_secs(30), async {
                    while letters().len() < 2 {
                        node.env.clock.sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{start}: no dead letters: {:?}", letters()));
            let mut codes: Vec<(String, String)> = letters()
                .into_iter()
                .map(|d| (d.actor.to_string(), d.error_code))
                .collect();
            codes.sort();
            assert_eq!(
                codes,
                [
                    ("counter/a".to_owned(), "SUBJECT_ERASED".to_owned()),
                    ("recover/blocked".to_owned(), "ACTOR_NOT_FOUND".to_owned()),
                ],
                "{start}"
            );
            assert!(
                node.store().db().open_turns().unwrap().is_empty(),
                "{start}: the open turns were not closed"
            );
        });
    }
}

/// Issue #76: a re-run that ends `UNAVAILABLE` at every start was left open
/// for ever: each start spent its retries on it, its actor's later inputs
/// waited behind it, and retention kept its begin's segment. It is now
/// closed as failed on the third such start, under its own execution id,
/// with its recorded effects; a message input becomes a dead letter. A
/// fourth start runs nothing, and a start that succeeds clears the count.
#[test]
fn an_open_turn_is_closed_after_three_starts_whose_rerun_is_unavailable() {
    let data = tempfile::tempdir().unwrap();
    let execution_id = "abababababababababababababababab";
    {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data.path(), config())
                .await
                .unwrap();
            counter_with_grants(&node).await;
            let begin = unavailable_rerun_begin(&node, execution_id);
            let effect = unprojectable_call(&begin, 0);
            persist(&node, &begin, std::slice::from_ref(&effect)).await;
            assert_eq!(node.store().db().open_turns().unwrap().len(), 1);
        });
    }

    let mut config = config();
    // The fixture reaches the cross-start bound, not the in-start backoff.
    config.test_rerun_unavailable_attempts = Some(0);
    for start in 1..=super::RERUN_UNAVAILABLE_STARTS {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data.path(), config.clone())
                .await
                .unwrap();
            let open = || node.store().db().open_turns().unwrap();
            let letters = || node.store().db().dead_letters(0, 10).unwrap();
            if start < super::RERUN_UNAVAILABLE_STARTS {
                node.env
                    .timeout(Duration::from_secs(30), async {
                        while node
                            .store()
                            .db()
                            .rerun_unavailable_starts("main", execution_id)
                            .unwrap()
                            < start
                        {
                            node.env.clock.sleep(Duration::from_millis(2)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("start {start}: the failed re-run was not counted"));
                assert_eq!(open().len(), 1, "start {start}: closed early");
                assert!(letters().is_empty(), "start {start}: {:?}", letters());
            } else {
                node.env
                    .timeout(Duration::from_secs(30), async {
                        while !open().is_empty() || letters().is_empty() {
                            node.env.clock.sleep(Duration::from_millis(2)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("start {start}: {:?} {:?}", open(), letters()));
                assert_eq!(letters().len(), 1, "start {start}");
                let letter = &letters()[0];
                assert_eq!(letter.error_code, "UNAVAILABLE");
                assert_eq!(letter.actor.to_string(), "counter/a");
                assert!(
                    letter.message.contains("UNAVAILABLE on 3 starts"),
                    "{letter:?}"
                );
                let closed = last_turn_of(&node, "counter", "a").await;
                assert_eq!(closed.execution_id, execution_id);
                let outcome = closed.outcome.as_ref().unwrap();
                assert_eq!(outcome.kind, pb::OutcomeKind::Failed as i32);
                assert_eq!(outcome.error_code, "UNAVAILABLE");
                assert!(outcome.message.contains("UNAVAILABLE on 3 starts"));
                assert_eq!(closed.effects.len(), 1, "{closed:?}");
                assert_eq!(closed.effects[0].kind, "actor.call");
                assert_eq!(
                    node.store()
                        .db()
                        .rerun_unavailable_starts("main", execution_id)
                        .unwrap(),
                    0
                );
                // The closed turn's call had reached its callee, which gets
                // its compensation now. Let it run in this start, so that
                // the next start has nothing to run (#972).
                node.env
                    .timeout(Duration::from_secs(30), async {
                        while node
                            .store()
                            .db()
                            .actor("counter", "callee")
                            .unwrap()
                            .is_none()
                        {
                            node.env.clock.sleep(Duration::from_millis(2)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("start {start}: the callee got no compensation"));
            }
        });
    }

    // The closed turn is not run again, and no second dead letter is added.
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let node = crate::start_local(env(), data.path(), config)
            .await
            .unwrap();
        node.env.clock.sleep(Duration::from_millis(200)).await;
        assert_eq!(
            node.probe.turns_run.load(Ordering::Relaxed),
            0,
            "a start ran the closed turn again"
        );
        assert_eq!(node.store().db().dead_letters(0, 10).unwrap().len(), 1);
        assert!(node.store().db().open_turns().unwrap().is_empty());
    });
}
/// #1235: a re-run left open stays the actor's next input. A mailbox
/// message behind it has no turn record until the third start closes the
/// open turn, and that close is ordered before the message.
#[test]
fn an_open_turn_left_unavailable_blocks_later_inputs() {
    let data = tempfile::tempdir().unwrap();
    let execution_id = "abababababababababababababababab";
    open_turn_with_a_message_behind(data.path(), execution_id);
    rerun_starts(
        data.path(),
        execution_id,
        1..=super::RERUN_UNAVAILABLE_STARTS,
    );
}

/// #1430: a re-run that stops because its recorded effects cannot be read
/// is still the actor's next input. The message behind it does not run,
/// the start does not count toward the close, and the later starts run the
/// open turn first.
#[test]
fn a_rerun_whose_effects_cannot_be_read_blocks_later_inputs() {
    let _serial = TESTS.blocking_lock();
    let data = tempfile::tempdir().unwrap();
    let execution_id = "acacacacacacacacacacacacacacacac";
    open_turn_with_a_message_behind(data.path(), execution_id);
    // One in-start retry: it reads the recorded effects again.
    assert_eq!(start_failing_reads(data.path(), execution_id, 1, 0), 0);
    rerun_starts(
        data.path(),
        execution_id,
        1..=super::RERUN_UNAVAILABLE_STARTS,
    );
}

/// #1430: the close of an open turn whose starts are spent fails when its
/// recorded effects cannot be read. The turn stays open and stays the
/// actor's next input; the next start closes it before the message behind
/// it runs.
#[test]
fn a_failed_close_of_an_open_turn_blocks_later_inputs() {
    let data = tempfile::tempdir().unwrap();
    let execution_id = "adadadadadadadadadadadadadadadad";
    let last = super::RERUN_UNAVAILABLE_STARTS;
    open_turn_with_a_message_behind(data.path(), execution_id);
    rerun_starts(data.path(), execution_id, 1..=last - 1);
    assert_eq!(
        start_failing_reads(data.path(), execution_id, 0, last),
        last
    );
    rerun_starts(data.path(), execution_id, last + 1..=last + 1);
}

/// An open turn of `counter/a` whose re-run is `UNAVAILABLE`, and a mailbox
/// message for that actor behind it.
fn open_turn_with_a_message_behind(data: &std::path::Path, execution_id: &str) {
    {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data, config()).await.unwrap();
            counter_with_grants(&node).await;
            let begin = unavailable_rerun_begin(&node, execution_id);
            let effect = unprojectable_call(&begin, 0);
            persist(&node, &begin, std::slice::from_ref(&effect)).await;
        });
    }
    let input = pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Actor as i32,
            sender: Some(ActorRef::parse("counter/sender").unwrap().to_pb()),
            msg: Some(text_message("increment", "")),
            message_id: "behind".into(),
            sent_logical_time_ms: 1,
            ..Default::default()
        })),
    };
    let causal = causal::child(
        &causal::root("behind-root".into()),
        &ActorRef::parse("counter/sender").unwrap(),
        0,
    );
    let state = data.join("branches/main/state.db");
    rusqlite::Connection::open(&state)
        .unwrap()
        .execute(
            "INSERT INTO mailbox \
             (message_id, to_kind, to_key, lsn, ordinal, input, causal) \
             VALUES ('behind', 'counter', 'a', 1, 0, ?1, ?2)",
            rusqlite::params![input.encode_to_vec(), causal.encode_to_vec()],
        )
        .unwrap();
}

/// Starts the node over `data` once for each of `starts`, without in-start
/// retries. A start before the third counts one and leaves the turn open,
/// with the message behind it; the third, or a later one, closes the turn,
/// and the message runs after it.
fn rerun_starts(data: &std::path::Path, execution_id: &str, starts: RangeInclusive<u32>) {
    let mut config = config();
    config.test_rerun_unavailable_attempts = Some(0);
    for start in starts {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let node = crate::start_local(env(), data, config.clone())
                .await
                .unwrap();
            let open = || node.store().db().open_turns().unwrap();
            let mailbox = || node.store().db().mailbox().unwrap();
            if start < super::RERUN_UNAVAILABLE_STARTS {
                node.env
                    .timeout(Duration::from_secs(30), async {
                        while node
                            .store()
                            .db()
                            .rerun_unavailable_starts("main", execution_id)
                            .unwrap()
                            < start
                        {
                            node.env.clock.sleep(Duration::from_millis(2)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("start {start}: the failed re-run was not counted"));
                assert_held(&node, start).await;
            } else {
                node.env
                    .timeout(Duration::from_secs(30), async {
                        while !open().is_empty()
                            || !mailbox().is_empty()
                            || node
                                .store()
                                .db()
                                .kv_get("counter", "a", "n")
                                .unwrap()
                                .is_none()
                        {
                            node.env.clock.sleep(Duration::from_millis(2)).await;
                        }
                    })
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "start {start}: open {:?} mailbox {:?} n {:?}",
                            open(),
                            mailbox(),
                            node.store().db().kv_get("counter", "a", "n").unwrap()
                        )
                    });
                assert_eq!(node.store().db().dead_letters(0, 10).unwrap().len(), 1);
                let history = node.store().db().history("counter", "a", None, 10).unwrap();
                assert!(history.len() >= 2, "{history:?}");
                let newer = history[0].lsn;
                let older = history[1].lsn;
                assert!(older < newer);
                let Record::TurnRecord(closed) = record(&node, older).await else {
                    panic!("not a turn");
                };
                assert_eq!(closed.execution_id, execution_id);
                assert_eq!(closed.outcome.as_ref().unwrap().error_code, "UNAVAILABLE");
                let Record::TurnRecord(followed) = record(&node, newer).await else {
                    panic!("not a turn");
                };
                let Some(pb::input::Kind::Message(m)) = followed.input.unwrap().kind else {
                    panic!("the later input was not the mailbox message");
                };
                assert_eq!(m.message_id, "behind");
                assert_eq!(
                    node.store()
                        .db()
                        .kv_get("counter", "a", "n")
                        .unwrap()
                        .unwrap(),
                    b"1"
                );
            }
        });
    }
}

/// A start whose reads of the open turn's recorded effects fail, with
/// `attempts` in-start retries of its `UNAVAILABLE` re-run. The turn and the
/// message behind it stay; the result is the start count of the turn.
fn start_failing_reads(
    data: &std::path::Path,
    execution_id: &str,
    attempts: u32,
    start: u32,
) -> u32 {
    let reads = Arc::new(AtomicUsize::new(0));
    let mut config = config();
    config.test_rerun_unavailable_attempts = Some(attempts);
    config.test_fail_recorded_effects = Some(reads.clone());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let node = crate::start_local(env(), data, config).await.unwrap();
        node.env
            .timeout(Duration::from_secs(30), async {
                while reads.load(Ordering::SeqCst) == 0 {
                    node.env.clock.sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("start {start}: no read of the recorded effects failed"));
        assert_held(&node, start).await;
        node.store()
            .db()
            .rerun_unavailable_starts("main", execution_id)
            .unwrap()
    })
}

/// The actor has not run the message behind its open turn: both are still
/// there, and the actor has no state.
async fn assert_held(node: &Node, start: u32) {
    // Long enough for the message to commit if the worker moved on.
    node.env.clock.sleep(Duration::from_secs(1)).await;
    assert_eq!(
        node.store().db().open_turns().unwrap().len(),
        1,
        "start {start}: the open turn was closed"
    );
    assert_eq!(
        node.store().db().mailbox().unwrap().len(),
        1,
        "start {start}: the later message was consumed"
    );
    assert!(
        node.store().db().actor("counter", "a").unwrap().is_none(),
        "start {start}: a later input committed"
    );
}

/// A recorded successful call a re-run cannot hand to the guest: the reply's
/// body is not plain (the gate answers `UNAVAILABLE`, `prepare_call_outcome`).
fn unprojectable_call(begin: &pb::TurnBegin, ordinal: u32) -> pb::EffectRecord {
    let mut effect = call(begin, ordinal, true);
    effect.status = pb::EffectStatus::HostRedactionFailure as i32;
    effect.callee_source = Some(pb::ActorSource {
        shard: None,
        lsn: 7,
        branch: "main".into(),
    });
    effect.observed_callee_status = Some(pb::EffectStatus::Ok as i32);
    let bytes = match effect
        .request
        .as_ref()
        .and_then(|request| request.value.as_ref())
    {
        Some(pb::sealable::Value::Plain(bytes)) => bytes.clone(),
        _ => panic!("the fixture's call request is not plain"),
    };
    let mut request = pb::CallEffectRequest::decode(bytes.as_slice()).unwrap();
    // A successful call with a compensation recorded before fingerprint
    // version 2 is one a re-run cannot make again: `effects::Gate::call`
    // answers UNAVAILABLE, whatever the current code and grants are.
    request.fingerprint_version = 1;
    effect.request = plain(request.encode_to_vec());
    effect
}

fn unavailable_rerun_begin(node: &Node, execution_id: &str) -> pb::TurnBegin {
    let mut begin = message_begin(node);
    begin.execution_id = execution_id.into();
    begin.actor = Some(ActorRef::parse("counter/a").unwrap().to_pb());
    begin.code_hash = node.store().db().kinds().unwrap()[0]
        .version
        .code_hash
        .clone();
    begin.causal_key = Some(causal::root(execution_id.into()));
    begin.logical_time_ms = 29;
    begin.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(text_message("call", "counter/callee increment")),
            message_id: execution_id.into(),
            sent_logical_time_ms: begin.logical_time_ms,
            ..Default::default()
        })),
    });
    begin
}

/// The last turn record of `kind/key`, as `history` reads it.
async fn last_turn_of(node: &Node, kind: &str, key: &str) -> pb::TurnRecord {
    let last = node
        .store()
        .db()
        .actor(kind, key)
        .unwrap()
        .expect("the actor")
        .last_lsn;
    let Record::TurnRecord(turn) = record(node, last).await else {
        panic!("the last record of the actor is not a turn");
    };
    turn
}

const FETCH_EXTRA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-fetch-extra.wasm"
);

/// A fetch the re-run is in the middle of. The listener outlives the node:
/// dropping the runtime is the crash, and this thread is not on it.
struct Hang {
    addr: String,
    state: Arc<(Mutex<HangState>, std::sync::Condvar)>,
}

struct HangState {
    seen: usize,
    released: bool,
}

impl Hang {
    fn start() -> Hang {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let state = Arc::new((
            Mutex::new(HangState {
                seen: 0,
                released: false,
            }),
            std::sync::Condvar::new(),
        ));
        let st = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let st = st.clone();
                std::thread::spawn(move || hang_serve(&mut stream, &st));
            }
        });
        Hang { addr, state }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn seen(&self) -> usize {
        self.state.0.lock().unwrap().seen
    }

    fn release(&self) {
        let mut g = self.state.0.lock().unwrap();
        g.released = true;
        self.state.1.notify_all();
    }
}

fn hang_serve(stream: &mut std::net::TcpStream, st: &(Mutex<HangState>, std::sync::Condvar)) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 1024];
    let mut got = Vec::new();
    loop {
        match std::io::Read::read(stream, &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") || got.len() > 4096 {
                    break;
                }
            }
        }
    }
    let text = String::from_utf8_lossy(&got);
    let path = text.split_whitespace().nth(1).unwrap_or("");
    if !path.ends_with("/hang") {
        return;
    }
    let (m, cv) = st;
    {
        let mut g = m.lock().unwrap();
        g.seen += 1;
        cv.notify_all();
        while !g.released {
            g = cv.wait(g).unwrap();
        }
    }
    let reply = b"released";
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n",
        reply.len()
    );
    let _ = std::io::Write::write_all(stream, resp.as_bytes());
    let _ = std::io::Write::write_all(stream, reply);
}

async fn deploy_fetch_extra(node: &Node) {
    let authority = node.local_operator_authority().unwrap();
    node.deploy(
        &std::fs::read(FETCH_EXTRA).unwrap(),
        audit(),
        false,
        authority.clone(),
    )
    .await
    .unwrap();
    node.grant(
        "counter",
        "http:127.0.0.1",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        authority,
    )
    .await
    .unwrap();
}

fn fetch_rerun_begin(node: &Node, execution_id: &str, spec: &str) -> pb::TurnBegin {
    let mut begin = unavailable_rerun_begin(node, execution_id);
    begin.input = Some(pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(text_message("fetch-ok", spec)),
            message_id: execution_id.into(),
            sent_logical_time_ms: begin.logical_time_ms,
            ..Default::default()
        })),
    });
    begin
}

/// An open turn whose re-run will fetch `/hang`, then meet an unprojectable
/// call, with `starts` starts already counted as `UNAVAILABLE`. The listener
/// stays up across the dropped runtime.
fn prepare_open_fetch(hang: &Hang, dir: &std::path::Path, starts: u32) -> String {
    let execution_id = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd".to_string();
    let spec = format!("GET {}\nT call counter/callee ping", hang.url("/hang"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let node = crate::start_local(env(), dir, config()).await.unwrap();
        deploy_fetch_extra(&node).await;
        let begin = fetch_rerun_begin(&node, &execution_id, &spec);
        persist(&node, &begin, &[unprojectable_call(&begin, 1)]).await;
        for _ in 0..starts {
            node.store()
                .db()
                .note_rerun_unavailable("main", &execution_id)
                .unwrap();
        }
    });
    execution_id
}

/// Starts the re-run with the applier parked after the fetch is in the log
/// and before the retry reads `open_effects`. Returns once 400 ms have
/// passed with the fetch sent once: the old retry would have sent it again.
async fn parked_fetch_retry(
    hang: &Hang,
    dir: &std::path::Path,
    reached: &std::path::Path,
) -> Arc<Node> {
    let node = crate::start_local(env(), dir, parked_config(dir))
        .await
        .unwrap();
    wait_hang(&node, hang, 1).await;
    park_applier(&node, reached).await;
    hang.release();
    node.env
        .timeout(Duration::from_secs(5), async {
            while *super::super::lock(&STALLED) == 0 {
                node.env.clock.sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the re-run did not enter the unavailable retry");
    node.env.clock.sleep(Duration::from_millis(400)).await;
    assert_eq!(
        hang.seen(),
        1,
        "the recorded fetch was sent again while its result was still unapplied"
    );
    node
}

/// Runs the last allowed start of the re-run from `prepare_open_fetch`, with
/// no in-start retry, and parks the applier while the fetch hangs. Returns
/// once the start is counted and 400 ms have passed: a close that does not
/// wait has read `open_effects` without the fetch by then.
async fn parked_last_start(
    hang: &Hang,
    dir: &std::path::Path,
    reached: &std::path::Path,
    execution_id: &str,
) -> Arc<Node> {
    let mut cfg = parked_config(dir);
    cfg.test_rerun_unavailable_attempts = Some(0);
    let node = crate::start_local(env(), dir, cfg).await.unwrap();
    wait_hang(&node, hang, 1).await;
    park_applier(&node, reached).await;
    hang.release();
    node.env
        .timeout(Duration::from_secs(5), async {
            while node
                .store()
                .db()
                .rerun_unavailable_starts("main", execution_id)
                .unwrap()
                < super::RERUN_UNAVAILABLE_STARTS
            {
                node.env.clock.sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the last start was not counted");
    node.env.clock.sleep(Duration::from_millis(400)).await;
    node
}

/// Parks the applier at the next turn record, the turn of a send to another
/// actor, and returns once it waits there.
async fn park_applier(node: &Arc<Node>, reached: &std::path::Path) {
    let node2 = node.clone();
    node.env.spawn("park", async move {
        let _ = node2
            .send(
                ActorRef::parse("counter/park").unwrap(),
                text_message("increment", ""),
                audit(),
                false,
                node2.local_operator_authority().unwrap(),
            )
            .await;
    });
    node.env
        .timeout(Duration::from_secs(5), async {
            while !reached.exists() {
                node.env.clock.sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the applier did not park");
}

fn parked_config(dir: &std::path::Path) -> crate::NodeConfig {
    let mut cfg = config();
    cfg.concurrency = 4;
    cfg.test_rerun_unavailable_attempts = Some(1);
    cfg.test_hold = Some(crate::TestHold {
        point: crate::HoldPoint::RecordAppended,
        armed: dir.join("hold-armed"),
        reached: dir.join("hold-reached"),
    });
    cfg
}

async fn wait_hang(node: &Node, hang: &Hang, n: usize) {
    node.env
        .timeout(Duration::from_secs(5), async {
            while hang.seen() < n {
                node.env.clock.sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("saw {} of {n} fetches", hang.seen()));
}

fn arm_hold(dir: &std::path::Path) -> std::path::PathBuf {
    let armed = dir.join("hold-armed");
    std::fs::write(&armed, b"armed").unwrap();
    armed
}

/// Issue #1241: the unavailable retry waits for this attempt's effect result
/// to be applied before it reads `open_effects`, so a fetch already in the
/// log is not sent again. Releasing the hold lets that attempt finish.
#[test]
fn an_unavailable_rerun_does_not_resend_an_effect_still_being_applied() {
    let hang = Hang::start();
    let data = tempfile::tempdir().unwrap();
    let execution_id = prepare_open_fetch(&hang, data.path(), 0);
    let armed = arm_hold(data.path());
    let reached = data.path().join("hold-reached");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let _serial = TESTS.lock().await;
        assert_eq!(*super::super::lock(&STALLED), 0);
        let node = parked_fetch_retry(&hang, data.path(), &reached).await;
        std::fs::remove_file(&armed).unwrap();
        node.env
            .timeout(Duration::from_secs(5), async {
                while *super::super::lock(&STALLED) != 0 {
                    node.env.clock.sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the retry did not continue once the effect was applied");
        assert_eq!(hang.seen(), 1, "the second attempt sent the fetch again");
        let effects = node.store().db().open_effects(&execution_id).unwrap();
        assert_eq!(
            effects.iter().filter(|e| e.kind == "http.fetch").count(),
            1,
            "{effects:?}"
        );
    });
}

/// Issue #1241: a fatal node stops the apply wait and leaves the turn open.
#[test]
fn a_fatal_node_does_not_block_the_unavailable_retry() {
    let hang = Hang::start();
    let data = tempfile::tempdir().unwrap();
    let _execution_id = prepare_open_fetch(&hang, data.path(), 0);
    let _armed = arm_hold(data.path());
    let reached = data.path().join("hold-reached");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let _serial = TESTS.lock().await;
        assert_eq!(*super::super::lock(&STALLED), 0);
        let node = parked_fetch_retry(&hang, data.path(), &reached).await;
        node.stop("disk full".into());
        node.env
            .timeout(Duration::from_secs(5), async {
                while *super::super::lock(&STALLED) != 0 {
                    node.env.clock.sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("a fatal node left the retry waiting");
        assert_eq!(hang.seen(), 1);
        assert_eq!(node.store().db().open_turns().unwrap().len(), 1);
    });
}

/// Issue #1426: the last allowed start closes an `UNAVAILABLE` re-run with
/// the effect its last attempt appended, which is in the log and not yet in
/// `open_effects`. The close waits for it, does not perform it again, and
/// still sends the recorded call's compensation.
#[test]
fn the_close_of_an_unavailable_rerun_keeps_the_effect_its_last_attempt_appended() {
    let hang = Hang::start();
    let data = tempfile::tempdir().unwrap();
    let execution_id = prepare_open_fetch(&hang, data.path(), super::RERUN_UNAVAILABLE_STARTS - 1);
    let armed = arm_hold(data.path());
    let reached = data.path().join("hold-reached");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let _serial = TESTS.lock().await;
        let node = parked_last_start(&hang, data.path(), &reached, &execution_id).await;
        std::fs::remove_file(&armed).unwrap();
        let open = || node.store().db().open_turns().unwrap();
        let letters = || node.store().db().dead_letters(0, 10).unwrap();
        node.env
            .timeout(Duration::from_secs(30), async {
                while !open().is_empty() || letters().is_empty() {
                    node.env.clock.sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("not closed: {:?} {:?}", open(), letters()));
        let closed = last_turn_of(&node, "counter", "a").await;
        assert_eq!(closed.execution_id, execution_id);
        assert_eq!(
            closed.outcome.as_ref().unwrap().error_code,
            "UNAVAILABLE",
            "{closed:?}"
        );
        let mut effects: Vec<(u32, &str)> = closed
            .effects
            .iter()
            .map(|e| (e.ordinal, e.kind.as_str()))
            .collect();
        effects.sort_unstable();
        assert_eq!(effects, [(0, "http.fetch"), (1, "actor.call")]);
        assert_eq!(hang.seen(), 1, "the close performed the fetch again");
        node.env
            .timeout(Duration::from_secs(30), async {
                while node
                    .store()
                    .db()
                    .actor("counter", "callee")
                    .unwrap()
                    .is_none()
                {
                    node.env.clock.sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the callee got no compensation");
    });
}

/// Issue #1426: a node that fails while that close waits for the effect does
/// not close the turn, also once the effect is applied.
#[test]
fn a_fatal_node_does_not_close_an_unavailable_rerun_whose_effect_is_unapplied() {
    let hang = Hang::start();
    let data = tempfile::tempdir().unwrap();
    let execution_id = prepare_open_fetch(&hang, data.path(), super::RERUN_UNAVAILABLE_STARTS - 1);
    let armed = arm_hold(data.path());
    let reached = data.path().join("hold-reached");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let _serial = TESTS.lock().await;
        let node = parked_last_start(&hang, data.path(), &reached, &execution_id).await;
        node.stop("disk full".into());
        std::fs::remove_file(&armed).unwrap();
        let fetch_applied = || {
            node.store()
                .db()
                .open_effects(&execution_id)
                .unwrap()
                .iter()
                .any(|e| e.kind == "http.fetch")
        };
        let open = || node.store().db().open_turns().unwrap();
        // The applier goes on: the fetch's result is applied, unless a close
        // was applied after it and took the turn's effects with it.
        node.env
            .timeout(Duration::from_secs(5), async {
                while !fetch_applied() && !open().is_empty() {
                    node.env.clock.sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the applier did not apply the fetch");
        // Time for a close that only waited for the apply to commit.
        node.env.clock.sleep(Duration::from_millis(400)).await;
        assert_eq!(open().len(), 1, "a fatal node closed the turn");
        assert!(node.store().db().dead_letters(0, 10).unwrap().is_empty());
        assert_eq!(hang.seen(), 1);
    });
}

/// Issue #1242: a turn the gate admitted, closed from the log's sealed copy,
/// keeps its effect payloads and compensations. Ciphertext plus another seal
/// allowance would strip them.
#[tokio::test]
async fn a_sealed_open_turn_that_fit_closes_without_stripping() {
    let _serial = TESTS.lock().await;
    let mut cfg = config();
    cfg.test_max_record_bytes = Some(64 << 10);
    let data = tempfile::tempdir().unwrap();
    let node = crate::start_local(env(), data.path(), cfg).await.unwrap();
    let authority = node.local_operator_authority().unwrap();
    node.set_privacy_mode(pb::PrivacyState::On, audit(), false, authority)
        .await
        .unwrap();
    assert!(node.sealer().is_on());
    let limit = node.turn_record_limit();
    let (begin, effects) = sealed_budget_crossing(&node, limit);
    let execution_id = begin.execution_id.clone();
    node.commit(Record::TurnBegin(begin.clone())).await.unwrap();
    node.commit(Record::EffectResult(pb::EffectResult {
        execution_id: execution_id.clone(),
        effect: Some(effects[0].clone()),
    }))
    .await
    .unwrap();
    let recorded = node.store().db().open_effects(&execution_id).unwrap();
    let result = node
        .close_open_turn(
            begin,
            recorded,
            kronik_core::error::ErrorCode::Unavailable,
            "closed after the seal allowance was billed twice".into(),
            false,
            crate::erasure::Born::Lsn(1),
        )
        .await
        .unwrap();
    let committed = node.read_record(result.turn_id.lsn).await.unwrap().unwrap();
    let Record::TurnRecord(closed) = committed.record else {
        panic!("closing record is not a turn");
    };
    assert!(
        closed
            .effects
            .iter()
            .all(|e| e.request.is_some() && e.response.is_some()),
        "payloads stripped: {:?}",
        closed.outcome
    );
    assert_eq!(closed.compensations.len(), 1, "{:?}", closed.outcome);
    let outcome = closed.outcome.as_ref().unwrap();
    assert!(
        !outcome.message.contains("left out") && !outcome.message.contains("orphans"),
        "{outcome:?}"
    );
    let mut wrapped = Record::TurnRecord(closed);
    assert_eq!(node.sealer().unseal_record(&mut wrapped), 0);
    let Record::TurnRecord(closed) = wrapped else {
        unreachable!("unseal keeps the turn record");
    };
    let body = closed.compensations[0]
        .msg
        .as_ref()
        .unwrap()
        .body
        .as_ref()
        .unwrap();
    let pb::sealable::Value::Plain(body) = body.value.as_ref().unwrap() else {
        panic!("compensation did not unseal");
    };
    assert!(body.starts_with(b"KEEP"), "{body:?}");
    assert!(node.store().db().open_turns().unwrap().is_empty());
}

fn subject_bytes(bytes: Vec<u8>) -> pb::Sealable {
    pb::Sealable::new_plain(Some("user:1".into()), bytes)
}

fn http_input() -> pb::Input {
    pb::Input {
        kind: Some(pb::input::Kind::Http(pb::HttpInput {
            method: "POST".into(),
            route: "/counter/{key}/{op}".into(),
            sealed_path: Some(subject_bytes(b"/counter/a/call".to_vec())),
            sealed_query: Some(subject_bytes(b"n=1".to_vec())),
            headers: (0..8)
                .map(|i| pb::Header {
                    name: format!("x-h{i}"),
                    value: Some(subject_bytes(format!("hv{i}").into_bytes())),
                })
                .collect(),
            body: Some(pb::Body {
                value: Some(pb::body::Value::Inline(subject_bytes(b"call".to_vec()))),
            }),
            ..Default::default()
        })),
    }
}

fn budget_begin(node: &Node) -> pb::TurnBegin {
    pb::TurnBegin {
        execution_id: "0123456789abcdef0123456789abcdef".into(),
        actor: Some(
            kronik_core::ids::ActorRef::parse("counter/a")
                .unwrap()
                .to_pb(),
        ),
        code_hash: vec![9; 32],
        engine_version: kronik_runtime::ENGINE_VERSION.into(),
        causal_key: Some(kronik_core::causal::root("seal-budget".into())),
        logical_time_ms: 29,
        random_seed: vec![6; 32],
        config_epoch: node.epoch(),
        input: Some(http_input()),
    }
}

fn sized_call(begin: &pb::TurnBegin, body: Vec<u8>) -> pb::EffectRecord {
    let key = begin.causal_key.as_ref().unwrap();
    let to = kronik_core::ids::ActorRef::parse("counter/callee").unwrap();
    let compensate = pb::Message {
        name: "increment".into(),
        content_type: "text/plain".into(),
        body: Some(subject_bytes(body)),
        blobs: Vec::new(),
        retained_compensation_source: None,
    };
    let request = pb::CallEffectRequest {
        to: Some(to.to_pb()),
        msg: Some(message("increment")),
        compensate: Some(compensate),
        message_id: kronik_core::causal::message_id(key, 0),
        fingerprint_version: 2,
    };
    pb::EffectRecord {
        ordinal: 0,
        kind: "actor.call".into(),
        status: pb::EffectStatus::Ok as i32,
        target: format!("actor:{to}"),
        request: Some(subject_bytes(request.encode_to_vec())),
        response: Some(subject_bytes(
            pb::CallEffectResponse {
                reply: Some(message("recorded-reply")),
                turn_id: "main:1".into(),
            }
            .encode_to_vec(),
        )),
        fingerprint: vec![7; 32],
        grounding: pb::Grounding::Exact as i32,
        ..Default::default()
    }
}

fn seal_copy(node: &Node, record: Record) -> Record {
    let mut record = record;
    node.seal(&mut record).unwrap();
    record
}

fn closing_cost(
    node: &Node,
    begin: &pb::TurnBegin,
    effect: &pb::EffectRecord,
    unseal: bool,
) -> usize {
    let mut input = begin.input.clone().unwrap();
    if unseal {
        node.sealer().unseal_input(&mut input).unwrap();
    }
    let input_cost = crate::record_budget::input_cost(&mut input);
    let key = begin.causal_key.as_ref().unwrap();
    let actor = kronik_core::ids::ActorRef::from_pb(begin.actor.as_ref().unwrap());
    let to = kronik_core::ids::ActorRef::parse("counter/callee").unwrap();
    let bytes = super::request_bytes(node.sealer(), effect.request.as_ref()).unwrap();
    let request = pb::CallEffectRequest::decode(bytes.as_ref()).unwrap();
    let compensations = vec![compensation(
        &actor,
        key,
        effect.ordinal,
        &to,
        request.compensate.unwrap(),
    )];
    let mut record = pb::TurnRecord {
        execution_id: begin.execution_id.clone(),
        actor: begin.actor.clone(),
        code_hash: begin.code_hash.clone(),
        engine_version: begin.engine_version.clone(),
        causal_key: begin.causal_key.clone(),
        logical_time_ms: begin.logical_time_ms,
        random_seed: begin.random_seed.clone(),
        input: begin.input.clone(),
        effects: vec![effect.clone()],
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Failed as i32,
            error_code: kronik_core::error::ErrorCode::Unavailable.as_str().into(),
            message: "closed after the seal allowance was billed twice".into(),
            output: None,
        }),
        compensations,
        config_epoch: begin.config_epoch,
        ..Default::default()
    };
    if unseal {
        node.unseal_effects(&mut record.effects);
    }
    crate::record_budget::turn_cost(&mut record, input_cost)
}

/// Largest compensation whose plaintext cost fits, and whose sealed cost does not.
fn sealed_budget_crossing(node: &Node, limit: usize) -> (pb::TurnBegin, Vec<pb::EffectRecord>) {
    let mut lo = 0usize;
    let mut hi = limit;
    let mut best = None;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let begin = budget_begin(node);
        let mut body = b"KEEP".to_vec();
        body.resize(body.len() + mid, b'x');
        let effect = sized_call(&begin, body);
        let Record::TurnBegin(sealed_begin) = seal_copy(node, Record::TurnBegin(begin)) else {
            unreachable!("seal keeps the begin");
        };
        let Record::EffectResult(sealed) = seal_copy(
            node,
            Record::EffectResult(pb::EffectResult {
                execution_id: sealed_begin.execution_id.clone(),
                effect: Some(effect),
            }),
        ) else {
            unreachable!("seal keeps the effect");
        };
        let sealed_effect = sealed.effect.unwrap();
        let plain = closing_cost(node, &sealed_begin, &sealed_effect, true);
        if plain <= limit {
            let sealed_cost = closing_cost(node, &sealed_begin, &sealed_effect, false);
            best = Some((plain, sealed_cost, sealed_begin, sealed_effect));
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    let (plain, sealed, begin, effect) = best.expect("no plaintext closing record fits");
    assert!(
        sealed > limit,
        "plaintext {plain} fits in {limit}, sealed {sealed} does too"
    );
    (begin, vec![effect])
}
