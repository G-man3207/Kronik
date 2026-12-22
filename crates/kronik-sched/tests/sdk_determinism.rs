//! The determinism test for SDK components built elsewhere (M15: the
//! Python and Go examples, `scripts/ci.sh sdks`; review M15). Every
//! component in `KRONIK_DETERMINISM_COMPONENTS` (absolute paths separated
//! by `:`) runs a sequence of inputs twice, each time in a fresh world: its
//! migration, a `configure` message, every route with real ids (POST and PUT
//! first, then GET, then DELETE), two more messages, and the timers its
//! turns scheduled. Each turn gets the scheduler's real SQL host (the actor
//! database, opened per turn) and a stub effect gate; committed turns are
//! applied to the world's store as the scheduler applies them. Every turn's
//! outcome, writes, messages, timers, SQL changes, fuel and logs, and the
//! effects it asked for, must be byte-identical between the two runs. The
//! sequence must also get somewhere: turns commit, notes and relays answer
//! GETs by the id returned by POST, and each relay retries its failed POST
//! by timer. When set, the variable must include all six M15 examples.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kronik_core::env::BoxFuture;
use kronik_core::ids::ActorRef;
use kronik_log::{Committed, Position};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::{
    CallOutcome, CodeStore, CryptoAlgorithm, CryptoOutcome, EffectGate, FetchOutcome, FetchRequest,
    FetchResponse, FetchResponseBody, GateError, PoolSize, Program, TurnLimits, TurnRequest,
    build_engine,
};
use kronik_sched::host::{KvView, SqlHandle, SqlTurn};
use kronik_store::Store;
use kronik_store::sql::TurnOpts;
use prost::Message as _;

#[derive(Debug, PartialEq, Eq)]
struct Fetch {
    ordinal: u32,
    request: FetchRequest,
    status: u16,
}

/// Answers effects without a network and records what they asked: the
/// first fetch fails with 503 (a relay retries it by timer), later ones get
/// 200.
#[derive(Default)]
struct StubGate {
    calls: Mutex<Vec<String>>,
    fetches: Mutex<Vec<Fetch>>,
    fetched: AtomicBool,
}

impl EffectGate for StubGate {
    fn fetch(
        &self,
        ordinal: u32,
        req: FetchRequest,
    ) -> BoxFuture<'static, Result<FetchOutcome, GateError>> {
        let status = if self.fetched.swap(true, Ordering::Relaxed) {
            200
        } else {
            503
        };
        self.fetches.lock().unwrap().push(Fetch {
            ordinal,
            request: req,
            status,
        });
        Box::pin(async move {
            Ok(FetchOutcome::Ok(FetchResponse {
                status,
                headers: vec![("content-type".into(), "application/json".into())],
                body: FetchResponseBody::Inline(br#"{"ok":true}"#.to_vec()),
            }))
        })
    }
    fn call(
        &self,
        ordinal: u32,
        to: ActorRef,
        msg: pb::Message,
        _: Option<pb::Message>,
    ) -> BoxFuture<'static, Result<CallOutcome, GateError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("call #{ordinal} {to} {msg:?}"));
        Box::pin(async { Ok(CallOutcome::Ok(None)) })
    }
    fn crypto(
        &self,
        ordinal: u32,
        algorithm: CryptoAlgorithm,
        secret: String,
        data: Vec<u8>,
    ) -> BoxFuture<'static, Result<CryptoOutcome, GateError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("crypto #{ordinal} {algorithm:?} {secret} {data:?}"));
        let mut key = secret.into_bytes();
        key.extend_from_slice(&data);
        let mac = blake3::hash(&key).as_bytes().to_vec();
        Box::pin(async move { Ok(CryptoOutcome::Ok(mac)) })
    }
    fn reveal(
        &self,
        ordinal: u32,
        name: String,
    ) -> BoxFuture<'static, Result<Result<String, String>, GateError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("reveal #{ordinal} {name}"));
        Box::pin(async { Ok(Err("CAPABILITY_NOT_GRANTED".into())) })
    }
}

/// What one turn produced, encoded for the comparison.
struct Turn {
    bytes: Vec<u8>,
    logs: String,
    calls: Vec<String>,
    fetches: Vec<Fetch>,
    record: pb::TurnRecord,
}

impl Turn {
    fn input(&self) -> &pb::input::Kind {
        self.record.input.as_ref().unwrap().kind.as_ref().unwrap()
    }
}

/// A fresh store the committed turns are applied to, and a stub gate.
struct World {
    store: Arc<Store>,
    lsn: u64,
    gate: Arc<StubGate>,
}

impl World {
    fn new() -> World {
        World {
            store: Store::memory().unwrap(),
            lsn: 0,
            gate: Arc::new(StubGate::default()),
        }
    }

    async fn turn(
        &mut self,
        program: &Program,
        actor: &ActorRef,
        i: usize,
        input: &pb::Input,
    ) -> Turn {
        let migrate = matches!(input.kind, Some(pb::input::Kind::Migrate(_)));
        let time = 1_761_300_000_000 + i as u64 * 1000;
        let seed = [i as u8; 32];
        let limits = TurnLimits::default();
        let sql = Arc::new(Mutex::new(SqlTurn::new(
            self.store.clone(),
            actor,
            TurnOpts {
                seed,
                time_ms: time as i64,
                default_subject: None,
                migrate,
                sql_budget: limits.fuel,
                max_bytes: 0,
            },
        )));
        let state = Arc::new(KvView {
            store: self.store.clone(),
            actor: actor.clone(),
            sealer: Arc::new(kronik_privacy::sealer::Sealer::plain()),
        });
        let key = kronik_core::causal::root(format!("root{i}"));
        let mut out = program
            .run(
                TurnRequest {
                    actor: actor.clone(),
                    causal_key: key.clone(),
                    logical_time_ms: time,
                    seed,
                    input: input.clone(),
                    limits,
                    subject: None,
                },
                state,
                Some(Box::new(SqlHandle(sql.clone()))),
                Some(self.gate.clone()),
            )
            .await
            .unwrap();
        drop(out.sql.take());
        let committed = out.committed();
        let mut record = pb::TurnRecord {
            actor: Some(actor.to_pb()),
            causal_key: Some(key),
            logical_time_ms: time,
            random_seed: seed.to_vec(),
            input: Some(input.clone()),
            outcome: Some(out.outcome),
            writes: out.writes,
            messages: out.messages,
            timers: out.timers,
            fuel_used: out.fuel_used,
            memory_peak_bytes: out.memory_peak_bytes,
            ..Default::default()
        };
        if let Some(t) = sql
            .lock()
            .unwrap()
            .end::<&str, &[u8]>(committed, &[])
            .unwrap()
        {
            record.sql_schema = t
                .ddl
                .into_iter()
                .map(|statement| pb::SqlSchemaChange { statement })
                .collect();
            record.sql_changes = t
                .changesets
                .into_iter()
                .map(|(subject, cs)| pb::SqlChangeset {
                    changeset: Some(pb::Sealable::new_plain(subject, cs)),
                })
                .collect();
        }
        if committed {
            self.lsn += 1;
            self.store
                .apply(&[Committed {
                    lsn: self.lsn,
                    pos: Position {
                        segment: 0,
                        offset: 0,
                    },
                    record: Record::TurnRecord(record.clone()),
                }])
                .unwrap();
        }
        Turn {
            bytes: record.encode_to_vec(),
            logs: format!("{:?}", out.logs),
            calls: std::mem::take(&mut *self.gate.calls.lock().unwrap()),
            fetches: std::mem::take(&mut *self.gate.fetches.lock().unwrap()),
            record,
        }
    }
}

fn sealable(b: &[u8]) -> Option<pb::Sealable> {
    Some(pb::Sealable::new_plain(None, b))
}

fn message(name: &str, body: &[u8]) -> pb::Input {
    pb::Input {
        kind: Some(pb::input::Kind::Message(pb::MessageInput {
            source: pb::MessageSource::Operator as i32,
            msg: Some(pb::Message {
                name: name.into(),
                content_type: "application/json".into(),
                body: sealable(body),
                blobs: vec![],
                retained_compensation_source: None,
            }),
            message_id: format!("m-{name}"),
            ..Default::default()
        })),
    }
}

/// An HTTP input for `pattern`, as the gateway builds it: `{key}` is
/// `alice`, `{id}` the id returned by creation.
fn http(method: &str, pattern: &str, id: Option<&str>, body: &[u8]) -> pb::Input {
    let mut params = Vec::new();
    let path: Vec<String> = pattern
        .split('/')
        .map(
            |seg| match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(name) => {
                    let value = match name {
                        "key" => "alice",
                        "id" => id.expect("route needs an id from a committed POST"),
                        _ => panic!("unexpected route parameter {name}"),
                    };
                    params.push(pb::Param {
                        name: name.into(),
                        value: value.into(),
                        sealed_value: None,
                    });
                    value.to_string()
                }
                None => seg.to_string(),
            },
        )
        .collect();
    pb::Input {
        kind: Some(pb::input::Kind::Http(pb::HttpInput {
            method: method.into(),
            path: path.join("/"),
            params,
            route: pattern.into(),
            headers: vec![pb::Header {
                name: "content-type".into(),
                value: sealable(b"application/json"),
            }],
            body: Some(pb::Body {
                value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                    None,
                    body.to_vec(),
                ))),
            }),
            ..Default::default()
        })),
    }
}

/// The HTTP status and JSON body of a turn's response.
fn response(record: &pb::TurnRecord) -> Option<(u32, serde_json::Value)> {
    match record.outcome.as_ref()?.output.as_ref()? {
        pb::outcome::Output::Http(h) => {
            let body = match h.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(pb::body::Value::Inline(s)) => match &s.value {
                    Some(pb::sealable::Value::Plain(b)) => {
                        serde_json::from_slice(b).unwrap_or_default()
                    }
                    _ => serde_json::Value::Null,
                },
                _ => serde_json::Value::Null,
            };
            Some((h.status, body))
        }
        _ => None,
    }
}

fn committed(r: &pb::TurnRecord) -> bool {
    r.outcome
        .as_ref()
        .is_some_and(|o| o.kind == pb::OutcomeKind::Committed as i32)
}

fn response_id(body: &serde_json::Value) -> Option<String> {
    match &body["id"] {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        n => n.as_i64().map(|n| n.to_string()),
    }
}

fn check_relay_retry(name: &str, turns: &[Turn], id: &str) {
    let mut attempts = turns
        .iter()
        .flat_map(|t| t.fetches.iter().map(move |f| (t, f)));
    let (post, first) = attempts
        .next()
        .unwrap_or_else(|| panic!("{name}: relay never fetched"));
    assert!(
        matches!(post.input(), pb::input::Kind::Http(h) if h.method == "POST"),
        "{name}: first fetch was not in the relay POST"
    );
    assert_eq!(first.status, 503, "{name}: initial fetch");

    let (retry, second) = attempts
        .next()
        .unwrap_or_else(|| panic!("{name}: relay did not retry"));
    let pb::input::Kind::Timer(timer) = retry.input() else {
        panic!("{name}: second fetch was not in a timer turn");
    };
    assert!(committed(&retry.record), "{name}: retry did not commit");
    assert!(
        post.record.timers.iter().any(|op| {
            op.kind == pb::TimerOpKind::Schedule as i32
                && op.ordinal > first.ordinal
                && op.timer_id == timer.timer_id
                && op.due_ms == timer.due_ms
                && op.msg == timer.msg
        }),
        "{name}: retry timer was not scheduled after the failed fetch"
    );
    let msg = timer.msg.as_ref().unwrap();
    assert_eq!(msg.name, "retry", "{name}: wrong timer");
    let body: serde_json::Value =
        serde_json::from_slice(msg.body.as_ref().unwrap().plain().unwrap()).unwrap();
    assert_eq!(body["id"], id, "{name}: retry for another webhook");
    assert_eq!(second.request, first.request, "{name}: retry request");
    assert_eq!(second.status, 200, "{name}: retry fetch");
    assert!(attempts.next().is_none(), "{name}: unexpected extra fetch");
}

fn component_paths(paths: &OsStr) -> Vec<PathBuf> {
    let paths: Vec<_> = std::env::split_paths(paths)
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    assert!(!paths.is_empty(), "KRONIK_DETERMINISM_COMPONENTS is empty");
    for kind in ["counter", "notes", "webhook-relay"] {
        for lang in ["py", "go"] {
            let file = format!("{kind}-{lang}.wasm");
            assert!(paths.iter().any(|p| p.ends_with(&file)), "missing {file}");
        }
    }
    paths
}

#[test]
#[should_panic(expected = "KRONIK_DETERMINISM_COMPONENTS is empty")]
fn separators_are_not_components() {
    component_paths(OsStr::new("::"));
}

#[test]
#[should_panic(expected = "missing webhook-relay-go.wasm")]
fn repeating_a_relay_does_not_cover_both_languages() {
    component_paths(OsStr::new(
        "counter-py.wasm:counter-go.wasm:notes-py.wasm:notes-go.wasm:webhook-relay-py.wasm:webhook-relay-py.wasm:",
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_components_give_byte_identical_outcomes() {
    let Some(paths) = std::env::var_os("KRONIK_DETERMINISM_COMPONENTS") else {
        eprintln!("KRONIK_DETERMINISM_COMPONENTS is not set: no SDK components to check");
        return;
    };
    let mut hashes = BTreeSet::new();
    let engine = build_engine(PoolSize { concurrency: 2 }).unwrap();
    let code = CodeStore::new(engine, None).unwrap();
    const BODY: &[u8] = br#"{"title":"t","body":"b","event":"paid","amount":42}"#;
    // A trailing `:` (as `printf '%s:'` writes the list) is no component.
    for path in component_paths(&paths) {
        let name = path.display().to_string();
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (hash, program) = code.add(&bytes).unwrap();
        assert!(hashes.insert(hash), "{name}: duplicate component");
        let manifest = program.describe(TurnLimits::default()).await.unwrap();
        if let Some((kind, "py" | "go")) = path
            .file_stem()
            .and_then(OsStr::to_str)
            .and_then(|s| s.rsplit_once('-'))
        {
            assert_eq!(manifest.kind, kind, "{name}: wrong actor kind");
        }
        let actor = ActorRef::parse(&format!("{}/alice", manifest.kind)).unwrap();
        let needs_id = matches!(manifest.kind.as_str(), "notes" | "webhook-relay");

        // The first run picks the inputs (ids from responses, timers from
        // turns); the second runs the same inputs in a fresh world.
        let mut world = World::new();
        let mut inputs = Vec::new();
        let mut first = Vec::new();
        let mut id = None;
        let mut by_id_ok = 0;
        let mut planned: Vec<pb::Input> = vec![
            pb::Input {
                kind: Some(pb::input::Kind::Migrate(pb::MigrateInput {
                    from_schema_version: 0,
                    to_schema_version: manifest.schema_version,
                })),
            },
            message(
                "configure",
                br#"{"target":"https://webhooks.example.com/relay"}"#,
            ),
        ];
        let mut routes = manifest.routes;
        routes.sort_by_key(|r| match r.method.as_str() {
            "POST" | "PUT" => 0,
            "GET" => 1,
            _ => 2,
        });
        let mut i = 0;
        let mut pending_routes = routes.into_iter();
        let mut tail = vec![message("increment", b""), message("no-such-message", b"{}")];
        loop {
            let input = if !planned.is_empty() {
                planned.remove(0)
            } else if let Some(r) = pending_routes.next() {
                http(&r.method, &r.pattern, id.as_deref(), BODY)
            } else if !tail.is_empty() {
                tail.remove(0)
            } else {
                break;
            };
            if let Some(pb::input::Kind::Timer(timer)) = &input.kind
                && !world
                    .store
                    .db()
                    .timer_pending_at(&actor.kind, &actor.key, timer.timer_id, timer.due_ms)
                    .unwrap()
            {
                continue;
            }
            let t = world.turn(&program, &actor, i, &input).await;
            if let pb::input::Kind::Http(h) = t.input() {
                if h.method == "POST" && needs_id {
                    assert!(committed(&t.record), "{name}: creation did not commit");
                    let (status, body) = response(&t.record).expect("missing creation response");
                    if manifest.kind == "webhook-relay" {
                        assert_eq!(status, 502, "{name}: relay POST");
                        assert_eq!(body["target_status"], 503, "{name}: target response");
                        assert_eq!(body["status"], "retrying", "{name}: relay delivery");
                    } else {
                        assert_eq!(status, 201, "{name}: create note");
                    }
                    id = Some(
                        response_id(&body).unwrap_or_else(|| panic!("{name}: POST returned no id")),
                    );
                } else if h.method == "GET" && h.route.contains("{id}") {
                    assert!(committed(&t.record), "{name}: GET by id did not commit");
                    let (status, body) = response(&t.record).expect("missing GET response");
                    assert_eq!(status, 200, "{name}: GET by id");
                    assert_eq!(response_id(&body), id, "{name}: GET returned another id");
                    by_id_ok += 1;
                }
            }
            if committed(&t.record) {
                for op in &t.record.timers {
                    if op.kind == pb::TimerOpKind::Schedule as i32 {
                        tail.push(pb::Input {
                            kind: Some(pb::input::Kind::Timer(pb::TimerInput {
                                timer_id: op.timer_id,
                                msg: op.msg.clone(),
                                due_ms: op.due_ms,
                                scheduled_by: String::new(),
                            })),
                        });
                    }
                }
            }
            inputs.push(input);
            first.push(t);
            i += 1;
        }

        let mut again = World::new();
        for (i, input) in inputs.iter().enumerate() {
            let b = again.turn(&program, &actor, i, input).await;
            let a = &first[i];
            assert_eq!(
                a.bytes, b.bytes,
                "{name}: input {i} differs between runs: {:?}",
                a.record
            );
            assert_eq!(a.logs, b.logs, "{name}: input {i} logs differ");
            assert_eq!(a.calls, b.calls, "{name}: input {i} effects differ");
            assert_eq!(a.fetches, b.fetches, "{name}: input {i} fetches differ");
        }

        let commits = first.iter().filter(|t| committed(&t.record)).count();
        let fetches: usize = first.iter().map(|t| t.fetches.len()).sum();
        let timers = first
            .iter()
            .filter(|t| matches!(t.input(), pb::input::Kind::Timer(_)) && committed(&t.record))
            .count();
        let fuel: Vec<String> = first
            .iter()
            .map(|t| format!("{:.2}M", t.record.fuel_used as f64 / 1e6))
            .collect();
        eprintln!(
            "{name}: {} inputs identical twice: {commits} committed, {by_id_ok} GETs by id answered 200, {fetches} fetches, {timers} timers; fuel {}",
            inputs.len(),
            fuel.join(" ")
        );
        assert!(commits >= 3, "{name}: only {commits} turns committed");
        if needs_id {
            assert!(by_id_ok > 0, "{name}: no GET by a created id answered 200");
        }
        if manifest.kind == "webhook-relay" {
            check_relay_retry(&name, &first, id.as_deref().unwrap());
        }
    }
}
