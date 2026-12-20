//! Shared harness of the integration tests in this directory: a node on a
//! runtime of its own, the operator's audit record and lease, and waiting
//! for an ingress.
//!
//! The library's unit tests do not compile this file; `src/gate/tests.rs`
//! includes `revocable.rs` directly.

// Each test binary uses only part of this module.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod http;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kronik_blob::{BlobMeta, BlobStore, NoKeys, Space, StoreConfig};
use kronik_core::authority::AuthLease;
use kronik_core::env::Env;
use kronik_core::error::ApiError;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::{DeployResult, Ingress, Node, NodeConfig, TurnResult, start_local};
use tokio::runtime::Runtime;

/// A "process" is a node on a runtime of its own; dropping the runtime
/// cancels every task like a crash.
pub struct Proc {
    pub rt: Runtime,
    pub node: Arc<Node>,
}

/// The audit record of the tests' own operations.
pub fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    }
}

/// An operator's plain-text message `name` with `body`.
pub fn msg(name: &str, body: impl AsRef<[u8]>) -> pb::Message {
    pb::Message {
        name: name.into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(None, body.as_ref().to_vec())),
        blobs: vec![],
        retained_compensation_source: None,
    }
}

/// The bytes of the test guest `name` (`tests/guests/<name>.wasm`).
pub fn guest(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../../tests/guests/{name}.wasm",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Starts a node with `config` in `dir` on a new two-worker runtime.
pub fn start_proc(dir: &Path, config: NodeConfig) -> Proc {
    start_proc_env(dir, config, |_| {})
}

/// [`start_proc`], with `wrap` changing the node's environment first (a
/// test clock or file system).
pub fn start_proc_env(dir: &Path, config: NodeConfig, wrap: impl FnOnce(&mut Env)) -> Proc {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let mut env = Env::real(tokio::runtime::Handle::current());
        wrap(&mut env);
        start_local(env, dir, config).await.unwrap()
    });
    Proc { rt, node }
}

/// [`start_proc`] on a runtime of the calling thread, where the node's
/// turns run while the test blocks on it: kronik-effects' `test-util`
/// counters count per thread.
pub fn start_proc_here(dir: &Path, config: NodeConfig) -> Proc {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let node = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        start_local(env, dir, config).await.unwrap()
    });
    Proc { rt, node }
}

/// What `f` returned, and the literal and output secret matchers built on
/// this thread while it ran.
pub fn matcher_builds<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    use kronik_effects::http::{literal_compiles_on_thread, output_compiles_on_thread};
    let (literal, output) = (literal_compiles_on_thread(), output_compiles_on_thread());
    let value = f();
    (
        value,
        literal_compiles_on_thread() - literal,
        output_compiles_on_thread() - output,
    )
}

/// Waits for an ingress to finish.
pub async fn wait_turn(ingress: Ingress) -> Result<TurnResult, ApiError> {
    match ingress {
        Ingress::Started(w) | Ingress::Joined(w) => w.wait().await,
        Ingress::Done(r) => Ok(*r),
    }
}

/// The plain text of an HTTP answer's inline body; panics on any other answer.
pub fn http_text(r: &TurnResult) -> String {
    match &r.outcome.output {
        Some(pb::outcome::Output::Http(h)) => {
            match h.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(pb::body::Value::Inline(s)) => match &s.value {
                    Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
                    other => panic!("{other:?}"),
                },
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
}

/// The blob of an HTTP answer's body; panics on any other answer.
pub fn http_blob(r: &TurnResult) -> pb::BlobRef {
    match &r.outcome.output {
        Some(pb::outcome::Output::Http(h)) => {
            match h.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(pb::body::Value::Blob(blob)) => blob.clone(),
                other => panic!("not a blob: {other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
}

impl Proc {
    /// A fresh live operator lease.
    pub fn owner(&self) -> AuthLease {
        self.node.local_operator_authority().unwrap()
    }

    /// Deploys the guest at `path`.
    pub fn deploy_file(&self, path: &str) -> DeployResult {
        let bytes = std::fs::read(path).unwrap();
        self.rt
            .block_on(self.node.deploy(&bytes, audit(), false, self.owner()))
            .unwrap()
    }

    /// Every record of the log up to the applied LSN, once it covers what
    /// `state.db` has applied: the store commits `state.db` before it
    /// publishes the LSN, so a turn a test saw there is in the records.
    pub fn records(&self) -> Vec<Record> {
        let applied = self.node.store().db().applied_lsn().unwrap();
        self.wait_until("the applied LSN to reach state.db's", |p| {
            p.node.applied_lsn() >= applied
        });
        let mut out = Vec::new();
        self.rt
            .block_on(self.node.reader().read(1, self.node.applied_lsn(), |c| {
                out.push(c.record);
                Ok(())
            }))
            .unwrap();
        out
    }

    /// `actor`'s value of key `k`, as text.
    pub fn kv(&self, actor: &str, k: &str) -> Option<String> {
        let a = ActorRef::parse(actor).unwrap();
        self.node
            .store()
            .db()
            .kv_get(&a.kind, &a.key, k)
            .unwrap()
            .map(|v| String::from_utf8(v).unwrap())
    }

    /// How many turns are open: begun, and not ended by a record.
    pub fn open_turns(&self) -> usize {
        self.node.store().db().open_turns().unwrap().len()
    }

    /// Waits up to 30 s for `f`; panics naming `what` after that.
    pub fn wait_until(&self, what: &str, f: impl Fn(&Proc) -> bool) {
        for _ in 0..3000 {
            if f(self) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for {what}");
    }

    /// The bytes of `blob`, read and verified from the store in `dir`.
    pub fn stored(&self, dir: &Path, blob: &pb::BlobRef) -> Vec<u8> {
        self.rt.block_on(async {
            let store = BlobStore::open(
                Env::real(tokio::runtime::Handle::current()),
                dir,
                StoreConfig::default(),
            )
            .await
            .unwrap();
            let reader = store
                .reader(&Space::Main, &BlobMeta::from_pb(blob).unwrap(), &NoKeys)
                .await
                .unwrap();
            reader.verify(&NoKeys).await.unwrap();
            reader
                .read_at(0, blob.size as usize)
                .await
                .unwrap()
                .to_vec()
        })
    }

    /// A blob of `bytes` written into the node's store as the gateway
    /// writes an upload, made durable, its lease ended; no record
    /// references it.
    pub fn write_upload(&self, bytes: &[u8]) -> pb::BlobRef {
        let store = self.node.blob_store().unwrap().clone();
        self.rt.block_on(async move {
            let mut w = store
                .writer(Space::Main, None, u64::MAX, store.leases().take("upload"))
                .await
                .unwrap();
            w.write(bytes).await.unwrap();
            let meta = w.finish().await.unwrap();
            store
                .ensure_durable(&Space::Main, &[meta.id])
                .await
                .unwrap();
            meta.to_pb()
        })
    }
}

/// Every record in the log, read with a fresh runtime (the daemon is dead).
pub fn log_records(dir: &Path) -> Vec<Record> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let reader = kronik_log::LogReader::new(env, dir.join("branches/main/log"), "main");
        let mut out = Vec::new();
        reader
            .read(1, u64::MAX, |c| {
                out.push(c.record);
                Ok(())
            })
            .await
            .unwrap();
        out
    })
}

pub fn install_component(dir: &Path, bytes: &[u8]) -> Vec<u8> {
    let hash = kronik_core::ids::CodeHash::of(bytes);
    let code = dir.join("code");
    std::fs::create_dir_all(&code).unwrap();
    std::fs::write(code.join(format!("{}.wasm", hash.hex())), bytes).unwrap();
    hash.0.to_vec()
}

/// Points the open turn's `TurnBegin` at `code_hash` and keeps `state.db`'s
/// offsets on the rewritten segment.
pub fn point_open_turn_at(
    dir: &Path,
    execution_id: &str,
    code_hash: &[u8],
    lsn: u64,
    segment: u64,
) {
    let log = dir.join("branches/main/log");
    let mut found = false;
    for start in kronik_log::segment_starts(&log).unwrap() {
        let path = log.join(kronik_log::segment_name(start));
        let rewritten = kronik_log::rewrite_segment(&path, |_lsn, record| {
            let Record::TurnBegin(begin) = record else {
                return Ok(false);
            };
            if begin.execution_id != execution_id {
                return Ok(false);
            }
            begin.code_hash = code_hash.to_vec();
            found = true;
            Ok(true)
        })
        .unwrap_or_else(|e| panic!("rewrite {}: {e}", path.display()));
        if !found {
            continue;
        }
        let db = rusqlite::Connection::open(dir.join("branches/main/state.db")).unwrap();
        for (at, offset) in &rewritten.offsets {
            db.execute(
                "UPDATE turn_index SET offset = ?1 WHERE lsn = ?2 AND segment = ?3",
                rusqlite::params![*offset as i64, *at as i64, start as i64],
            )
            .unwrap();
            db.execute(
                "UPDATE open_turns SET offset = ?1 WHERE lsn = ?2 AND segment = ?3",
                rusqlite::params![*offset as i64, *at as i64, start as i64],
            )
            .unwrap();
        }
        let pointed = db
            .query_row(
                "SELECT offset FROM open_turns WHERE execution_id = ?1 AND segment = ?2",
                rusqlite::params![execution_id, segment as i64],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let expected = rewritten
            .offsets
            .iter()
            .find(|(at, _)| *at == lsn)
            .map(|(_, offset)| *offset as i64)
            .expect("the rewritten segment lost the TurnBegin");
        assert_eq!(
            pointed, expected,
            "the open turn no longer points at its TurnBegin"
        );
        break;
    }
    assert!(found, "open turn {execution_id} was not in the log");
}

/// Waits up to 20 s until a turn parked by an armed `BeforeCommit` hold
/// (`reached` exists) has a recorded effect of `kind` with status `Ok`,
/// and returns that open turn.
pub fn wait_parked(p: &Proc, reached: &Path, kind: &str) -> kronik_store::db::OpenTurn {
    for _ in 0..2000 {
        // `db()`'s guard lives to the semicolon; locking it again here deadlocks.
        let turns = p.node.store().db().open_turns().unwrap();
        let ready = turns.into_iter().find(|t| {
            reached.exists()
                && p.node
                    .store()
                    .db()
                    .open_effects(&t.execution_id)
                    .unwrap()
                    .iter()
                    .any(|e| e.kind == kind && e.status == pb::EffectStatus::Ok as i32)
        });
        if let Some(turn) = ready {
            return turn;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the turn never parked with a recorded {kind}");
}

/// Installs `wasm` and points the open turn `execution_id` (its
/// `TurnBegin` at `lsn` in `segment`) at it; checks the rewritten
/// `TurnBegin` and returns the new code hash.
pub fn repoint_open_turn(
    dir: &Path,
    execution_id: &str,
    wasm: &[u8],
    lsn: u64,
    segment: u64,
) -> Vec<u8> {
    let hash = install_component(dir, wasm);
    point_open_turn_at(dir, execution_id, &hash, lsn, segment);
    let begin = log_records(dir)
        .into_iter()
        .find_map(|r| match r {
            Record::TurnBegin(b) if b.execution_id == execution_id => Some(b),
            _ => None,
        })
        .expect("the rewritten TurnBegin");
    assert_eq!(begin.code_hash, hash);
    hash
}

pub fn text_frame(text: &str) -> pb::Frame {
    pb::Frame {
        kind: pb::frame::Kind::Text as i32,
        data: Some(pb::Sealable::new_plain(None, text.as_bytes().to_vec())),
        ..Default::default()
    }
}

/// The upgrade request of `/room/<key>/ws?<query>`, as the gateway builds
/// it, offering the subprotocol `room.v1`.
pub fn open_request(key: &str, query: &str) -> pb::HttpInput {
    pb::HttpInput {
        method: "GET".into(),
        path: format!("/room/{key}/ws"),
        query: query.into(),
        params: vec![pb::Param {
            name: "key".into(),
            value: key.into(),
            sealed_value: None,
        }],
        headers: vec![pb::Header {
            name: "sec-websocket-protocol".into(),
            value: Some(pb::Sealable::new_plain(None, b"room.v1")),
        }],
        route: "/room/{key}/ws".into(),
        ..Default::default()
    }
}

/// Answers each request `delay` after it read the request.
#[allow(clippy::disallowed_methods)]
pub fn slow_server(delay: Duration) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for mut stream in listener.incoming().flatten() {
            stream
                .set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            let mut buf = vec![0u8; 64 << 10];
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
            std::thread::sleep(delay);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    addr
}
