//! Node tests on the real environment: each "process" is its own tokio
//! runtime, and dropping the runtime cancels every task like a crash.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{Proc, audit, msg, start_proc, wait_turn};
use kronik_core::env::Env;
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::{NodeConfig, TurnResult, start_local};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const COUNTER_STEP2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-step2.wasm"
);
const NOTES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/notes.wasm");
const FS_PROBE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/fs-probe.wasm"
);

fn start(dir: &Path) -> Proc {
    start_proc(
        dir,
        NodeConfig {
            concurrency: 8,
            ..NodeConfig::default()
        },
    )
}

fn http(method: &str, path: &str, op: Option<&str>, key: &str, body: &[u8]) -> pb::HttpInput {
    let mut params = vec![pb::Param {
        name: "key".into(),
        value: key.into(),
        sealed_value: None,
    }];
    if let Some(op) = op {
        params.push(pb::Param {
            name: "op".into(),
            value: op.into(),
            sealed_value: None,
        });
    }
    pb::HttpInput {
        method: method.into(),
        path: path.into(),
        params,
        body: Some(pb::Body {
            value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(None, body))),
        }),
        ..Default::default()
    }
}

fn reply_text(r: &TurnResult) -> String {
    let bytes = match &r.outcome.output {
        Some(pb::outcome::Output::Http(h)) => {
            match h.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(pb::body::Value::Inline(s)) => match &s.value {
                    Some(pb::sealable::Value::Plain(b)) => b.clone(),
                    _ => vec![],
                },
                _ => vec![],
            }
        }
        Some(pb::outcome::Output::Reply(m)) => match m.body.as_ref().and_then(|b| b.value.as_ref())
        {
            Some(pb::sealable::Value::Plain(b)) => b.clone(),
            _ => vec![],
        },
        Some(pb::outcome::Output::Accept(_)) | None => vec![],
    };
    String::from_utf8(bytes).unwrap()
}

impl Proc {
    fn ingress(
        &self,
        actor: &str,
        h: pb::HttpInput,
    ) -> Result<TurnResult, kronik_core::error::ApiError> {
        let actor = ActorRef::parse(actor).unwrap();
        self.rt
            .block_on(async { wait_turn(self.node.ingress(actor, h, None)?).await })
    }

    fn inc(&self, key: &str) -> String {
        let r = self
            .ingress(
                &format!("counter/{key}"),
                http(
                    "POST",
                    &format!("/counter/{key}/increment"),
                    Some("increment"),
                    key,
                    b"",
                ),
            )
            .unwrap();
        assert!(r.committed(), "{r:?}");
        reply_text(&r)
    }

    fn send(&self, actor: &str, m: pb::Message) -> TurnResult {
        self.rt
            .block_on(self.node.send(
                ActorRef::parse(actor).unwrap(),
                m,
                audit(),
                false,
                self.owner(),
            ))
            .unwrap()
            .unwrap()
    }

    fn wait_kv(&self, actor: &str, k: &str, want: &str) {
        for _ in 0..500 {
            if self.kv(actor, k).as_deref() == Some(want) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "{actor} {k} never became {want:?}, is {:?}",
            self.kv(actor, k)
        );
    }

    fn record(&self, r: &TurnResult) -> pb::TurnRecord {
        match self
            .rt
            .block_on(self.node.read_record(r.turn_id.lsn))
            .unwrap()
            .unwrap()
            .record
        {
            Record::TurnRecord(t) => t,
            other => panic!("not a turn record: {other:?}"),
        }
    }
}

#[test]
fn counter_survives_restart_and_rebuild() {
    let dir = tempfile::tempdir().unwrap();
    {
        let p = start(dir.path());
        let d = p.deploy_file(COUNTER);
        assert_eq!(d.manifest.kind, "counter");
        for i in 1..=5 {
            assert_eq!(p.inc("a"), i.to_string());
        }
        // Simulated crash: the runtime and all tasks are dropped.
    }
    {
        let p = start(dir.path());
        assert_eq!(p.inc("a"), "6");
    }
    // Delete the materialized state: it is rebuilt from the log.
    std::fs::remove_file(dir.path().join("branches/main/state.db")).unwrap();
    let _ = std::fs::remove_file(dir.path().join("branches/main/state.db-wal"));
    let p = start(dir.path());
    assert_eq!(p.kv("counter/a", "n").as_deref(), Some("6"));
    assert_eq!(p.inc("a"), "7");
    let actor = p.node.store().db().actor("counter", "a").unwrap().unwrap();
    assert_eq!(actor.turns, 7);
}

#[test]
fn messages_failures_dead_letters_and_resend() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy_file(COUNTER);
    let r = p.send("counter/a", msg("forward", b"b"));
    assert!(r.committed());
    p.wait_kv("counter/b", "n", "1");
    // The receiver's logical time is never below its message's (I15).
    let sender = p.record(&r);
    let hist = p
        .node
        .store()
        .db()
        .history("counter", "b", None, 10)
        .unwrap();
    let recv = match p
        .rt
        .block_on(p.node.reader().read_at(hist[0].pos))
        .unwrap()
        .record
    {
        Record::TurnRecord(t) => t,
        _ => unreachable!(),
    };
    assert!(recv.logical_time_ms >= sender.logical_time_ms);
    // The sender's record says when its message went out: at its commit,
    // not before its own logical time, nor after the receiver ran (#1653).
    assert!(
        (sender.logical_time_ms..=recv.logical_time_ms).contains(&sender.released_logical_time_ms),
        "released at {} by a turn at {}, received at {}",
        sender.released_logical_time_ms,
        sender.logical_time_ms,
        recv.logical_time_ms
    );
    assert_eq!(
        recv.causal_key.as_ref().unwrap().root,
        sender.causal_key.as_ref().unwrap().root
    );
    assert_eq!(recv.causal_key.as_ref().unwrap().path.len(), 1);

    let failed = p.send("counter/a", msg("fail", b""));
    assert!(!failed.committed());
    assert_eq!(failed.outcome.error_code, "TURN_FAILED");
    let dls = p.node.store().db().dead_letters(0, 10).unwrap();
    assert_eq!(dls.len(), 1);
    assert_eq!(dls[0].lsn, failed.turn_id.lsn);

    let resent =
        p.rt.block_on(p.node.resend(failed.turn_id.lsn, audit(), false, p.owner()))
            .unwrap()
            .unwrap();
    assert!(!resent.committed());
    let dls = p.node.store().db().dead_letters(0, 10).unwrap();
    assert_eq!(dls.len(), 2);
    assert_eq!(dls[0].resent_as, Some(resent.turn_id.lsn));
    let again =
        p.rt.block_on(p.node.resend(failed.turn_id.lsn, audit(), false, p.owner()));
    assert_eq!(again.unwrap_err().code, ErrorCode::DeadLetterAlreadyResent);

    // Fuel exhaustion and traps are failed turns too.
    let spin = p.send("counter/a", msg("spin", b"x"));
    assert_eq!(spin.outcome.error_code, "FUEL_EXHAUSTED");
    let trap = p.send("counter/a", msg("trap", b""));
    assert_eq!(trap.outcome.kind, pb::OutcomeKind::Trap as i32);
    // A failed turn writes nothing.
    assert_eq!(p.kv("counter/a", "n").as_deref(), Some("1"));
}

#[test]
fn ingress_idempotency_key() {
    let dir = tempfile::tempdir().unwrap();
    // Request hashes are a version byte and 32 bytes (the gateway's).
    let current = |body: &[u8]| {
        let mut hash = vec![kronik_sched::INGRESS_HASH_VERSION];
        hash.extend_from_slice(blake3::hash(body).as_bytes());
        hash
    };
    let keyed = |body: &[u8]| {
        let mut h = http("POST", "/counter/a/increment", Some("increment"), "a", body);
        h.idempotency_key = "k1".into();
        h.request_hash = current(body);
        h
    };
    let first = {
        let p = start(dir.path());
        p.deploy_file(COUNTER);
        let first = p.ingress("counter/a", keyed(b"x")).unwrap();
        let second = p.ingress("counter/a", keyed(b"x")).unwrap();
        assert_eq!(first, second);
        let err = p.ingress("counter/a", keyed(b"y")).unwrap_err();
        assert_eq!(err.code, ErrorCode::IdempotencyKeyReused);
        first
    };
    let p = start(dir.path());
    assert_eq!(p.ingress("counter/a", keyed(b"x")).unwrap(), first);
    assert_eq!(p.kv("counter/a", "n").as_deref(), Some("1"));
    // A row saved with a v1 hash (before hashes covered the requester)
    // counts as expired: the request runs anew, nothing is replayed.
    let v1 = |body: &[u8]| {
        let mut h = http("POST", "/counter/a/increment", Some("increment"), "a", body);
        h.idempotency_key = "k-v1".into();
        h.request_hash = blake3::hash(body).as_bytes().to_vec();
        h
    };
    let old = p.ingress("counter/a", v1(b"x")).unwrap();
    let again = p.ingress("counter/a", v1(b"x")).unwrap();
    assert_ne!(old.turn_id, again.turn_id);
    assert_eq!(p.kv("counter/a", "n").as_deref(), Some("3"));
    // Rows of another version count as expired too: a v2 row (also over
    // cookies), and a 32-byte v1 row whose first byte happens to be 3. A
    // retry with the current hash runs anew instead of getting 422.
    for (key, old_hash) in [
        ("k-v2", {
            let mut h = vec![2];
            h.extend_from_slice(blake3::hash(b"x").as_bytes());
            h
        }),
        ("k-v1-3", {
            let mut h = vec![3];
            h.extend_from_slice(&[0; 31]);
            h
        }),
    ] {
        let with = |hash: Vec<u8>| {
            let mut h = http("POST", "/counter/a/increment", Some("increment"), "a", b"x");
            h.idempotency_key = key.into();
            h.request_hash = hash;
            h
        };
        let old = p.ingress("counter/a", with(old_hash)).unwrap();
        let retry = p
            .ingress("counter/a", with(current(b"x")))
            .unwrap_or_else(|e| panic!("{key}: {e}"));
        assert_ne!(old.turn_id, retry.turn_id, "{key}");
    }
    assert_eq!(p.kv("counter/a", "n").as_deref(), Some("7"));
}

#[test]
fn notes_sql_state_migrates_and_rebuilds() {
    let dir = tempfile::tempdir().unwrap();
    let add = |p: &Proc, text: &str| {
        let r = p
            .ingress(
                "notes/n1",
                http("POST", "/notes/n1", None, "n1", text.as_bytes()),
            )
            .unwrap();
        assert!(r.committed(), "{r:?}");
        reply_text(&r)
    };
    {
        let p = start(dir.path());
        let d = p.deploy_file(NOTES);
        assert_eq!(d.manifest.schema_version, 1);
        assert_eq!(add(&p, "first"), "1");
        assert_eq!(add(&p, "second"), "2");
        let a = p.node.store().db().actor("notes", "n1").unwrap().unwrap();
        assert_eq!(a.schema_version, 1);
        assert!(a.sql);
        // migrate + 2 adds
        assert_eq!(a.turns, 3);
        // DDL outside migrate is denied.
        let r = p.send("notes/n1", msg("ddl", b""));
        assert!(!r.committed());
        assert!(
            r.outcome.message.contains("DDL is only allowed in migrate"),
            "{r:?}"
        );
    }
    {
        let p = start(dir.path());
        assert_eq!(add(&p, "third"), "3");
    }
    // Lose only the actor database (it commits independently of state.db):
    // recovery replays from the lowest applied LSN.
    std::fs::remove_dir_all(dir.path().join("branches/main/sql")).unwrap();
    {
        let p = start(dir.path());
        let r = p.send("notes/n1", msg("count", b""));
        assert_eq!(reply_text(&r), "3");
    }
    // Rebuild both state.db and the actor database from the log.
    std::fs::remove_dir_all(dir.path().join("branches/main/sql")).unwrap();
    std::fs::remove_file(dir.path().join("branches/main/state.db")).unwrap();
    let _ = std::fs::remove_file(dir.path().join("branches/main/state.db-wal"));
    let p = start(dir.path());
    let r = p.send("notes/n1", msg("list", b""));
    assert_eq!(reply_text(&r), "first [-]\nsecond [-]\nthird [-]\n");
}

#[test]
fn deploy_checks() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    let bytes = std::fs::read(FS_PROBE).unwrap();
    let err =
        p.rt.block_on(p.node.deploy(&bytes, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ImportNotAllowed);
    assert!(err.message.contains("wasi:filesystem"), "{err}");
    let counter = std::fs::read(COUNTER).unwrap();
    let dry =
        p.rt.block_on(p.node.deploy(&counter, audit(), true, p.owner()))
            .unwrap();
    assert!(dry.dry_run);
    assert!(!p.node.kind_exists("counter"));
    p.deploy_file(COUNTER);
    assert!(p.node.kind_exists("counter"));
    let again = p.deploy_file(COUNTER);
    assert!(again.unchanged);
    let err =
        p.rt.block_on(p.node.send(
            ActorRef::parse("nope/a").unwrap(),
            msg("x", b""),
            audit(),
            false,
            p.owner(),
        ))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ActorNotFound);
}

/// Issue #1176: new code over a kind with history goes through propose and
/// promote. A direct deploy, dry run or real, is refused with
/// `VERIFY_REQUIRED` and leaves the deployments, the epoch and the code as
/// they were.
#[test]
fn a_deploy_over_a_kind_with_history_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    let first = p.deploy_file(COUNTER);
    assert_eq!(p.inc("a"), "1");
    let deployments = p.node.store().db().deployments().unwrap();
    let epoch = p.node.epoch();
    let step2 = std::fs::read(COUNTER_STEP2).unwrap();
    for dry_run in [true, false] {
        let err =
            p.rt.block_on(p.node.deploy(&step2, audit(), dry_run, p.owner()))
                .unwrap_err();
        assert_eq!(err.code, ErrorCode::VerifyRequired, "dry run {dry_run}");
        assert!(err.message.contains("kronik propose"), "{err}");
        assert!(err.hint.as_deref().unwrap().contains("kronik propose"));
        assert_eq!(p.node.store().db().deployments().unwrap(), deployments);
        assert_eq!(p.node.epoch(), epoch);
        assert_eq!(
            p.node.deployed("counter").unwrap().code_hash,
            first.code_hash.0
        );
    }
    // The code it already runs is still an unchanged deploy.
    assert!(p.deploy_file(COUNTER).unchanged);
}

/// A grant writes its in-forks mode to the log as `compute` or `recorded`.
/// The field is never empty: empty is a grant written before the mode
/// existed (ADR 0112), and it reads as compute.
#[test]
fn a_grant_records_its_in_forks_mode_and_never_an_empty_field() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy_file(COUNTER);
    for (host, mode) in [
        ("one.example", kronik_effects::InForks::Compute),
        ("two.example", kronik_effects::InForks::Recorded),
    ] {
        p.rt.block_on(p.node.grant(
            "counter",
            &format!("http:{host}"),
            None,
            None,
            mode,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap();
    }
    let modes: Vec<(String, String)> = p
        .records()
        .into_iter()
        .filter_map(|record| match record {
            Record::Grant(grant) if grant.op == pb::GrantOp::Grant as i32 => {
                Some((grant.capability, grant.in_forks))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        modes,
        [
            ("http:one.example".to_owned(), "compute".to_owned()),
            ("http:two.example".to_owned(), "recorded".to_owned()),
        ]
    );
}

#[test]
fn turns_are_deterministic_and_hide_the_execution_id() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy_file(COUNTER);
    let r = p.send("counter/a", msg("probe", b""));
    let text = reply_text(&r);
    let rec = p.record(&r);
    let causal_id = kronik_core::causal::causal_id(rec.causal_key.as_ref().unwrap());
    assert!(text.contains(&format!("causal={causal_id}")), "{text}");
    assert!(!text.contains(&rec.execution_id), "{text}");
    assert!(
        text.contains(&format!("now={}", rec.logical_time_ms)),
        "{text}"
    );

    // Re-running the recorded turn on a fresh instance gives the same outcome.
    let bytes = std::fs::read(COUNTER).unwrap();
    let engine = kronik_runtime::build_engine(kronik_runtime::PoolSize { concurrency: 2 }).unwrap();
    let code = kronik_runtime::CodeStore::new(engine, None).unwrap();
    let (_, program) = code.add(&bytes).unwrap();
    struct Empty;
    impl kronik_runtime::StateView for Empty {
        fn get(&self, _: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
        fn keys(&self, _: &str) -> Result<Vec<String>, String> {
            Ok(vec![])
        }
        fn timer_pending(&self, _: u64) -> Result<bool, String> {
            Ok(false)
        }
        fn connection(&self, _: &str) -> Result<Option<kronik_runtime::ConnectionView>, String> {
            Ok(None)
        }
    }
    let rerun = |rec: &pb::TurnRecord| {
        p.rt.block_on(program.run(
            kronik_runtime::TurnRequest {
                actor: ActorRef::from_pb(rec.actor.as_ref().unwrap()),
                causal_key: rec.causal_key.clone().unwrap(),
                logical_time_ms: rec.logical_time_ms,
                seed: rec.random_seed.clone().try_into().unwrap(),
                input: rec.input.clone().unwrap(),
                limits: kronik_runtime::TurnLimits::default(),
                subject: None,
            },
            Arc::new(Empty),
            None,
            None,
        ))
        .unwrap()
    };
    let a = rerun(&rec);
    let b = rerun(&rec);
    assert_eq!(Some(&a.outcome), rec.outcome.as_ref());
    assert_eq!(a.outcome, b.outcome);
    assert_eq!(a.fuel_used, rec.fuel_used);
    assert_eq!(a.fuel_used, b.fuel_used);
}

/// docs/design/m8-privacy.md §6.1: a stop between the keystore erase and the
/// Erasure record leaves the keys gone; the next start commits the record,
/// so the subject's state values go too, and only once.
#[test]
fn an_erasure_without_its_record_is_recovered_at_start() {
    let dir = tempfile::tempdir().unwrap();
    // Sealed values aren't text: only whether they exist.
    let has = |p: &Proc, k: &str| {
        p.node
            .store()
            .db()
            .kv_get("counter", "x", k)
            .unwrap()
            .is_some()
    };
    {
        let p = start(dir.path());
        p.deploy_file(COUNTER);
        p.rt.block_on(
            p.node
                .set_privacy_mode(pb::PrivacyState::On, audit(), false, p.owner()),
        )
        .unwrap();
        // `subject` writes s for user:1 and t for user:2.
        assert!(p.send("counter/x", msg("subject", b"")).committed());
        assert!(has(&p, "s"));
        // The keys go; the daemon stops before the record.
        assert_eq!(p.node.sealer().erase("user:1", 1).unwrap(), 1);
    }
    let epoch = {
        let p = start(dir.path());
        assert_eq!(
            p.node.store().db().erasures().unwrap(),
            vec![("user:1".to_owned(), 1)]
        );
        assert!(!has(&p, "s"));
        assert!(has(&p, "t"));
        p.node.epoch()
    };
    let p = start(dir.path());
    assert_eq!(p.node.epoch(), epoch, "recovered once, not again");
}

/// An invalid `[secrets]` setting stops the start with a code from the
/// catalog, which `kronik explain` resolves.
#[test]
fn an_invalid_secrets_setting_names_a_catalog_code() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let shown = rt.block_on(async {
        let env = Env::real(tokio::runtime::Handle::current());
        let mut config = NodeConfig::default();
        config.secret_settings.refresh = Duration::ZERO;
        let Err(error) = start_local(env, dir.path(), config).await else {
            panic!("a node started with [secrets] refresh = 0");
        };
        error.to_string()
    });
    let (code, message) = shown.split_once(": ").unwrap();
    assert_eq!(
        ErrorCode::parse(code),
        Some(ErrorCode::BadRequest),
        "{shown}"
    );
    assert!(message.contains("refresh"), "{shown}");
}

/// A cluster leader's side of a node's log (M16) that the test drives: it
/// commits what the writer fsynced until `hold` is set, and refuses every
/// reserve with `refuse` once that is set.
struct Leader {
    commits: tokio::sync::mpsc::UnboundedSender<Result<u64, kronik_log::Stop>>,
    hold: std::sync::atomic::AtomicBool,
    refuse: std::sync::Mutex<Option<kronik_log::Stop>>,
}

impl kronik_log::Replication for Leader {
    fn reserve(
        &self,
        _first: u64,
        _count: u64,
        _entries: bytes::Bytes,
    ) -> kronik_core::env::BoxFuture<'static, Result<kronik_log::Reservation, kronik_log::Stop>>
    {
        let refused = self.refuse.lock().unwrap().clone();
        Box::pin(async move { refused.map_or(Ok(kronik_log::Reservation::Append), Err) })
    }

    fn persisted(&self, last: u64) {
        if !self.hold.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = self.commits.send(Ok(last));
        }
    }
}

/// #1179: a node whose replicated log stops answers what it holds by the
/// class of the stop, whatever its words: `NOT_LEADER` for a lost
/// leadership, whether the commits end or a reserve is refused, so that the
/// client sends it again to the new leader; `UNAVAILABLE` for a failure.
#[test]
fn a_held_request_answers_by_the_class_of_the_logs_stop() {
    use kronik_log::Stop;
    let lost = |m: &str| Stop::LostLeadership(m.into());
    for (refused, stop, want) in [
        // The stop of group.rs whose words do not start "leadership lost".
        (
            false,
            lost("leadership changed while a node's writer owns the log"),
            ErrorCode::NotLeader,
        ),
        (
            false,
            lost("leadership lost in term 3: this member restarts as a follower"),
            ErrorCode::NotLeader,
        ),
        // A raft refusal's words name no leadership.
        (
            true,
            lost("not the leader; the leader is Some(2)"),
            ErrorCode::NotLeader,
        ),
        (
            false,
            Stop::Failed("the leadership in these words is no class".into()),
            ErrorCode::Unavailable,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (commits, rx) = tokio::sync::mpsc::unbounded_channel();
        let leader = Arc::new(Leader {
            commits,
            hold: false.into(),
            refuse: Default::default(),
        });
        let config = NodeConfig {
            replication: Some(kronik_log::Replicated::new(leader.clone(), rx)),
            ..NodeConfig::default()
        };
        let p = start_proc(dir.path(), config);
        let term = || {
            Record::ClusterTerm(pb::ClusterTerm {
                term: 1,
                leader: 1,
                wall_time_ms: 0,
            })
        };
        p.rt.block_on(p.node.append_cluster_record(term()))
            .expect("commits while it leads");
        leader.hold.store(true, std::sync::atomic::Ordering::SeqCst);
        if refused {
            *leader.refuse.lock().unwrap() = Some(stop.clone());
        }
        let held = p.rt.spawn({
            let node = p.node.clone();
            async move { node.append_cluster_record(term()).await }
        });
        if !refused {
            std::thread::sleep(Duration::from_millis(50));
            assert!(!held.is_finished(), "{stop}: held until it commits");
            leader.commits.send(Err(stop.clone())).unwrap();
        }
        let e = p.rt.block_on(held).unwrap().unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable, "{stop}: {e:?}");
        assert_eq!(p.node.held_error(e).code, want, "{stop}");
        // A request after the stop answers the same.
        let after = kronik_core::error::ApiError::new(ErrorCode::Unavailable, "the node stopped");
        assert_eq!(p.node.held_error(after).code, want, "{stop}");
    }
}
