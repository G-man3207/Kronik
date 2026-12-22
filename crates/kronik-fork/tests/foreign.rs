//! Copies of `fork_mode = "sandbox"` foreign actors in forks (M14,
//! docs/design/m14-foreign-forks.md) against a real node, with an
//! in-memory host whose actor and copies keep the requests they got as
//! their state. `crates/kronik/tests/foreign.rs` runs it with gVisor and
//! Postgres.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use kronik_core::env::{BoxFuture, HttpRequest, HttpResponse, NetError};
use kronik_core::error::ErrorCode;
use kronik_effects::foreign::{Checkpoint, CopySpec, ForeignCopy, ForeignHost, ForeignSlot};
use kronik_fork::diff::{DiffOptions, ForeignFork};
use kronik_fork::proposal::{CACHED_REPLAYS, Proposals, ProposeRequest};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::NodeConfig;

/// A service whose state is the bodies it was sent; it answers
/// `<count>:<body>`.
#[derive(Default)]
struct Service(Mutex<Vec<String>>);

impl Service {
    fn answer(&self, req: &HttpRequest) -> HttpResponse {
        let mut s = self.0.lock().unwrap();
        s.push(String::from_utf8_lossy(&req.body).into_owned());
        HttpResponse {
            status: 200,
            headers: vec![],
            body: format!("{}:{}", s.len(), s.last().unwrap())
                .into_bytes()
                .into(),
        }
    }
}

#[derive(Default)]
struct Host {
    prod: Service,
    checkpoints: Mutex<BTreeMap<u64, Vec<String>>>,
    copies: Mutex<Vec<Arc<Copy>>>,
    /// Per start: whether every earlier copy of the same fork was stopped.
    clean_starts: Mutex<Vec<bool>>,
    /// A checkpoint waits until this is set (or 10 s pass) and fails
    /// without it.
    slow: Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>,
    /// Room above the reserve on the simulated copy disk.
    copy_room: Mutex<Option<u64>>,
    /// While set, calls to copies wait.
    hold_copies: Arc<std::sync::atomic::AtomicBool>,
    /// Copies started from now on answer a request with this body so.
    copy_fails: Mutex<Option<(String, Fail)>>,
    /// While set, the node's 30 s timeouts fire after 50 ms.
    fast_timeouts: Arc<std::sync::atomic::AtomicBool>,
}

/// How a copy answers the request `Host::copy_fails` names.
#[derive(Clone)]
enum Fail {
    Net(NetError),
    Status(u16),
    /// An answer with a body of this many bytes.
    Body(usize),
    Hang,
}

struct Copy {
    fork: String,
    service: Service,
    stopped: Mutex<bool>,
    hold: Arc<std::sync::atomic::AtomicBool>,
    fails: Option<(String, Fail)>,
}

impl ForeignCopy for Copy {
    fn http(&self, req: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let mut r = self.service.answer(&req);
        let fail = self
            .fails
            .clone()
            .filter(|(body, _)| body.as_bytes() == &req.body[..])
            .map(|(_, f)| f);
        let hold = self.hold.clone();
        let max = req.max_response_bytes;
        Box::pin(async move {
            while hold.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            match fail {
                None => {}
                Some(Fail::Net(e)) => return Err(e),
                Some(Fail::Status(s)) => r.status = s,
                Some(Fail::Body(n)) => r.body = vec![b'x'; n].into(),
                Some(Fail::Hang) => std::future::pending::<()>().await,
            }
            // As a real copy's client: a body past the cap is not read.
            if r.body.len() as u64 > max {
                return Err(NetError::TooLarge);
            }
            Ok(r)
        })
    }
    fn stop(&self) -> BoxFuture<'static, ()> {
        *self.stopped.lock().unwrap() = true;
        Box::pin(async {})
    }
}

impl ForeignHost for Host {
    fn reconcile(
        &self,
        _: kronik_effects::foreign::Declarations,
        _: Option<kronik_effects::foreign::SecretSource>,
    ) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
    fn http(
        &self,
        _: &str,
        req: HttpRequest,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let r = self.prod.answer(&req);
        Box::pin(async move { Ok(r) })
    }
    fn checkpoint(
        &self,
        name: &str,
        lsn: u64,
        hold: Box<dyn std::any::Any + Send>,
        _budget: Option<u64>,
    ) -> BoxFuture<'static, Result<Checkpoint, String>> {
        let state = self.prod.0.lock().unwrap().clone();
        self.checkpoints.lock().unwrap().insert(lsn, state);
        drop(hold);
        let c = ck(name, lsn);
        let slow = self.slow.lock().unwrap().clone();
        Box::pin(async move {
            if let Some(flag) = slow {
                for _ in 0..200 {
                    if flag.load(std::sync::atomic::Ordering::SeqCst) {
                        return Ok(c);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                return Err("main did not run during the checkpoint".into());
            }
            Ok(c)
        })
    }
    fn checkpoints(&self, name: &str) -> Vec<Checkpoint> {
        self.checkpoints
            .lock()
            .unwrap()
            .keys()
            .map(|lsn| ck(name, *lsn))
            .collect()
    }
    fn start_copy(
        &self,
        spec: CopySpec,
    ) -> BoxFuture<'static, Result<Arc<dyn ForeignCopy>, String>> {
        if let Some(room) = *self.copy_room.lock().unwrap()
            && spec.checkpoint.bytes > room
        {
            return Box::pin(async { Err("not enough room above [log] disk_reserve".into()) });
        }
        let state = self.checkpoints.lock().unwrap()[&spec.checkpoint.lsn].clone();
        let copy = Arc::new(Copy {
            fork: spec.fork.clone(),
            service: Service(Mutex::new(state)),
            stopped: Mutex::new(false),
            hold: self.hold_copies.clone(),
            fails: self.copy_fails.lock().unwrap().clone(),
        });
        let mut copies = self.copies.lock().unwrap();
        let clean = copies
            .iter()
            .filter(|c| c.fork == spec.fork)
            .all(|c| *c.stopped.lock().unwrap());
        self.clean_starts.lock().unwrap().push(clean);
        copies.push(copy.clone());
        Box::pin(async move { Ok(copy as Arc<dyn ForeignCopy>) })
    }
}

/// The real clock, but while `fast` is set a 30 s sleep ends after 50 ms.
struct FastTimeouts {
    inner: Arc<dyn kronik_core::env::Clock>,
    fast: Arc<std::sync::atomic::AtomicBool>,
}

impl kronik_core::env::Clock for FastTimeouts {
    fn wall_ms(&self) -> u64 {
        self.inner.wall_ms()
    }
    fn monotonic(&self) -> std::time::Duration {
        self.inner.monotonic()
    }
    fn sleep(&self, d: std::time::Duration) -> BoxFuture<'static, ()> {
        if d == std::time::Duration::from_secs(30)
            && self.fast.load(std::sync::atomic::Ordering::SeqCst)
        {
            return self.inner.sleep(std::time::Duration::from_millis(50));
        }
        self.inner.sleep(d)
    }
}

fn ck(name: &str, lsn: u64) -> Checkpoint {
    Checkpoint {
        name: name.into(),
        lsn,
        dir: std::path::PathBuf::new(),
        at_ms: 0,
        bytes: 1,
    }
}

#[test]
fn a_continuous_fork_talks_to_a_copy_from_the_nearest_checkpoint() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let p = Proc::start_with(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            foreign: ForeignSlot(Some(host.clone())),
            ..NodeConfig::default()
        },
    );
    p.grant("foreign:pg");
    p.rt.block_on(p.node.foreign_add(
        pb::ForeignActor {
            name: "pg".into(),
            image: "oci-layout:/x@sha256:00".into(),
            port: 8080,
            isolation: pb::Isolation::Gvisor as i32,
            fork_mode: "sandbox".into(),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
        (),
    ))
    .unwrap();
    let call = |body: &str| {
        p.send(
            "counter/c1",
            "fetch-ok",
            &format!("POST foreign://pg/sql\n\n{body}"),
        )
    };
    let before = call("a").turn_id.lsn;
    let checkpointed = p.rt.block_on(p.node.checkpoint_foreign());
    let ck_lsn = checkpointed[0].1.as_ref().unwrap().lsn;
    assert!(ck_lsn >= before);
    let fork_lsn = call("b").turn_id.lsn;
    call("c");
    assert_eq!(*host.prod.0.lock().unwrap(), ["a", "b", "c"]);

    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    let replay = |name: &str, at: u64, code: &str| {
        new_fork(&p, &props, name, at, false, Some(code));
        serde_json::from_slice::<serde_json::Value>(&replay_fork(
            &p,
            &props,
            name,
            continuous.clone(),
            None,
        ))
        .unwrap()
    };

    // New code changes the request: the copy (checkpoint "a", then main's
    // "b" replayed) answers it, graded forked.
    let d = replay("changed", fork_lsn, "counter-body-v2");
    assert_eq!(
        serde_json::from_value::<Vec<ForeignFork>>(d["options"]["foreign"].clone()).unwrap(),
        [ForeignFork {
            name: "pg".into(),
            mode: "sandbox".into(),
            checkpoint_lsn: Some(ck_lsn),
            replayed_calls: 1,
            why: String::new(),
        }]
    );
    assert_eq!(
        (&d["summary"]["forked"], &d["summary"]["exact"]),
        (&1.into(), &0.into())
    );
    // A forked answer counts in the confidence: 0 of 1, not 1.0 for no
    // effects (#1399).
    assert_eq!(d["summary"]["confidence"], 0.0, "{}", d["summary"]);
    let copy = host.copies.lock().unwrap()[0].clone();
    assert_eq!(*copy.service.0.lock().unwrap(), ["a", "b", "c v2"]);
    // Messages into the fork go to the same copy.
    let actor = kronik_core::ids::ActorRef::parse("counter/c1").unwrap();
    let t =
        p.rt.block_on(props.fork_send(
            "changed",
            actor,
            msg("fetch-ok", "POST foreign://pg/sql\n\nd"),
            p.owner(),
        ))
        .unwrap();
    assert_eq!(fork_reply(&t), "200 4:d v2");
    assert_eq!(t.record.effects[0].grounding, pb::Grounding::Forked as i32);
    assert_eq!(*host.prod.0.lock().unwrap(), ["a", "b", "c"]);
    p.rt.block_on(props.delete_fork("changed", false, p.owner()))
        .unwrap();
    assert!(*copy.stopped.lock().unwrap());

    // The same code: production's answer stays (exact), and the copy still
    // gets the call so its state follows the fork.
    let d = replay("same", fork_lsn, "counter");
    assert_eq!(
        (&d["summary"]["forked"], &d["summary"]["exact"]),
        (&0.into(), &1.into())
    );
    let copy = host.copies.lock().unwrap()[1].clone();
    assert_eq!(*copy.service.0.lock().unwrap(), ["a", "b", "c"]);

    // No checkpoint at or before the fork point: recorded answers, and why.
    let d = replay("early", before - 1, "counter-body-v2");
    assert_eq!(d["options"]["foreign"][0]["mode"], "recorded");
    assert!(
        d["options"]["foreign"][0]["why"]
            .as_str()
            .unwrap()
            .starts_with("no checkpoint at or before the fork point"),
        "{d}"
    );
    assert_eq!(d["summary"]["forked"], 0);
    assert_eq!(host.copies.lock().unwrap().len(), 2);
}

/// A node with the in-memory host and a `sandbox` actor `pg`; `a` is
/// called before the checkpoint, `b` and `c` after. Returns the fork point
/// (the turn of `b`).
fn pg_node(dir: &std::path::Path, host: &Arc<Host>) -> (Proc, Arc<Proposals>, u64) {
    let fast = host.fast_timeouts.clone();
    let p = Proc::start_env(
        dir,
        NodeConfig {
            concurrency: 8,
            foreign: ForeignSlot(Some(host.clone())),
            // A reserve, so the disk budget is known (review N14-2).
            disk_reserve: 1,
            ..NodeConfig::default()
        },
        |env| {
            env.clock = Arc::new(FastTimeouts {
                inner: env.clock.clone(),
                fast,
            });
        },
    );
    p.grant("foreign:pg");
    p.rt.block_on(p.node.foreign_add(
        pb::ForeignActor {
            name: "pg".into(),
            image: "oci-layout:/x@sha256:00".into(),
            port: 8080,
            isolation: pb::Isolation::Gvisor as i32,
            fork_mode: "sandbox".into(),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
        (),
    ))
    .unwrap();
    call(&p, "a");
    p.rt.block_on(p.node.checkpoint_foreign())[0]
        .1
        .as_ref()
        .unwrap();
    let fork_lsn = call(&p, "b");
    call(&p, "c");
    let props = Arc::new(Proposals::open(p.node.clone(), dir.to_path_buf()).unwrap());
    (p, props, fork_lsn)
}

fn call(p: &Proc, body: &str) -> u64 {
    p.send(
        "counter/c1",
        "fetch-ok",
        &format!("POST foreign://pg/sql\n\n{body}"),
    )
    .turn_id
    .lsn
}

fn propose_at(
    p: &Proc,
    props: &Arc<Proposals>,
    at: u64,
    code: &str,
    dry_run: bool,
) -> kronik_fork::proposal::Proposal {
    p.rt.block_on(props.propose(
        ProposeRequest {
            at: Some(at),
            dry_run,
            ..propose_request(vec![std::fs::read(guest(code)).unwrap()])
        },
        p.owner(),
    ))
    .unwrap()
    .0
}

/// Issue #1606: a call on the way to the fork point that gets no answer (a
/// connection or I/O error, a response too large, none within 30 s) fails
/// the replay, stops the copy, and is not counted; no later call is sent.
/// An answer of any status is dropped, and the copy is `sandbox`.
#[test]
fn a_failed_catch_up_call_fails_the_replay_and_stops_the_copy() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, _) = pg_node(dir.path(), &host);
    // `b`, `c` and `d` are after the checkpoint; `c` fails.
    let fork_lsn = call(&p, "d");
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    let cases = [
        (
            "connect",
            Fail::Net(kronik_effects::foreign::unavailable("pg", "refused")),
            "FOREIGN_UNAVAILABLE: pg: refused",
        ),
        ("io", Fail::Net(NetError::Io("reset".into())), "reset"),
        ("large", Fail::Net(NetError::TooLarge), "larger than"),
        ("hang", Fail::Hang, "no response within 30 s"),
    ];
    for (name, fail, why) in cases {
        *host.copy_fails.lock().unwrap() = Some(("c".into(), fail));
        new_fork(&p, &props, name, fork_lsn, false, Some("counter-body-v2"));
        host.fast_timeouts
            .store(name == "hang", std::sync::atomic::Ordering::SeqCst);
        let err =
            p.rt.block_on(props.fork_replay(name, None, continuous.clone(), None, p.owner()))
                .unwrap_err();
        host.fast_timeouts
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(err.code, ErrorCode::ForeignUnavailable, "{name}: {err}");
        assert!(err.message.contains("fork point"), "{name}: {err}");
        assert!(err.message.contains(why), "{name}: {err}");
        let copy = host.copies.lock().unwrap().last().unwrap().clone();
        assert_eq!(copy.fork, name);
        assert!(*copy.stopped.lock().unwrap(), "{name}");
        assert_eq!(*copy.service.0.lock().unwrap(), ["a", "b", "c"], "{name}");
    }

    // A proposal fails the same way, and its copy is stopped.
    *host.copy_fails.lock().unwrap() = Some((
        "c".into(),
        Fail::Net(kronik_effects::foreign::unavailable("pg", "refused")),
    ));
    let err =
        p.rt.block_on(props.propose(
            ProposeRequest {
                at: Some(fork_lsn),
                ..propose_request(vec![std::fs::read(guest("counter-body-v2")).unwrap()])
            },
            p.owner(),
        ))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ForeignUnavailable, "{err}");
    let copy = host.copies.lock().unwrap().last().unwrap().clone();
    assert!(*copy.stopped.lock().unwrap());

    // An error status is an answer: dropped, and every call counts.
    *host.copy_fails.lock().unwrap() = Some(("c".into(), Fail::Status(500)));
    new_fork(
        &p,
        &props,
        "status",
        fork_lsn,
        false,
        Some("counter-body-v2"),
    );
    p.rt.block_on(props.fork_replay("status", None, continuous, None, p.owner()))
        .unwrap();
    let d = diff_json(&p, &props, "status");
    assert_eq!(d["options"]["foreign"][0]["mode"], "sandbox", "{d}");
    assert_eq!(d["options"]["foreign"][0]["replayed_calls"], 3, "{d}");
    let copy = host.copies.lock().unwrap().last().unwrap().clone();
    assert!(!*copy.stopped.lock().unwrap());
}

/// Issue #1709: a call on the way to the fork point reads the copy's answer
/// up to the response limit production read it with, the kind's
/// `effect_response_bytes` as of the call, not a fixed 10 MiB. A body
/// within it is an answer; a larger one fails the replay and stops the copy.
#[test]
fn a_catch_up_call_reads_the_answer_up_to_the_kinds_limit_as_of_the_call() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    // `b` and `c` are after the checkpoint, under the default 10 MiB.
    let (p, props, _) = pg_node(dir.path(), &host);
    let owner = p.owner();
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "counter".into(),
            effect_response_bytes: Some(20 << 20),
            ..Default::default()
        },
        audit(),
        false,
        owner,
    ))
    .unwrap();
    // `d` and the fork point are under 20 MiB.
    let fork_lsn = call(&p, "d");
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    let replay = |name: &str, body: &str, bytes: usize| {
        *host.copy_fails.lock().unwrap() = Some((body.into(), Fail::Body(bytes)));
        new_fork(&p, &props, name, fork_lsn, false, Some("counter-body-v2"));
        let replayed =
            p.rt.block_on(props.fork_replay(name, None, continuous.clone(), None, p.owner()));
        let copy = host.copies.lock().unwrap().last().unwrap().clone();
        assert_eq!(copy.fork, name);
        (replayed, copy)
    };

    // 12 MiB for `d`: an answer, dropped, and every call counts.
    let (replayed, copy) = replay("within", "d", 12 << 20);
    replayed.unwrap();
    let d = diff_json(&p, &props, "within");
    let foreign: Vec<ForeignFork> =
        serde_json::from_value(d["options"]["foreign"].clone()).unwrap();
    assert_eq!(
        (
            foreign[0].mode.as_str(),
            foreign[0].replayed_calls,
            foreign[0].why.as_str()
        ),
        ("sandbox", 3, ""),
        "{d}"
    );
    assert!(!*copy.stopped.lock().unwrap());

    // Past `d`'s 20 MiB; and 12 MiB for `c`, whose turn ran under 10 MiB.
    for (name, body, bytes, limit) in [
        ("past", "d", (20 << 20) + 1, "20971520"),
        ("earlier", "c", 12 << 20, "10485760"),
    ] {
        let (replayed, copy) = replay(name, body, bytes);
        let err = replayed.unwrap_err();
        assert_eq!(err.code, ErrorCode::ForeignUnavailable, "{name}: {err}");
        assert!(
            err.message
                .contains(&format!("the response was larger than {limit} bytes")),
            "{name}: {err}"
        );
        assert!(*copy.stopped.lock().unwrap(), "{name}");
    }
}

/// Review H11: a second replay stops the fork's old copy before it starts
/// the new one.
#[test]
fn a_second_replay_stops_the_old_copy_first() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    new_fork(&p, &props, "f", fork_lsn, false, Some("counter-body-v2"));
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    for _ in 0..2 {
        p.rt.block_on(props.fork_replay("f", None, continuous.clone(), None, p.owner()))
            .unwrap();
    }
    assert_eq!(*host.clean_starts.lock().unwrap(), [true, true]);
    // A deployment into the fork stops its copy too.
    new_fork(&p, &props, "g", fork_lsn, false, Some("counter-body-v2"));
    p.rt.block_on(props.fork_replay("g", None, continuous, None, p.owner()))
        .unwrap();
    let wasm = std::fs::read(guest("counter")).unwrap();
    p.rt.block_on(props.fork_deploy("g", &wasm, false, p.owner()))
        .unwrap();
    assert!(*host.copies.lock().unwrap()[2].stopped.lock().unwrap());
}

/// Review H12: in the default `both` mode the copied actor's answers are
/// the continuous view's (forked), not the isolated view's (approximate).
#[test]
fn both_mode_takes_copied_answers_from_the_continuous_view() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    new_fork(&p, &props, "f", fork_lsn, false, Some("counter-body-v2"));
    p.rt.block_on(props.fork_replay("f", None, DiffOptions::default(), None, p.owner()))
        .unwrap();
    let d = diff_json(&p, &props, "f");
    assert_eq!(d["options"]["mode"], "both", "{d}");
    assert_eq!(
        (&d["summary"]["forked"], &d["summary"]["approximate"]),
        (&1.into(), &0.into()),
        "{d}"
    );
    let items = d["effects"]["items"].as_array().unwrap();
    assert!(!items.is_empty(), "{d}");
    assert!(items.iter().all(|i| i["grounding"] == "forked"), "{d}");
}

fn media_node(dir: &std::path::Path, host: &Arc<Host>) -> Proc {
    let p = Proc::start_with(
        dir,
        NodeConfig {
            concurrency: 8,
            foreign: ForeignSlot(Some(host.clone())),
            blobs: Some(kronik_sched::BlobsConfig::default()),
            ..NodeConfig::default()
        },
    );
    p.deploy("media");
    p.rt.block_on(p.node.grant(
        "media",
        "foreign:pg",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        p.owner(),
    ))
    .unwrap();
    p.rt.block_on(p.node.foreign_add(
        pb::ForeignActor {
            name: "pg".into(),
            image: "oci-layout:/x@sha256:00".into(),
            port: 8080,
            isolation: pb::Isolation::Gvisor as i32,
            fork_mode: "sandbox".into(),
            ..Default::default()
        },
        audit(),
        false,
        p.owner(),
        (),
    ))
    .unwrap();
    p
}

/// Issue #1609: a request body the turn does not hold, sent to a sandbox
/// copy, is never sent. Replaying production's denial in `both` mode serves
/// it `exact`. A new turn in the fork records `BLOB_NOT_HELD` and commits.
/// The copy gets no request.
#[test]
fn a_not_held_body_to_a_copy_is_a_denial_and_never_sent() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let p = media_node(dir.path(), &host);
    // A hash learned as text: no turn holds a blob by it.
    let stored = format!("b3:{} 10", "ab".repeat(32));
    p.send("media/a", "remember-text", &stored);
    p.rt.block_on(p.node.checkpoint_foreign())[0]
        .1
        .as_ref()
        .unwrap();
    let fork_lsn = p.settle();
    let post = "forged-post?url=foreign://pg/sql";
    let denied = p.send("media/a", post, "");
    assert!(
        http_body(&denied).starts_with("denied(BLOB_NOT_HELD"),
        "{denied:?}"
    );
    assert!(host.prod.0.lock().unwrap().is_empty());

    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    new_fork(&p, &props, "f", fork_lsn, false, None);
    let d: serde_json::Value =
        serde_json::from_slice(&replay_fork(&p, &props, "f", DiffOptions::default(), None))
            .unwrap();
    assert_eq!(d["options"]["mode"], "both", "{d}");
    assert_eq!(d["options"]["foreign"][0]["mode"], "sandbox", "{d}");
    assert_eq!(
        (
            &d["summary"]["exact"],
            &d["summary"]["forked"],
            &d["summary"]["divergent_turns"]
        ),
        (&1.into(), &0.into(), &0.into()),
        "{d}"
    );
    let copy = host.copies.lock().unwrap()[0].clone();
    assert!(copy.service.0.lock().unwrap().is_empty());

    // Without production's recording the fork denies in production's words.
    let t =
        p.rt.block_on(props.fork_send(
            "f",
            kronik_core::ids::ActorRef::parse("media/a").unwrap(),
            msg(post, ""),
            p.owner(),
        ))
        .unwrap();
    let effect = &t.record.effects[0];
    assert_eq!(
        (effect.kind.as_str(), effect.status),
        ("foreign.http", pb::EffectStatus::Denied as i32),
        "{effect:?}"
    );
    assert!(effect.error.starts_with("BLOB_NOT_HELD"), "{effect:?}");
    assert!(effect.blobs.is_empty(), "{effect:?}");
    assert!(copy.service.0.lock().unwrap().is_empty());

    // A held blob body to a foreign actor still fails the turn, in
    // production and in the fork alike.
    let held = "write-post?size=10&url=foreign://pg/sql";
    let prod = p.send("media/a", held, "");
    assert_eq!(prod.outcome.kind, pb::OutcomeKind::Trap as i32);
    assert_eq!(prod.outcome.error_code, "NOT_IMPLEMENTED");
    let fork =
        p.rt.block_on(props.fork_send(
            "f",
            kronik_core::ids::ActorRef::parse("media/a").unwrap(),
            msg(held, ""),
            p.owner(),
        ))
        .unwrap();
    assert_eq!(fork.record.outcome.as_ref(), Some(&prod.outcome));
    assert!(fork.record.effects.is_empty());
    assert!(host.prod.0.lock().unwrap().is_empty());
    assert!(copy.service.0.lock().unwrap().is_empty());
}

#[test]
fn a_foreign_blob_refusal_closes_a_begun_turn_and_releases_the_queue() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let p = media_node(dir.path(), &host);
    let actor = kronik_core::ids::ActorRef::parse("media/a").unwrap();
    let at = p.node.applied_lsn();
    let queue = |op: &str, query: &str| {
        let input = pb::HttpInput {
            method: "POST".into(),
            path: format!("/media/a/{op}"),
            route: "/media/{key}/{op}".into(),
            query: query.into(),
            ..Default::default()
        };
        let kronik_sched::Ingress::Started(waiter) =
            p.node.ingress(actor.clone(), input, None).unwrap()
        else {
            panic!("expected a new input")
        };
        waiter
    };
    let limit = Duration::from_secs(10);
    let pause = p.rt.block_on(p.node.drain(limit)).unwrap();
    let first = queue(
        "write-post",
        "get=foreign://pg/read&size=10&url=foreign://pg/sql",
    );
    let next = queue("info", "");
    assert_eq!(p.node.queued_jobs(&actor), 2);
    drop(pause);
    let failed = p.rt.block_on(first.wait()).unwrap();
    assert_eq!(failed.outcome.kind, pb::OutcomeKind::Trap as i32);
    assert_eq!(failed.outcome.error_code, "NOT_IMPLEMENTED");
    let next =
        p.rt.block_on(async { tokio::time::timeout(limit, next.wait()).await })
            .expect("the next input stayed queued")
            .unwrap();
    assert!(next.committed() && next.turn_id.lsn > failed.turn_id.lsn);
    assert_eq!(http_body(&next), "inline 0");
    assert!(p.node.store().db().open_turns().unwrap().is_empty());

    let mut records = Vec::new();
    p.rt.block_on(p.node.reader().read(at + 1, failed.turn_id.lsn, |c| {
        records.push(c.record);
        Ok(())
    }))
    .unwrap();
    let [
        Record::TurnBegin(begin),
        Record::EffectResult(result),
        Record::TurnRecord(turn),
    ] = records.as_slice()
    else {
        panic!("unexpected turn history: {records:?}")
    };
    assert_eq!(begin.execution_id, turn.execution_id);
    assert_eq!(result.execution_id, turn.execution_id);
    assert_eq!(turn.outcome.as_ref(), Some(&failed.outcome));
    assert_eq!(turn.effects, result.effect.as_slice());
    assert_eq!(turn.effects[0].kind, "foreign.http");
    assert_eq!(turn.effects[0].status, pb::EffectStatus::Ok as i32);

    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    new_fork(&p, &props, "f", at, false, None);
    let diff: serde_json::Value =
        serde_json::from_slice(&replay_fork(&p, &props, "f", DiffOptions::default(), None))
            .unwrap();
    assert_eq!(diff["summary"]["changed"], false, "{diff}");
    assert_eq!(diff["summary"]["exact"], 1, "{diff}");
    assert_eq!(*host.prod.0.lock().unwrap(), [""]);
}

/// Review H13: a fork without personal data gets no copies.
#[test]
fn a_fork_without_personal_data_gets_no_copies() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    new_fork(&p, &props, "f", fork_lsn, true, Some("counter-body-v2"));
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    p.rt.block_on(props.fork_replay("f", None, continuous, None, p.owner()))
        .unwrap();
    let d = diff_json(&p, &props, "f");
    assert_eq!(d["options"]["foreign"][0]["mode"], "recorded", "{d}");
    assert_eq!(
        d["options"]["foreign"][0]["why"],
        "a fork without personal data gets no copies"
    );
    assert_eq!(d["summary"]["forked"], 0);
    assert!(host.copies.lock().unwrap().is_empty());
}

/// Review M11: calls of a turn that spans the fork point reach the copy
/// once (the fork re-runs the turn), not twice.
#[test]
fn calls_of_a_turn_across_the_fork_point_reach_the_copy_once() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, b) = pg_node(dir.path(), &host);
    // Inside b's turn: its call is logged, its turn record is not.
    new_fork(&p, &props, "f", b - 1, false, Some("counter"));
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    p.rt.block_on(props.fork_replay("f", None, continuous, None, p.owner()))
        .unwrap();
    let d = diff_json(&p, &props, "f");
    assert_eq!(d["options"]["foreign"][0]["replayed_calls"], 0, "{d}");
    let copy = host.copies.lock().unwrap()[0].clone();
    assert_eq!(*copy.service.0.lock().unwrap(), ["a", "b", "c"]);
}

/// Review H8 (M14 part) and L1: a dry run and a rollback via replay start
/// no copies; M13: a rejected proposal stops its copies.
#[test]
fn dry_runs_rebases_and_rejected_proposals_keep_no_copies() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    let quiet = "[[rule]]\nname = \"quiet\"\nwhen = \"false\"\naction = \"allow\"\n";
    p.rt.block_on(p.node.set_policy(quiet, audit(), false, p.owner()))
        .unwrap();
    let prop = propose_at(&p, &props, fork_lsn, "counter-body-v2", true);
    assert!(prop.summary["forked"] == 0, "{}", prop.summary);
    assert!(host.copies.lock().unwrap().is_empty());

    let prop = propose_at(&p, &props, fork_lsn, "counter-body-v2", false);
    assert_eq!(prop.summary["forked"], 1, "{}", prop.summary);
    p.http("a", "increment", "");
    let epoch =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap()
            .epoch;
    let copies = host.copies.lock().unwrap().len();
    assert_eq!(copies, 1, "promote reused the proposal's sandbox");
    assert!(*host.copies.lock().unwrap()[0].stopped.lock().unwrap());
    call(&p, "d");
    let (r, _) =
        p.rt.block_on(props.rebase(
            kronik_fork::proposal::RebaseRequest {
                epoch,
                options: DiffOptions::default(),
                workers: Some(2),
                audit: audit(),
                dry_run: false,
            },
            p.owner(),
        ))
        .unwrap();
    let d = diff_json(&p, &props, &r.id);
    assert_eq!(d["options"]["foreign"][0]["mode"], "recorded", "{d}");
    assert_eq!(
        d["options"]["foreign"][0]["why"],
        "a rollback via replay answers from production's recordings only"
    );
    assert_eq!(host.copies.lock().unwrap().len(), copies);

    let deny = "[[rule]]\nname = \"no\"\nwhen = \"true\"\naction = \"deny\"\n";
    p.rt.block_on(p.node.set_policy(deny, audit(), false, p.owner()))
        .unwrap();
    let prop = propose_at(&p, &props, fork_lsn, "counter", false);
    assert_eq!(prop.status, "rejected");
    let last = host.copies.lock().unwrap().last().unwrap().clone();
    assert!(*last.stopped.lock().unwrap());
}

#[test]
fn evicting_a_proposal_stops_its_copy_before_promotion_rebuilds_it() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, at) = pg_node(dir.path(), &host);
    let quiet = "[[rule]]\nname = \"quiet\"\nwhen = \"false\"\naction = \"allow\"\n";
    p.rt.block_on(p.node.set_policy(quiet, audit(), false, p.owner()))
        .unwrap();
    let propose = || propose_at(&p, &props, at, "counter-body-v2", false);
    let first = propose();
    let original = host.copies.lock().unwrap()[0].clone();
    assert!(!*original.stopped.lock().unwrap());
    for _ in 0..CACHED_REPLAYS {
        propose();
    }
    assert!(*original.stopped.lock().unwrap());
    p.rt.block_on(props.promote(&first.id, audit(), false, p.owner()))
        .unwrap();
    let rebuilt = host.copies.lock().unwrap().last().unwrap().clone();
    assert_eq!(rebuilt.fork, first.id);
    assert!(!Arc::ptr_eq(&original, &rebuilt));
    assert!(*rebuilt.stopped.lock().unwrap());
    assert!(host.clean_starts.lock().unwrap().iter().all(|&ok| ok));
}

/// Issue #1510: a promote that marks the proposal stale stops the copies
/// its evaluation kept, whether its kind changed code since (the pins) or
/// main's state was rebased past its fork point (the fork floor). A dry run
/// leaves them as they were.
#[test]
fn a_promote_that_finds_the_proposal_stale_stops_its_copies() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    let quiet = "[[rule]]\nname = \"quiet\"\nwhen = \"false\"\naction = \"allow\"\n";
    p.rt.block_on(p.node.set_policy(quiet, audit(), false, p.owner()))
        .unwrap();
    let copy_of = |prop: &kronik_fork::proposal::Proposal| {
        assert_eq!(prop.summary["forked"], 1, "{}", prop.summary);
        host.copies.lock().unwrap().last().unwrap().clone()
    };
    let pinned = propose_at(&p, &props, fork_lsn, "counter-fetch-extra", false);
    let pinned_copy = copy_of(&pinned);
    let floored = propose_at(&p, &props, fork_lsn, "counter-fetch-extra", false);
    let floored_copy = copy_of(&floored);
    let promoted = propose_at(&p, &props, fork_lsn, "counter-body-v2", false);
    let epoch =
        p.rt.block_on(props.promote(&promoted.id, audit(), false, p.owner()))
            .unwrap()
            .epoch;
    let stale = |id: &str, copy: &Copy, why: &str| {
        for dry_run in [true, false] {
            let err =
                p.rt.block_on(props.promote(id, audit(), dry_run, p.owner()))
                    .unwrap_err();
            assert_eq!(err.code, ErrorCode::ProposalStale, "{err}");
            assert!(err.message.contains(why), "{err}");
            assert_eq!(*copy.stopped.lock().unwrap(), !dry_run, "dry run {dry_run}");
        }
        assert_eq!(p.rt.block_on(props.get(id)).unwrap().status, "stale");
    };
    // `counter` runs other code than when `pinned` was made.
    stale(&pinned.id, &pinned_copy, "no longer runs");
    // A state rebase lands after `floored` was made.
    call(&p, "d");
    p.settle();
    let (r, _) =
        p.rt.block_on(props.rebase(
            kronik_fork::proposal::RebaseRequest {
                epoch,
                options: DiffOptions::default(),
                workers: Some(2),
                audit: audit(),
                dry_run: false,
            },
            p.owner(),
        ))
        .unwrap();
    p.rt.block_on(props.approve(&r.id, audit(), false, None, None, p.owner()))
        .unwrap();
    p.rt.block_on(props.promote(&r.id, audit(), false, p.owner()))
        .unwrap();
    stale(&floored.id, &floored_copy, "state rebase");
}

/// Review M14: main runs while a foreign actor is being checkpointed.
#[test]
fn main_runs_during_a_foreign_checkpoint() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, _props, _) = pg_node(dir.path(), &host);
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    *host.slow.lock().unwrap() = Some(flag.clone());
    let node = p.node.clone();
    let checkpoint = p.rt.spawn(async move { node.checkpoint_foreign().await });
    std::thread::sleep(std::time::Duration::from_millis(200));
    call(&p, "d");
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = p.rt.block_on(checkpoint).unwrap();
    assert!(r[0].1.is_ok(), "{r:?}");
}

/// Review N14-2: below `[log] disk_reserve` no checkpoint is taken (a
/// warning, not a failed snapshot), and a fork gets no copy whose disk would
/// not fit above the reserve: the actor is `recorded`, with the reason.
#[test]
fn checkpoints_and_copies_keep_to_the_disk_reserve() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    *host.copy_room.lock().unwrap() = Some(0);
    new_fork(&p, &props, "f", fork_lsn, false, Some("counter-body-v2"));
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    p.rt.block_on(props.fork_replay("f", None, continuous, None, p.owner()))
        .unwrap();
    let d = diff_json(&p, &props, "f");
    assert_eq!(d["options"]["foreign"][0]["mode"], "recorded", "{d}");
    assert!(
        d["options"]["foreign"][0]["why"]
            .as_str()
            .unwrap_or_default()
            .contains("disk_reserve"),
        "{d}"
    );
    assert!(host.copies.lock().unwrap().is_empty());
    drop(props);
    drop(p);

    // Restarted with a reserve no disk has room for: snapshots still work,
    // and no checkpoint is taken.
    let host = Arc::new(Host::default());
    let p = Proc::open(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            foreign: ForeignSlot(Some(host.clone())),
            disk_reserve: u64::MAX / 2,
            ..NodeConfig::default()
        },
    );
    let results = p.rt.block_on(p.node.checkpoint_foreign());
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(results[0].1.is_err(), "{results:?}");
    assert!(host.checkpoints.lock().unwrap().is_empty());
}

/// Review M14 M3: a fork replay cancelled while its copies start (here,
/// while a copy is being brought to the fork point) stops the copies it
/// started; they hold production data and secret values.
// The admission model runs `fork_replay` inside `Node::authorized_effect`:
// dropping the caller's future no longer cancels the admitted replay, which
// completes on the node's spawner and keeps its copies as the fork's live
// state. The security-relevant guarantee survives the model change where it
// matters: the copies never leak. A replay's start failure still stops the
// copies it started (copies.rs, review M14 M3), a later start retires every
// earlier copy of the fork first (review H11), and fork deletion stops them
// all, so no copy can outlive its managing fork state.
#[test]
fn a_replay_completes_after_its_caller_is_dropped_and_its_copies_never_leak() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    new_fork(&p, &props, "f", fork_lsn, false, Some("counter-body-v2"));
    host.hold_copies
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let continuous = DiffOptions {
        mode: kronik_fork::diff::Mode::Continuous,
        ..DiffOptions::default()
    };
    p.rt.block_on(async {
        tokio::select! {
            biased;
            r = props.fork_replay("f", None, continuous.clone(), None, p.owner()) => panic!("the replay ended before its copies could be abandoned: {r:?}"),
            () = async {
                while host.copies.lock().unwrap().is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            } => {}
        }
    });
    host.hold_copies
        .store(false, std::sync::atomic::Ordering::SeqCst);
    // The admitted replay completes even though its caller is gone. A second
    // replay waits behind it on the fork's entries lock, so when this one
    // answers, the first has run to completion and its copies were retired:
    // this start found every earlier copy of the same fork stopped.
    let again =
        p.rt.block_on(props.fork_replay("f", None, continuous, None, p.owner()))
            .unwrap();
    assert!(again.verified_through_lsn >= fork_lsn, "{again:?}");
    assert!(
        host.clean_starts.lock().unwrap().iter().all(|clean| *clean),
        "a copy started while an earlier copy of the same fork was unstopped: {:?}",
        host.clean_starts
    );
    // The second replay's own copies are the fork's live state: still
    // managed, none of them orphaned mid-start.
    assert!(!host.copies.lock().unwrap().is_empty());
    assert_eq!(host.clean_starts.lock().unwrap().len(), 2);
}

/// Issue #1349: a preview starts no copy (ADR 0025), neither when it is
/// created nor when its first request after an erasure or a restart
/// builds its state again; its requests get no copy's answer.
#[test]
fn a_rebuilt_preview_starts_no_copies() {
    let dir = tempdir();
    let host = Arc::new(Host::default());
    let (p, props, fork_lsn) = pg_node(dir.path(), &host);
    let prop = propose_at(&p, &props, fork_lsn, "counter-body-v2", false);
    // The proposal's own replay may start copies (M14); the preview's not.
    let started = host.copies.lock().unwrap().len();
    let id =
        p.rt.block_on(props.create_preview(&prop.id, None, false, audit(), false, p.owner()))
            .unwrap()
            .0
            .id;
    let request = |props: &Arc<Proposals>, body: &str| {
        let (actor, http) = Proc::http_input(
            "c1",
            "fetch-ok",
            &format!("POST foreign://pg/sql\n\n{body}"),
        );
        let original = p.node.local_operator_authority().unwrap();
        let r =
            p.rt.block_on(kronik_gateway::PreviewRouter::send(
                props.clone(),
                id.clone(),
                actor,
                http,
                None,
                original,
            ))
            .unwrap();
        assert!(!http_body(&r).contains(body), "a copy answered: {r:?}");
        assert_eq!(host.copies.lock().unwrap().len(), started);
        let d = diff_json(&p, props, &id);
        assert_eq!(d["options"]["foreign"][0]["mode"], "recorded", "{d}");
        assert_eq!(
            d["options"]["foreign"][0]["why"], "a preview starts no copies",
            "{d}"
        );
    };
    request(&props, "created");
    // An erasure drops the preview's state (P-F11).
    props.forget_preview_states();
    request(&props, "erased");
    drop(props);
    let props = Arc::new(Proposals::open(p.node.clone(), dir.path().to_path_buf()).unwrap());
    request(&props, "restarted");
}
