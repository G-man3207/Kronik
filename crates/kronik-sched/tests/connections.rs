//! M24 long-lived connections in the scheduler (docs/design/m24-connections.md):
//! deploy checks and route conflicts of connection routes, the turn path of
//! connection inputs and buffered operations (§4), and the hub (§5.2) with
//! recording transports: open, refuse and fail, frames in seq order,
//! ownership, broadcast, actor, client and host closes, dead letters and
//! resend, slow consumers, and the restart close after a crash.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{
    Proc, audit, log_records, matcher_builds, msg, open_request, repoint_open_turn, start_proc,
    start_proc_here, text_frame, wait_parked, wait_turn,
};
use kronik_core::error::ErrorCode;
use kronik_core::ids::ActorRef;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::connections::{Recording, RecordingTransport};
use kronik_sched::{NodeConfig, TurnResult};

const ROOM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/room.wasm");
const ROOM_BARE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/room-bare.wasm"
);
const ROOM_FRAME_V2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/room-frame-v2.wasm"
);

fn start(dir: &Path) -> Proc {
    start_with(dir, kronik_sched::connections::ConnectionsConfig::default())
}

fn start_with(dir: &Path, connections: kronik_sched::connections::ConnectionsConfig) -> Proc {
    start_proc(
        dir,
        NodeConfig {
            concurrency: 8,
            connections,
            ..NodeConfig::default()
        },
    )
}

impl Proc {
    fn deploy(
        &self,
        path: &str,
        dry_run: bool,
    ) -> Result<kronik_sched::DeployResult, kronik_core::error::ApiError> {
        let bytes = std::fs::read(path).unwrap();
        let owner = self.node.local_operator_authority().unwrap();
        self.rt
            .block_on(self.node.deploy(&bytes, audit(), dry_run, owner))
    }
}

fn version(kind: &str, routes: &[(&str, &str)]) -> pb::KindVersion {
    pb::KindVersion {
        kind: kind.into(),
        manifest: Some(pb::Manifest {
            kind: kind.into(),
            schema_version: 0,
            routes: routes
                .iter()
                .map(|(method, pattern)| pb::Route {
                    method: (*method).into(),
                    pattern: (*pattern).into(),
                })
                .collect(),
            capabilities: vec![],
        }),
        ..Default::default()
    }
}

/// ADR 0113: a kind with WebSocket or SSE routes needs the
/// `connection-handler` export; deploy (and its dry run) refuse one
/// without it and change nothing. The room guest, which has it, deploys.
#[test]
fn connection_routes_need_the_connection_export() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    for dry_run in [true, false] {
        let err = p.deploy(ROOM_BARE, dry_run).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
        assert_eq!(
            err.message,
            "kind room declares WebSocket or SSE routes but its component does not export \
             kronik:actor/connection-handler; build it with an SDK from v0.5"
        );
        assert!(!p.node.kind_exists("room"));
    }
    let deployed = p.deploy(ROOM, false).unwrap();
    assert!(p.node.kind_exists("room"));
    let methods: Vec<&str> = deployed
        .manifest
        .routes
        .iter()
        .map(|r| r.method.as_str())
        .collect();
    assert_eq!(methods, ["WEBSOCKET", "SSE", "GET", "POST"]);
    assert!(
        deployed
            .warnings
            .iter()
            .any(|w| w.contains("connection:send-now")),
        "{:?}",
        deployed.warnings
    );
    let (_, routes) = p.node.routes();
    assert!(
        routes
            .iter()
            .any(|r| r.kind == "room" && r.method == "WEBSOCKET" && r.pattern == "/room/{key}/ws")
    );
}

/// M24 §2.5: a WEBSOCKET route conflicts with a WEBSOCKET route on the same
/// pattern, an SSE route with an SSE or GET route; a WEBSOCKET and a GET
/// route (or SSE and HEAD) may share a pattern.
#[test]
fn connection_routes_conflict_with_the_routes_that_answer_the_same_requests() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let check = |routes: &[(&str, &str)]| {
        p.node
            .check_set_routes(&[version("other", routes)])
            .err()
            .map(|e| e.code)
    };
    let conflict = Some(ErrorCode::RouteConflict);
    assert_eq!(check(&[("WEBSOCKET", "/room/{id}/ws")]), conflict);
    assert_eq!(check(&[("GET", "/room/{k}/events")]), conflict);
    assert_eq!(check(&[("SSE", "/room/{k}/{what}")]), conflict);
    assert_eq!(check(&[("SSE", "/room/{k}/events")]), conflict);
    assert_eq!(check(&[("GET", "/room/{k}/ws")]), None);
    assert_eq!(check(&[("HEAD", "/room/{k}/events")]), None);
    assert_eq!(check(&[("WEBSOCKET", "/room/{k}/events")]), None);
    assert_eq!(check(&[("POST", "/room/{k}/ws")]), None);
    // The room's own new code replaces its routes: no conflict with itself.
    assert_eq!(
        p.node
            .check_set_routes(&[version("room", &[("SSE", "/room/{key}/events")])])
            .err()
            .map(|e| e.code),
        None
    );
}

/// Text of a frame's data.
fn data(f: &pb::Frame) -> String {
    match f.data.as_ref().and_then(|d| d.value.as_ref()) {
        Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn reply(r: &TurnResult) -> String {
    match &r.outcome.output {
        Some(pb::outcome::Output::Reply(m)) => match m.body.as_ref().and_then(|b| b.value.as_ref())
        {
            Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        },
        Some(pb::outcome::Output::Http(h)) => {
            match h.body.as_ref().and_then(|b| b.value.as_ref()) {
                Some(pb::body::Value::Inline(s)) => match &s.value {
                    Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
                    _ => String::new(),
                },
                _ => String::new(),
            }
        }
        _ => String::new(),
    }
}

impl Proc {
    /// Opens a WebSocket connection to room `key` and waits for its open
    /// turn.
    fn open(&self, key: &str, query: &str) -> (String, TurnResult) {
        let (id, waiter) = self
            .node
            .connection_open(
                ActorRef::parse(&format!("room/{key}")).unwrap(),
                open_request(key, query),
                pb::ConnectionProtocol::Websocket,
                None,
                None,
                false,
            )
            .unwrap();
        let r = self.rt.block_on(waiter.wait()).unwrap();
        (id, r)
    }

    /// Opens and attaches a recording transport.
    fn join(&self, key: &str, user: &str) -> (String, Arc<RecordingTransport>) {
        let (id, r) = self.open(key, &format!("user={user}"));
        assert!(r.committed(), "{r:?}");
        assert!(
            matches!(r.outcome.output, Some(pb::outcome::Output::Accept(_))),
            "{r:?}"
        );
        let t = RecordingTransport::attach(self.node.hub(), &id).unwrap();
        (id, t)
    }

    /// A message to an actor; its turn's result.
    fn send(&self, actor: &str, name: &str, body: &str) -> TurnResult {
        self.rt
            .block_on(self.node.send(
                ActorRef::parse(actor).unwrap(),
                msg(name, body),
                audit(),
                false,
                self.node.local_operator_authority().unwrap(),
            ))
            .unwrap()
            .unwrap()
    }

    /// An incoming frame on `conn`, admitted like the gateway's reader does.
    fn frame(&self, conn: &str, text: &str) {
        self.rt
            .block_on(self.node.hub().incoming(conn, text_frame(text)));
    }

    /// Waits until `f` holds (the turns of admitted inputs run on).
    fn until(&self, what: &str, f: impl Fn() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for {what}");
    }

    /// A connection's row, live or closed.
    fn row(&self, conn: &str) -> Option<kronik_store::db::ConnectionRow> {
        self.node.store().db().connection_any(conn).unwrap()
    }

    /// Whether `conn` is live in state.db (the rows turns read).
    fn live(&self, conn: &str) -> bool {
        self.node.store().db().connection(conn).unwrap().is_some()
    }

    fn record(&self, lsn: u64) -> pb::TurnRecord {
        let c = self
            .rt
            .block_on(self.node.read_record(lsn))
            .unwrap()
            .unwrap();
        match c.record {
            Record::TurnRecord(t) => t,
            other => panic!("not a turn record: {other:?}"),
        }
    }
}

fn frames(r: &Recording) -> Vec<(u64, String)> {
    r.frames.iter().map(|(s, f)| (*s, data(f))).collect()
}

/// §4.2-§4.5: an accepted open records its accept and its welcome frame
/// (seq 0), the row appears, and the frames go out after the attach; a
/// frame turn's broadcast reaches every member in seq order; a refused or
/// failed open leaves no row and no dead letter.
#[test]
fn opens_frames_and_broadcasts_go_through_the_turn_and_the_hub() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();

    let (a, ta) = p.join("lobby", "ada");
    let row = p.row(&a).unwrap();
    assert_eq!(
        (row.actor.kind.as_str(), row.actor.key.as_str()),
        ("room", "lobby")
    );
    assert_eq!(row.subject.as_deref(), Some("user:ada"));
    assert_eq!(row.next_seq, 1);
    let open = p.record(row.opened_lsn);
    let Some(pb::outcome::Output::Accept(accept)) =
        open.outcome.as_ref().and_then(|o| o.output.clone())
    else {
        panic!("{open:?}")
    };
    assert_eq!(accept.subprotocol_index, Some(0), "room.v1, offered first");
    assert_eq!(accept.subject.as_deref(), Some("user:ada"));
    assert_eq!(open.connection_ops.len(), 1);
    assert_eq!(open.connection_ops[0].seqs, [0]);
    p.until("the welcome", || ta.recording().frames.len() == 1);
    assert!(
        frames(&ta.recording())[0]
            .1
            .contains("\"type\":\"welcome\"")
    );

    let (b, tb) = p.join("lobby", "bob");
    p.until("joined", || ta.recording().frames.len() == 2);
    assert!(frames(&ta.recording())[1].1.contains("\"joined\""));

    p.frame(&a, "say hello");
    p.until("the message", || {
        ta.recording().frames.len() == 3 && tb.recording().frames.len() == 2
    });
    let fa = frames(&ta.recording());
    let fb = frames(&tb.recording());
    assert_eq!(fa.iter().map(|f| f.0).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(fb.iter().map(|f| f.0).collect::<Vec<_>>(), [0, 1]);
    assert!(fa[2].1.contains("\"text\":\"hello\""), "{fa:?}");
    assert_eq!(fa[2].1, fb[1].1);
    // The frame input was tagged with the connection's subject.
    let row = p.row(&a).unwrap();
    assert_eq!(row.frames_in, 1);

    // An HTTP turn's broadcast (§4.3: the response waits for the frames).
    let members = p.send("room/lobby", "members", "");
    assert!(reply(&members).contains(&a) && reply(&members).contains(&b));
    let r = p.send("room/lobby", "say", "from the operator");
    assert!(r.committed(), "{r:?}");
    p.until("the operator's message", || {
        ta.recording().frames.len() == 4
    });
    assert!(frames(&ta.recording())[3].1.contains("from the operator"));

    // Refused (403) and failed opens: no row, no dead letter, no connection.
    let (denied, r) = p.open("lobby", "user=eve&deny=1");
    assert!(r.committed());
    assert!(matches!(&r.outcome.output, Some(pb::outcome::Output::Http(h)) if h.status == 403));
    assert!(p.row(&denied).is_none());
    assert!(RecordingTransport::attach(p.node.hub(), &denied).is_err());
    let (failed, r) = p.open("lobby", "user=eve&fail=1");
    assert!(!r.committed());
    assert_eq!(r.outcome.error_code, "TURN_FAILED");
    assert!(p.row(&failed).is_none());
    assert!(p.node.store().db().dead_letters(0, 10).unwrap().is_empty());
    assert_eq!(p.node.hub().live(), 2);
}

/// ADR 0114 (amended 2026-11-14): only the owner's turns reach a
/// connection. A turn's `send`, `close` and `send-now` to another room's
/// live connection are recorded as dropped (`send-now`: `closed`, without a
/// `TurnBegin`), the turn commits, and nothing reaches that connection:
/// the turn decides only from its own actor's connections.
#[test]
fn another_actors_connection_is_dropped_and_its_client_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    grant_send_now(&p);
    let (a, ta) = p.join("lobby", "ada");
    let (other, to) = p.join("kitchen", "bob");
    p.until("the welcomes", || {
        ta.recording().frames.len() == 1 && to.recording().frames.len() == 1
    });
    let before = p.row(&a).unwrap().frames_in;
    for cmd in [
        format!("send-to {other} sneaky"),
        format!("kick {other}"),
        format!("now-to {other} sneaky"),
    ] {
        p.frame(&a, &cmd);
    }
    p.until("ada's three frame turns", || {
        p.row(&a).unwrap().frames_in == before + 3
    });
    assert!(p.node.store().db().dead_letters(0, 10).unwrap().is_empty());
    let turns: Vec<pb::TurnRecord> = log(&p)
        .into_iter()
        .filter_map(|(_, r)| match r {
            Record::TurnRecord(t) => Some(t),
            _ => None,
        })
        .filter(|t| {
            matches!(
                t.input.as_ref().and_then(|i| i.kind.as_ref()),
                Some(pb::input::Kind::Connection(c)) if c.connection == a
                    && matches!(c.event, Some(pb::connection_input::Event::Frame(_)))
            )
        })
        .collect();
    assert_eq!(turns.len(), 3);
    for t in &turns {
        assert_eq!(
            t.outcome.as_ref().unwrap().kind,
            pb::OutcomeKind::Committed as i32,
            "{t:?}"
        );
    }
    // send-to and kick: dropped, with no live target and no seq.
    for t in &turns[..2] {
        assert_eq!(t.connection_ops.len(), 1, "{t:?}");
        let op = &t.connection_ops[0];
        assert!(op.connections.is_empty() && op.seqs.is_empty(), "{op:?}");
        assert_eq!(op.dropped, std::slice::from_ref(&other));
    }
    // send-now: `closed`, without a TurnBegin.
    let e = &turns[2].effects[0];
    assert_eq!(e.kind, "connection.send-now");
    assert_eq!(e.status, pb::EffectStatus::Closed as i32, "{e:?}");
    assert!(!log(&p).iter().any(
        |(_, r)| matches!(r, Record::TurnBegin(b) if b.execution_id == turns[2].execution_id)
    ));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(to.recording().frames.len(), 1, "{:?}", to.recording());
    assert!(to.recording().closed.is_none());
    assert!(p.live(&other));
}

/// A frame turn that fails is a dead letter, and its resend runs the same
/// frame again as a new root input (§4.9); resends are not counted as
/// frames.
#[test]
fn failed_frames_are_dead_letters_and_their_resend_runs_again() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    p.frame(&a, "fail");
    p.until("the dead letter", || {
        !p.node.store().db().dead_letters(0, 10).unwrap().is_empty()
    });
    let dl = p.node.store().db().dead_letters(0, 10).unwrap().remove(0);
    assert!(
        dl.message.contains("the frame failed on request"),
        "{}",
        dl.message
    );
    let t = p.record(dl.lsn);
    assert!(t.connection_ops.is_empty());
    // Resend: a new root input of the same connection and frame.
    let r =
        p.rt.block_on(p.node.resend(
            dl.lsn,
            audit(),
            false,
            p.node.local_operator_authority().unwrap(),
        ))
        .unwrap()
        .unwrap();
    assert!(!r.committed(), "the resent frame fails again: {r:?}");
    let resent = p.record(r.turn_id.lsn);
    let Some(pb::input::Kind::Connection(c)) = resent.input.and_then(|i| i.kind) else {
        panic!("not a connection input")
    };
    assert_eq!(c.connection, a);
    assert_eq!(c.resend_of, format!("main:{}", dl.lsn));
    let dls = p.node.store().db().dead_letters(0, 10).unwrap();
    assert_eq!(dls[0].resent_as, Some(r.turn_id.lsn));
    // Resends are not counted as frames.
    assert_eq!(p.row(&a).unwrap().frames_in, 1);
    assert_eq!(ta.recording().frames.len(), 1, "only the welcome");
}

/// §4.8: every accepted connection gets exactly one close input: the
/// actor's close (after its frames), the client's, and a slow consumer's.
#[test]
fn actor_client_and_host_closes_are_admitted_once() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    let (b, tb) = p.join("lobby", "bob");
    let (c, tc) = p.join("lobby", "cid");

    p.frame(&a, "echo first");
    p.frame(&a, "bye");
    p.until("ada's close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    let rec = ta.recording();
    assert_eq!(rec.closed, Some((1000, "bye".into())));
    assert!(frames(&rec).iter().any(|f| f.1 == "first"));
    let row = p.row(&a).unwrap();
    assert_eq!(row.cause, Some(pb::CloseCause::Actor as i32));
    assert_eq!(row.frames_written, Some(rec.frames.len() as u64));
    assert!(row.closing_lsn.is_some());

    tb.client_close(Some((1001, "tab closed".into())));
    p.until("bob's close", || {
        p.row(&b).is_some_and(|r| r.closed_lsn.is_some())
    });
    let row = p.row(&b).unwrap();
    assert_eq!(
        (row.cause, row.code),
        (Some(pb::CloseCause::Client as i32), Some(1001))
    );
    let closes = reply(&p.send("room/lobby", "closes", ""));
    assert!(closes.contains(&format!("{a} actor 1000 bye")), "{closes}");
    assert!(
        closes.contains(&format!("{b} client 1001 tab closed")),
        "{closes}"
    );
    // A second report of the same end changes nothing.
    tb.client_close(None);

    // A slow consumer: it stops reading, the queue passes 1 MiB, and the
    // host closes it (1008) with its frames written so far.
    tc.stall(true);
    let big = "x".repeat(60 << 10);
    for _ in 0..20 {
        let r = p.send("room/lobby", "say", &big);
        assert!(r.committed(), "{r:?}");
    }
    p.until("cid's close", || {
        p.row(&c).is_some_and(|r| r.closed_lsn.is_some())
    });
    let row = p.row(&c).unwrap();
    assert_eq!(row.cause, Some(pb::CloseCause::SlowConsumer as i32));
    assert_eq!(row.code, Some(1008));
    assert_eq!(tc.recording().closed, Some((1008, "slow-consumer".into())));
    assert_eq!(row.frames_written, Some(tc.recording().frames.len() as u64));
    p.until("no member", || {
        reply(&p.send("room/lobby", "members", "")).is_empty()
    });
    assert_eq!(p.node.hub().live(), 0);
    assert_eq!(p.node.store().db().open_connections().unwrap().len(), 0);
    assert!(p.node.store().db().dead_letters(0, 10).unwrap().is_empty());
}

/// The causes of the close inputs of `conn` that the log records.
fn recorded_closes(p: &Proc, conn: &str) -> Vec<i32> {
    log(p)
        .iter()
        .filter_map(|(_, r)| match r {
            Record::TurnRecord(t) => kronik_proto::connection::input(t.input.as_ref()),
            _ => None,
        })
        .filter(|c| c.connection == conn)
        .filter_map(|c| match &c.event {
            Some(pb::connection_input::Event::Close(close)) => Some(close.cause),
            _ => None,
        })
        .collect()
}

/// §4.8 (#1550): a close input whose turn fails without a record still
/// closes its connection, once, with a host close `unavailable` (1013),
/// without waiting for the next start. When that host close fails too, no
/// third close is admitted: the next start closes the connection.
#[test]
fn a_close_that_fails_without_a_record_closes_as_unavailable_once() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let fail = Arc::new(AtomicU32::new(0));
    let p = start_proc(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            test_fail_closes: Some(fail.clone()),
            ..NodeConfig::default()
        },
    );
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    fail.store(1, Ordering::SeqCst);
    ta.client_close(Some((1000, "done".into())));
    p.until("ada's close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    assert_eq!(fail.load(Ordering::SeqCst), 0, "the client's close failed");
    let row = p.row(&a).unwrap();
    assert_eq!(
        (row.cause, row.code),
        (Some(pb::CloseCause::Unavailable as i32), Some(1013))
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        recorded_closes(&p, &a),
        [pb::CloseCause::Unavailable as i32]
    );
    let closes = reply(&p.send("room/lobby", "closes", ""));
    assert!(closes.contains(&format!("{a} host 1013")), "{closes}");

    // A restart close has no written count. If it needs a replacement,
    // that count stays unknown, and the restart LSN stays off it (#1748).
    let (c, _tc) = p.join("lobby", "cid");
    fail.store(1, Ordering::SeqCst);
    p.node.hub().close_host(&c, pb::CloseCause::Restart);
    p.until("cid's replacement close", || {
        p.row(&c).is_some_and(|r| r.closed_lsn.is_some())
    });
    let row = p.row(&c).unwrap();
    assert_eq!(row.cause, Some(pb::CloseCause::Unavailable as i32));
    assert_eq!(row.frames_written, None);
    assert_eq!(row.restart_after_lsn, None);

    let (b, tb) = p.join("lobby", "bob");
    fail.store(2, Ordering::SeqCst);
    tb.client_close(Some((1000, "done".into())));
    p.until("both failures", || fail.load(Ordering::SeqCst) == 0);
    std::thread::sleep(Duration::from_millis(300));
    assert!(p.live(&b), "a third close ran");
    assert!(recorded_closes(&p, &b).is_empty());
}

/// §4.8: after a crash every connection still open in state.db gets a host
/// close with the reason `restart` (1012), frames written unknown and the
/// log's last LSN at the start, before the node takes new inputs.
#[test]
fn a_restart_closes_every_connection_the_last_process_held() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = {
        let p = start(dir.path());
        p.deploy(ROOM, false).unwrap();
        let (a, _ta) = p.join("lobby", "ada");
        let (b, _tb) = p.join("kitchen", "bob");
        p.frame(&a, "say hi");
        p.until("the message", || {
            p.row(&a).is_some_and(|r| r.frames_in == 1)
        });
        (a, b)
        // The runtime drops here: a crash.
    };
    let p = start(dir.path());
    let last = p.node.applied_lsn();
    p.until("the restart closes", || {
        p.node.store().db().open_connections().unwrap().is_empty()
    });
    for id in [&a, &b] {
        let row = p.row(id).unwrap();
        assert_eq!(row.cause, Some(pb::CloseCause::Restart as i32), "{row:?}");
        assert_eq!(row.code, Some(1012));
        assert_eq!(row.frames_written, None);
        assert!(row.restart_after_lsn.is_some_and(|l| l <= last), "{row:?}");
        let close = p.record(row.closed_lsn.unwrap());
        assert!(close.outcome.unwrap().kind == pb::OutcomeKind::Committed as i32);
    }
    let closes = reply(&p.send("room/lobby", "closes", ""));
    assert!(
        closes.contains(&format!("{a} host 1012 restart")),
        "{closes}"
    );
    // The close turn kept the connection's subject (§4.10).
    let row = p.row(&a).unwrap();
    let close = p.record(row.closed_lsn.unwrap());
    let Some(pb::input::Kind::Connection(c)) = close.input.and_then(|i| i.kind) else {
        panic!()
    };
    let Some(pb::connection_input::Event::Close(cl)) = c.event else {
        panic!()
    };
    assert!(!cl.frames_written_known);
    assert_eq!(
        cl.reason.and_then(|r| r.subject).as_deref(),
        Some("user:ada")
    );
    let (_n, tn) = p.join("lobby", "ada");
    p.until("the new welcome", || tn.recording().frames.len() == 1);
    // The HTTP ingress path is unaffected by connections.
    let r = p.rt.block_on(async {
        wait_turn(
            p.node
                .ingress(
                    ActorRef::parse("room/lobby").unwrap(),
                    pb::HttpInput {
                        method: "GET".into(),
                        path: "/room/lobby/seq".into(),
                        params: vec![
                            pb::Param {
                                name: "key".into(),
                                value: "lobby".into(),
                                sealed_value: None,
                            },
                            pb::Param {
                                name: "op".into(),
                                value: "seq".into(),
                                sealed_value: None,
                            },
                        ],
                        route: "/room/{key}/{op}".into(),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap(),
        )
        .await
        .unwrap()
    });
    assert_eq!(reply(&r), "1");
}

/// ADR 0114 (amended 2026-11-13): a frame to a connection whose close input
/// was applied is recorded as dropped, and retention's compaction, which
/// deletes the closed row from `connection_history`, changes nothing a
/// turn sees: the same input gives the same turn with or without it (I1).
#[test]
fn a_closed_connection_is_dropped_whether_or_not_compaction_ran() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    let (b, tb) = p.join("lobby", "bob");
    ta.client_close(Some((1000, "bye".into())));
    p.until("ada's close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    assert!(!p.live(&a), "the closed row left the live table");
    // Ada's close turn tells bob she left, after its record is applied.
    p.until("bob hears ada left", || {
        frames(&tb.recording())
            .iter()
            .any(|(_, f)| f.contains("\"left\""))
    });
    let frames = tb.recording().frames.len();
    p.frame(&b, &format!("send-to {a} late"));
    p.until("bob's frame turn", || p.row(&b).unwrap().frames_in == 1);
    let lsn = p
        .node
        .store()
        .db()
        .history("room", "lobby", None, 1)
        .unwrap()[0]
        .lsn;
    let recorded = p.record(lsn);
    assert_eq!(
        recorded.outcome.as_ref().unwrap().kind,
        pb::OutcomeKind::Committed as i32
    );
    assert_eq!(recorded.connection_ops.len(), 1);
    assert_eq!(recorded.connection_ops[0].dropped, std::slice::from_ref(&a));
    assert!(recorded.connection_ops[0].connections.is_empty());
    assert_eq!(tb.recording().frames.len(), frames, "nothing was delivered");

    // Compaction past the close deletes ada's history row.
    let applied = p.node.applied_lsn();
    p.node.store().db().compact(applied + 1, 0).unwrap();
    assert!(p.row(&a).is_none());
    // The same turn again, on a fresh instance, after the compaction: the
    // same outcome and operations.
    let hash = kronik_core::ids::CodeHash::from_slice(&recorded.code_hash).unwrap();
    let program = p.node.code().get(&hash).unwrap();
    let view = Arc::new(kronik_sched::host::KvView {
        store: p.node.store().clone(),
        actor: ActorRef::parse("room/lobby").unwrap(),
        sealer: p.node.sealer().clone(),
    });
    let again =
        p.rt.block_on(program.run(
            kronik_runtime::TurnRequest {
                actor: ActorRef::parse("room/lobby").unwrap(),
                causal_key: recorded.causal_key.clone().unwrap(),
                logical_time_ms: recorded.logical_time_ms,
                seed: recorded.random_seed.as_slice().try_into().unwrap(),
                input: recorded.input.clone().unwrap(),
                limits: kronik_runtime::TurnLimits::default(),
                subject: kronik_proto::connection::input_subject(
                    kronik_proto::connection::input(recorded.input.as_ref()).unwrap(),
                ),
            },
            view,
            None,
            None,
        ))
        .unwrap();
    assert_eq!(&again.outcome, recorded.outcome.as_ref().unwrap());
    assert_eq!(again.connection_ops, recorded.connection_ops);
    assert_eq!(again.writes, recorded.writes);
    assert_eq!(again.fuel_used, recorded.fuel_used);
}

/// Review M6: all outgoing queues together hold at most
/// `total_queue_bytes`. The frame that would pass it closes its connection
/// as a slow consumer, though that connection's own queue is far below
/// `outbound_queue_bytes`.
#[test]
fn the_queues_share_a_node_wide_budget() {
    let dir = tempfile::tempdir().unwrap();
    let p = start_with(
        dir.path(),
        kronik_sched::connections::ConnectionsConfig {
            total_queue_bytes: 2000,
            ..Default::default()
        },
    );
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    let (b, tb) = p.join("lobby", "bob");
    p.until("the welcomes", || {
        ta.recording().frames.len() == 2 && tb.recording().frames.len() == 1
    });
    ta.stall(true);
    tb.stall(true);
    for i in 0..40 {
        p.send("room/lobby", "say", &format!("message {i}"));
        if [&a, &b]
            .iter()
            .any(|c| p.row(c).is_some_and(|r| r.closed_lsn.is_some()))
        {
            break;
        }
    }
    p.until("a slow-consumer close", || {
        [&a, &b]
            .iter()
            .any(|c| p.row(c).is_some_and(|r| r.closed_lsn.is_some()))
    });
    for c in [&a, &b] {
        let row = p.row(c).unwrap();
        if row.closed_lsn.is_some() {
            assert_eq!(
                row.cause,
                Some(pb::CloseCause::SlowConsumer as i32),
                "{row:?}"
            );
        }
    }
}

/// The events of `conn`'s inputs in the log, in order.
fn inputs(p: &Proc, conn: &str) -> Vec<&'static str> {
    log(p)
        .into_iter()
        .filter_map(|(_, r)| match r {
            Record::TurnRecord(t) => match t.input.and_then(|i| i.kind) {
                Some(pb::input::Kind::Connection(c)) if c.connection == conn => {
                    Some(match c.event {
                        Some(pb::connection_input::Event::Open(_)) => "open",
                        Some(pb::connection_input::Event::Frame(_)) => "frame",
                        Some(pb::connection_input::Event::Close(_)) => "close",
                        None => "none",
                    })
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// #1428 (§4.2, §4.3): an open turn that accepts and closes completes the
/// handshake. The client is told it is open, then gets the welcome the
/// turn queued and the actor's close; the log has one close input.
#[test]
fn an_open_that_accepts_and_closes_writes_its_frames_and_the_close() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, r) = p.open("lobby", "user=ada&close=1");
    assert!(r.committed(), "{r:?}");
    assert!(
        matches!(r.outcome.output, Some(pb::outcome::Output::Accept(_))),
        "{r:?}"
    );
    let ta = RecordingTransport::attach(p.node.hub(), &a).unwrap();
    p.until("ada's close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    let rec = ta.recording();
    assert_eq!(rec.frames.len(), 1, "{rec:?}");
    assert!(
        frames(&rec)[0].1.contains("\"type\":\"welcome\""),
        "{rec:?}"
    );
    assert_eq!(rec.closed, Some((1000, "bye".into())));
    let row = p.row(&a).unwrap();
    assert_eq!(
        (row.cause, row.code, row.frames_written),
        (Some(pb::CloseCause::Actor as i32), Some(1000), Some(1))
    );
    assert_eq!(inputs(&p, &a), ["open", "close"]);
    assert_eq!(p.node.hub().live(), 0);
}

/// #1428 (§5.6): an open turn whose frames pass `outbound_queue_bytes`
/// closes as a slow consumer. The client is still told it is open, then
/// gets the 1008 close; it is not told that it left.
#[test]
fn an_open_whose_frames_overflow_its_queue_closes_as_a_slow_consumer() {
    let dir = tempfile::tempdir().unwrap();
    let p = start_with(
        dir.path(),
        kronik_sched::connections::ConnectionsConfig {
            outbound_queue_bytes: 16,
            ..Default::default()
        },
    );
    p.deploy(ROOM, false).unwrap();
    let (a, r) = p.open("lobby", "user=ada");
    assert!(r.committed(), "{r:?}");
    assert!(
        matches!(r.outcome.output, Some(pb::outcome::Output::Accept(_))),
        "{r:?}"
    );
    let ta = RecordingTransport::attach(p.node.hub(), &a).unwrap();
    p.until("ada's close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    let rec = ta.recording();
    assert!(rec.frames.is_empty(), "{rec:?}");
    assert_eq!(rec.closed, Some((1008, "slow-consumer".into())));
    let row = p.row(&a).unwrap();
    assert_eq!(
        (row.cause, row.code, row.frames_written),
        (
            Some(pb::CloseCause::SlowConsumer as i32),
            Some(1008),
            Some(0)
        )
    );
    assert_eq!(inputs(&p, &a), ["open", "close"]);
}

/// Review L6: during a graceful stop no transport attaches, also to an open
/// that committed meanwhile; the next start closes it.
#[test]
fn nothing_attaches_during_a_graceful_stop() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, r) = p.open("lobby", "user=ada");
    assert!(r.committed(), "{r:?}");
    p.rt.block_on(p.node.hub().shutdown(Duration::from_millis(100)));
    let err = RecordingTransport::attach(p.node.hub(), &a)
        .err()
        .expect("no attach while stopping");
    assert_eq!(err.code, ErrorCode::Unavailable, "{err:?}");
}

/// Grants `connection:send-now` to the room kind.
fn grant_send_now(p: &Proc) {
    p.rt.block_on(p.node.grant(
        "room",
        "connection:send-now",
        None,
        None,
        kronik_effects::InForks::default(),
        audit(),
        false,
        p.node.local_operator_authority().unwrap(),
    ))
    .unwrap();
}

/// Every record of the log, in order, to its end: a record is durable
/// before the node applies it.
fn log(p: &Proc) -> Vec<(u64, Record)> {
    let mut out = Vec::new();
    p.rt.block_on(p.node.reader().read(1, u64::MAX, |c| {
        out.push((c.lsn, c.record));
        Ok(())
    }))
    .unwrap();
    out
}

/// The newest turn record of room/`key`.
fn last_turn(p: &Proc, key: &str) -> pb::TurnRecord {
    let lsn = p.node.store().db().history("room", key, None, 1).unwrap()[0].lsn;
    p.record(lsn)
}

fn send_now_request(e: &pb::EffectRecord) -> pb::ConnectionSendRequest {
    use prost::Message as _;
    let Some(pb::sealable::Value::Plain(b)) = e.request.as_ref().and_then(|r| r.value.as_ref())
    else {
        panic!("{e:?}")
    };
    pb::ConnectionSendRequest::decode(b.as_slice()).unwrap()
}

/// §4.4, §4.5, §9: `send-now` needs its grant (`denied` without, recorded
/// without a `TurnBegin`); with it, each frame is handed to the connection
/// during the turn, after a durable `TurnBegin` (I14), with the next seqs,
/// before the turn's buffered frames; an id without a live connection
/// answers `closed` from the state, and the connection being opened traps.
/// The grant takes no rate and no delivery class other than unsafe.
#[test]
fn send_now_hands_frames_over_during_the_turn() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    p.until("the welcome", || ta.recording().frames.len() == 1);

    // Without the grant: denied, and the room says so in a buffered frame.
    let begins = |p: &Proc| {
        log(p)
            .iter()
            .filter(|(_, r)| matches!(r, Record::TurnBegin(_)))
            .count()
    };
    let before = begins(&p);
    p.frame(&a, "stream 2");
    p.until("the denial", || ta.recording().frames.len() == 2);
    let denied = frames(&ta.recording())[1].clone();
    assert_eq!(
        denied,
        (
            1,
            "denied CAPABILITY_NOT_GRANTED: connection:send-now".to_owned()
        )
    );
    let t = last_turn(&p, "lobby");
    assert_eq!(t.effects.len(), 1);
    assert_eq!(t.effects[0].kind, "connection.send-now");
    assert_eq!(t.effects[0].target, format!("connection:{a}"));
    assert_eq!(t.effects[0].status, pb::EffectStatus::Denied as i32);
    assert_eq!(begins(&p), before, "a denial needs no TurnBegin");

    // The grant refuses a rate and a delivery class other than unsafe.
    let grant = |delivery, rate| {
        p.rt.block_on(p.node.grant(
            "room",
            "connection:send-now",
            delivery,
            rate,
            kronik_effects::InForks::default(),
            audit(),
            true,
            p.node.local_operator_authority().unwrap(),
        ))
    };
    for (delivery, rate) in [
        (Some(kronik_effects::Delivery::ReplaySafe), None),
        (None, kronik_effects::Rate::parse("2/s")),
    ] {
        let e = grant(delivery, rate).unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest, "{e:?}");
        assert!(e.message.contains("always unsafe"), "{e:?}");
    }
    grant(Some(kronik_effects::Delivery::Unsafe), None).unwrap();
    grant_send_now(&p);

    // With it: tok 0 and tok 1 during the turn, then the buffered done.
    let before = begins(&p);
    p.frame(&a, "stream 2");
    p.until("the stream", || ta.recording().frames.len() == 5);
    assert_eq!(
        frames(&ta.recording())[2..],
        [
            (2, "tok 0".to_owned()),
            (3, "tok 1".to_owned()),
            (4, "done 2".to_owned())
        ]
    );
    assert_eq!(begins(&p), before + 1, "one TurnBegin for the turn");
    let t = last_turn(&p, "lobby");
    assert!(t.outcome.as_ref().unwrap().kind == pb::OutcomeKind::Committed as i32);
    let seqs: Vec<u64> = t.effects.iter().map(|e| send_now_request(e).seq).collect();
    assert_eq!(seqs, [2, 3]);
    for e in &t.effects {
        assert_eq!(e.status, pb::EffectStatus::Ok as i32);
        assert_eq!(e.delivery, "unsafe");
    }
    assert_eq!(t.connection_ops[0].seqs, [4]);
    assert_eq!(p.row(&a).unwrap().next_seq, 5);
    // The TurnBegin came before the results (I14).
    let records = log(&p);
    let begin = records
        .iter()
        .rposition(|(_, r)| matches!(r, Record::TurnBegin(b) if b.execution_id == t.execution_id))
        .unwrap();
    let first_result = records
        .iter()
        .position(|(_, r)| matches!(r, Record::EffectResult(e) if e.execution_id == t.execution_id))
        .unwrap();
    assert!(begin < first_result);

    // An id without a live connection: closed, from the state.
    let before = begins(&p);
    p.frame(&a, "now-to c-0000000000000000000000000000000f hello");
    p.until("the answer", || ta.recording().frames.len() == 6);
    assert_eq!(frames(&ta.recording())[5].1, "now closed");
    let t = last_turn(&p, "lobby");
    assert_eq!(t.effects[0].status, pb::EffectStatus::Closed as i32);
    assert_eq!(
        send_now_request(&t.effects[0]).data,
        b"hello".to_vec(),
        "the frame is recorded"
    );
    assert_eq!(
        begins(&p),
        before,
        "closed from the state needs no TurnBegin"
    );
    assert_eq!(p.row(&a).unwrap().next_seq, 6);

    // A connection this actor accepted that has since closed: closed too.
    let (b, tb) = p.join("lobby", "bob");
    p.until("bob's joined", || ta.recording().frames.len() == 7);
    tb.client_close(None);
    p.until("bob's left", || {
        p.row(&b).is_some_and(|r| r.closed_lsn.is_some()) && ta.recording().frames.len() == 8
    });
    let before = begins(&p);
    p.frame(&a, &format!("now-to {b} hello"));
    p.until("the answer", || ta.recording().frames.len() == 9);
    assert_eq!(frames(&ta.recording())[8].1, "now closed");
    let t = last_turn(&p, "lobby");
    assert_eq!(t.effects[0].status, pb::EffectStatus::Closed as i32);
    assert_eq!(begins(&p), before);

    // The connection being opened: send-now traps and fails the open turn,
    // where any other id that is not live answers `closed` (#1577).
    let (eve, r) = p.open("lobby", "user=eve&now=1");
    assert_eq!(r.outcome.kind, pb::OutcomeKind::Trap as i32, "{r:?}");
    assert!(
        r.outcome
            .message
            .contains("send-now on the connection this turn opens"),
        "{:?}",
        r.outcome
    );
    assert!(!p.live(&eve), "the accept is discarded");
}

/// §4.4, §5.6: a `send-now` waits up to the effect timeout for room in its
/// connection's outgoing queue; then it is `TIMEOUT` (the guest sees
/// `closed`) and the connection closes as a slow consumer (1008).
#[test]
fn a_full_queue_times_out_send_now_and_closes_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let p = start_proc(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            connections: kronik_sched::connections::ConnectionsConfig {
                outbound_queue_bytes: 100,
                ..Default::default()
            },
            ..NodeConfig::default()
        },
    );
    p.deploy(ROOM, false).unwrap();
    grant_send_now(&p);
    p.rt.block_on(p.node.set_limits(
        pb::Limits {
            kind: "room".into(),
            effect_timeout_ms: Some(300),
            ..Default::default()
        },
        audit(),
        false,
        p.node.local_operator_authority().unwrap(),
    ))
    .unwrap();
    let (a, ta) = p.join("lobby", "ada");
    p.until("the welcome", || ta.recording().frames.len() == 1);
    // The client stops reading: `tok 0` to `tok 17` fill the queue (98 of
    // 100 bytes), `tok 18` waits and times out.
    ta.stall(true);
    p.frame(&a, "stream 40");
    p.until("the slow-consumer close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    let row = p.row(&a).unwrap();
    assert_eq!(row.cause, Some(pb::CloseCause::SlowConsumer as i32));
    assert_eq!(row.code, Some(1008));
    // The store's guard must be gone before `record` reads the log.
    let turns = p
        .node
        .store()
        .db()
        .history("room", "lobby", None, 10)
        .unwrap();
    let stream = turns
        .into_iter()
        .map(|r| p.record(r.lsn))
        .find(|t| !t.effects.is_empty())
        .unwrap();
    let statuses: Vec<i32> = stream.effects.iter().map(|e| e.status).collect();
    let mut expected = vec![pb::EffectStatus::Ok as i32; 18];
    expected.push(pb::EffectStatus::Timeout as i32);
    assert_eq!(statuses, expected);
    assert!(stream.effects[18].error.contains("slow consumer"));
    // The guest saw `closed` and stopped; the turn committed.
    assert!(stream.outcome.unwrap().kind == pb::OutcomeKind::Committed as i32);
}

/// §19 criterion 3, in process: a crash after a `send-now` frame was
/// written and before its result was recorded. The re-run does not send it
/// again: the effect is `OUTCOME_UNKNOWN` with the frame in its request, a
/// turn that does not handle it fails with `EFFECT_OUTCOME_UNKNOWN` and is
/// a dead letter, one that handles it commits; and the connections get
/// their restart close.
#[test]
fn a_crash_after_send_now_gives_outcome_unknown_and_never_resends() {
    for (cmd, safe) in [("stream 3", false), ("stream-safe 3", true)] {
        let dir = tempfile::tempdir().unwrap();
        let a = {
            let p = start_proc(
                dir.path(),
                NodeConfig {
                    concurrency: 8,
                    test_hold_after_send_now: true,
                    ..NodeConfig::default()
                },
            );
            p.deploy(ROOM, false).unwrap();
            grant_send_now(&p);
            let (a, ta) = p.join("lobby", "ada");
            p.frame(&a, cmd);
            p.until("tok 0", || {
                frames(&ta.recording()).iter().any(|(_, f)| f == "tok 0")
            });
            // The frame was written after a durable TurnBegin (I14).
            assert!(
                log(&p)
                    .iter()
                    .any(|(_, r)| matches!(r, Record::TurnBegin(_)))
            );
            a
            // The runtime drops here: a crash.
        };
        let p = start(dir.path());
        p.until("the re-run and the restart close", || {
            p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
        });
        // The store's guard must be gone before `record` reads the log.
        let turns = p
            .node
            .store()
            .db()
            .history("room", "lobby", None, 10)
            .unwrap();
        let rerun = turns
            .into_iter()
            .map(|r| p.record(r.lsn))
            .find(|t| !t.effects.is_empty())
            .unwrap();
        let e = &rerun.effects[0];
        assert_eq!(e.status, pb::EffectStatus::OutcomeUnknown as i32, "{cmd}");
        assert_eq!(send_now_request(e).data, b"tok 0".to_vec());
        // It may have reached the client with seq 1 (after the welcome), so
        // it keeps that seq, and a buffered `done` would take the next.
        assert_eq!(send_now_request(e).seq, 1, "{cmd}");
        if safe {
            assert_eq!(rerun.connection_ops[0].seqs, [2], "{cmd}");
        }
        assert_eq!(rerun.effects.len(), 1, "{cmd}: nothing after it was sent");
        let dead = p.node.store().db().dead_letters(0, 10).unwrap();
        if safe {
            assert!(rerun.outcome.unwrap().kind == pb::OutcomeKind::Committed as i32);
            assert_eq!(reply(&p.send("room/lobby", "unknown", "")), "1");
            assert!(dead.is_empty(), "{dead:?}");
        } else {
            assert_eq!(
                rerun.outcome.unwrap().error_code,
                "EFFECT_OUTCOME_UNKNOWN",
                "{cmd}"
            );
            assert_eq!(dead.len(), 1, "{dead:?}");
            assert_eq!(dead[0].error_code, "EFFECT_OUTCOME_UNKNOWN");
        }
        let closes = reply(&p.send("room/lobby", "closes", ""));
        assert!(closes.contains("host 1012 restart"), "{closes}");
    }
}

/// M24 §7.7: at a rebase switch the hub closes the connections of the
/// rebased kinds on the wire with 1012 `rebase` and admits no close input
/// for them (the node admits one from the rebased state); the connections
/// of other kinds stay open.
#[test]
fn a_rebase_closes_its_kinds_on_the_wire_without_an_input() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    p.until("the welcome", || ta.recording().frames.len() == 1);
    let other = std::collections::BTreeSet::from(["chat".to_owned()]);
    assert!(p.node.hub().close_for_rebase(&other).is_empty());
    assert!(ta.recording().closed.is_none(), "another kind's rebase");
    let before = p.node.applied_lsn();
    let room = std::collections::BTreeSet::from(["room".to_owned()]);
    let written = p.node.hub().close_for_rebase(&room);
    assert_eq!(written.get(&a), Some(&1), "the welcome was written");
    assert_eq!(ta.recording().closed, Some((1012, "rebase".to_owned())));
    assert_eq!(p.node.hub().live(), 0);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(p.node.applied_lsn(), before, "no close input from the hub");
    assert!(p.live(&a), "the rebased state's row is the node's to close");
}

/// The hub gives back the queue slots a burst made a connection hold once
/// its writer drained them (design-m24's memory run).
#[test]
fn a_drained_queue_gives_its_slots_back() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    ta.stall(true);
    p.frame(&a, "burst 500 8");
    p.until("the burst is queued", || {
        p.node.hub().queued_bytes(&a).is_some_and(|b| b >= 500 * 8)
    });
    ta.stall(false);
    p.until("the burst is written", || {
        ta.recording().frames.len() == 501
    });
    assert_eq!(p.node.hub().queued_bytes(&a), Some(0));
    assert!(p.node.hub().queue_capacity(&a).unwrap() <= 16);
}

/// §12: the operator closes an open connection with a code and a message
/// of its own. The client gets both; the close input has the cause
/// `operator`, the code and the operator's audit (I12); the actor's close
/// handler runs with the host's reason. A closed or unknown connection
/// answers CONNECTION_NOT_FOUND. `live_stats` shows a connection held here.
#[test]
fn the_operator_closes_a_connection_with_its_audit() {
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy(ROOM, false).unwrap();
    let (a, ta) = p.join("lobby", "ada");
    p.until("the welcome", || !ta.recording().frames.is_empty());
    let stats = p.node.hub().live_stats(&a).unwrap();
    assert!(stats.open);
    assert_eq!(stats.frames_written, ta.recording().frames.len() as u64);
    assert_eq!(stats.queued_frames, 0);

    let operator = pb::Audit {
        token_id: "ops".into(),
        reason: "an abusive client".into(),
        wall_time_ms: 7,
    };
    p.node
        .hub()
        .close_operator(&a, 4001, "closed by the operator", operator.clone())
        .unwrap();
    assert_eq!(
        ta.recording().closed,
        Some((4001, "closed by the operator".into()))
    );
    p.until("ada's close", || {
        p.row(&a).is_some_and(|r| r.closed_lsn.is_some())
    });
    let row = p.row(&a).unwrap();
    assert_eq!(
        (row.cause, row.code),
        (Some(pb::CloseCause::Operator as i32), Some(4001))
    );
    let close = p.record(row.closed_lsn.unwrap());
    let Some(pb::input::Kind::Connection(c)) = close.input.and_then(|i| i.kind) else {
        panic!("not a connection input");
    };
    assert_eq!(c.audit, Some(operator));
    let closes = reply(&p.send("room/lobby", "closes", ""));
    assert!(
        closes.contains(&format!("{a} host 4001 operator")),
        "{closes}"
    );
    assert!(p.node.hub().live_stats(&a).is_none());

    for conn in [a.as_str(), "c-00000000000000000000000000000000"] {
        let e = p
            .node
            .hub()
            .close_operator(conn, 1008, "", audit())
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::ConnectionNotFound, "{conn}");
    }
}

/// Crash after a recorded `connection.send-now`, then restart. An identical
/// re-run returns that `Ok` and does not write the frame again. A re-run on
/// guest code that builds a different frame at that ordinal
/// (`room-frame-v2.wasm`) traps `REPLAY_DIVERGED`, names
/// `connection.send-now`, and does not write the new frame. The connection
/// is still live in the turn's state: the restart close is queued after the
/// re-run.
///
/// Returning `Ok(Closed)` or skipping `recorded` on a mismatch still passes
/// the HTTP body test and fails this one. Not the crash before a result was
/// recorded, and not issue #224.
#[test]
fn a_crash_rerun_with_a_different_send_now_frame_traps_and_is_not_written_again() {
    for diverge in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let armed = dir.path().join("hold-armed");
        let reached = dir.path().join("hold-reached");

        let p = start_proc(
            dir.path(),
            NodeConfig {
                concurrency: 8,
                test_hold: Some(kronik_sched::TestHold {
                    point: kronik_sched::HoldPoint::BeforeCommit,
                    armed: armed.clone(),
                    reached: reached.clone(),
                }),
                ..NodeConfig::default()
            },
        );
        p.deploy(ROOM, false).unwrap();
        grant_send_now(&p);
        let (conn, client) = p.join("lobby", "ada");
        p.until("the welcome", || client.recording().frames.len() == 1);
        // After the open: an armed hold parks every turn, and join waits for it.
        std::fs::write(&armed, b"armed").unwrap();
        p.frame(&conn, "stream 1");

        let open = wait_parked(&p, &reached, "connection.send-now");
        // The frame was handed to the client before the result was recorded.
        let seen = frames(&client.recording());
        assert_eq!(
            seen.iter().filter(|(_, f)| f == "tok 0").count(),
            1,
            "{diverge}: {seen:?}"
        );
        assert!(
            p.live(&conn),
            "{diverge}: the connection closed before the crash"
        );
        let execution_id = open.execution_id.clone();
        let (lsn, segment) = (open.lsn, open.pos.segment);
        drop(p);

        if diverge {
            repoint_open_turn(
                dir.path(),
                &execution_id,
                &std::fs::read(ROOM_FRAME_V2).unwrap(),
                lsn,
                segment,
            );
        }
        let before = send_now_results(&log_records(dir.path()), &execution_id);
        assert_eq!(before.len(), 1, "{diverge}");
        assert_eq!(send_now_request(&before[0]).data, b"tok 0".to_vec());
        assert_eq!(send_now_request(&before[0]).seq, 1);

        let p = start(dir.path());
        let mut records = Vec::new();
        for _ in 0..500 {
            records = log(&p).into_iter().map(|(_, r)| r).collect();
            if records
                .iter()
                .any(|r| matches!(r, Record::TurnRecord(t) if t.execution_id == execution_id))
            {
                break;
            }
            records.clear();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            records
                .iter()
                .any(|r| matches!(r, Record::TurnRecord(t) if t.execution_id == execution_id)),
            "{diverge}: the re-run never closed"
        );
        let t = records
            .iter()
            .find_map(|r| match r {
                Record::TurnRecord(t) if t.execution_id == execution_id => Some(t),
                _ => None,
            })
            .unwrap();
        let outcome = t.outcome.as_ref().unwrap();
        let results = send_now_results(&records, &execution_id);
        let wrote_new = |effects: &[pb::EffectRecord]| {
            effects
                .iter()
                .any(|e| e.kind == "connection.send-now" && send_now_request(e).data == b"tok 0 v2")
        };
        if diverge {
            assert_eq!(outcome.kind, pb::OutcomeKind::Trap as i32, "{outcome:?}");
            assert_eq!(outcome.error_code, "REPLAY_DIVERGED", "{outcome:?}");
            assert!(
                outcome.message.contains("connection.send-now")
                    && outcome
                        .message
                        .contains("differs from the recorded request"),
                "{}",
                outcome.message
            );
            assert!(
                t.effects.iter().all(|e| {
                    e.status != pb::EffectStatus::OutcomeUnknown as i32
                        && e.status != pb::EffectStatus::Closed as i32
                }),
                "a mismatch was treated as unrecorded or closed: {t:?}"
            );
            assert!(
                !wrote_new(&t.effects) && !wrote_new(&results),
                "the new frame was written: {t:?} {results:?}"
            );
        } else {
            assert_eq!(
                outcome.kind,
                pb::OutcomeKind::Committed as i32,
                "{outcome:?}"
            );
            assert_eq!(t.effects.len(), 1, "{t:?}");
            let e = &t.effects[0];
            assert_eq!(e.kind, "connection.send-now");
            assert_eq!(e.status, pb::EffectStatus::Ok as i32, "{e:?}");
            assert_eq!(send_now_request(e).data, b"tok 0".to_vec());
        }
        // A second write appends another EffectResult. The recorded path does not.
        assert_eq!(
            results.len(),
            1,
            "{diverge}: the frame was written again: {results:?}"
        );
        assert_eq!(send_now_request(&results[0]).data, b"tok 0".to_vec());
        // The log has the TurnRecord before the applier has applied it (#985).
        p.until("the re-run's open turn to close", || {
            !p.node
                .store()
                .db()
                .open_turns()
                .unwrap()
                .iter()
                .any(|row| row.execution_id == execution_id)
        });
        // The crashed client is gone with that process. This hub does not
        // hold the connection, so a re-run has no client to write a frame to.
        assert!(
            RecordingTransport::attach(p.node.hub(), &conn).is_err(),
            "{diverge}: the re-run could still hand a frame to a client"
        );
    }
}

fn send_now_results(records: &[Record], execution_id: &str) -> Vec<pb::EffectRecord> {
    records
        .iter()
        .filter_map(|r| match r {
            Record::EffectResult(e) if e.execution_id == execution_id => e.effect.clone(),
            _ => None,
        })
        .filter(|e| e.kind == "connection.send-now")
        .collect()
}

fn opened(p: &Proc, sealable: &pb::Sealable) -> Vec<u8> {
    p.node
        .sealer()
        .open(sealable)
        .into_owned()
        .unwrap_or_else(|| panic!("unreadable effect payload"))
}

fn opened_send_now(p: &Proc, e: &pb::EffectRecord) -> pb::ConnectionSendRequest {
    use prost::Message as _;
    let bytes = opened(p, e.request.as_ref().expect("send-now request"));
    pb::ConnectionSendRequest::decode(bytes.as_slice()).unwrap()
}

fn grant_cap(p: &Proc, cap: &str) {
    p.rt.block_on(p.node.grant(
        "room",
        cap,
        None,
        None,
        kronik_effects::InForks::default(),
        audit(),
        false,
        p.node.local_operator_authority().unwrap(),
    ))
    .unwrap();
}

fn scan_secret(dir: &Path, needle: &[u8]) -> Vec<String> {
    fn walk(dir: &Path, needle: &[u8], hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, needle, hits);
            } else if std::fs::read(&path)
                .unwrap()
                .windows(needle.len())
                .any(|w| w == needle)
            {
                hits.push(path.display().to_string());
            }
        }
    }
    let mut hits = Vec::new();
    walk(dir, needle, &mut hits);
    hits
}

/// I8: a revealed secret in a `send-now` frame is the placeholder on the
/// socket and in the effect request, as it is in the buffered `send` of
/// the same bytes. Privacy mode does not change that.
#[test]
fn a_send_now_of_a_revealed_secret_is_scrubbed_like_a_buffered_send() {
    const SECRET: &str = "send-now-secret-91c4e7";
    const NAME: &str = "room-token";
    let placeholder = format!("[secret:{NAME}]");
    for mode in [pb::PrivacyState::Off, pb::PrivacyState::On] {
        let dir = tempfile::tempdir().unwrap();
        let p = start(dir.path());
        p.deploy(ROOM, false).unwrap();
        p.rt.block_on(p.node.set_privacy_mode(
            mode,
            audit(),
            false,
            p.node.local_operator_authority().unwrap(),
        ))
        .unwrap();
        p.rt.block_on(p.node.secret_set(
            NAME,
            SECRET.as_bytes().to_vec(),
            &audit(),
            false,
            p.node.local_operator_authority().unwrap(),
        ))
        .unwrap();
        grant_send_now(&p);
        grant_cap(&p, "secret-reveal:room-token");
        let (a, ta) = p.join("lobby", "ada");
        p.frame(&a, "leak room-token");
        p.wait_until("the scrubbed frames", |_| {
            frames(&ta.recording())
                .iter()
                .filter(|(_, text)| text == &placeholder)
                .count()
                >= 2
        });
        let sent: Vec<String> = frames(&ta.recording())
            .into_iter()
            .map(|(_, text)| text)
            .collect();
        assert!(
            sent.iter().all(|text| !text.contains(SECRET)),
            "{mode:?}: the socket has the secret: {sent:?}"
        );
        let t = last_turn(&p, "lobby");
        assert!(t.outcome.unwrap().kind == pb::OutcomeKind::Committed as i32);
        let send_now = t
            .effects
            .iter()
            .find(|e| e.kind == "connection.send-now")
            .expect("send-now effect");
        let req = opened_send_now(&p, send_now);
        assert_eq!(req.data, placeholder.as_bytes(), "{mode:?}");
        let buffered = t
            .connection_ops
            .iter()
            .find_map(|op| match &op.op {
                Some(pb::connection_op::Op::Send(frame)) => frame.data.as_ref(),
                _ => None,
            })
            .expect("buffered send");
        assert_eq!(opened(&p, buffered), placeholder.as_bytes(), "{mode:?}");
        drop(p);
        let leaks = scan_secret(dir.path(), SECRET.as_bytes());
        assert!(leaks.is_empty(), "{mode:?}: the secret is in {leaks:?}");
    }
}

/// A turn builds one output matcher for all its `send-now` frames and its
/// output, with or without a revealed secret (#2053): each frame built one.
/// `stream 20` sends twenty tokens and a buffered `done`, `leak` the value
/// and its buffered copy. The node's tasks run only while the test blocks
/// on its runtime.
#[test]
fn a_turn_builds_one_output_matcher_for_all_its_send_now_frames() {
    let dir = tempfile::tempdir().unwrap();
    let p = start_proc_here(
        dir.path(),
        NodeConfig {
            concurrency: 8,
            ..NodeConfig::default()
        },
    );
    p.deploy(ROOM, false).unwrap();
    p.rt.block_on(p.node.secret_set(
        "room-token",
        b"send-now-once-0e5b7a".to_vec(),
        &audit(),
        false,
        p.node.local_operator_authority().unwrap(),
    ))
    .unwrap();
    grant_send_now(&p);
    grant_cap(&p, "secret-reveal:room-token");
    let (a, ta) = p.join("lobby", "ada");
    let frames_reach = |n: usize| {
        p.rt.block_on(async {
            while ta.recording().frames.len() < n {
                p.node.env().clock.sleep(Duration::from_millis(5)).await;
            }
        })
    };
    frames_reach(1);
    for (command, frames) in [("stream 20", 21), ("leak room-token", 2)] {
        let sent = ta.recording().frames.len();
        let ((), literals, outputs) = matcher_builds(|| {
            p.frame(&a, command);
            frames_reach(sent + frames);
        });
        assert_eq!((literals, outputs), (0, 1), "{command}");
        assert!(
            last_turn(&p, "lobby").outcome.unwrap().kind == pb::OutcomeKind::Committed as i32,
            "{command}"
        );
    }
}

/// A crash after the scrubbed frame was handed over does not send the
/// secret again: the re-run records the placeholder and does not send.
#[test]
fn a_rerun_of_send_now_does_not_send_the_revealed_secret() {
    const SECRET: &str = "send-now-rerun-4c1d9e";
    const PLACEHOLDER: &str = "[secret:room-token]";
    let dir = tempfile::tempdir().unwrap();
    let conn = {
        let p = start_proc(
            dir.path(),
            NodeConfig {
                concurrency: 8,
                test_hold_after_send_now: true,
                ..NodeConfig::default()
            },
        );
        p.deploy(ROOM, false).unwrap();
        p.rt.block_on(p.node.secret_set(
            "room-token",
            SECRET.as_bytes().to_vec(),
            &audit(),
            false,
            p.node.local_operator_authority().unwrap(),
        ))
        .unwrap();
        grant_send_now(&p);
        grant_cap(&p, "secret-reveal:room-token");
        let (conn, ta) = p.join("lobby", "ada");
        p.frame(&conn, "leak room-token");
        p.wait_until("the scrubbed send-now", |_| {
            frames(&ta.recording())
                .iter()
                .any(|(_, text)| text == PLACEHOLDER)
        });
        assert!(
            frames(&ta.recording())
                .iter()
                .all(|(_, text)| !text.contains(SECRET)),
            "the first send wrote the secret"
        );
        conn
    };
    let p = start(dir.path());
    p.wait_until("the re-run and the restart close", |p| {
        p.row(&conn).is_some_and(|r| r.closed_lsn.is_some())
    });
    let turns = p
        .node
        .store()
        .db()
        .history("room", "lobby", None, 10)
        .unwrap();
    let rerun = turns
        .into_iter()
        .map(|r| p.record(r.lsn))
        .find(|t| !t.effects.is_empty())
        .unwrap();
    let send_now = rerun
        .effects
        .iter()
        .find(|e| e.kind == "connection.send-now")
        .expect("send-now effect");
    let req = opened_send_now(&p, send_now);
    assert_eq!(send_now.status, pb::EffectStatus::OutcomeUnknown as i32);
    assert_eq!(req.data, PLACEHOLDER.as_bytes());
    assert_eq!(
        rerun
            .effects
            .iter()
            .filter(|e| e.kind == "connection.send-now")
            .count(),
        1,
        "the re-run sent again"
    );
    drop(p);
    let leaks = scan_secret(dir.path(), SECRET.as_bytes());
    assert!(leaks.is_empty(), "the re-run wrote the secret: {leaks:?}");
}
