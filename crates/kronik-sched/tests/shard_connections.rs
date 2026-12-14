//! Connections of an actor of shard 1 whose gateway is shard 0's node (ADR
//! 0180): what a lost gateway, a lost answer and an input sent again do.
//! `kronik-sim`'s `shard_connections.rs` runs them under crashes and losses.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "common/shards.rs"]
mod shards;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use kronik_proto::log::v1 as pb;
use kronik_sched::connections::RecordingTransport;
use kronik_sched::connections::remote::{Ask, SendNow};
use kronik_sched::{GatewayCall, RemoteJob, Waiter};
use shards::{RunFault, Two, until};

async fn start(dir: &std::path::Path) -> Two {
    let two = Two::start(dir).await;
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/room.wasm");
    two.deploy_room(&std::fs::read(path).unwrap()).await;
    two
}

fn text(s: &str) -> pb::Frame {
    pb::Frame {
        kind: pb::frame::Kind::Text as i32,
        data: Some(pb::Sealable::new_plain(None, s.as_bytes().to_vec())),
        ..Default::default()
    }
}

/// Starts the open of a connection to `room/one`.
fn begin(two: &Two) -> (String, Arc<Waiter>) {
    begin_with(two, "user=ada")
}

/// Starts the open of a connection to `room/one` with `query`.
fn begin_with(two: &Two, query: &str) -> (String, Arc<Waiter>) {
    begin_as(two, query, pb::ConnectionProtocol::Websocket)
}

/// Starts the open of a `protocol` connection to `room/one` with `query`.
fn begin_as(two: &Two, query: &str, protocol: pb::ConnectionProtocol) -> (String, Arc<Waiter>) {
    let request = pb::HttpInput {
        method: "GET".into(),
        path: "/room/one/ws".into(),
        query: query.into(),
        params: vec![pb::Param {
            name: "key".into(),
            value: "one".into(),
            sealed_value: None,
        }],
        route: "/room/{key}/ws".into(),
        ..Default::default()
    };
    two.zero
        .connection_open(Two::room_one(), request, protocol, None, None, false)
        .unwrap()
}

/// Opens a connection to `room/one`.
async fn open(two: &Two) -> (String, Arc<RecordingTransport>) {
    let (id, waiter) = begin(two);
    let r = waiter.wait().await.unwrap();
    assert!(r.committed(), "{:?}", r.outcome);
    assert_eq!(r.turn_id.shard, 1, "the open ran on the owner's shard");
    let transport = RecordingTransport::attach(two.zero.hub(), &id).unwrap();
    (id, transport)
}

async fn pause(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// What the client got after the welcome, as text, with the seqs in order.
fn got(t: &RecordingTransport) -> Vec<String> {
    let frames = t.recording().frames;
    for (i, (seq, _)) in frames.iter().enumerate() {
        assert_eq!(*seq, i as u64, "{frames:?}");
    }
    frames
        .iter()
        .skip(1)
        .map(|(_, f)| match f.data.as_ref().unwrap().value.as_ref() {
            Some(pb::sealable::Value::Plain(b)) => String::from_utf8_lossy(b).into_owned(),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn row(two: &Two, id: &str) -> kronik_store::db::ConnectionRow {
    two.one.store().db().connection_any(id).unwrap().unwrap()
}

/// The process's count of the room's SSE opens with `result`. The other
/// tests here open WebSockets, so theirs do not move it.
fn sse_opens(result: &str) -> u64 {
    kronik_metrics::snapshot()
        .into_iter()
        .filter(|s| s.def.name == "kronik_connections_opened_total")
        .filter(|s| {
            s.labels.iter().any(|(k, v)| *k == "kind" && v == "room")
                && s.labels.iter().any(|(k, v)| *k == "protocol" && v == "sse")
                && s.labels.iter().any(|(k, v)| *k == "result" && v == result)
        })
        .map(|s| match s.value {
            kronik_metrics::SampleValue::Counter(n) => n,
            other => panic!("{other:?}"),
        })
        .sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_gateway_missed_goes_from_the_log_once() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    two.zero.hub().incoming(&id, text("echo a")).await;
    until("the first echo", || got(&client) == ["a"]).await;

    // The turns commit while the gateway is out of reach, or its answers.
    for lost in [&two.link.gateway_down, &two.link.answers_lost] {
        lost.store(true, Ordering::SeqCst);
        let ran = row(&two, &id).frames_in;
        two.zero.hub().incoming(&id, text("echo b")).await;
        two.zero.hub().incoming(&id, text("burst 3")).await;
        until("the frames' turns", || row(&two, &id).frames_in == ran + 2).await;
        lost.store(false, Ordering::SeqCst);
    }
    two.zero.hub().incoming(&id, text("echo z")).await;
    let want = ["a", "b", "0", "1", "2", "b", "0", "1", "2", "z"];
    until("every frame", || got(&client) == want).await;

    // The operator's view comes from the gateway, and the client's close
    // reaches the actor.
    let stats = two.one.live_stats(std::slice::from_ref(&id)).await;
    assert_eq!(stats[&id].frames_written, want.len() as u64 + 1);
    assert!(stats[&id].open);
    client.client_close(Some((1000, "done".into())));
    until("the close", || row(&two, &id).closed_lsn.is_some()).await;
    let row = row(&two, &id);
    assert_eq!(row.cause, Some(pb::CloseCause::Client as i32));
    assert_eq!(row.frames_written, Some(want.len() as u64 + 1));
}

/// Runs `command` on `id` while the gateway is out of reach: its turn
/// commits, and only a catch-up from the log brings the hub its operations.
async fn missed(two: &Two, id: &str, command: &str) {
    two.link.gateway_down.store(true, Ordering::SeqCst);
    let ran = row(two, id).frames_in;
    two.zero.hub().incoming(id, text(command)).await;
    until("the frame's turn", || row(two, id).frames_in == ran + 1).await;
}

/// Whether the last of shard 1's records with connection operations holds
/// them sealed.
async fn last_ops_sealed(two: &Two) -> bool {
    let mut last = None;
    let read = two.one.reader().read(1, two.one.applied_lsn(), |c| {
        if let Some(t) = c.record.turn().filter(|t| !t.connection_ops.is_empty()) {
            last = Some(t.connection_ops.clone());
        }
        Ok(())
    });
    read.await.unwrap();
    let mut sealed = false;
    kronik_proto::sealables::connection_ops_mut(&mut last.unwrap(), &mut |s| {
        sealed = matches!(s.value, Some(pb::sealable::Value::Sealed(_)));
    });
    sealed
}

/// #1548: with privacy mode on, what the gateway missed is read back from
/// sealed records. Its client gets the plaintext the live turn would have
/// handed over, and the actor's close its reason. A frame of a subject
/// erased since goes out as the erasure's tombstone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_gateway_missed_is_unsealed_from_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let audit = || pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    };
    let owner = || two.zero.local_operator_authority().unwrap();
    let on = two
        .zero
        .set_privacy_mode(pb::PrivacyState::On, audit(), false, owner());
    on.await.unwrap();
    two.copy().await;
    assert!(two.one.sealer().is_on());
    // `user=ada`: the connection's subject is `user:ada`.
    let (id, client) = open(&two).await;
    two.zero.hub().incoming(&id, text("echo a")).await;
    until("the first echo", || got(&client) == ["a"]).await;

    missed(&two, &id, "echo b").await;
    assert!(last_ops_sealed(&two).await);
    two.link.gateway_down.store(false, Ordering::SeqCst);
    until("the missed frame", || got(&client) == ["a", "b"]).await;
    let stats = two.one.live_stats(std::slice::from_ref(&id)).await;
    assert_eq!(stats[&id].frames_written, 3);

    missed(&two, &id, "bye").await;
    assert!(last_ops_sealed(&two).await);
    two.link.gateway_down.store(false, Ordering::SeqCst);
    until("the actor's close", || client.recording().closed.is_some()).await;
    assert_eq!(client.recording().closed, Some((1000, "bye".into())));

    // Another connection of the subject, whose frame waits in the log
    // while the subject is erased.
    let (id, client) = open(&two).await;
    missed(&two, &id, "echo c").await;
    let erased = two.zero.erase_subject("user:ada", audit(), false, owner());
    erased.await.unwrap();
    two.link.gateway_down.store(false, Ordering::SeqCst);
    until("the tombstone", || client.recording().frames.len() == 2).await;
    let (seq, frame) = client.recording().frames.pop().unwrap();
    assert_eq!(seq, 1);
    let data = frame.data.unwrap();
    assert!(kronik_privacy::sealer::is_erased(&data), "{data:?}");
}

/// #1670: with privacy mode off, what the gateway missed is in clear in the
/// log. Once its subject is erased, the catch-up sends the erasure's
/// tombstone, as each try of the live delivery would, not the plaintext the
/// turn wrote. What the subject's turns write after the erasure goes out
/// as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_gateway_missed_in_clear_goes_as_the_erasures_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let audit = || pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    };
    let owner = || two.zero.local_operator_authority().unwrap();
    assert!(!two.one.sealer().is_on());
    // `user=ada`: the connection's subject is `user:ada`.
    let (id, client) = open(&two).await;
    two.zero.hub().incoming(&id, text("echo a")).await;
    until("the first echo", || got(&client) == ["a"]).await;

    missed(&two, &id, "echo b").await;
    assert!(!last_ops_sealed(&two).await);
    let erased = two.zero.erase_subject("user:ada", audit(), false, owner());
    erased.await.unwrap();
    // `privacy erase` returns once every shard copied the erasure (ADR 0181,
    // point 4): here, after the copy.
    two.copy().await;
    two.link.gateway_down.store(false, Ordering::SeqCst);
    until("the tombstone", || client.recording().frames.len() == 3).await;
    let (seq, frame) = client.recording().frames.pop().unwrap();
    assert_eq!(seq, 2);
    let data = frame.data.unwrap();
    assert!(kronik_privacy::sealer::is_erased(&data), "{data:?}");

    // The subject's frame from after the erasure.
    missed(&two, &id, "echo c").await;
    two.link.gateway_down.store(false, Ordering::SeqCst);
    until("the frame after the erasure", || {
        client.recording().frames.len() == 4
    })
    .await;
    let (seq, frame) = client.recording().frames.pop().unwrap();
    assert_eq!(seq, 3);
    let data = frame.data.unwrap().value;
    assert_eq!(data, Some(pb::sealable::Value::Plain(b"c".to_vec())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_now_goes_out_at_most_once() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    let now = |data: &str| text(&format!("now-to {id} {data}"));
    two.zero.hub().incoming(&id, now("x")).await;
    until("the first send-now", || got(&client) == ["x", "now ok"]).await;

    // Its answer lost: the client has it, and the actor does not know.
    two.link.answers_lost.store(true, Ordering::SeqCst);
    two.zero.hub().incoming(&id, now("y")).await;
    until("the second send-now", || got(&client).len() > 2).await;
    until("the frame's turn", || row(&two, &id).frames_in == 2).await;
    two.link.answers_lost.store(false, Ordering::SeqCst);
    let want = ["x", "now ok", "y", "now unknown"];
    until("its answer", || got(&client) == want).await;

    // Not reached within the effect timeout: not sent.
    two.link.gateway_down.store(true, Ordering::SeqCst);
    two.zero.hub().incoming(&id, now("z")).await;
    until("the frame's turn", || row(&two, &id).frames_in == 3).await;
    two.link.gateway_down.store(false, Ordering::SeqCst);
    let want = ["x", "now ok", "y", "now unknown", "now closed"];
    until("the last answer", || got(&client) == want).await;
    let mut statuses = Vec::new();
    let last = two.one.applied_lsn();
    two.one
        .reader()
        .read(1, last, |c| {
            let effects = c.record.turn().map(|t| t.effects.clone());
            statuses.extend(effects.into_iter().flatten().map(|e| e.status()));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        statuses,
        [
            pb::EffectStatus::Ok,
            pb::EffectStatus::OutcomeUnknown,
            pb::EffectStatus::Timeout
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_input_sent_again_runs_once_and_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    let job = |event| RemoteJob {
        to: Some(Two::room_one().to_pb()),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Connection(pb::ConnectionInput {
                connection: id.clone(),
                protocol: pb::ConnectionProtocol::Websocket as i32,
                route: "/room/{key}/ws".into(),
                event: Some(event),
                ..Default::default()
            })),
        }),
        causal_key: Some(pb::CausalKey {
            root: "00".repeat(16),
            ..Default::default()
        }),
        ..Default::default()
    };
    let frame = |seq: u64| {
        job(pb::connection_input::Event::Frame(pb::ConnectionFrame {
            seq,
            frame: Some(text(&format!("echo {seq}"))),
        }))
    };
    let answers = |jobs: Vec<RemoteJob>| async {
        let dones = two.one.run_remote(jobs).await;
        dones
            .into_iter()
            .map(|d| match (d.error(), d.delivered) {
                (Some(e), _) => e.code.as_str().to_owned(),
                (None, true) => "before".into(),
                (None, false) => "ran".into(),
            })
            .collect::<Vec<_>>()
    };
    // The same frame twice in one batch, and one ahead of its predecessor.
    let first = answers(vec![frame(0), frame(0), frame(2)]).await;
    assert_eq!(first, ["ran", "before", "UNAVAILABLE"]);
    let again = answers(vec![frame(0), frame(1), frame(2)]).await;
    assert_eq!(again, ["before", "ran", "ran"]);
    until("the echoes", || got(&client) == ["0", "1", "2"]).await;
    let close = job(pb::connection_input::Event::Close(pb::ConnectionClose {
        cause: pb::CloseCause::Client as i32,
        code: 1000,
        reason: Some(pb::Sealable::new_plain(None, Vec::new())),
        frames_written_known: true,
        ..Default::default()
    }));
    let closed = answers(vec![close.clone(), close, frame(3)]).await;
    assert_eq!(closed, ["ran", "before", "before"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_gateway_closes_what_the_last_one_held() {
    let (dir, dir2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let two = start(dir.path()).await;
    let (id, _client) = open(&two).await;
    let opened = row(&two, &id).opened_lsn;
    let next = two.another_zero(dir2.path()).await;
    two.link.replace(0, &next);
    until("the close", || row(&two, &id).closed_lsn.is_some()).await;
    let row = row(&two, &id);
    assert_eq!(row.cause, Some(pb::CloseCause::Restart as i32));
    assert_eq!(row.frames_written, None);
    assert!(row.restart_after_lsn.is_some_and(|l| l >= opened));
}

/// A turn that failed inside its shard can have performed effects: its frame
/// is not sent again, and the connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_that_fails_inside_its_shard_closes_its_connection() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    two.link.frames_fail.store(true, Ordering::SeqCst);
    two.zero.hub().incoming(&id, text("echo a")).await;
    until("the close", || row(&two, &id).closed_lsn.is_some()).await;
    assert_eq!(two.link.failed_frames.load(Ordering::SeqCst), 1);
    let row = row(&two, &id);
    assert_eq!(row.cause, Some(pb::CloseCause::Unavailable as i32));
    assert_eq!(row.frames_in, 0);
    assert_eq!(client.recording().closed.unwrap().0, 1013);
}

/// A client's close that waits behind such a frame does not say that every
/// frame its client sent ran (#1408): the connection closes as
/// `unavailable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_close_behind_a_failed_frame_closes_as_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    // The frame waits for shard 1, and the client's close queues behind it.
    two.link.one_down.store(true, Ordering::SeqCst);
    two.zero.hub().incoming(&id, text("echo a")).await;
    two.zero.hub().incoming(&id, text("echo b")).await;
    client.client_close(Some((1000, "done".into())));
    two.link.frames_fail.store(true, Ordering::SeqCst);
    until("the frames' failure", || {
        two.link.failed_frames.load(Ordering::SeqCst) > 0
    })
    .await;
    two.link.one_down.store(false, Ordering::SeqCst);
    until("the close", || row(&two, &id).closed_lsn.is_some()).await;
    let row = row(&two, &id);
    assert_eq!(row.cause, Some(pb::CloseCause::Unavailable as i32));
    assert_eq!(row.code, Some(1013));
    assert_eq!(row.frames_in, 0);
}

/// The causes of the close inputs of `id` that shard 1's log records.
async fn recorded_closes(two: &Two, id: &str) -> Vec<i32> {
    let mut causes = Vec::new();
    let read = two.one.reader().read(1, two.one.applied_lsn(), |c| {
        if let Some(t) = c.record.turn()
            && let Some(c) = kronik_proto::connection::input(t.input.as_ref())
            && c.connection == id
            && let Some(pb::connection_input::Event::Close(close)) = &c.event
        {
            causes.push(close.cause);
        }
        Ok(())
    });
    read.await.unwrap();
    causes
}

/// Fail the client's close before it writes a record. Once the owner has
/// drained its queue, only the replacement should be in shard 1's log.
async fn check_replacement(two: &Two, id: &str, client: &RecordingTransport) {
    two.link.fail_closes.store(1, Ordering::SeqCst);
    client.client_close(Some((1000, "done".into())));
    until("the owner finished processing the close", || {
        two.link.fail_closes.load(Ordering::SeqCst) == 0 && two.one.actors_idle()
    })
    .await;
    let closed = row(two, id);
    assert!(closed.closed_lsn.is_some(), "the connection stayed open");
    let unavailable = pb::CloseCause::Unavailable as i32;
    assert_eq!(closed.cause, Some(unavailable));
    assert_eq!(closed.code, Some(1013));
    assert_eq!(recorded_closes(two, id).await, [unavailable]);
}

/// A close whose turn fails inside shard 1 without a record still closes
/// its connection there, once, as `unavailable` (#1550): the gateway's hub
/// let it go when it sent the close, and shard 1 stays in step with it, so
/// no catch-up comes back to it. A host close that fails too gets no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_that_fails_without_a_record_closes_as_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    two.zero.hub().incoming(&id, text("echo a")).await;
    until("the welcome and echo", || {
        two.zero.hub().live_stats(&id).unwrap().frames_written == 2
    })
    .await;
    check_replacement(&two, &id, &client).await;
    assert_eq!(row(&two, &id).frames_written, Some(2));

    let (id, client) = open(&two).await;
    two.link.fail_closes.store(2, Ordering::SeqCst);
    client.client_close(Some((1000, "done".into())));
    until("both failures", || {
        two.link.fail_closes.load(Ordering::SeqCst) == 0
    })
    .await;
    pause(300).await;
    assert!(row(&two, &id).closed_lsn.is_none(), "a third close ran");
    assert!(recorded_closes(&two, &id).await.is_empty());
}

/// #1747: shard 1 stays in step with the gateway. A failed close needs
/// its replacement even if another execution of the owner is open or the
/// open turns cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_open_turn_does_not_suppress_a_replacement_close() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    let actor = Two::room_one();
    // Seed the row directly. A worker that left a message open would
    // now park the actor before it could take the close (#1746).
    {
        let db = two.one.store().db();
        db.conn()
            .execute(
                "INSERT INTO open_turns (execution_id, lsn, kind, key, segment, offset) \
                 VALUES ('message', 1, ?1, ?2, 1, 0)",
                [&actor.kind, &actor.key],
            )
            .unwrap();
        assert_eq!(db.open_turns().unwrap()[0].actor, actor);
    }

    check_replacement(&two, &id, &client).await;

    let (id, client) = open(&two).await;
    {
        let db = two.one.store().db();
        db.conn()
            .execute("UPDATE open_turns SET offset = 'unreadable'", [])
            .unwrap();
        assert!(db.open_turns().is_err());
    }
    check_replacement(&two, &id, &client).await;
}

/// An open's answer waits until the hub has it, or its client would be told
/// that it is open, and find it gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_out_of_step_reaches_its_gateway_first() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (first, _client) = open(&two).await;
    two.link.gateway_down.store(true, Ordering::SeqCst);
    let link = two.link.clone();
    tokio::spawn(async move {
        pause(300).await;
        link.gateway_down.store(false, Ordering::SeqCst);
    });
    let (id, client) = open(&two).await;
    two.zero.hub().incoming(&id, text("echo a")).await;
    until("the echo", || got(&client) == ["a"]).await;
    assert!(row(&two, &first).closed_lsn.is_none());
}

/// #1239: an accepted open is not published while the hub row is still
/// opening, including after the 5s catch-up pause. Releasing the gateway
/// settles it, and the handshake attaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_open_waits_past_five_seconds_for_its_hub() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    two.link.deliver_down.store(true, Ordering::SeqCst);
    let (id, waiter) = begin(&two);
    until("the open committed on the owner", || {
        two.one.store().db().connection_any(&id).unwrap().is_some()
    })
    .await;
    pause(5_500).await;
    let early = tokio::time::timeout(Duration::from_millis(50), waiter.wait()).await;
    assert!(
        early.is_err(),
        "the accept was published before the hub settled"
    );
    let stats = two.zero.hub().live_stats(&id);
    assert!(
        stats.is_some_and(|s| !s.open),
        "the hub row should still be opening, got {stats:?}"
    );
    two.link.deliver_down.store(false, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), waiter.wait())
        .await
        .expect("the handshake")
        .unwrap();
    assert!(r.committed(), "{:?}", r.outcome);
    let transport = RecordingTransport::attach(two.zero.hub(), &id).unwrap();
    assert_eq!(transport.recording().frames.len(), 1, "its welcome");
}

/// #1239: a client that leaves while the hub has not settled the accept is
/// not told the connection is open, and the row stays for the close.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_leaves_during_the_wait_is_not_told_it_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    two.link.deliver_down.store(true, Ordering::SeqCst);
    let (id, waiter) = begin(&two);
    until("the open committed on the owner", || {
        two.one.store().db().connection_any(&id).unwrap().is_some()
    })
    .await;
    two.zero.hub().abandon(&id);
    assert!(
        two.zero.hub().live_stats(&id).is_some(),
        "open_finished removed the row"
    );
    two.link.deliver_down.store(false, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), waiter.wait())
        .await
        .expect("the client was not answered");
    assert!(r.is_err(), "got an accept: {r:?}");
    until("closed from the row the hub kept", || {
        two.one
            .store()
            .db()
            .connection_any(&id)
            .unwrap()
            .is_some_and(|row| row.closed_lsn.is_some())
    })
    .await;
    let closed = row(&two, &id);
    assert!(
        closed.cause == Some(pb::CloseCause::Abandoned as i32)
            || closed.cause == Some(pb::CloseCause::Restart as i32),
        "{closed:?}"
    );
}

/// #1549: an accept whose delivery to the hub waits while its subject is
/// erased. `privacy erase` returns during the wait, and once the delivery
/// lands, the accept headers the client is answered with and the welcome
/// frame are the erasure's tombstones, not the plaintext the turn built
/// before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accept_held_across_an_erasure_hands_over_its_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let audit = || pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    };
    let owner = || two.zero.local_operator_authority().unwrap();
    let on = two
        .zero
        .set_privacy_mode(pb::PrivacyState::On, audit(), false, owner());
    on.await.unwrap();
    two.copy().await;
    two.link.deliver_down.store(true, Ordering::SeqCst);
    let request = pb::HttpInput {
        method: "GET".into(),
        path: "/room/one/ws".into(),
        query: "user=ada".into(),
        route: "/room/{key}/ws".into(),
        ..Default::default()
    };
    // The open turn's subject is `user:ada`: its welcome frame and its
    // accept headers are that subject's values.
    let (id, waiter) = two
        .zero
        .connection_open(
            Two::room_one(),
            request,
            pb::ConnectionProtocol::Websocket,
            Some("user:ada".into()),
            None,
            false,
        )
        .unwrap();
    until("the open committed on the owner", || {
        two.one.store().db().connection_any(&id).unwrap().is_some()
    })
    .await;
    // `privacy erase` returns once every shard copied the erasure (ADR 0181,
    // point 4): here, after the copy.
    let erased = two.zero.erase_subject("user:ada", audit(), false, owner());
    erased.await.unwrap();
    two.copy().await;
    let early = tokio::time::timeout(Duration::from_millis(50), waiter.wait()).await;
    assert!(
        early.is_err(),
        "the accept was answered before its delivery"
    );

    two.link.deliver_down.store(false, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), waiter.wait())
        .await
        .expect("the handshake")
        .unwrap();
    let Some(pb::outcome::Output::Accept(accept)) = &r.outcome.output else {
        panic!("{:?}", r.outcome);
    };
    assert!(!accept.headers.is_empty());
    for h in &accept.headers {
        let value = h.value.as_ref().unwrap();
        assert!(kronik_privacy::sealer::is_erased(value), "{h:?}");
    }
    let client = RecordingTransport::attach(two.zero.hub(), &id).unwrap();
    let frames = client.recording().frames;
    assert_eq!(frames.len(), 1, "its welcome");
    let data = frames[0].1.data.as_ref().unwrap();
    assert!(kronik_privacy::sealer::is_erased(data), "{data:?}");
}

/// #1428: an accept whose turn also closes waits for the hub like any
/// accept, then completes the handshake: the welcome and the actor's close.
/// A client that leaves during that wait is still not told it is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accept_that_also_closes_is_told_once_the_hub_settled_it() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let committed = |id: &str| two.one.store().db().connection_any(id).unwrap().is_some();
    two.link.deliver_down.store(true, Ordering::SeqCst);
    let (id, waiter) = begin_with(&two, "user=ada&close=1");
    until("the open committed on the owner", || committed(&id)).await;
    let early = tokio::time::timeout(Duration::from_millis(200), waiter.wait()).await;
    assert!(
        early.is_err(),
        "the accept was published before the hub settled"
    );
    two.link.deliver_down.store(false, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), waiter.wait())
        .await
        .expect("the handshake")
        .unwrap();
    assert!(r.committed(), "{:?}", r.outcome);
    let transport = RecordingTransport::attach(two.zero.hub(), &id).unwrap();
    until("the close", || row(&two, &id).closed_lsn.is_some()).await;
    let rec = transport.recording();
    assert_eq!(rec.frames.len(), 1, "its welcome: {rec:?}");
    assert_eq!(rec.closed, Some((1000, "bye".into())));
    assert_eq!(row(&two, &id).cause, Some(pb::CloseCause::Actor as i32));

    two.link.deliver_down.store(true, Ordering::SeqCst);
    let (left, waiter) = begin_with(&two, "user=bob&close=1");
    until("the second open committed on the owner", || {
        committed(&left)
    })
    .await;
    two.zero.hub().abandon(&left);
    two.link.deliver_down.store(false, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), waiter.wait())
        .await
        .expect("the client was not answered");
    assert!(r.is_err(), "got an accept: {r:?}");
    assert!(RecordingTransport::attach(two.zero.hub(), &left).is_err());
}

/// #1431: a refused open does not wait for the gateway's hub. Its client is
/// answered and its actor's next input commits while deliveries fail, and
/// the hub's opening row is dropped. It is counted at most once, and the
/// next open works once deliveries do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_open_does_not_hold_its_actor_while_delivery_is_down() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let refused = sse_opens("refused");
    two.link.deliver_down.store(true, Ordering::SeqCst);
    let (id, waiter) = begin_as(&two, "deny=1", pb::ConnectionProtocol::Sse);
    let r = tokio::time::timeout(Duration::from_secs(3), waiter.wait())
        .await
        .expect("the refusal waited for the hub")
        .unwrap();
    assert!(r.committed(), "{:?}", r.outcome);
    assert!(
        !matches!(r.outcome.output, Some(pb::outcome::Output::Accept(_))),
        "{:?}",
        r.outcome
    );
    assert!(
        two.zero.hub().live_stats(&id).is_none(),
        "the slot was kept"
    );

    let ping = pb::Message {
        name: "ping".into(),
        ..Default::default()
    };
    let audit = pb::Audit {
        token_id: "test".into(),
        reason: "test".into(),
        wall_time_ms: 0,
    };
    let owner = two.zero.local_operator_authority().unwrap();
    let send = two.zero.send(Two::room_one(), ping, audit, false, owner);
    let pong = tokio::time::timeout(Duration::from_secs(3), send)
        .await
        .expect("the next input waited behind the refusal")
        .unwrap()
        .unwrap();
    assert!(pong.committed(), "{:?}", pong.outcome);
    assert_eq!(pong.turn_id.shard, 1);

    two.link.deliver_down.store(false, Ordering::SeqCst);
    open(&two).await;
    assert!(sse_opens("refused") <= refused + 1);
}

/// #1431: an accept whose delivery's answer was lost is delivered again. The
/// hub settled it the first time, so it is counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accept_delivered_again_is_counted_once() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    // In step with the gateway, so the open does not wait for it.
    open(&two).await;
    let accepted = sse_opens("accepted");
    two.link.answers_lost.store(true, Ordering::SeqCst);
    let (id, waiter) = begin_as(&two, "user=ada", pb::ConnectionProtocol::Sse);
    until("the hub settled the open", || {
        two.zero.hub().live_stats(&id).is_some_and(|s| s.open)
    })
    .await;
    two.link.answers_lost.store(false, Ordering::SeqCst);
    let r = tokio::time::timeout(Duration::from_secs(10), waiter.wait())
        .await
        .expect("the handshake")
        .unwrap();
    assert!(r.committed(), "{:?}", r.outcome);
    assert_eq!(sse_opens("accepted"), accepted + 1);
}

/// #1415: an open that its shard refused before queueing its turn, as when
/// the blob of its request's body could not be brought there, did not get
/// there. It is sent again while its client waits, and runs once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_refused_before_its_turn_is_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    *two.link.next_run_fault.lock().unwrap() = Some(RunFault::NotBrought);
    let (id, client) = open(&two).await;
    assert!(two.link.next_run_fault.lock().unwrap().is_none());
    assert_eq!(client.recording().frames.len(), 1, "its welcome");
    assert!(row(&two, &id).closed_lsn.is_none());
}

/// An open waits for its shard only as long as its client does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_whose_client_left_is_not_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    two.link.one_down.store(true, Ordering::SeqCst);
    let (id, waiter) = begin(&two);
    pause(100).await;
    two.zero.hub().abandon(&id);
    assert!(waiter.wait().await.is_err());
    until("the slot is free", || two.zero.hub().live() == 0).await;
    two.link.one_down.store(false, Ordering::SeqCst);
    let (_, client) = open(&two).await;
    assert_eq!(client.recording().frames.len(), 1, "its welcome");
    assert!(two.one.store().db().connection_any(&id).unwrap().is_none());
}

/// A send-now that waited for room while later frames were queued goes out
/// no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_now_does_not_overtake_backwards() {
    let dir = tempfile::tempdir().unwrap();
    let two = start(dir.path()).await;
    let (id, client) = open(&two).await;
    client.stall(true);
    let hub = two.zero.hub().clone();
    let send = move |seq, bytes| {
        let (hub, id) = (hub.clone(), id.clone());
        async move {
            let send = Ask::SendNow(SendNow {
                connection: id,
                seq,
                frame: Some(text(&"x".repeat(bytes))),
                timeout_ms: 10_000,
            });
            let call = GatewayCall {
                session: String::new(),
                ask: Some(send),
            };
            hub.answer(call).await.sent
        }
    };
    assert_eq!(send(1, 900 << 10).await, 0);
    let waits = tokio::spawn(send(2, 500 << 10));
    pause(100).await;
    assert!(!waits.is_finished());
    assert_eq!(send(3, 10).await, 0);
    client.stall(false);
    assert_eq!(waits.await.unwrap(), 1, "closed: not sent");
    let seqs: Vec<u64> = client.recording().frames.iter().map(|f| f.0).collect();
    assert_eq!(seqs, [0, 1, 3]);
}
