#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

// The hub's `deliver` on its own (tests/connections.rs drives it through
// turns): one delivery wakes a transport once, however many of its
// operations target the connection (#1911).

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// Counts its wakes, and takes nothing from the queue.
#[derive(Default)]
struct CountingTransport {
    wakes: AtomicUsize,
}

impl Transport for CountingTransport {
    fn wake(&self) {
        self.wakes.fetch_add(1, Ordering::Relaxed);
    }

    fn close(&self, _code: u16, _reason: &str) {}
}

/// Open WebSocket connections with their transports, in id order: `c-0`,
/// `c-1`, ...
struct Room {
    hub: Arc<Hub>,
    owner: ActorRef,
    ids: Vec<String>,
    transports: Vec<Arc<CountingTransport>>,
}

/// A hub with room for `cap` connections of one actor.
fn hub_for(cap: usize) -> (Arc<Hub>, ActorRef) {
    let hub = Hub::new(
        Env::real(tokio::runtime::Handle::current()),
        ConnectionsConfig {
            max_open: cap,
            max_per_actor: cap,
            ..ConnectionsConfig::default()
        },
    );
    (hub, ActorRef::parse("room/lobby").unwrap())
}

/// Opens `id` as an accepted open turn does; no transport is attached.
fn open(hub: &Hub, owner: &ActorRef, id: &str) {
    hub.register(
        id,
        owner,
        pb::ConnectionProtocol::Websocket,
        "/room/{key}/ws",
        None,
        None,
        false,
    )
    .unwrap();
    let input = pb::ConnectionInput {
        connection: id.into(),
        protocol: pb::ConnectionProtocol::Websocket as i32,
        route: "/room/{key}/ws".into(),
        event: Some(pb::connection_input::Event::Open(pb::ConnectionOpen {
            request: Some(pb::HttpInput {
                method: "GET".into(),
                path: "/room/lobby/ws".into(),
                route: "/room/{key}/ws".into(),
                ..Default::default()
            }),
        })),
        ..Default::default()
    };
    let outcome = pb::Outcome {
        kind: pb::OutcomeKind::Committed as i32,
        output: Some(pb::outcome::Output::Accept(pb::ConnectionAccept::default())),
        ..Default::default()
    };
    hub.settle_open(owner, &input, &outcome);
}

/// A room of `n` attached connections, on a hub with room for `cap`.
fn room(cap: usize, n: usize) -> Room {
    let (hub, owner) = hub_for(cap);
    let mut room = Room {
        hub,
        owner,
        ids: Vec::new(),
        transports: Vec::new(),
    };
    for _ in 0..n {
        room.join();
    }
    room
}

/// A send of one text frame to `ids`, each with its seq.
fn send(ids: &[&str], seqs: &[u64]) -> pb::ConnectionOp {
    pb::ConnectionOp {
        connections: ids.iter().map(|id| (*id).to_owned()).collect(),
        seqs: seqs.to_vec(),
        op: Some(pb::connection_op::Op::Send(pb::Frame {
            kind: pb::frame::Kind::Text as i32,
            data: Some(pb::Sealable::new_plain(None, b"hello".to_vec())),
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// The actor's close of `id` with `code`.
fn close(id: &str, code: u16) -> pb::ConnectionOp {
    pb::ConnectionOp {
        connections: vec![id.to_owned()],
        op: Some(pb::connection_op::Op::Close(pb::ConnectionCloseRequest {
            code: u32::from(code),
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// The seqs queued for `id`, in order, taken from the queue.
fn queued(hub: &Hub, id: &str) -> Vec<u64> {
    let mut seqs = Vec::new();
    while let Some(Outgoing::Frame { seq, .. }) = hub.next(id) {
        seqs.push(seq);
    }
    seqs
}

impl Room {
    /// Opens the next connection with its transport; the transport.
    fn join(&mut self) -> Arc<CountingTransport> {
        let id = format!("c-{}", self.ids.len());
        open(&self.hub, &self.owner, &id);
        let transport = Arc::new(CountingTransport::default());
        self.hub.attach(&id, transport.clone()).unwrap();
        self.ids.push(id);
        self.transports.push(transport.clone());
        transport
    }

    /// How many times each transport was woken.
    fn wakes(&self) -> Vec<usize> {
        self.transports
            .iter()
            .map(|t| t.wakes.load(Ordering::Relaxed))
            .collect()
    }
}

/// #1911: a turn addresses up to `MAX_TARGETS` (100,000) connections. A
/// delivery wakes every target's transport exactly once, in a time that
/// grows with the targets: the wake list used to be deduplicated by a scan
/// of itself per target, under the hub lock, 1.25 x 10^9 comparisons for
/// 50,000.
#[tokio::test]
async fn a_broadcast_wakes_each_transport_once_in_linear_time() {
    const TARGETS: usize = 50_000;
    const DELIVERIES: usize = 3;
    // Of a delivery's time, the fastest of the three: a loaded machine may
    // stall any one of them. The limit sits between the two algorithms by
    // a factor of 7 and 9: measured in the test profile, a delivery takes
    // 0.1 s without the scan and took 6.4 s with it.
    const LIMIT: Duration = Duration::from_millis(750);
    let room = room(TARGETS, TARGETS);
    let ids: Vec<&str> = room.ids.iter().map(String::as_str).collect();
    let mut fastest = Duration::MAX;
    for seq in 0..DELIVERIES {
        let started = Instant::now();
        room.hub
            .deliver(&room.owner, &[send(&ids, &vec![seq as u64; TARGETS])]);
        fastest = fastest.min(started.elapsed());
    }
    let miswoken = room
        .wakes()
        .into_iter()
        .filter(|w| *w != DELIVERIES)
        .count();
    assert_eq!(
        miswoken, 0,
        "targets not woken exactly once per delivery: {miswoken}"
    );
    assert!(
        fastest < LIMIT,
        "the fastest of {DELIVERIES} deliveries to {TARGETS} transports took \
         {fastest:?}, the limit is {LIMIT:?}"
    );
}

/// The behaviour the scan kept: a target the turn lists twice, in one
/// operation or in two, gets every frame and one wake.
#[tokio::test]
async fn a_target_listed_twice_gets_its_frames_and_one_wake() {
    let room = room(3, 3);
    let (a, b, c) = (
        room.ids[0].as_str(),
        room.ids[1].as_str(),
        room.ids[2].as_str(),
    );
    room.hub.deliver(
        &room.owner,
        &[send(&[a, a, b], &[0, 1, 0]), send(&[a, c], &[2, 0])],
    );
    assert_eq!(room.wakes(), [1, 1, 1]);
    assert_eq!(queued(&room.hub, a), [0, 1, 2]);
    assert_eq!(queued(&room.hub, b), [0]);
    assert_eq!(queued(&room.hub, c), [0]);
}

/// Every delivery wakes again: the stamp is the delivery's, and a frame
/// queued by a later turn reaches the writer.
#[tokio::test]
async fn a_later_delivery_wakes_again() {
    let room = room(2, 2);
    let (a, b) = (room.ids[0].as_str(), room.ids[1].as_str());
    room.hub.deliver(&room.owner, &[send(&[a, b], &[0, 0])]);
    assert_eq!(room.wakes(), [1, 1]);
    room.hub.deliver(&room.owner, &[send(&[b], &[1])]);
    assert_eq!(room.wakes(), [1, 2]);
    assert_eq!(queued(&room.hub, a), [0]);
    assert_eq!(queued(&room.hub, b), [0, 1]);
}

/// The actor's close after frames of the same delivery is the second
/// queued item and does not wake a second time.
#[tokio::test]
async fn a_close_after_frames_wakes_once() {
    let room = room(1, 1);
    let a = room.ids[0].as_str();
    room.hub
        .deliver(&room.owner, &[send(&[a], &[0]), close(a, 1000)]);
    assert_eq!(room.wakes(), [1]);
    assert!(matches!(
        room.hub.next(a),
        Some(Outgoing::Frame { seq: 0, .. })
    ));
    assert_eq!(
        room.hub.next(a),
        Some(Outgoing::Close {
            code: 1000,
            reason: String::new()
        })
    );
    assert_eq!(room.hub.next(a), None);
}

/// A connection nobody attached a transport to yet keeps its frame queued,
/// and the attach wakes the writer, as before.
#[tokio::test]
async fn a_connection_without_a_transport_queues_and_wakes_at_its_attach() {
    let (hub, owner) = hub_for(2);
    open(&hub, &owner, "a");
    open(&hub, &owner, "b");
    let b = Arc::new(CountingTransport::default());
    hub.attach("b", b.clone()).unwrap();
    hub.deliver(&owner, &[send(&["a", "b"], &[0, 0]), send(&["a"], &[1])]);
    assert_eq!(b.wakes.load(Ordering::Relaxed), 1);
    let a = Arc::new(CountingTransport::default());
    hub.attach("a", a.clone()).unwrap();
    assert_eq!(a.wakes.load(Ordering::Relaxed), 1);
    assert_eq!(queued(&hub, "a"), [0, 1]);
}

/// A new connection carries no stamp, and at the counter's end the stamps
/// start over without mistaking an old one for the new: the stamp after the
/// end is the first one again.
#[tokio::test]
async fn every_delivery_wakes_again_at_the_end_of_the_counter() {
    let mut room = room(3, 2);
    let (a, b) = (room.ids[0].clone(), room.ids[1].clone());
    let (a, b) = (a.as_str(), b.as_str());
    room.hub.deliver(&room.owner, &[send(&[a], &[0])]);
    assert_eq!(room.wakes(), [1, 0]);
    lock(&room.hub.inner).delivery = u64::MAX;
    room.hub.deliver(&room.owner, &[send(&[a, b], &[1, 0])]);
    assert_eq!(room.wakes(), [2, 1]);
    // A connection registered after the end is woken by the next delivery.
    room.join();
    let c = room.ids[2].as_str();
    room.hub
        .deliver(&room.owner, &[send(&[a, b, c], &[2, 1, 0])]);
    assert_eq!(room.wakes(), [3, 2, 1]);
}

/// #2048: the calls of `/connections` to the gateway's hub, and its answer,
/// as v0.6.5 encoded them.
#[test]
fn reads_the_v0_6_5_gateway_messages() {
    use crate::test_support::released;
    use remote::{Ask, Deliver, GatewayAnswer, GatewayCall, Held, Ids, InStep, SendNow, Stats};
    let call = |ask| GatewayCall {
        session: "hub-1".into(),
        ask: Some(ask),
    };
    let ids = Ids {
        connections: vec!["c-1".into(), "c-2".into()],
    };
    let opening = Held {
        connection: "c-1".into(),
        lsn: 30,
        next_seq: 4,
        opening: true,
        leaving: false,
    };
    let leaving = Held {
        connection: "c-2".into(),
        lsn: 33,
        next_seq: 7,
        opening: false,
        leaving: true,
    };
    released("gateway-call-held", call(Ask::Held(ids.clone())));
    released(
        "gateway-call-deliver",
        call(Ask::Deliver(Box::new(Deliver {
            owner: Some(pb::ActorRef {
                kind: "room".into(),
                key: "lobby".into(),
            }),
            lsn: 31,
            open: Some(pb::ConnectionInput {
                connection: "c-1".into(),
                route: "/room/{key}/ws".into(),
                ..Default::default()
            }),
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed.into(),
                ..Default::default()
            }),
            ops: vec![pb::ConnectionOp {
                connections: vec!["c-1".into()],
                seqs: vec![4],
                dropped: vec!["c-3".into()],
                ..Default::default()
            }],
        }))),
    );
    released(
        "gateway-call-in-step",
        call(Ask::InStep(InStep {
            lsn: 32,
            connections: vec![opening.clone(), leaving.clone()],
        })),
    );
    released(
        "gateway-call-send-now",
        call(Ask::SendNow(SendNow {
            connection: "c-2".into(),
            seq: 5,
            frame: Some(pb::Frame {
                kind: pb::frame::Kind::Event.into(),
                event: "tick".into(),
                id: "9".into(),
                ..Default::default()
            }),
            timeout_ms: 2000,
        })),
    );
    released("gateway-call-stats", call(Ask::Stats(ids)));
    released(
        "gateway-answer",
        GatewayAnswer {
            session: "hub-2".into(),
            stale: true,
            held: vec![leaving, opening],
            lost: vec!["c-3".into()],
            sent: 2,
            stats: vec![Stats {
                connection: "c-1".into(),
                frames_written: 9,
                queued_frames: 6,
                queued_bytes: 70,
                open: true,
            }],
        },
    );
}
