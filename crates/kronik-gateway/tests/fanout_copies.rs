//! A broadcast's frame is made ready for the wire once, for all its
//! connections (#2151). The hub shares one frame among a broadcast's
//! targets, and the gateway used to copy its payload for every WebSocket
//! connection and to encode it for every SSE stream, so a broadcast
//! allocated and copied in proportion to its connections times its payload.
//!
//! The tests count the allocations as large as the payload while a
//! broadcast of 64 KiB to 100 connections is written; `docs/perf.md` has
//! the counts for 1,000. They run the drivers on the tokio runtime
//! directly, as the server does.
#![cfg(feature = "server")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
// A global allocator is `unsafe` to implement. This one counts the
// allocations as large as a broadcast's payload and forwards each call to
// the system allocator; it serves this test binary.
#![allow(unsafe_code)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use common::{ask, limits, request, room_node, until};
use hyper_util::rt::TokioIo;
use kronik_gateway::{Gateway, GatewayConfig};
use kronik_sched::connections::ConnectionsConfig;
use tokio::io::AsyncReadExt as _;
use tokio::sync::mpsc;

/// The size of the broadcast's text; nothing else here allocates as much.
const PAYLOAD: usize = 64 << 10;
const CLIENTS: usize = 100;
/// A copy of the payload per connection would be 100 allocations and more;
/// the turn that broadcasts makes about ten of its own.
const FEW: usize = CLIENTS / 4;
/// How long a broadcast may take to reach every client of a loaded machine.
const WRITTEN: Duration = Duration::from_secs(120);

static LARGE: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call is forwarded to the system allocator with the
// caller's pointer, layout and size.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= PAYLOAD {
            LARGE.fetch_add(1, SeqCst);
        }
        // SAFETY: as the impl says.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the impl says.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size >= PAYLOAD {
            LARGE.fetch_add(1, SeqCst);
        }
        // SAFETY: as the impl says.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The counter is the process's: the tests take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Frames of the payload's size, with the room's JSON around it.
fn config() -> ConnectionsConfig {
    ConnectionsConfig {
        max_frame_bytes: 2 * PAYLOAD,
        ..ConnectionsConfig::default()
    }
}

/// WebSocket connections whose clients read all they are sent and keep
/// none of it. A connection's socket keeps a write buffer that its first
/// large frame grows, so the first broadcast is not counted and the second
/// is: its text frame has one payload, which every connection writes. By
/// then connection `i` was sent its welcome, a frame for each connection
/// opened after it, and the broadcasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_broadcast_copies_its_payload_once() {
    let _serial = SERIAL.lock().await;
    let cfg = config();
    let (_dir, node) = room_node(cfg.clone()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let mut conns = Vec::new();
    for i in 0..CLIENTS {
        let open = request(&format!("/room/lobby/ws?user=u{i}"), true);
        let conn = gw.open_connection(open).await.connection.unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        tokio::spawn(kronik_gateway::connections::drive(
            node.hub().clone(),
            conn.clone(),
            TokioIo::new(server),
            limits(&cfg),
        ));
        tokio::spawn(async move {
            let mut buf = [0; 4096];
            while client.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        });
        conns.push(conn);
    }
    let written = async |broadcasts: usize| {
        let all = async || {
            conns.iter().enumerate().all(|(i, conn)| {
                let frames = (CLIENTS - i + broadcasts) as u64;
                (node.hub().live_stats(conn)).is_some_and(|s| s.frames_written == frames)
            })
        };
        until("every client to have the broadcast", WRITTEN, all).await;
    };
    let text = "x".repeat(PAYLOAD);
    ask(&node, "say", text.as_bytes()).await;
    written(1).await;
    let before = LARGE.load(SeqCst);
    ask(&node, "say", text.as_bytes()).await;
    written(2).await;
    let large = LARGE.load(SeqCst) - before;
    assert!(
        large < FEW,
        "{large} allocations of the payload's size for {CLIENTS} connections"
    );
}

/// SSE streams whose response bodies take every chunk, and show the test
/// the broadcast's: its event is encoded once, and every stream sends that
/// chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sse_broadcast_encodes_its_event_once() {
    let _serial = SERIAL.lock().await;
    let (_dir, node) = room_node(config()).await;
    let gw = Gateway::new(node.clone(), GatewayConfig::default());
    let (events, mut broadcast) = mpsc::unbounded_channel();
    for i in 0..CLIENTS {
        let open = request(&format!("/room/lobby/events?user=u{i}"), false);
        let conn = gw.open_connection(open).await.connection.unwrap();
        let (chunks, mut body) = mpsc::channel(1);
        tokio::spawn(kronik_gateway::connections::sse::drive(
            node.hub().clone(),
            conn,
            chunks,
        ));
        let events = events.clone();
        tokio::spawn(async move {
            while let Some(chunk) = body.recv().await {
                if chunk.len() >= PAYLOAD {
                    let _ = events.send(chunk);
                }
            }
        });
    }
    let text = "x".repeat(PAYLOAD);
    let before = LARGE.load(SeqCst);
    ask(&node, "say", text.as_bytes()).await;
    let mut next = async || {
        tokio::time::timeout(WRITTEN, broadcast.recv())
            .await
            .expect("every stream sends the broadcast")
            .unwrap()
    };
    let first = next().await;
    for _ in 1..CLIENTS {
        assert_eq!(next().await.as_ptr(), first.as_ptr());
    }
    let large = LARGE.load(SeqCst) - before;
    assert!(
        large < FEW,
        "{large} allocations of the payload's size for {CLIENTS} streams"
    );
}
