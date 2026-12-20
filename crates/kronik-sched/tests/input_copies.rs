//! A turn copies its input for its guest and no more (#2147). Every
//! message, HTTP request and frame pays each copy the scheduler makes of
//! its input with a pass over its payload, so a copy kept for a rare branch
//! (a full blob store, a `TurnBegin` that a turn without effects never
//! writes, a connection open) costs every turn.
//!
//! The tests count the allocations as large as a turn's payload while the
//! turn runs, on a node with a blob store as production runs one.

// A global allocator is `unsafe` to implement. This one counts the
// allocations as large as a turn's payload and forwards each call to the
// system allocator; it serves this test binary.
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use common::{Proc, audit, msg, open_request, start_proc, text_frame};
use kronik_core::ids::ActorRef;
use kronik_proto::log::v1 as pb;
use kronik_sched::connections::{ConnectionsConfig, RecordingTransport};
use kronik_sched::{BlobsConfig, NodeConfig};

/// The size of the turns' payloads; nothing else a turn allocates is as large.
const PAYLOAD: usize = 512 << 10;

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
static SERIAL: Mutex<()> = Mutex::new(());

/// The allocations of at least [`PAYLOAD`] bytes made while `f` runs.
fn large_allocations(f: impl FnOnce()) -> usize {
    let before = LARGE.load(SeqCst);
    f();
    LARGE.load(SeqCst) - before
}

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const ROOM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/room.wasm");

/// A node with a blob store that takes frames of a payload's size.
fn start(dir: &Path) -> Proc {
    start_proc(
        dir,
        NodeConfig {
            blobs: Some(BlobsConfig::default()),
            connections: ConnectionsConfig {
                max_frame_bytes: 2 * PAYLOAD,
                ..ConnectionsConfig::default()
            },
            ..NodeConfig::default()
        },
    )
}

/// A message turn of a blob-unaware actor, without effects, after a first
/// turn instantiated its code: the scheduler copies the input for the
/// guest, and the runtime lowers that copy into the guest's types; the
/// record takes the input itself, and the log encodes the record and then
/// its entry. Before #2147 the turn also copied the input for a blob store
/// retry and into a `TurnBegin` it never wrote: six allocations.
#[test]
fn a_message_turn_copies_its_input_for_its_guest_only() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy_file(COUNTER);
    let send = |m: pb::Message| {
        p.rt.block_on(p.node.send(
            ActorRef::parse("counter/a").unwrap(),
            m,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap()
        .unwrap()
    };
    assert!(send(msg("probe", b"")).committed());
    let m = msg("probe", vec![b'x'; PAYLOAD]);
    let mut result = None;
    let large = large_allocations(|| result = Some(send(m)));
    assert!(result.unwrap().committed());
    assert!(large <= 4, "{large} payload-sized allocations");
}

/// A frame turn, which the room answers with `unknown <command>`, after a
/// first one: as a message turn, except that the runtime lowers a text
/// frame in two steps. Before #2147 the turn also copied its whole
/// connection input for the open that only an open turn settles: eight
/// allocations.
#[test]
fn a_frame_turn_copies_its_input_for_its_guest_only() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let p = start(dir.path());
    p.deploy_file(ROOM);
    let (conn, waiter) = p
        .node
        .connection_open(
            ActorRef::parse("room/r").unwrap(),
            open_request("r", "user=u"),
            pb::ConnectionProtocol::Websocket,
            None,
            None,
            false,
        )
        .unwrap();
    assert!(p.rt.block_on(waiter.wait()).unwrap().committed());
    let client = RecordingTransport::attach(p.node.hub(), &conn).unwrap();
    let unknown = Some(pb::sealable::Value::Plain(b"unknown noop".to_vec()));
    let answered = |n: usize| {
        for _ in 0..3000 {
            let frames = client.recording().frames;
            let answers = frames
                .iter()
                .filter(|(_, f)| f.data.as_ref().map(|d| &d.value) == Some(&unknown));
            if answers.count() >= n {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the frame turn did not answer: {:?}", client.recording());
    };
    p.rt.block_on(p.node.hub().incoming(&conn, text_frame("noop")));
    answered(1);
    let frame = text_frame(&format!("noop {}", "x".repeat(PAYLOAD)));
    let large = large_allocations(|| {
        p.rt.block_on(p.node.hub().incoming(&conn, frame));
        answered(2);
    });
    assert!(large <= 5, "{large} payload-sized allocations");
}
