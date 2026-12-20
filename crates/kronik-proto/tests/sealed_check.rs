//! Whether an input holds a sealed value is read in place (#2149). History,
//! turn and trace reads ask it of every turn they show, so a check that
//! copied the input copied every payload it was about to summarize.

// A global allocator is `unsafe` to implement. This one counts the calls
// and forwards each to the system allocator; it serves this test binary.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use kronik_proto::log::v1 as pb;
use kronik_proto::sealables::input_sealed;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call is forwarded to the system allocator with the
// caller's pointer, layout and size.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        // SAFETY: as the impl says.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the impl says.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        // SAFETY: as the impl says.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The heap allocations made while `f` runs.
fn allocated(f: impl FnOnce()) -> usize {
    let before = ALLOCATIONS.load(Relaxed);
    f();
    ALLOCATIONS.load(Relaxed) - before
}

const PAYLOAD: usize = 1 << 20;

fn plain() -> pb::Sealable {
    pb::Sealable::new_plain(Some("u".into()), vec![b'x'; PAYLOAD])
}

fn sealed() -> pb::Sealable {
    pb::Sealable {
        subject: Some("u".into()),
        value: Some(pb::sealable::Value::Sealed(pb::Sealed {
            key_version: 1,
            nonce: vec![0; 24],
            ciphertext: vec![b'x'; PAYLOAD],
        })),
    }
}

/// An HTTP request, a message and a frame whose large payload is
/// `payload`, the last value the check reads; every other value is plain.
fn inputs(payload: fn() -> pb::Sealable) -> [(&'static str, pb::Input); 3] {
    use pb::input::Kind;
    let small = |v: &str| Some(pb::Sealable::new_plain(Some("u".into()), v));
    let http = pb::HttpInput {
        sealed_path: small("/users/42"),
        sealed_query: small("q=1"),
        params: vec![pb::Param {
            name: "id".into(),
            value: String::new(),
            sealed_value: small("42"),
        }],
        headers: (0..32)
            .map(|i| pb::Header {
                name: format!("x-{i}"),
                value: small("value"),
            })
            .collect(),
        body: Some(pb::Body {
            value: Some(pb::body::Value::Inline(payload())),
        }),
        ..Default::default()
    };
    let message = pb::MessageInput {
        msg: Some(pb::Message {
            body: Some(payload()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let frame = pb::ConnectionInput {
        event: Some(pb::connection_input::Event::Frame(pb::ConnectionFrame {
            seq: 0,
            frame: Some(pb::Frame {
                data: Some(payload()),
                ..Default::default()
            }),
        })),
        ..Default::default()
    };
    [
        ("http", Kind::Http(http)),
        ("message", Kind::Message(message)),
        ("frame", Kind::Connection(frame)),
    ]
    .map(|(what, kind)| (what, pb::Input { kind: Some(kind) }))
}

#[test]
fn checking_a_large_input_for_a_sealed_value_allocates_nothing() {
    for (payload, want) in [(plain as fn() -> pb::Sealable, false), (sealed, true)] {
        for (what, input) in inputs(payload) {
            let mut got = !want;
            assert_eq!(allocated(|| got = input_sealed(&input)), 0, "{what}");
            assert_eq!(got, want, "{what}");
        }
    }
}
