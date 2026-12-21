//! Count copies of retained inputs in the task calling `write_log` (#2263).

// The test allocator forwards every allocation to the system allocator.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_log::LogReader;
use kronik_sched::{NodeConfig, start_local};

use super::*;

/// An unusual size so a buffer for log I/O does not look like an input copy.
const BODY: usize = 64 * 1024 + 37;
thread_local! {
    static COPIED: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: Forwards the caller's layout and pointer unchanged to System.
// The counter is a const-initialized thread-local integer and cannot allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == BODY {
            COPIED.set(COPIED.get() + BODY);
        }
        // SAFETY: Same layout as the caller supplied.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: System allocated this pointer with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// SQL inputs in a no-PII fork stay in memory but are concealed on disk, so
/// recovering the log segment cannot be mistaken for copying the old turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_copies_no_logged_inputs() {
    let data = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let node = start_local(env.clone(), data.path(), NodeConfig::default())
        .await
        .unwrap();
    let auth = node.local_operator_authority().unwrap();
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/guests/notes.wasm"
    ))
    .unwrap();
    node.deploy(&wasm, pb::Audit::default(), false, auth.clone())
        .await
        .unwrap();
    let at = node.applied_lsn();
    let props = Proposals::open(node, data.path().to_path_buf()).unwrap();
    let id = "trial";
    let options = DiffOptions {
        mode: diff::Mode::Continuous,
        no_pii: true,
        ..Default::default()
    };
    let mut live = props
        .replay(
            id,
            at,
            at,
            &[],
            &options,
            1,
            None,
            false,
            false,
            None,
            auth.clone(),
        )
        .await
        .unwrap();
    let actor = ActorRef::parse("notes/a").unwrap();
    let message = |size| pb::Message {
        name: "count".into(),
        body: Some(pb::Sealable::new_plain(None, vec![b'x'; size])),
        ..Default::default()
    };
    let c = live.continuous.as_mut().unwrap();
    for n in 1..=4 {
        c.send(
            actor.clone(),
            message(BODY),
            format!("{n:032x}"),
            n,
            auth.clone(),
        )
        .await
        .unwrap();
    }
    props.write_log(id, &mut live).await.unwrap();
    let cursor = live.logged_to;
    COPIED.set(0);
    let mut turns = live.continuous.as_ref().unwrap().turns();
    assert_eq!(COPIED.replace(0), 4 * BODY);
    assert_eq!(turns.last().unwrap().lsn, cursor);

    props.write_log(id, &mut live).await.unwrap();
    assert_eq!(COPIED.replace(0), 0, "no new turns");
    assert_eq!(live.logged_to, cursor);
    let new = live
        .continuous
        .as_mut()
        .unwrap()
        .send(actor, message(1), format!("{:032x}", 5), 5, auth)
        .await
        .unwrap();
    assert_eq!(new.lsn, cursor + 1);
    turns.push(new);
    COPIED.set(0);
    props.write_log(id, &mut live).await.unwrap();
    assert_eq!(COPIED.get(), 0, "one new turn");
    assert_eq!(live.logged_to, cursor + 1);
    assert_eq!(live.continuous.as_ref().unwrap().turn_count(), turns.len());

    let mut expected: Vec<_> = (at + 1..).zip(live.head).collect();
    expected.extend(
        turns
            .iter()
            .map(|t| (t.lsn, Record::TurnRecord(shown_record(t)))),
    );
    let mut logged = Vec::new();
    LogReader::new(env, props.dir(id).join("log"), id)
        .read(at + 1, Lsn::MAX, |entry| {
            logged.push((entry.lsn, entry.record));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(logged, expected);
}
