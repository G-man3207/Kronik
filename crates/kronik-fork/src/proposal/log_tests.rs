//! Count copies of retained inputs when logging and staging fork turns.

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

async fn replay(data: &Path, id: &str, rebase: bool) -> (Proposals, Live, AuthLease) {
    let env = Env::real(tokio::runtime::Handle::current());
    let cfg = NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    let node = start_local(env, data, cfg).await.unwrap();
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
    let props = Proposals::open(node, data.to_path_buf()).unwrap();
    let options = DiffOptions {
        mode: diff::Mode::Continuous,
        no_pii: !rebase,
        ..Default::default()
    };
    let live = props
        .replay(
            id,
            at,
            at,
            &[],
            &options,
            1,
            None,
            false,
            rebase,
            None,
            auth.clone(),
        )
        .await
        .unwrap();
    (props, live, auth)
}

fn message(size: usize) -> pb::Message {
    pb::Message {
        name: "count".into(),
        body: Some(pb::Sealable::new_plain(None, vec![b'x'; size])),
        ..Default::default()
    }
}

/// SQL inputs in a no-PII fork stay in memory but are concealed on disk, so
/// recovering the log segment cannot be mistaken for copying the old turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_copies_no_logged_inputs() {
    let data = tempfile::tempdir().unwrap();
    let id = "trial";
    let (props, mut live, auth) = replay(data.path(), id, false).await;
    let at = live.index.fork_lsn;
    let actor = ActorRef::parse("notes/a").unwrap();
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
    LogReader::new(props.node.env().clone(), props.dir(id).join("log"), id)
        .read(at + 1, Lsn::MAX, |entry| {
            logged.push((entry.lsn, entry.record));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(logged, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staging_copies_no_staged_inputs() {
    let data = tempfile::tempdir().unwrap();
    let id = "r-trial";
    let (props, mut live, auth) = replay(data.path(), id, true).await;
    let at = live.index.fork_lsn;
    let epoch = props.node.epoch();
    let actor = ActorRef::parse("notes/a").unwrap();
    let c = live.continuous.as_mut().unwrap();
    for n in 1..=513 {
        c.send(
            actor.clone(),
            message(if n % 8 == 0 { BODY } else { 1 }),
            format!("{n:032x}"),
            n,
            auth.clone(),
        )
        .await
        .unwrap();
    }
    props
        .node
        .rebase_prepare(id, at, auth.clone())
        .await
        .unwrap();
    props
        .stage(id, &mut live, epoch, at, None, auth.clone())
        .await
        .unwrap();
    let staged = live.logged_to;
    assert_eq!(props.node.rebase_staged_to(id), Some(staged));
    COPIED.set(0);
    let mut turns = live.continuous.as_ref().unwrap().turns();
    assert_eq!(COPIED.replace(0), 64 * BODY);

    props
        .stage(id, &mut live, epoch, at, None, auth.clone())
        .await
        .unwrap();
    assert_eq!(COPIED.replace(0), 0, "no new turns");
    assert_eq!(props.node.rebase_staged_to(id), Some(staged));

    let logged: Vec<_> = turns.iter().map(|t| (t.lsn, shown_record(t))).collect();
    let mut changed = logged.clone();
    changed.last_mut().unwrap().1.logical_time_ms += 1;
    assert!(!props.matches_staged(&live, staged, changed));
    let mut reordered = logged.clone();
    reordered.swap(0, 1);
    assert!(!props.matches_staged(&live, staged, reordered));

    let new = live
        .continuous
        .as_mut()
        .unwrap()
        .send(
            actor,
            message(1),
            format!("{:032x}", 514),
            514,
            auth.clone(),
        )
        .await
        .unwrap();
    assert_eq!(new.lsn, staged + 1);
    turns.push(new);
    let bytes: u64 = turns
        .iter()
        .map(|t| kronik_sched::rebase_turn_bytes(id, &t.record))
        .sum();
    COPIED.set(0);
    assert_eq!(live.staging_bytes(id), bytes);
    assert_eq!(COPIED.replace(0), 0, "disk estimate");
    assert!(props.matches_staged(&live, staged, logged));
    assert_eq!(COPIED.get(), 0, "matching prefix");

    props.write_log(id, &mut live).await.unwrap();
    COPIED.set(0);
    props
        .stage(id, &mut live, epoch, at, None, auth)
        .await
        .unwrap();
    assert_eq!(COPIED.get(), 0, "one new turn");
    assert_eq!(props.node.rebase_staged_to(id), Some(staged + 1));

    let mut expected = turns.into_iter();
    props
        .node
        .reader()
        .read(at + 1, props.node.applied_lsn(), |entry| {
            if let Record::StateRebase(pb::StateRebase {
                rebase_id,
                part: Some(pb::state_rebase::Part::Turn(t)),
            }) = entry.record
            {
                assert_eq!(rebase_id, id);
                let turn = expected.next().unwrap();
                assert_eq!(t.fork_lsn, turn.lsn);
                assert_eq!(t.record, Some(turn.record));
            }
            Ok(())
        })
        .await
        .unwrap();
    assert!(expected.next().is_none());
}
