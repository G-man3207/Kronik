//! Durable control against actual files, including indeterminate replacement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::panic
)]

use std::io;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_otel::cursor::{Control, Cursors, Entry, Generation, Rewind};
use serde_json::json;

const A: Generation = [1; 16];
const B: Generation = [2; 16];
const C: Generation = [3; 16];

fn env() -> Env {
    Env::real(tokio::runtime::Handle::current())
}

fn entry(lsn: u64, generation: Generation) -> Entry {
    Entry {
        lsn,
        state: json!({"checkpoint": lsn}),
        control: Some(Control::new(generation)),
    }
}

#[tokio::test]
async fn unversioned_fixture_keeps_opaque_state_and_omits_absent_control() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = include_bytes!("golden/cursor-unversioned.json");
    std::fs::write(dir.path().join(Cursors::FILE), bytes).unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    let traces = cursors.get("traces").unwrap();
    assert_eq!(traces.lsn, 41);
    assert_eq!(traces.state, json!({"open": [], "kept": []}));
    assert_eq!(traces.generation(), [0; 16]);
    assert_eq!(traces.pending_rewind(), None);
    assert_eq!(traces.control, None);
    cursors.stabilize().await.unwrap();
    let actual: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(Cursors::FILE)).unwrap()).unwrap();
    let expected: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(actual, expected);
    let reopened = Cursors::load(env(), dir.path()).await.unwrap();
    assert_eq!(reopened.get("traces"), Some(traces));
    assert_eq!(reopened.get("audit").unwrap().lsn, 9);
}

#[tokio::test]
async fn control_is_strict_and_rewind_requests_validate_durable_position() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(Cursors::FILE);
    let valid: serde_json::Value =
        serde_json::from_slice(include_bytes!("golden/cursor-control-v1.json")).unwrap();
    let mut invalid = Vec::new();
    for (field, value) in [("version", json!(2)), ("extra", json!(true))] {
        let mut bad = valid.clone();
        bad["traces"]["control"][field] = value;
        invalid.push(bad);
    }
    for (field, value) in [
        ("to", json!(21)),
        ("through", json!(4)),
        ("generation", json!(([0u8; 16]))),
        ("extra", json!(true)),
    ] {
        let mut bad = valid.clone();
        bad["traces"]["control"]["rewind"][field] = value;
        invalid.push(bad);
    }
    let mut past_cursor = valid.clone();
    past_cursor["traces"]["control"]["rewind"]["to"] = json!(21);
    past_cursor["traces"]["control"]["rewind"]["through"] = json!(30);
    invalid.push(past_cursor);
    let mut missing = valid.clone();
    missing["traces"]["control"]
        .as_object_mut()
        .unwrap()
        .remove("version");
    invalid.push(missing);
    for bad in invalid {
        std::fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        let error = Cursors::load(env(), dir.path()).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{bad}");
    }
    std::fs::write(&path, serde_json::to_vec(&valid).unwrap()).unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    let before = std::fs::read(&path).unwrap();
    for (generation, to) in [([0; 16], 0), (B, 21)] {
        let error = cursors
            .request_rewind("traces", generation, to)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    let mut unsupported = entry(20, [0; 16]);
    unsupported.control.as_mut().unwrap().version = 2;
    assert_eq!(
        cursors
            .save("traces", unsupported)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[tokio::test]
async fn requests_merge_across_ack_race_and_restart_then_replay_clears_at_old_head() {
    let dir = tempfile::tempdir().unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    cursors.save("traces", entry(100, [0; 16])).await.unwrap();
    let stale = entry(110, [0; 16]);
    assert_eq!(
        cursors.request_rewind("traces", A, 40).await.unwrap(),
        Rewind {
            generation: A,
            to: 40,
            through: 100,
        }
    );
    let (request, ack) = tokio::join!(
        cursors.request_rewind("traces", B, 70),
        cursors.advance("traces", stale),
    );
    assert_eq!(request.unwrap().to, 40);
    ack.unwrap();
    let pending = Rewind {
        generation: B,
        to: 40,
        through: 110,
    };
    let saved = cursors.get("traces").unwrap();
    assert_eq!(saved.lsn, 110);
    assert_eq!(saved.generation(), [0; 16]);
    assert_eq!(saved.pending_rewind(), Some(pending));
    drop(cursors);
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    assert_eq!(cursors.get("traces"), Some(saved));

    let before = std::fs::read(dir.path().join(Cursors::FILE)).unwrap();
    assert_eq!(
        cursors
            .advance("traces", entry(41, B))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        std::fs::read(dir.path().join(Cursors::FILE)).unwrap(),
        before
    );
    let cut = cursors.advance("traces", entry(40, B)).await.unwrap();
    assert_eq!(cut.pending_rewind(), Some(pending));
    assert_eq!(cut.generation(), B);
    assert_eq!(cursors.get("traces"), Some(cut.clone()));
    assert_eq!(
        cursors
            .advance("traces", entry(111, [0; 16]))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(cursors.get("traces"), Some(cut));

    // A second request during replay keeps the first head, even below it.
    let pending = cursors.request_rewind("traces", C, 10).await.unwrap();
    assert_eq!(
        pending,
        Rewind {
            generation: C,
            to: 10,
            through: 110
        }
    );
    let mut old_ack = entry(110, B);
    old_ack.control.as_mut().unwrap().rewind = Some(Rewind {
        generation: B,
        to: 40,
        through: 110,
    });
    let old_ack = cursors.advance("traces", old_ack).await.unwrap();
    assert_eq!(old_ack.pending_rewind(), Some(pending));
    assert_eq!(old_ack.generation(), B);
    let cut = cursors.advance("traces", entry(10, C)).await.unwrap();
    assert_eq!(cut.pending_rewind(), Some(pending));
    assert_eq!(
        cursors
            .advance("traces", entry(110, B))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let almost = cursors.advance("traces", entry(109, C)).await.unwrap();
    assert_eq!(almost.pending_rewind(), Some(pending));
    let done = cursors.advance("traces", entry(110, C)).await.unwrap();
    assert_eq!(done.pending_rewind(), None);
    assert_eq!(done.generation(), C);
    let reopened = Cursors::load(env(), dir.path()).await.unwrap();
    assert_eq!(reopened.get("traces"), Some(done));
    assert_eq!(
        reopened
            .advance("traces", entry(111, B))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        reopened
            .advance("traces", entry(109, C))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        reopened
            .request_rewind("traces", C, 0)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[tokio::test]
async fn exact_save_can_replace_control_and_clamp_state_for_restore() {
    let dir = tempfile::tempdir().unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    cursors.save("traces", entry(100, B)).await.unwrap();
    cursors.request_rewind("traces", C, 40).await.unwrap();
    let replacement = Entry {
        lsn: 20,
        state: serde_json::Value::Null,
        control: None,
    };
    cursors.save("traces", replacement.clone()).await.unwrap();
    assert_eq!(cursors.get("traces"), Some(replacement.clone()));
    let reopened = Cursors::load(env(), dir.path()).await.unwrap();
    assert_eq!(reopened.get("traces"), Some(replacement));
}

#[tokio::test]
async fn empty_stream_rewind_and_zero_length_replay_are_durable() {
    let dir = tempfile::tempdir().unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    let request = cursors.request_rewind("audit", A, 0).await.unwrap();
    assert_eq!(
        request,
        Rewind {
            generation: A,
            to: 0,
            through: 0
        }
    );
    let restored = Cursors::load(env(), dir.path()).await.unwrap();
    let saved = restored.get("audit").unwrap();
    assert_eq!(saved.generation(), [0; 16]);
    assert_eq!(saved.pending_rewind(), Some(request));
    let done = restored.advance("audit", entry(0, A)).await.unwrap();
    assert_eq!(done.pending_rewind(), None);
    assert_eq!(done.generation(), A);
}

#[derive(Clone)]
struct Faults {
    point: Arc<AtomicU8>,
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl Faults {
    fn event(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }

    fn inject(&self, point: u8) -> io::Result<()> {
        if self
            .point
            .compare_exchange(point, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Err(io::Error::other("injected cursor I/O failure"))
        } else {
            Ok(())
        }
    }
}

/// Real files that fail once at the point `Faults::point` holds, which
/// is then cleared: 1 `open`, 2 `write_at`, 3 `sync_data`, 4 `rename`
/// before it renames, 5 `rename` after it renamed, 6 `sync_dir`.
/// `sync_data`, `rename` and `sync_dir` are recorded in `Faults::events`
/// as `file_sync`, `rename` and `dir_sync`.
fn fault_env() -> (Env, Faults) {
    let mut env = env();
    let faults = Faults {
        point: Arc::new(AtomicU8::new(0)),
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let real = env.fs.clone();
    let hook = faults.clone();
    env.fs = hooked(real.clone(), move |call| {
        let point = match call {
            FsCall::Open(..) => 1,
            FsCall::WriteAt { .. } => 2,
            FsCall::SyncData(_) => {
                hook.event("file_sync");
                3
            }
            FsCall::Rename { .. } => {
                hook.event("rename");
                4
            }
            FsCall::SyncDir(_) => {
                hook.event("dir_sync");
                6
            }
            _ => return Then::Forward,
        };
        if let Err(e) = hook.inject(point) {
            return Then::Fail(e);
        }
        if let FsCall::Rename { from, to } = call
            && let Err(e) = hook.inject(5)
        {
            // Point 5: rename for real, then fail. `hooked` does not
            // rename again when the `Wait` future fails.
            let (real, from, to) = (real.clone(), from.clone(), to.clone());
            return Then::Wait(Box::pin(async move {
                real.rename(from, to).await?;
                Err(e)
            }));
        }
        Then::Forward
    });
    (env, faults)
}

#[tokio::test]
async fn failed_save_request_and_advance_never_publish_through_another_stream() {
    for point in 1..=6 {
        let dir = tempfile::tempdir().unwrap();
        let (env, faults) = fault_env();
        let cursors = Cursors::load(env.clone(), dir.path()).await.unwrap();
        cursors.save("traces", entry(100, [0; 16])).await.unwrap();
        cursors.save("audit", entry(7, [0; 16])).await.unwrap();
        for operation in 0..3 {
            let before = cursors.get("traces").unwrap();
            faults.point.store(point, Ordering::SeqCst);
            let failed = match operation {
                0 => cursors.save("traces", entry(101, [0; 16])).await,
                1 => cursors.request_rewind("traces", A, 40).await.map(|_| ()),
                _ => cursors.advance("traces", entry(40, A)).await.map(|_| ()),
            };
            assert!(failed.is_err(), "point {point}, operation {operation}");
            assert_eq!(cursors.get("traces"), Some(before.clone()));
            assert_eq!(cursors.get("audit").unwrap().lsn, 7);
            cursors.save("audit", entry(7, [0; 16])).await.unwrap();
            let restored = Cursors::load(env.clone(), dir.path()).await.unwrap();
            assert_eq!(restored.get("traces"), Some(before));
            assert_eq!(restored.get("audit").unwrap().lsn, 7);
            if operation == 1 {
                cursors.request_rewind("traces", A, 40).await.unwrap();
            }
        }
    }
}

/// Streams that acknowledge records at the same time share each manifest
/// replacement and its fsyncs: eight streams of 25 records each take one
/// round per record, not one per stream and record (#2065). Every file
/// system call yields first, as a real fsync would, so that the other
/// streams queue their changes while a replacement runs.
#[tokio::test]
async fn concurrent_streams_share_manifest_replacements() {
    const STREAMS: usize = 8;
    const RECORDS: u64 = 25;
    let dir = tempfile::tempdir().unwrap();
    let mut env = env();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = calls.clone();
    env.fs = hooked(env.fs.clone(), move |call| {
        seen.lock().unwrap().push(call.clone());
        Then::Wait(Box::pin(async {
            tokio::task::yield_now().await;
            Ok(())
        }))
    });
    let cursors = Arc::new(Cursors::load(env.clone(), dir.path()).await.unwrap());
    let tasks: Vec<_> = (0..STREAMS)
        .map(|stream| {
            let cursors = cursors.clone();
            tokio::spawn(async move {
                let name = format!("events-{stream}");
                for lsn in 1..=RECORDS {
                    cursors.advance(&name, entry(lsn, [0; 16])).await.unwrap();
                }
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    let calls = calls.lock().unwrap().clone();
    let count = |call: fn(&FsCall) -> bool| calls.iter().filter(|seen| call(seen)).count();
    let replacements = count(|call| matches!(call, FsCall::Rename { .. }));
    assert!(
        replacements <= RECORDS as usize + 1,
        "{replacements} replacements for {STREAMS} streams of {RECORDS} records"
    );
    assert_eq!(
        count(|call| matches!(call, FsCall::SyncData(_))),
        replacements
    );
    assert_eq!(
        count(|call| matches!(call, FsCall::SyncDir(_))),
        replacements
    );
    let restored = Cursors::load(env, dir.path()).await.unwrap();
    for stream in 0..STREAMS {
        assert_eq!(
            restored.get(&format!("events-{stream}")),
            Some(entry(RECORDS, [0; 16]))
        );
    }
}

/// A change its round cannot apply fails alone, and a later change of the
/// same stream in that round builds on the earlier ones.
#[tokio::test]
async fn a_stale_change_fails_alone_in_a_shared_round() {
    let dir = tempfile::tempdir().unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    cursors.save("audit", entry(10, [0; 16])).await.unwrap();
    let (traces, stale, audit, rewind) = tokio::join!(
        cursors.advance("traces", entry(5, [0; 16])),
        cursors.advance("audit", entry(9, [0; 16])),
        cursors.advance("audit", entry(11, [0; 16])),
        cursors.request_rewind("audit", A, 4),
    );
    assert_eq!(traces.unwrap().lsn, 5);
    assert_eq!(stale.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(audit.unwrap().lsn, 11);
    let rewind = rewind.unwrap();
    assert_eq!(
        rewind,
        Rewind {
            generation: A,
            to: 4,
            through: 11
        }
    );
    let restored = Cursors::load(env(), dir.path()).await.unwrap();
    assert_eq!(restored.get("traces").unwrap().lsn, 5);
    let durable = restored.get("audit").unwrap();
    assert_eq!(durable.lsn, 11);
    assert_eq!(durable.pending_rewind(), Some(rewind));
}

#[tokio::test]
async fn failed_temporary_unlink_leaves_cache_and_other_stream_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let cursors = Cursors::load(env(), dir.path()).await.unwrap();
    cursors.save("traces", entry(10, [0; 16])).await.unwrap();
    let temporary = dir.path().join("export.json.tmp");
    std::fs::create_dir(&temporary).unwrap();
    assert!(cursors.save("traces", entry(20, [0; 16])).await.is_err());
    assert_eq!(cursors.get("traces").unwrap().lsn, 10);
    std::fs::remove_dir(temporary).unwrap();
    cursors.save("audit", entry(3, [0; 16])).await.unwrap();
    let restored = Cursors::load(env(), dir.path()).await.unwrap();
    assert_eq!(restored.get("traces").unwrap().lsn, 10);
    assert_eq!(restored.get("traces").unwrap().state["checkpoint"], 10);
    assert_eq!(restored.get("audit").unwrap().lsn, 3);
}

#[cfg(unix)]
#[tokio::test]
async fn stabilization_reselects_chosen_reference_on_fresh_inode_before_generation_reuse() {
    use std::os::unix::fs::MetadataExt;

    for point in [5, 6] {
        let dir = tempfile::tempdir().unwrap();
        let (env, faults) = fault_env();
        let cursors = Cursors::load(env.clone(), dir.path()).await.unwrap();
        let selected = dir.path().join("trace-state.0");
        let staged = dir.path().join("trace-state.1");
        std::fs::write(&selected, b"selected generation").unwrap();
        std::fs::write(&staged, b"staged generation").unwrap();
        let chosen = Entry {
            lsn: 1,
            state: json!({"file": "trace-state.0"}),
            control: None,
        };
        let candidate = Entry {
            lsn: 2,
            state: json!({"file": "trace-state.1"}),
            control: None,
        };
        cursors.save("traces", chosen.clone()).await.unwrap();
        faults.point.store(point, Ordering::SeqCst);
        assert!(cursors.save("traces", candidate.clone()).await.is_err());
        assert_eq!(cursors.get("traces"), Some(chosen.clone()));
        let manifest = dir.path().join(Cursors::FILE);
        let staged_inode = std::fs::File::open(&manifest).unwrap();
        let staged_bytes = std::fs::read(&manifest).unwrap();
        let observed = Cursors::load(env.clone(), dir.path()).await.unwrap();
        assert_eq!(observed.get("traces"), Some(candidate));
        faults.events.lock().unwrap().clear();
        cursors.stabilize().await.unwrap();
        assert_eq!(
            *faults.events.lock().unwrap(),
            ["file_sync", "rename", "dir_sync"]
        );
        assert_ne!(
            staged_inode.metadata().unwrap().ino(),
            std::fs::metadata(&manifest).unwrap().ino()
        );
        // The displaced inode is untouched; stabilization did not fsync it in place.
        let mut old = staged_inode;
        let mut old_bytes = Vec::new();
        std::io::Read::read_to_end(&mut old, &mut old_bytes).unwrap();
        assert_eq!(old_bytes, staged_bytes);
        std::fs::write(&staged, b"reused generation, no longer staged").unwrap();
        let restored = Cursors::load(env, dir.path()).await.unwrap();
        let durable = restored.get("traces").unwrap();
        assert_eq!(durable, chosen);
        let selected_path = dir.path().join(durable.state["file"].as_str().unwrap());
        assert_eq!(
            std::fs::read(selected_path).unwrap(),
            b"selected generation"
        );
    }
}

#[tokio::test]
async fn failed_stabilization_keeps_chosen_cache_and_can_reselect_on_fresh_retry() {
    let dir = tempfile::tempdir().unwrap();
    let (env, faults) = fault_env();
    let cursors = Cursors::load(env.clone(), dir.path()).await.unwrap();
    let chosen = entry(1, [0; 16]);
    cursors.save("traces", chosen.clone()).await.unwrap();
    faults.point.store(6, Ordering::SeqCst);
    assert!(cursors.save("traces", entry(2, [0; 16])).await.is_err());
    faults.point.store(3, Ordering::SeqCst);
    assert!(cursors.stabilize().await.is_err());
    assert_eq!(cursors.get("traces"), Some(chosen.clone()));
    cursors.stabilize().await.unwrap();
    let reopened = Cursors::load(env, dir.path()).await.unwrap();
    assert_eq!(reopened.get("traces"), Some(chosen));
}

#[tokio::test]
async fn inactive_refuses_every_write_and_preserves_unknown_corrupt_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(Cursors::FILE);
    let corrupt = b"{unknown and truncated export state";
    std::fs::write(&path, corrupt).unwrap();
    assert_eq!(
        Cursors::load(env(), dir.path()).await.err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    let cursors = Cursors::inactive(env(), dir.path());
    assert_eq!(cursors.get("traces"), None);
    assert_eq!(
        cursors
            .save("traces", entry(0, [0; 16]))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        cursors
            .request_rewind("traces", A, 0)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        cursors
            .advance("traces", entry(0, [0; 16]))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        cursors.stabilize().await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(std::fs::read(path).unwrap(), corrupt);
    assert!(!dir.path().join("export.json.tmp").exists());
}
