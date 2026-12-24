//! Measure all heap allocations, including the blocking pool's file buffers.

#![cfg(target_os = "linux")]
// SAFETY: Only this test binary uses the forwarding allocator below.
#![allow(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_log::{Log, LogConfig, LogReader, segment_name};
use kronik_proto::{Record, log::v1::Policy};
use tokio::sync::{mpsc, oneshot};

static READ: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: The counters allocate nothing and System receives the original layout and pointer.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Relaxed);
        CALLS.fetch_add(1, Relaxed);
        // SAFETY: The caller supplied this layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: System allocated this pointer with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

async fn measure(case: &str, reader: &LogReader, lsn: u64, expected: &Record, size: u64) {
    for method in ["read", "lookup"] {
        READ.store(0, Relaxed);
        ALLOCATED.store(0, Relaxed);
        CALLS.store(0, Relaxed);
        let mut got = None;
        if method == "read" {
            reader
                .read(lsn, lsn, |entry| {
                    assert_eq!(entry.lsn, lsn);
                    got = Some(entry.record);
                    Ok(())
                })
                .await
                .unwrap();
        } else {
            got = reader.lookup(lsn).await.unwrap();
        }
        let read = READ.load(Relaxed);
        let allocated = ALLOCATED.load(Relaxed);
        let calls = CALLS.load(Relaxed);
        eprintln!(
            "{case} {method}({lsn}): {size} segment bytes, {read} bytes read, {allocated} heap bytes in {calls} allocations"
        );
        assert_eq!(got.as_ref(), Some(expected));
        assert!(read <= 28 + (64 << 10));
        assert!(allocated < 128 << 10 && calls < 128);
    }
}

#[tokio::test]
async fn point_reads_are_bounded_independently_of_segment_size() {
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs, |call| {
        if let FsCall::ReadAt { len, .. } = call {
            READ.fetch_add(*len, Relaxed);
        }
        Then::Forward
    });
    let target = Record::Policy(Policy {
        epoch: 42,
        ..Default::default()
    });
    let other = Record::Policy(Policy {
        epoch: 1,
        rules_toml: "x".repeat(16 << 10),
        ..Default::default()
    });
    for batches in [1, 64] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = LogConfig::new(dir.path().into(), "main");
        cfg.group_commit_window = Duration::ZERO;
        cfg.segment_max_bytes = u64::MAX;
        let (log, _) = Log::open(
            &env,
            cfg.clone(),
            mpsc::unbounded_channel().0,
            oneshot::channel().0,
        )
        .await
        .unwrap();
        let reader = LogReader::new(env.clone(), cfg.dir.clone(), "main").with_writer(&log);
        log.append(target.clone()).await.unwrap();
        for _ in 0..batches {
            log.append_all(vec![other.clone(); 64]).await.unwrap();
        }
        let lsn = log.append(target.clone()).await.unwrap();
        let path = dir.path().join(segment_name(1));
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size > batches << 20);
        measure("writer", &reader, lsn, &target, size).await;
        drop(log);
        let cold = LogReader::new(env.clone(), cfg.dir.clone(), "main");
        measure("first", &cold, 1, &target, size).await;
        assert_eq!(cold.lookup(lsn).await.unwrap(), Some(target.clone()));
        measure("verified", &cold, lsn, &target, size).await;
        cfg.segment_max_bytes = 1;
        let (log, _) = Log::open(&env, cfg, mpsc::unbounded_channel().0, oneshot::channel().0)
            .await
            .unwrap();
        let recovered = LogReader::new(env.clone(), dir.path().into(), "main").with_writer(&log);
        measure("recovered", &recovered, lsn, &target, size).await;
        log.append(target.clone()).await.unwrap();
        let closed = std::fs::metadata(path).unwrap().len();
        assert!(closed > size);
        measure("rolled", &recovered, lsn, &target, closed).await;
    }
}
