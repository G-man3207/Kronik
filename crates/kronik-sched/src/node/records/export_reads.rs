//! Issue #243: an export page deep in a segment must not CRC-walk the prefix.
use super::*;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_core::env::{BoxFuture, Env, Spawner};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "export-read".into(),
        reason: "prefix walk".into(),
        wall_time_ms: 1,
    }
}

struct Hit {
    segment: u64,
    offset: u64,
}

/// The start a `.seg` file is named after; `None` for any other file.
fn segment_start(path: &Path) -> Option<u64> {
    if path.extension()? != "seg" {
        return None;
    }
    path.file_stem()?.to_str()?.parse().ok()
}

async fn append_n(node: &Arc<Node>, n: u32) {
    let auth = node.local_operator_authority().unwrap();
    let slots = Arc::new(tokio::sync::Semaphore::new(256));
    let mut joins = Vec::with_capacity(n as usize);
    for i in 0..n {
        let permit = slots.clone().acquire_owned().await.unwrap();
        let node = node.clone();
        let env = node.env().clone();
        let auth = auth.clone();
        joins.push(env.spawn("test-append", async move {
            let _permit = permit;
            node.record_audit_event_authorized(
                "test.export.read",
                &i.to_string(),
                std::collections::BTreeMap::new(),
                audit(),
                auth,
            )
            .await
            .unwrap()
        }));
    }
    for join in joins {
        join.await.unwrap();
    }
}

#[tokio::test]
async fn a_page_100_000_records_into_a_segment_does_not_read_the_prefix() {
    const DEEP: u64 = 100_000;
    const BATCH: usize = 500;
    let data = tempfile::tempdir().unwrap();
    let real = Env::real(tokio::runtime::Handle::current());
    let armed = Arc::new(AtomicBool::new(false));
    let node_slot: Arc<OnceLock<Arc<Node>>> = Arc::new(OnceLock::new());
    let hits = Arc::new(Mutex::new(Vec::new()));
    let opens = Arc::new(Mutex::new(Vec::new()));
    let lock_held = Arc::new(AtomicBool::new(false));
    let env = Env {
        // Real files. While `armed`: segment opens go to `opens`, segment
        // reads to `hits`, and a read under the node's snapshot lock sets
        // `lock_held`.
        fs: hooked(real.fs.clone(), {
            let (armed, node_slot, hits) = (armed.clone(), node_slot.clone(), hits.clone());
            let (opens, lock_held) = (opens.clone(), lock_held.clone());
            move |call| {
                if !armed.load(Ordering::SeqCst) {
                    return Then::Forward;
                }
                match call {
                    FsCall::Open(path, _) => {
                        if let Some(start) = segment_start(path) {
                            opens.lock().unwrap().push(start);
                        }
                    }
                    FsCall::ReadAt { path, offset, .. } => {
                        if let Some(segment) = segment_start(path) {
                            hits.lock().unwrap().push(Hit {
                                segment,
                                offset: *offset,
                            });
                            if let Some(node) = node_slot.get()
                                && node.snapshot_lock.try_lock().is_err()
                            {
                                lock_held.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                    _ => {}
                }
                Then::Forward
            }
        }),
        ..real
    };
    let node = crate::start_local(
        env,
        data.path(),
        NodeConfig {
            // 100_000 small records stay in the segment after the one roll.
            segment_max_bytes: Some(32 << 20),
            group_commit_window: Some(Duration::from_millis(2)),
            ..NodeConfig::default()
        },
    )
    .await
    .unwrap();
    assert!(node_slot.set(node.clone()).is_ok());
    let auth = node.local_operator_authority().unwrap();
    node.record_audit_event_authorized(
        "test.export.read",
        &"x".repeat(32 << 20),
        std::collections::BTreeMap::new(),
        audit(),
        auth,
    )
    .await
    .unwrap();
    append_n(&node, (DEEP + BATCH as u64) as u32).await;

    let starts = node.reader().starts().await.unwrap();
    assert!(
        starts.len() >= 2,
        "one oversized record should have rolled an earlier segment: {starts:?}"
    );
    let active = *starts.last().unwrap();
    let mut cursor = 0;
    let mut resume = None;
    loop {
        let reader = node.capture_export_reader(resume).await.unwrap();
        let page_start = cursor + 1;
        let deep = page_start >= active + DEEP - 1;
        if deep {
            hits.lock().unwrap().clear();
            opens.lock().unwrap().clear();
            lock_held.store(false, Ordering::SeqCst);
            armed.store(true, Ordering::SeqCst);
        }
        let page = reader
            .local_export_page(cursor, BATCH, 4 << 20)
            .await
            .unwrap();
        if deep {
            armed.store(false, Ordering::SeqCst);
            let floor = resume
                .expect("the deep page resumes at a file offset")
                .offset;
            let header = 24 + node.branch().len() as u64;
            let seen = hits.lock().unwrap();
            assert!(
                seen.iter().all(|hit| {
                    hit.segment >= active && (hit.offset < header || hit.offset >= floor)
                }),
                "a page at lsn {page_start} read the prefix or an earlier segment"
            );
            assert!(
                opens.lock().unwrap().iter().all(|start| *start >= active),
                "the deep page opened an earlier segment"
            );
            let reads = seen.len() as u64;
            let records = page.records.len() as u64;
            assert!(
                reads <= records * 2 + 32,
                "a page of {records} new records took {reads} read_ats"
            );
            assert!(
                !lock_held.load(Ordering::SeqCst),
                "snapshot lock held across the read"
            );
            assert!(!page.records.is_empty(), "the deep page was empty");
            break;
        }
        assert!(
            !page.records.is_empty(),
            "export ended at cursor {cursor} before a page {DEEP} records into segment {active}"
        );
        let last = &page.records.last().unwrap().1;
        resume = Some(ExportResume::after(last));
        cursor = last.lsn;
    }
}

/// #1533: a reader captured at a resume still reads the retained records
/// before it, as the trace exporter's resend lookup and rewind do, and a
/// page there opens only the segments it reads.
#[tokio::test]
async fn a_page_before_the_resume_reads_and_opens_only_its_segment() {
    let data = tempfile::tempdir().unwrap();
    let real = Env::real(tokio::runtime::Handle::current());
    let armed = Arc::new(AtomicBool::new(false));
    let opens = Arc::new(Mutex::new(Vec::new()));
    let env = Env {
        fs: hooked(real.fs.clone(), {
            let (armed, opens) = (armed.clone(), opens.clone());
            move |call| {
                if armed.load(Ordering::SeqCst)
                    && let FsCall::Open(path, _) = call
                    && let Some(start) = segment_start(path)
                {
                    opens.lock().unwrap().push(start);
                }
                Then::Forward
            }
        }),
        ..real
    };
    let node = crate::start_local(
        env,
        data.path(),
        NodeConfig {
            segment_max_bytes: Some(4096),
            ..NodeConfig::default()
        },
    )
    .await
    .unwrap();
    append_n(&node, 200).await;
    let starts = node.reader().starts().await.unwrap();
    assert!(starts.len() >= 3, "{starts:?}");

    let full = node.capture_system_export_reader().await.unwrap();
    let mut all = Vec::new();
    loop {
        let after = all.last().map_or(0, |(_, c): &(_, Committed)| c.lsn);
        let page = full.local_export_page(after, 64, 4 << 20).await.unwrap();
        if page.records.is_empty() {
            break;
        }
        all.extend(page.records);
    }
    let resume = ExportResume::after(&all.last().unwrap().1);
    let resumed = node.capture_export_reader(Some(resume)).await.unwrap();
    assert_eq!(resumed.point(), full.point());

    // One record in the second segment: only that segment is opened.
    let (_, target) = all
        .iter()
        .find(|(_, c)| c.pos.segment == starts[1])
        .unwrap();
    armed.store(true, Ordering::SeqCst);
    let page = resumed
        .local_export_page(target.lsn - 1, 1, 4 << 20)
        .await
        .unwrap();
    armed.store(false, Ordering::SeqCst);
    assert_eq!(page.retention_gap, None);
    assert_eq!(page.scanned_through, target.lsn);
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].1.record, target.record);
    assert_eq!(*opens.lock().unwrap(), vec![starts[1]]);

    // Every page from the start reads what the full reader read.
    let mut again = Vec::new();
    loop {
        let after = again.last().map_or(0, |(_, c): &(_, Committed)| c.lsn);
        let page = resumed.local_export_page(after, 64, 4 << 20).await.unwrap();
        if page.records.is_empty() {
            break;
        }
        again.extend(page.records);
    }
    assert_eq!(again.len(), all.len());
    for ((source, got), (want_source, want)) in again.iter().zip(&all) {
        assert_eq!(
            (source, got.lsn, &got.record),
            (want_source, want.lsn, &want.record)
        );
    }
}

struct CaptureIo {
    real: Arc<dyn Spawner>,
    node: OnceLock<Weak<Node>>,
    roots: AtomicU64,
    listings: AtomicU64,
}

impl CaptureIo {
    fn assert_unlocked(&self) {
        let node = self.node.get().unwrap().upgrade().unwrap();
        assert!(node.deploy_lock.try_lock().is_ok());
        assert!(node.snapshot_lock.try_lock().is_ok());
    }
}

impl Spawner for CaptureIo {
    fn spawn(&self, name: &'static str, task: BoxFuture<'static, ()>) {
        self.real.spawn(name, task);
    }

    fn spawn_blocking(&self, name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) {
        if name == "native-record-reader-roots" {
            self.roots.fetch_add(1, Ordering::SeqCst);
        }
        if matches!(name, "native-record-reader-roots" | "export-prefix") {
            self.assert_unlocked();
        }
        self.real.spawn_blocking(name, job);
    }
}

/// #2064: a capture opens only the head's segment, and a page opens only the
/// segments of its own records. Catching up from an old cursor across
/// hundreds of segments, a reader per page as a follower takes, opens each
/// segment in the pages that read it, where every page opened every segment
/// from its cursor to the head.
#[tokio::test]
async fn a_catch_up_opens_each_segment_only_in_the_pages_that_read_it() {
    const PAGE: usize = 64;
    let data = tempfile::tempdir().unwrap();
    let real = Env::real(tokio::runtime::Handle::current());
    let armed = Arc::new(AtomicBool::new(false));
    let opens = Arc::new(Mutex::new(Vec::new()));
    let io = Arc::new(CaptureIo {
        real: real.spawner.clone(),
        node: OnceLock::new(),
        roots: AtomicU64::new(0),
        listings: AtomicU64::new(0),
    });
    let env = Env {
        spawner: io.clone(),
        fs: hooked(real.fs.clone(), {
            let (armed, opens, io) = (armed.clone(), opens.clone(), io.clone());
            move |call| {
                if armed.load(Ordering::SeqCst) {
                    io.assert_unlocked();
                    if let FsCall::ReadDir(dir) = call
                        && dir.ends_with("log")
                    {
                        io.listings.fetch_add(1, Ordering::SeqCst);
                    }
                    if let FsCall::Open(path, _) = call
                        && let Some(start) = segment_start(path)
                    {
                        opens.lock().unwrap().push(start);
                    }
                }
                Then::Forward
            }
        }),
        ..real
    };
    let node = crate::start_local(
        env,
        data.path(),
        NodeConfig {
            segment_max_bytes: Some(1),
            group_commit_window: Some(Duration::from_millis(2)),
            ..NodeConfig::default()
        },
    )
    .await
    .unwrap();
    io.node.set(Arc::downgrade(&node)).unwrap();
    for _ in 0..300 {
        append_n(&node, 3).await;
    }
    let starts = node.reader().starts().await.unwrap();
    assert!(starts.len() >= 200, "{} segments", starts.len());
    let mut all = Vec::new();
    node.reader()
        .read_while(1, node.applied_lsn(), |c| {
            all.push(c);
            Ok(true)
        })
        .await
        .unwrap();
    let head = all.last().unwrap().pos.segment;

    let (mut cursor, mut resume, mut pages, mut opened) = (0, None, 0, 0);
    let mut read = Vec::new();
    loop {
        armed.store(true, Ordering::SeqCst);
        let reader = node.capture_export_reader(resume).await.unwrap();
        let captured = std::mem::take(&mut *opens.lock().unwrap());
        let page = reader
            .local_export_page(cursor, PAGE, 4 << 20)
            .await
            .unwrap();
        armed.store(false, Ordering::SeqCst);
        let paged = std::mem::take(&mut *opens.lock().unwrap());
        assert_eq!(captured, vec![head], "the capture after lsn {cursor}");
        assert_eq!(page.retention_gap, None);
        let mut segments: Vec<u64> = page.records.iter().map(|(_, c)| c.pos.segment).collect();
        segments.dedup();
        assert_eq!(paged, segments, "the page after lsn {cursor}");
        let Some((_, last)) = page.records.last() else {
            break;
        };
        pages += 1;
        opened += paged.len();
        resume = Some(ExportResume::after(last));
        cursor = last.lsn;
        read.extend(
            page.records
                .into_iter()
                .map(|(_, c)| (c.lsn, c.pos, c.record)),
        );
    }
    let all: Vec<_> = all.into_iter().map(|c| (c.lsn, c.pos, c.record)).collect();
    assert_eq!(read, all);
    assert!(
        opened <= starts.len() + pages,
        "{pages} pages over {} segments opened {opened}",
        starts.len()
    );
    assert_eq!(io.listings.load(Ordering::SeqCst), 1);

    append_n(&node, 1).await;
    armed.store(true, Ordering::SeqCst);
    let (a, b) = tokio::join!(
        node.capture_export_reader(resume),
        node.capture_system_export_reader()
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.point(), b.point());
    let next = a.local_export_page(cursor, PAGE, 4 << 20).await.unwrap();
    assert_eq!(next.records[0].1.lsn, cursor + 1);
    assert!(next.records[0].1.pos.segment > head);
    assert_eq!(io.listings.load(Ordering::SeqCst), 2);

    kronik_log::delete_segment(node.reader().dir(), starts[0]).unwrap();
    let retained = node.capture_system_export_reader().await.unwrap();
    assert_eq!(retained.point().retained_from, starts[1]);
    let page = retained.page(0, 1, 4 << 20).await.unwrap();
    assert_eq!(page.retention_gap, Some((1, starts[1] - 1)));
    assert_eq!(page.records[0].1.lsn, starts[1]);
    assert_eq!(io.listings.load(Ordering::SeqCst), 3);
    assert_eq!(io.roots.load(Ordering::SeqCst), 1);
}
