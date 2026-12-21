// Tests drive the writer from tokio tasks.
#![allow(clippy::disallowed_methods)]

use std::sync::Mutex as StdMutex;
use std::time::Duration;

use kronik_proto::log::v1 as pb;
use tokio::sync::oneshot;

use super::*;
use crate::{Committed, Log, LogReader};

fn policy(n: u32) -> Record {
    Record::Policy(pb::Policy {
        epoch: 1,
        rules_toml: format!("rule {n}"),
        ..Default::default()
    })
}

fn cfg(dir: &std::path::Path, segment_max_bytes: u64) -> LogConfig {
    let mut cfg = LogConfig::new(dir.join("log"), "main");
    cfg.group_commit_window = Duration::ZERO;
    cfg.segment_max_bytes = segment_max_bytes;
    cfg
}

/// Records what the writer reserves and fsyncs.
#[derive(Default)]
struct Hook {
    reserved: StdMutex<Vec<(Lsn, u64, Bytes)>>,
    persisted: StdMutex<Lsn>,
    refuse: std::sync::atomic::AtomicBool,
    /// The next batch waits for this outcome.
    outcome: StdMutex<Option<oneshot::Receiver<Stop>>>,
}

impl Replication for Hook {
    fn reserve(
        &self,
        first: Lsn,
        count: u64,
        entries: Bytes,
    ) -> BoxFuture<'static, Result<Reservation, Stop>> {
        let refuse = self.refuse.load(std::sync::atomic::Ordering::SeqCst);
        if !refuse {
            self.reserved.lock().unwrap().push((first, count, entries));
        }
        let outcome = self.outcome.lock().unwrap().take();
        Box::pin(async move {
            if let Some(outcome) = outcome {
                Err(outcome.await.unwrap())
            } else if refuse {
                Err(Stop::LostLeadership("not the leader".into()))
            } else {
                Ok(Reservation::Append)
            }
        })
    }
    fn persisted(&self, last: Lsn) {
        *self.persisted.lock().unwrap() = last;
    }
}

/// The writer cannot hand a promotion's LSN to the next term if it has
/// already reserved other records in the same batch.
#[tokio::test]
async fn a_configuration_is_reserved_alone_between_ordinary_records() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let hook = Arc::new(Hook::default());
    let (commit_tx, commit_rx) = mpsc::unbounded_channel();
    let mut c = cfg(dir.path(), 64 << 20);
    c.replication = Some(Replicated::new(hook.clone(), commit_rx));
    let (tx, mut applied) = mpsc::unbounded_channel();
    let (log, _) = Log::open(&env, c, tx, oneshot::channel().0).await.unwrap();
    let records = vec![
        policy(1),
        Record::ClusterConfig(pb::ClusterConfig {
            voters: vec![1, 2],
            learners: vec![],
        }),
        policy(2),
        policy(3),
    ];
    let write = log.append_all(records.clone());
    let commit = async {
        while *hook.persisted.lock().unwrap() < 4 {
            tokio::task::yield_now().await;
        }
        commit_tx.send(Ok(4)).unwrap();
    };
    let (last, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(write, commit)
    })
    .await
    .unwrap();
    assert_eq!(last.unwrap(), Some(4));
    let batches: Vec<_> = hook
        .reserved
        .lock()
        .unwrap()
        .iter()
        .map(|(lsn, count, _)| (*lsn, *count))
        .collect();
    assert_eq!(batches, [(1, 1), (2, 1), (3, 2)]);
    for record in records {
        assert_eq!(applied.recv().await.unwrap().record, record);
    }
}

#[tokio::test]
async fn a_leader_acknowledges_and_applies_only_what_committed() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let hook = Arc::new(Hook::default());
    let (commit_tx, commit_rx) = mpsc::unbounded_channel();
    let mut c = cfg(dir.path(), 64 << 20);
    c.replication = Some(Replicated::new(hook.clone(), commit_rx));
    let (tx, mut applied) = mpsc::unbounded_channel::<Committed>();
    let (ftx, frx) = oneshot::channel();
    let (log, _) = Log::open(&env, c, tx, ftx).await.unwrap();

    let a = tokio::spawn({
        let log = log.clone();
        async move { log.append_all(vec![policy(1), policy(2)]).await }
    });
    // Written and fsynced, but not acknowledged or applied yet.
    for _ in 0..100 {
        if *hook.persisted.lock().unwrap() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(*hook.persisted.lock().unwrap(), 2);
    assert_eq!(log.committed_head(), 0);
    assert!(applied.try_recv().is_err());
    assert!(!a.is_finished());
    let (first, count, bytes) = hook.reserved.lock().unwrap()[0].clone();
    assert_eq!((first, count), (1, 2));
    assert_eq!(envelopes_valid(1, &bytes).unwrap(), 2);

    let barrier = tokio::spawn({
        let log = log.clone();
        async move { log.barrier().await }
    });
    commit_tx.send(Ok(1)).unwrap();
    assert_eq!(applied.recv().await.unwrap().lsn, 1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!a.is_finished() && !barrier.is_finished());
    commit_tx.send(Ok(2)).unwrap();
    assert_eq!(a.await.unwrap().unwrap(), Some(2));
    assert_eq!(barrier.await.unwrap().unwrap(), 2);
    assert_eq!(applied.recv().await.unwrap().lsn, 2);
    assert_eq!(log.committed_head(), 2);

    // Leadership ends: what is held fails, and the writer stops fatally,
    // both with the class of the stop (#1179).
    let held = tokio::spawn({
        let log = log.clone();
        async move { log.append(policy(3)).await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let lost = Stop::LostLeadership("lost leadership".into());
    commit_tx.send(Err(lost.clone())).unwrap();
    let held = held.await.unwrap().unwrap_err();
    assert!(held.stop().is_lost_leadership(), "{held}");
    let late = log.append(policy(4)).await.unwrap_err();
    assert!(late.stop().is_lost_leadership(), "{late}");
    assert_eq!(frx.await.unwrap(), lost);
}

#[tokio::test]
async fn a_writer_that_may_not_reserve_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let hook = Arc::new(Hook::default());
    hook.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let (_commit_tx, commit_rx) = mpsc::unbounded_channel();
    let mut c = cfg(dir.path(), 64 << 20);
    c.replication = Some(Replicated::new(hook.clone(), commit_rx));
    let (tx, _applied) = mpsc::unbounded_channel::<Committed>();
    let (ftx, frx) = oneshot::channel();
    let (log, _) = Log::open(&env, c.clone(), tx, ftx).await.unwrap();
    let refused = log.append(policy(1)).await.unwrap_err();
    assert!(refused.stop().is_lost_leadership(), "{refused}");
    assert_eq!(
        frx.await.unwrap(),
        Stop::LostLeadership("the log may not append: not the leader".into())
    );
    let (replica, opened) = Replica::open(&env, c).await.unwrap();
    assert_eq!((replica.next_lsn(), opened.next_lsn), (1, 1));
}

/// #1999: a batch can wait for the end of a leadership transfer. What was
/// written before it and commits meanwhile is applied and answered at once,
/// and is not in doubt when the batch is refused, even in the same moment.
#[tokio::test]
async fn what_commits_while_the_next_batch_waits_is_answered() {
    for in_one_moment in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::real(tokio::runtime::Handle::current());
        let hook = Arc::new(Hook::default());
        let (commit_tx, commit_rx) = mpsc::unbounded_channel();
        let mut c = cfg(dir.path(), 64 << 20);
        c.replication = Some(Replicated::new(hook.clone(), commit_rx));
        let (tx, mut applied) = mpsc::unbounded_channel::<Committed>();
        let (log, _) = Log::open(&env, c, tx, oneshot::channel().0).await.unwrap();
        let append = |n| {
            let log = log.clone();
            tokio::spawn(async move { log.append(policy(n)).await })
        };
        let written = append(1);
        while *hook.persisted.lock().unwrap() < 1 {
            tokio::task::yield_now().await;
        }
        let (lost, outcome) = oneshot::channel();
        *hook.outcome.lock().unwrap() = Some(outcome);
        let waiting = append(2);
        while hook.reserved.lock().unwrap().len() < 2 {
            tokio::task::yield_now().await;
        }
        commit_tx.send(Ok(1)).unwrap();
        let mut written = std::pin::pin!(tokio::time::timeout(Duration::from_secs(5), written));
        if !in_one_moment {
            let answer = written
                .as_mut()
                .await
                .expect("an answer while a batch waits");
            assert_eq!(answer.unwrap().unwrap(), 1);
            assert_eq!(log.committed_head(), 1);
            assert!(!waiting.is_finished());
        }
        lost.send(Stop::LostLeadership("it went".into())).unwrap();
        if in_one_moment {
            assert_eq!(written.await.unwrap().unwrap().unwrap(), 1);
        }
        assert_eq!(applied.recv().await.unwrap().record, policy(1));
        let refused = waiting.await.unwrap().unwrap_err();
        assert!(refused.stop().is_lost_leadership(), "{refused}");
        assert!(applied.recv().await.is_none());
    }
}

#[tokio::test]
async fn a_follower_holds_the_leaders_entries_byte_for_byte() {
    let leader_dir = tempfile::tempdir().unwrap();
    let follower_dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let (tx, _rx) = mpsc::unbounded_channel();
    let (ftx, _frx) = oneshot::channel();
    let (log, _) = Log::open(&env, cfg(leader_dir.path(), 300), tx, ftx)
        .await
        .unwrap();
    for n in 1..=40 {
        log.append(policy(n)).await.unwrap();
    }
    // The follower copies through the reader, in uneven batches.
    let mut reader = EnvelopeReader::new(env.clone(), leader_dir.path().join("log"));
    let (mut replica, _) = Replica::open(&env, cfg(follower_dir.path(), 500))
        .await
        .unwrap();
    while replica.next_lsn() <= 40 {
        let from = replica.next_lsn();
        let (bytes, n) = reader.read(from, 40, 100, true).await.unwrap().unwrap();
        assert!(n >= 1);
        assert_eq!(replica.append(from, bytes).await.unwrap(), from + n - 1);
    }
    let read = |dir: PathBuf| {
        let env = env.clone();
        async move {
            let mut out = Vec::new();
            LogReader::new(env, dir, "main")
                .read(1, Lsn::MAX, |c| {
                    out.push((c.lsn, c.record));
                    Ok(())
                })
                .await
                .unwrap();
            out
        }
    };
    let a = read(leader_dir.path().join("log")).await;
    let b = read(follower_dir.path().join("log")).await;
    assert_eq!(a.len(), 40);
    assert_eq!(a, b);

    // A suffix that never committed goes, across segment boundaries, and
    // new entries follow it; a reopen sees exactly that.
    replica.truncate(13).await.unwrap();
    assert_eq!(replica.next_lsn(), 13);
    let (lsn, _) = replica.append_record(&policy(1000)).await.unwrap();
    assert_eq!(lsn, 13);
    drop(replica);
    let (replica, opened) = Replica::open(&env, cfg(follower_dir.path(), 500))
        .await
        .unwrap();
    assert_eq!((replica.next_lsn(), opened.truncated_bytes), (14, 0));
    let b = read(follower_dir.path().join("log")).await;
    assert_eq!(b.len(), 13);
    assert_eq!(b[..12], a[..12]);
    assert_eq!(b[12], (13, policy(1000)));

    // Entries that do not continue the log, or are damaged, are refused.
    let mut replica = replica;
    let mut buf = Vec::new();
    crate::encode_entry(20, &policy(1), &mut buf);
    assert!(replica.append(20, Bytes::from(buf.clone())).await.is_err());
    let mut bad = Vec::new();
    crate::encode_entry(14, &policy(1), &mut bad);
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(replica.append(14, Bytes::from(bad)).await.is_err());
    replica.truncate(1).await.unwrap();
    assert_eq!(replica.next_lsn(), 1);
    drop(replica);
    let (replica, _) = Replica::open(&env, cfg(follower_dir.path(), 500))
        .await
        .unwrap();
    assert_eq!(replica.next_lsn(), 1);
}

#[tokio::test]
async fn consecutive_raft_windows_check_each_envelope_once() {
    use kronik_core::env::test_fs::{FsCall, Then, hooked};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let mut env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 1);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    let mut entries = Vec::new();
    let mut windows = Vec::new();
    for first in (1..=8192).step_by(512) {
        let begin = entries.len();
        for lsn in first..first + 512 {
            encode_entry(lsn, &policy(lsn as u32), &mut entries);
        }
        windows.push((first, begin..entries.len()));
    }
    let entries = Bytes::from(entries);
    replica.append(1, entries.clone()).await.unwrap();
    let read = Arc::new(AtomicUsize::new(0));
    let bytes = read.clone();
    env.fs = hooked(env.fs, move |call| {
        if let FsCall::ReadAt { len, .. } = call {
            bytes.fetch_add(*len, Ordering::Relaxed);
        }
        Then::Forward
    });

    for closed in [false, true] {
        if closed {
            replica.append_record(&policy(8193)).await.unwrap();
        }
        let size = std::fs::metadata(c.dir.join(segment_name(1)))
            .unwrap()
            .len();
        let mut reader = EnvelopeReader::new(env.clone(), c.dir.clone());
        read.store(0, Ordering::Relaxed);
        crate::PARSED_ENTRIES.set(0);
        for (first, range) in &windows {
            let (got, count) = reader
                .read(*first, first + 511, 8 << 20, true)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(count, 512);
            assert_eq!(got, &entries[range.clone()]);
        }
        assert_eq!(crate::PARSED_ENTRIES.get(), 8192);
        let fetched = read.load(Ordering::Relaxed) as u64;
        assert!(fetched <= 2 * size, "read {fetched} bytes from {size}");
    }
}

#[tokio::test]
async fn a_reader_resumes_at_the_byte_cap_and_follows_active_appends() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 1 << 20);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    let mut reader = EnvelopeReader::new(env, c.dir);
    let (_, first) = replica.append_record(&policy(1)).await.unwrap();
    let (_, second) = replica.append_record(&policy(2)).await.unwrap();
    let cap = first.len() + second.len() - 1;
    let got = reader.read(1, 2, cap, true).await.unwrap().unwrap();
    assert_eq!(got, (first.clone(), 1));
    let large = Record::Policy(pb::Policy {
        rules_toml: "x".repeat(64 << 10),
        ..Default::default()
    });
    let (_, third) = replica.append_record(&large).await.unwrap();
    let got = reader.read(2, 3, 0, false).await.unwrap().unwrap();
    assert_eq!(got, (Bytes::new(), 0));
    let got = reader.read(2, 3, cap, true).await.unwrap().unwrap();
    assert_eq!(got, (second, 1));
    let got = reader.read(3, 3, cap, true).await.unwrap().unwrap();
    assert_eq!(got, (third, 1));
    let got = reader.read(1, 3, first.len(), true).await.unwrap().unwrap();
    assert_eq!(got, (first, 1));
}

#[tokio::test]
async fn an_active_resume_checks_skipped_entries_and_forgets_a_cut_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 1 << 20);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    let path = c.dir.join(segment_name(1));
    let mut reader = EnvelopeReader::new(env, c.dir);
    for n in 1..=3 {
        replica.append_record(&policy(n)).await.unwrap();
    }
    let (_, count) = reader.read(1, 1, 1024, true).await.unwrap().unwrap();
    assert_eq!(count, 1);
    let mut image = std::fs::read(&path).unwrap();
    flip_payload(&mut image, 2);
    std::fs::write(&path, image).unwrap();
    assert!(matches!(
        reader.read(3, 3, 1024, true).await,
        Err(LogError::Corrupt(_))
    ));

    let (_, count) = reader.read(1, 1, 1024, true).await.unwrap().unwrap();
    assert_eq!(count, 1);
    replica.truncate(1).await.unwrap();
    reader.forget();
    replica.append_record(&policy(100_000)).await.unwrap();
    let (_, new) = replica.append_record(&policy(2)).await.unwrap();
    let got = reader.read(2, 2, 1024, true).await.unwrap().unwrap();
    assert_eq!(got, (new, 1));
}

/// A reader that read a segment while it was the active one serves what the
/// segment gained before it closed (#1171): the image of that read lacks it.
#[tokio::test]
async fn a_reader_serves_what_a_segment_gained_after_it_read_it_active() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 300);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    let mut reader = EnvelopeReader::new(env.clone(), c.dir.clone());
    for n in 1..=3 {
        replica.append_record(&policy(n)).await.unwrap();
    }
    let (_, read) = reader.read(1, 3, usize::MAX, true).await.unwrap().unwrap();
    assert_eq!(read, 3);
    // It gains entries, then closes: the next segment starts.
    let mut n = 3;
    while crate::segment_starts(&c.dir).unwrap().len() < 2 {
        n += 1;
        replica.append_record(&policy(n)).await.unwrap();
    }
    let end = crate::segment_starts(&c.dir).unwrap()[1] - 1;
    assert!(end > 3, "the first segment ends at {end}");
    // What it gained is in the log, as a reader that never read it finds.
    let got = reader.read(4, end, usize::MAX, true).await.unwrap();
    let (bytes, count) = got.expect("entries 4 on are in the log");
    assert_eq!(count, end - 3);
    let mut fresh = EnvelopeReader::new(env.clone(), c.dir.clone());
    let want = fresh.read(4, end, usize::MAX, true).await.unwrap().unwrap();
    assert_eq!((bytes, count), want);
}

/// A read leaves the entry that would take it past its byte cap, uncopied,
/// and the first one too when it may not come alone (#1541).
#[tokio::test]
async fn a_byte_cap_leaves_the_entry_that_crosses_it() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 1 << 20);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    let mut sizes = Vec::new();
    for n in 1..=3 {
        sizes.push(replica.append_record(&policy(n)).await.unwrap().1.len());
    }
    let mut reader = EnvelopeReader::new(env, c.dir.clone());
    let two = sizes[0] + sizes[1];
    for at_least_one in [true, false] {
        let (bytes, n) = reader
            .read(1, 3, two + sizes[2] - 1, at_least_one)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((n, bytes.len()), (2, two));
    }
    let (bytes, n) = reader
        .read(1, 3, sizes[0] - 1, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((n, bytes.len()), (1, sizes[0]));
    let (bytes, n) = reader
        .read(1, 3, sizes[0] - 1, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((n, bytes.len()), (0, 0));
}

/// A privacy reseal rewrites a closed segment in place. The reader keeps
/// serving the image from before that rewrite until it is told (#1254).
#[tokio::test]
async fn a_rewritten_closed_segment_is_served_only_after_its_cache_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 300);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    let mut n = 0u32;
    while crate::segment_starts(&c.dir).unwrap().len() < 2 {
        replica.append_record(&policy(n)).await.unwrap();
        n += 1;
        assert!(n < 40, "the segment never closed");
    }
    let starts = crate::segment_starts(&c.dir).unwrap();
    let (start, end) = (starts[0], starts[1] - 1);
    let mut reader = EnvelopeReader::new(env.clone(), c.dir.clone());
    let cached = reader
        .read(start, end, usize::MAX, true)
        .await
        .unwrap()
        .unwrap();
    let path = c.dir.join(crate::segment_name(start));
    let rewrite = |suffix: &'static str| {
        crate::rewrite_segment(&path, move |_lsn, record| {
            let kronik_proto::Record::Policy(p) = record else {
                return Ok(false);
            };
            p.rules_toml.push_str(suffix);
            Ok(true)
        })
        .unwrap();
    };
    rewrite("-b");
    assert_eq!(
        reader
            .read(start, end, usize::MAX, true)
            .await
            .unwrap()
            .unwrap(),
        cached,
        "the cache keeps the pre-rewrite image until it is told"
    );
    reader.forget_segment(start);
    let fresh = reader
        .read(start, end, usize::MAX, true)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(fresh, cached);
    let mut disk = EnvelopeReader::new(env.clone(), c.dir.clone());
    assert_eq!(
        fresh,
        disk.read(start, end, usize::MAX, true)
            .await
            .unwrap()
            .unwrap()
    );
    // Truncate and snapshot install still drop the reader through forget().
    rewrite("-c");
    reader.forget();
    let after = reader
        .read(start, end, usize::MAX, true)
        .await
        .unwrap()
        .unwrap();
    disk.forget();
    assert_eq!(
        after,
        disk.read(start, end, usize::MAX, true)
            .await
            .unwrap()
            .unwrap()
    );
    assert_ne!(after, fresh);
}

#[tokio::test]
async fn a_followers_log_is_trimmed_by_whole_segments_and_reset_behind_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 200);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    for n in 1..=40 {
        replica.append_record(&policy(n)).await.unwrap();
    }
    let starts = crate::segment_starts(&c.dir).unwrap();
    assert!(starts.len() > 4, "{starts:?}");
    // Nothing goes of the segment that holds the first entry to keep.
    let (a, b) = (starts[2], starts[3]);
    assert_eq!(replica.trim(a + 1, 9).await.unwrap(), a);
    assert_eq!(replica.trim(1, 9).await.unwrap(), a);
    assert_eq!(crate::segment_starts(&c.dir).unwrap()[0], a);
    let many = *starts.last().unwrap();
    assert_eq!(replica.trim(many, 1).await.unwrap(), b);
    // Never the active segment.
    let active = many;
    assert_eq!(replica.trim(1000, 99).await.unwrap(), active);
    assert_eq!(replica.first_lsn(), active);
    assert_eq!(replica.append_record(&policy(41)).await.unwrap().0, 41);

    replica.reset(100).await.unwrap();
    assert_eq!((replica.first_lsn(), replica.next_lsn()), (100, 100));
    assert_eq!(replica.append_record(&policy(100)).await.unwrap().0, 100);
    drop(replica);
    let (replica, opened) = Replica::open(&env, c).await.unwrap();
    assert_eq!((opened.first_lsn, opened.next_lsn), (100, 101));
    assert_eq!(replica.first_lsn(), 100);
}

/// A directory sync that fails after the unlink does not publish a new first
/// LSN: a crash could bring the name back. The next trim reports the first
/// segment still listed, even when it deletes nothing (#1261).
#[tokio::test]
async fn a_failed_directory_sync_during_trim_is_repaired_by_the_next_listing() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 200);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    for n in 1..=40 {
        replica.append_record(&policy(n)).await.unwrap();
    }
    let starts = crate::segment_starts(&c.dir).unwrap();
    assert!(starts.len() >= 3, "{starts:?}");
    let (gone, kept) = (starts[0], starts[1]);
    assert_eq!(replica.first_lsn(), gone);

    // Same injection as a rewrite whose rename is not made durable.
    crate::FAIL_DIR_SYNC.with(|f| f.set(true));
    let failed = replica.trim(kept, 1).await;
    crate::FAIL_DIR_SYNC.with(|f| f.set(false));
    let Err(LogError::Io(err)) = failed else {
        panic!("directory sync should fail, got {failed:?}");
    };
    assert!(
        err.to_string().contains("injected directory fsync failure"),
        "{err}"
    );
    assert_eq!(replica.first_lsn(), gone);
    assert!(!c.dir.join(crate::segment_name(gone)).exists());
    assert_eq!(crate::segment_starts(&c.dir).unwrap()[0], kept);

    // Deletes nothing: the next segment starts above what the log now holds.
    assert_eq!(replica.trim(kept, 1).await.unwrap(), kept);
    assert_eq!(replica.first_lsn(), kept);
    assert!(c.dir.join(crate::segment_name(kept)).exists());

    // The missing LSN is before the log, not a hole in one that still starts there.
    let mut reader = EnvelopeReader::new(env, c.dir.clone());
    assert!(reader.read(gone, gone, 1024, true).await.unwrap().is_none());
    assert!(reader.read(kept, kept, 1024, true).await.unwrap().is_some());

    let next = crate::segment_starts(&c.dir).unwrap()[1];
    assert_eq!(replica.trim(next, 1).await.unwrap(), next);
    assert_eq!(replica.first_lsn(), next);
    assert_eq!(crate::segment_starts(&c.dir).unwrap()[0], next);
}

/// A flipped byte before a valid footer is corrupt, not a short success.
/// A byte cap still stops early and resumes at the next LSN (#1253).
#[tokio::test]
async fn a_damaged_closed_segment_is_not_a_short_envelope_read() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 400);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    while crate::segment_starts(&c.dir).unwrap().len() < 2 {
        replica
            .append_record(&policy(replica.next_lsn() as u32))
            .await
            .unwrap();
    }
    let starts = crate::segment_starts(&c.dir).unwrap();
    let (closed_start, next_start) = (starts[0], starts[1]);
    let path = c.dir.join(crate::segment_name(closed_start));
    let image = std::fs::read(&path).unwrap();
    let header = crate::parse_header(&image).unwrap();
    let first = crate::parse_entry(&image, header.len).unwrap();
    let second = crate::parse_entry(&image, first.end).unwrap();
    assert_ne!(
        second.kind,
        crate::FOOTER_KIND,
        "closed segment has one record"
    );
    assert_eq!(second.lsn, closed_start + 1);

    let mut reader = EnvelopeReader::new(env.clone(), c.dir.clone());
    // `upto` past this segment: the read ends on the footer, not on `upto`.
    let (_, across) = reader
        .read(closed_start, next_start + 5, usize::MAX, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(across, next_start - closed_start);
    let (_, one) = reader
        .read(closed_start, next_start - 1, 1, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(one, 1);
    let (_, rest) = reader
        .read(closed_start + one, next_start - 1, usize::MAX, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(one + rest, next_start - closed_start);

    let mut bad = image.clone();
    bad[first.end + crate::ENVELOPE_LEN] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    let mut reader = EnvelopeReader::new(env.clone(), c.dir.clone());
    let err = reader
        .read(closed_start, next_start - 1, usize::MAX, true)
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("STORAGE_CORRUPT"), "{err}");
    // The cap stops on the undamaged first entry. The resume includes the flip.
    let (_, capped) = reader
        .read(closed_start, next_start - 1, 1, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(capped, 1);
    assert!(matches!(
        reader
            .read(closed_start + capped, next_start - 1, usize::MAX, true)
            .await,
        Err(LogError::Corrupt(_))
    ));

    let mut extra = 0u32;
    let (active, last) = loop {
        let active = *crate::segment_starts(&c.dir).unwrap().last().unwrap();
        let last = replica.next_lsn() - 1;
        if last > active {
            break (active, last);
        }
        replica
            .append_record(&policy(90_000 + extra))
            .await
            .unwrap();
        extra += 1;
        assert!(extra < 20, "active segment never held two records");
    };
    let active_path = c.dir.join(crate::segment_name(active));
    let mut torn = std::fs::read(&active_path).unwrap();
    torn.pop();
    std::fs::write(&active_path, &torn).unwrap();
    let mut reader = EnvelopeReader::new(env, c.dir.clone());
    let (_, before) = reader
        .read(active, last - 1, usize::MAX, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before, last - active);
    assert!(matches!(
        reader.read(active, last, usize::MAX, true).await,
        Err(LogError::Corrupt(_))
    ));
}

fn empty_footer() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(crate::FOOTER_MAGIC);
    payload.extend_from_slice(&crate::FOOTER_VERSION.to_le_bytes());
    let mut out = Vec::new();
    crate::encode_raw_entry(0, crate::FOOTER_KIND, &payload, &mut out);
    out
}

fn flip_payload(image: &mut [u8], lsn: u64) {
    let header = crate::parse_header(image).expect("header");
    let mut off = header.len;
    while let Some(e) = crate::parse_entry(image, off) {
        if e.kind != crate::FOOTER_KIND && e.lsn == lsn {
            image[off + crate::ENVELOPE_LEN] ^= 1;
            return;
        }
        off = e.end;
    }
    panic!("no entry at lsn {lsn}");
}

fn insert_before(image: &[u8], lsn: u64, entry: &[u8]) -> Vec<u8> {
    let header = crate::parse_header(image).expect("header");
    let mut off = header.len;
    while let Some(e) = crate::parse_entry(image, off) {
        if e.kind != crate::FOOTER_KIND && e.lsn == lsn {
            let mut out = image[..off].to_vec();
            out.extend_from_slice(entry);
            out.extend_from_slice(&image[off..]);
            return out;
        }
        off = e.end;
    }
    panic!("no entry at lsn {lsn}");
}

/// LSNs of a segment with no footer and no bytes after the last entry.
fn kept_lsns(image: &[u8]) -> Vec<u64> {
    let header = crate::parse_header(image).expect("header");
    let mut off = header.len;
    let mut lsns = Vec::new();
    while let Some(e) = crate::parse_entry(image, off) {
        assert_ne!(e.kind, crate::FOOTER_KIND, "footer at offset {off}");
        lsns.push(e.lsn);
        off = e.end;
    }
    assert_eq!(off, image.len(), "bytes after the last entry");
    lsns
}

fn ends_with_footer(image: &[u8]) -> bool {
    let header = crate::parse_header(image).expect("header");
    let mut off = header.len;
    let mut kind = 0;
    while let Some(e) = crate::parse_entry(image, off) {
        kind = e.kind;
        off = e.end;
    }
    kind == crate::FOOTER_KIND && off == image.len()
}

/// Records 1 through 10 and a closing footer. `next_lsn` stays 11: a footer
/// consumes no LSN.
async fn ten_with_footer(dir: &std::path::Path) -> (Replica, std::path::PathBuf) {
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir, 64 << 20);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    for n in 1..=10 {
        replica.append_record(&policy(n)).await.unwrap();
    }
    assert_eq!((replica.next_lsn(), replica.first_lsn()), (11, 1));
    let path = c.dir.join(crate::segment_name(1));
    let mut image = std::fs::read(&path).unwrap();
    image.extend_from_slice(&empty_footer());
    std::fs::write(&path, &image).unwrap();
    (replica, path)
}

/// A follower truncate cuts at `from`, or refuses without changing the file
/// when the prefix does not parse that far (#1252).
#[tokio::test]
async fn a_follower_truncate_cuts_at_from_or_refuses() {
    let env = Env::real(tokio::runtime::Handle::current());

    // Records through 10 and a footer: cut at 8, drop the footer.
    let dir = tempfile::tempdir().unwrap();
    let (mut replica, path) = ten_with_footer(dir.path()).await;
    replica.truncate(8).await.unwrap();
    assert_eq!((replica.next_lsn(), replica.first_lsn()), (8, 1));
    assert_eq!(
        kept_lsns(&std::fs::read(&path).unwrap()),
        (1..8).collect::<Vec<_>>()
    );
    drop(replica);
    let c = cfg(dir.path(), 64 << 20);
    let (replica, opened) = Replica::open(&env, c.clone()).await.unwrap();
    assert_eq!((replica.next_lsn(), opened.truncated_bytes), (8, 0));
    let mut read = Vec::new();
    LogReader::new(env.clone(), c.dir.clone(), "main")
        .read(1, Lsn::MAX, |rec| {
            read.push(rec.lsn);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(read, (1..8).collect::<Vec<_>>());

    // A flipped byte in record 4 is not a cut.
    let dir = tempfile::tempdir().unwrap();
    let (mut replica, path) = ten_with_footer(dir.path()).await;
    let mut image = std::fs::read(&path).unwrap();
    flip_payload(&mut image, 4);
    std::fs::write(&path, &image).unwrap();
    let err = replica.truncate(8).await.unwrap_err();
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), image);
    assert_eq!((replica.next_lsn(), replica.first_lsn()), (11, 1));

    // A CRC-valid kind 255 before record 6 is not a cut either.
    let dir = tempfile::tempdir().unwrap();
    let (mut replica, path) = ten_with_footer(dir.path()).await;
    let image = insert_before(&std::fs::read(&path).unwrap(), 6, &empty_footer());
    std::fs::write(&path, &image).unwrap();
    let err = replica.truncate(8).await.unwrap_err();
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), image);
    assert_eq!((replica.next_lsn(), replica.first_lsn()), (11, 1));
}

/// Truncating at the next segment's start drops that segment and the closed
/// segment's footer. A damaged prefix does not take the later segment with
/// it (#1252).
#[tokio::test]
async fn a_follower_truncate_across_a_segment_boundary_drops_only_the_footer() {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let c = cfg(dir.path(), 300);
    let (mut replica, _) = Replica::open(&env, c.clone()).await.unwrap();
    while crate::segment_starts(&c.dir).unwrap().len() < 2 {
        replica
            .append_record(&policy(replica.next_lsn() as u32))
            .await
            .unwrap();
    }
    let starts = crate::segment_starts(&c.dir).unwrap();
    let boundary = starts[1];
    let closed = c.dir.join(crate::segment_name(starts[0]));
    let later = c.dir.join(crate::segment_name(boundary));
    let closed_bytes = std::fs::read(&closed).unwrap();
    assert!(
        ends_with_footer(&closed_bytes),
        "closed segment has no footer"
    );

    // Damaged prefix: the later segment stays.
    let mut bad = closed_bytes.clone();
    flip_payload(&mut bad, starts[0]);
    std::fs::write(&closed, &bad).unwrap();
    let next = replica.next_lsn();
    let first = replica.first_lsn();
    let later_bytes = std::fs::read(&later).unwrap();
    let err = replica.truncate(boundary).await.unwrap_err();
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert_eq!(std::fs::read(&closed).unwrap(), bad);
    assert_eq!(std::fs::read(&later).unwrap(), later_bytes);
    assert_eq!((replica.next_lsn(), replica.first_lsn()), (next, first));

    // Restored prefix: only the suffix and the footer go.
    std::fs::write(&closed, &closed_bytes).unwrap();
    replica.truncate(boundary).await.unwrap();
    assert_eq!((replica.next_lsn(), replica.first_lsn()), (boundary, first));
    assert_eq!(crate::segment_starts(&c.dir).unwrap(), vec![starts[0]]);
    assert!(!later.exists());
    assert_eq!(
        kept_lsns(&std::fs::read(&closed).unwrap()),
        (starts[0]..boundary).collect::<Vec<_>>()
    );
    drop(replica);
    let (replica, opened) = Replica::open(&env, c).await.unwrap();
    assert_eq!((replica.next_lsn(), opened.truncated_bytes), (boundary, 0));
}
