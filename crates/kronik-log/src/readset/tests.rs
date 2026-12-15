use super::*;
use kronik_proto::log::v1 as pb;
use std::os::unix::fs::FileExt as _;

fn record(target: &str) -> Record {
    Record::AuditEvent(pb::AuditEvent {
        action: "test.native.readset".into(),
        target: target.into(),
        audit: Some(pb::Audit {
            token_id: "readset-test".into(),
            reason: "held ordinary source".into(),
            wall_time_ms: 1,
        }),
        ..Default::default()
    })
}

async fn open(
    env: &Env,
    config: &LogConfig,
) -> (
    Log,
    mpsc::UnboundedReceiver<Committed>,
    oneshot::Receiver<crate::Stop>,
) {
    let (committed, received) = mpsc::unbounded_channel();
    let (fatal, failed) = oneshot::channel();
    let (log, _) = Log::open(env, config.clone(), committed, fatal)
        .await
        .unwrap();
    (log, received, failed)
}

#[tokio::test]
async fn held_file_namespace_and_finite_cut_survive_path_replacement_and_reject_actual_crc_damage()
{
    let root = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let mut config = LogConfig::new(root.path().join("log"), "native-original");
    config.group_commit_window = Duration::ZERO;
    let (log, _received, _failed) = open(&env, &config).await;
    let first = log.append(record("first")).await.unwrap();
    let reader = LogReader::new(env, config.dir.clone(), config.branch.clone());
    let captured = reader.capture_readset(1, first).await.unwrap();
    let second = log.append(record("later")).await.unwrap();
    assert!(second > captured.through());
    assert!(
        captured
            .read_while_with_namespace(1, second, |_, _| Ok(true))
            .await
            .is_err()
    );
    let path = config.dir.join(segment_name(1));
    let original = root.path().join("held-original.seg");
    std::fs::rename(&path, &original).unwrap();
    std::fs::write(&path, b"replacement is not the actual native source").unwrap();
    let mut frames = Vec::new();
    captured
        .read_while_with_namespace(1, first, |namespace, committed| {
            frames.push((namespace.to_owned(), committed));
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, config.branch);
    assert_eq!(frames[0].1.lsn, first);
    assert_eq!(frames[0].1.record, record("first"));
    assert!(
        reader
            .read_while_with_namespace(1, first, |_, _| Ok(true))
            .await
            .is_err()
    );
    let offset = frames[0].1.pos.offset + ENVELOPE_LEN as u64;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(original)
        .unwrap();
    let mut byte = [0u8];
    file.read_exact_at(&mut byte, offset).unwrap();
    byte[0] ^= 0x80;
    file.write_all_at(&byte, offset).unwrap();
    assert!(
        captured
            .read_while_with_namespace(1, first, |_, _| Ok(true))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn held_closed_files_remain_dense_after_unlink_and_missing_live_middle_is_not_empty_success()
{
    let root = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let mut config = LogConfig::new(root.path().join("log"), "native-dense");
    config.group_commit_window = Duration::ZERO;
    config.segment_max_bytes = 1;
    let (log, _received, _failed) = open(&env, &config).await;
    for index in 0..3 {
        log.append(record(&format!("frame-{index}"))).await.unwrap();
    }
    let reader = LogReader::new(env.clone(), config.dir.clone(), config.branch.clone());
    let captured = reader.capture_readset(1, 3).await.unwrap();
    let starts = reader.starts().await.unwrap();
    assert!(
        starts.len() >= 3,
        "the real writer must have closed the source segments"
    );
    std::fs::remove_file(config.dir.join(segment_name(starts[1]))).unwrap();
    let mut held = Vec::new();
    captured
        .read_while_with_namespace(1, 3, |namespace, frame| {
            assert_eq!(namespace, config.branch);
            held.push(frame.lsn);
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(held, vec![1, 2, 3]);
    assert!(
        reader
            .read_while_with_namespace(1, 3, |_, _| Ok(true))
            .await
            .is_err()
    );
    let foreign = LogReader::new(env, config.dir.clone(), "claimed-other-namespace");
    assert!(foreign.capture_readset(1, 3).await.is_err());
    assert!(reader.capture_readset(1, Lsn::MAX).await.is_err());
}

#[tokio::test]
async fn zero_cut_is_only_an_empty_data_view_and_never_opens_a_missing_root() {
    let root = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let reader = LogReader::new(env, root.path().join("absent-log"), "native-empty");
    let captured = reader.capture_readset(1, 0).await.unwrap();
    assert_eq!(captured.from(), 1);
    assert_eq!(captured.through(), 0);
    assert_eq!(captured.retained_from(), None);
    captured
        .read_while_with_namespace(1, 0, |_, _| panic!("no positive source frame exists"))
        .await
        .unwrap();
}

/// A reseal can shorten a closed segment and write a footer where a caller
/// still holds an offset. That is a moved record, not a corrupt segment. A
/// CRC failure at an offset whose LSN still matches stays corrupt.
#[tokio::test]
async fn a_resume_past_a_shorter_file_or_on_its_footer_is_moved_not_corrupt() {
    let root = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let mut config = LogConfig::new(root.path().join("log"), "native-reseal");
    config.group_commit_window = Duration::ZERO;
    let (log, _received, _failed) = open(&env, &config).await;
    let long = "x".repeat(400);
    assert_eq!(log.append(record(&long)).await.unwrap(), 1);
    assert_eq!(log.append(record(&long)).await.unwrap(), 2);
    assert_eq!(log.append(record(&long)).await.unwrap(), 3);
    drop(log);

    let path = config.dir.join(segment_name(1));
    let old_len = std::fs::metadata(&path).unwrap().len();
    let reader = LogReader::new(env, config.dir.clone(), config.branch.clone());
    let rewritten = rewrite_segment(&path, |lsn, record| {
        if lsn == 1
            && let Record::AuditEvent(event) = record
        {
            event.target = "z".into();
            return Ok(true);
        }
        Ok(false)
    })
    .unwrap();
    assert!(rewritten.changed);
    let image = std::fs::read(&path).unwrap();
    assert!(
        (image.len() as u64) < old_len,
        "the rewrite must shorten the segment"
    );
    let last = rewritten.offsets.last().unwrap().1 as usize;
    let body = u32::from_le_bytes(image[last..last + 4].try_into().unwrap()) as usize;
    let footer = last + ENVELOPE_LEN + body;
    assert_eq!(image[footer + 16], FOOTER_KIND);
    let captured = reader.capture_readset(1, 3).await.unwrap();
    assert_eq!(captured.through(), 3);

    for offset in [
        image.len() as u64,
        old_len,
        image.len() as u64 - 1,
        footer as u64,
    ] {
        let mut calls = 0;
        let got = captured
            .read_from_offset(Position { segment: 1, offset }, 2, 3, |_, _| {
                calls += 1;
                Ok(true)
            })
            .await;
        assert!(
            matches!(got, Ok(false)),
            "offset {offset} must be moved, not {got:?}"
        );
        assert_eq!(calls, 0, "a moved offset must not deliver a record");
    }

    let mut seen = Vec::new();
    captured
        .read_while_with_namespace(2, 3, |_, committed| {
            seen.push((committed.lsn, committed.pos.offset));
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(
        seen,
        vec![(2, rewritten.offsets[1].1), (3, rewritten.offsets[2].1)]
    );

    let mut got = Vec::new();
    let anchored = captured
        .read_from_offset(
            Position {
                segment: 1,
                offset: rewritten.offsets[1].1,
            },
            2,
            3,
            |_, committed| {
                got.push(committed.lsn);
                Ok(true)
            },
        )
        .await;
    assert!(anchored.unwrap());
    assert_eq!(got, vec![2, 3]);

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let flip_at = rewritten.offsets[1].1 + ENVELOPE_LEN as u64;
    let mut byte = [0u8];
    file.read_exact_at(&mut byte, flip_at).unwrap();
    byte[0] ^= 0x80;
    file.write_all_at(&byte, flip_at).unwrap();
    let damaged = captured
        .read_from_offset(
            Position {
                segment: 1,
                offset: rewritten.offsets[1].1,
            },
            2,
            3,
            |_, _| Ok(true),
        )
        .await;
    assert!(matches!(damaged, Err(LogError::Corrupt(_))), "{damaged:?}");
}

/// #1908: a capture over a listing the caller already took lists nothing
/// and holds the segments from its LSN on; past the head it holds nothing.
#[tokio::test]
async fn a_capture_over_a_listing_lists_nothing_and_holds_from_its_lsn() {
    use kronik_core::env::test_fs::{FsCall, Then, hooked};
    let root = tempfile::tempdir().unwrap();
    let real = Env::real(tokio::runtime::Handle::current());
    let listings = Arc::new(std::sync::Mutex::new(0));
    let env = Env {
        fs: hooked(real.fs.clone(), {
            let listings = listings.clone();
            move |call| {
                if let FsCall::ReadDir(_) = call {
                    *listings.lock().unwrap() += 1;
                }
                Then::Forward
            }
        }),
        ..real
    };
    let mut config = LogConfig::new(root.path().join("log"), "native-listed");
    config.group_commit_window = Duration::ZERO;
    config.segment_max_bytes = 1;
    let (log, _received, _failed) = open(&env, &config).await;
    for index in 0..3 {
        log.append(record(&format!("frame-{index}"))).await.unwrap();
    }
    let reader = LogReader::new(env, config.dir.clone(), config.branch.clone());
    let starts = reader.starts().await.unwrap();
    assert!(starts.len() >= 3);
    let before = *listings.lock().unwrap();

    let captured = reader.capture_listed_readset(&starts, 2, 3).await.unwrap();
    assert_eq!(
        *listings.lock().unwrap(),
        before,
        "the capture listed the log"
    );
    assert_eq!(captured.retained_from(), starts.get(1).copied());
    let mut seen = Vec::new();
    captured
        .read_while_with_namespace(2, 3, |_, committed| {
            seen.push(committed.lsn);
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![2, 3]);

    let past = reader.capture_listed_readset(&starts, 4, 3).await.unwrap();
    assert_eq!(past.retained_from(), None);
}
