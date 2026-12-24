// Tests drive the log from several tokio tasks to mix records in batches.
#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};

use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_core::env::{BoxFuture, Fs};
use kronik_proto::log::v1 as pb;

use super::*;
use super::{
    footer_payload, header_bytes, parse_entry, parse_header, parse_segment_name, turn_actor,
};

fn plain(b: &[u8]) -> Option<pb::Sealable> {
    Some(pb::Sealable::new_plain(None, b))
}

fn actor() -> Option<pb::ActorRef> {
    Some(pb::ActorRef {
        kind: "counter".into(),
        key: "a".into(),
    })
}

fn input() -> Option<pb::Input> {
    Some(pb::Input {
        kind: Some(pb::input::Kind::Migrate(pb::MigrateInput {
            from_schema_version: 0,
            to_schema_version: 1,
        })),
    })
}

fn causal() -> Option<pb::CausalKey> {
    Some(pb::CausalKey {
        root: "r".into(),
        path: vec![],
    })
}

fn effect() -> pb::EffectRecord {
    pb::EffectRecord {
        status: pb::EffectStatus::Ok as i32,
        grounding: pb::Grounding::Live as i32,
        request: plain(b"req"),
        response: plain(b"resp"),
        ..Default::default()
    }
}

/// One valid record of every kind, in kind order.
fn samples() -> Vec<Record> {
    let audit = Some(pb::Audit {
        token_id: "t".into(),
        reason: "r".into(),
        wall_time_ms: 1,
    });
    vec![
        Record::TurnBegin(pb::TurnBegin {
            execution_id: "e".into(),
            actor: actor(),
            causal_key: causal(),
            input: input(),
            ..Default::default()
        }),
        Record::EffectResult(pb::EffectResult {
            execution_id: "e".into(),
            effect: Some(effect()),
        }),
        Record::TurnRecord(pb::TurnRecord {
            execution_id: "e".into(),
            actor: actor(),
            causal_key: causal(),
            input: input(),
            effects: vec![effect()],
            outcome: Some(pb::Outcome {
                kind: pb::OutcomeKind::Committed as i32,
                ..Default::default()
            }),
            ..Default::default()
        }),
        Record::Deployment(pb::Deployment {
            epoch: 1,
            cause: pb::DeploymentCause::Deploy as i32,
            audit: audit.clone(),
            ..Default::default()
        }),
        Record::Grant(pb::Grant {
            epoch: 2,
            op: pb::GrantOp::Grant as i32,
            kind: "counter".into(),
            capability: "http:example.com".into(),
            ..Default::default()
        }),
        Record::Limits(pb::Limits {
            epoch: 3,
            kind: "counter".into(),
            fuel: Some(1),
            ..Default::default()
        }),
        Record::Policy(pb::Policy {
            epoch: 8,
            ..Default::default()
        }),
        Record::Approval(pb::Approval::default()),
        Record::PrivacyMode(pb::PrivacyMode {
            epoch: 4,
            mode: pb::PrivacyState::On as i32,
            audit: audit.clone(),
            reseal_requested: false,
        }),
        Record::ForeignActor(pb::ForeignActor {
            epoch: 6,
            op: pb::ForeignOp::Remove as i32,
            ..Default::default()
        }),
        Record::BranchCreated(pb::BranchCreated::default()),
        Record::Erasure(pb::Erasure {
            epoch: 7,
            ..Default::default()
        }),
        Record::EngineUpgrade(pb::EngineUpgrade::default()),
        Record::SnapshotMarker(pb::SnapshotMarker::default()),
        Record::SimulatorConfig(pb::SimulatorConfig {
            epoch: 5,
            target: "http:payments.internal".into(),
            neighbor: true,
            ..Default::default()
        }),
        Record::StateRebase(pb::StateRebase {
            rebase_id: "r-1".into(),
            part: Some(pb::state_rebase::Part::Turn(pb::RebasedTurn {
                fork_lsn: 9,
                record: Some(pb::TurnRecord {
                    execution_id: "f".into(),
                    actor: actor(),
                    causal_key: causal(),
                    input: input(),
                    outcome: Some(pb::Outcome {
                        kind: pb::OutcomeKind::Committed as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            })),
        }),
        Record::GuardTriggered(pb::GuardTriggered {
            action: pb::GuardAction::Rollback as i32,
            outcome: pb::GuardOutcome::RolledBack as i32,
            ..Default::default()
        }),
        Record::AuditEvent(pb::AuditEvent {
            action: "secret.set".into(),
            audit: Some(pb::Audit::default()),
            ..Default::default()
        }),
        Record::SecretVersion(pb::SecretVersion {
            name: "key".into(),
            version: 1,
            version_hash: vec![0x55; 16],
            backend: "file".into(),
            source_version: "1".into(),
            r#ref: "key".into(),
            binding: "file".into(),
            canonical_ref: "key".into(),
            phase: pb::secret_version::Phase::Active as i32,
            hash_revision: 1,
            audit: audit.clone(),
            ..Default::default()
        }),
        Record::SecretLink(pb::SecretLink {
            name: "key".into(),
            backend: "vault".into(),
            r#ref: "kv/key".into(),
            binding: "trusted".into(),
            canonical_ref: "kv/data/key".into(),
            generation: 1,
            epoch: 7,
            audit: audit.clone(),
        }),
        Record::ClusterTerm(pb::ClusterTerm {
            term: 2,
            leader: 1,
            wall_time_ms: 1,
        }),
        Record::ClusterConfig(pb::ClusterConfig {
            voters: vec![1, 2, 3],
            learners: vec![4],
        }),
        Record::ClusterMeta(pb::ClusterMeta {
            change: Some(pb::cluster_meta::Change::Member(pb::ClusterMember {
                node: 4,
                address: "member-4:7480".into(),
                ..Default::default()
            })),
        }),
        Record::OutboxDelivered(pb::OutboxDelivered {
            shard: 3,
            message_ids: vec!["00112233aabbccdd".into()],
        }),
        Record::CallReceipt(pb::CallReceipt {
            call_message_id: "00112233aabbccdd".into(),
            callee: Some(pb::ActorRef {
                kind: "counter".into(),
                key: "a".into(),
            }),
            shard: 3,
            lsn: 8,
            state: pb::call_receipt::State::Compensated as i32,
        }),
    ]
}

struct Harness {
    env: Env,
    _dir: tempfile::TempDir,
    cfg: LogConfig,
}

fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let env = Env::real(tokio::runtime::Handle::current());
    let mut cfg = LogConfig::new(dir.path().join("log"), "main");
    cfg.group_commit_window = Duration::ZERO;
    Harness {
        env,
        _dir: dir,
        cfg,
    }
}

impl Harness {
    async fn open(&self) -> Result<(Log, Opened, mpsc::UnboundedReceiver<Committed>), LogError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let (ftx, _frx) = oneshot::channel();
        let (log, opened) = Log::open(&self.env, self.cfg.clone(), tx, ftx).await?;
        Ok((log, opened, rx))
    }

    async fn read_all(&self) -> Result<Vec<Committed>, LogError> {
        let mut out = Vec::new();
        LogReader::new(self.env.clone(), self.cfg.dir.clone(), "main")
            .read(1, Lsn::MAX, |c| {
                out.push(c);
                Ok(())
            })
            .await?;
        Ok(out)
    }

    fn segment_files(&self) -> Vec<PathBuf> {
        let mut v: Vec<_> = std::fs::read_dir(&self.cfg.dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        v.sort();
        v
    }
}

#[tokio::test]
async fn native_positional_read_binds_the_actual_header_and_record() {
    let mut h = harness();
    h.cfg.branch = "retained-native".into();
    let (log, _, mut committed) = h.open().await.unwrap();
    let expected = Record::Policy(pb::Policy {
        epoch: 1,
        ..Default::default()
    });
    log.append(expected.clone()).await.unwrap();
    let committed = committed.recv().await.unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), h.cfg.branch.clone());
    let (namespace, actual) = reader.read_at_with_namespace(committed.pos).await.unwrap();
    assert_eq!(namespace, "retained-native");
    assert_eq!(actual.lsn, committed.lsn);
    assert_eq!(actual.pos, committed.pos);
    assert_eq!(actual.record, expected);
    let unrelated = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "replaced-native");
    assert!(matches!(
        unrelated.read_at_with_namespace(committed.pos).await,
        Err(LogError::Corrupt(_))
    ));
}

/// A walk by position newest first, as a history page reads, opens each
/// segment and takes its length once, then reads each record's envelope and
/// body: not an open and three calls for every record, as `read_at` makes
/// (#1947).
#[tokio::test(flavor = "multi_thread")]
async fn a_position_reader_opens_each_segment_once() {
    let mut h = harness();
    h.cfg.segment_max_bytes = 600;
    let (log, _, mut rx) = h.open().await.unwrap();
    let mut committed = Vec::new();
    for i in 0..40 {
        log.append(finished(&format!("k{i}"))).await.unwrap();
        committed.push(rx.recv().await.unwrap());
    }
    drop(log);
    let segments: std::collections::BTreeSet<Lsn> =
        committed.iter().map(|c| c.pos.segment).collect();
    assert!(
        segments.len() > 2 && segments.len() * 4 < committed.len(),
        "{segments:?}"
    );
    let calls = Arc::new(Mutex::new(Vec::new()));
    let fs = hooked(h.env.fs.clone(), {
        let calls = calls.clone();
        move |call| {
            calls.lock().unwrap().push(call.clone());
            Then::Forward
        }
    });
    let env = Env {
        fs,
        ..h.env.clone()
    };
    let reader = LogReader::new(env, h.cfg.dir.clone(), "main");
    let mut positions = reader.position_reader();
    for c in committed.iter().rev() {
        let read = positions.read(c.lsn, c.pos).await.unwrap();
        assert_eq!(
            (read.lsn, read.pos, &read.record),
            (c.lsn, c.pos, &c.record)
        );
    }
    let calls = calls.lock().unwrap();
    let count = |f: fn(&FsCall) -> bool| calls.iter().filter(|c| f(c)).count();
    assert_eq!(count(|c| matches!(c, FsCall::Open(..))), segments.len());
    assert_eq!(count(|c| matches!(c, FsCall::Len(_))), segments.len());
    assert_eq!(
        count(|c| matches!(c, FsCall::ReadAt { .. })),
        2 * committed.len()
    );
    assert_eq!(calls.len(), 2 * segments.len() + 2 * committed.len());
}

/// A segment the reader holds changes: a record the writer appends after
/// is read, not refused as past the end, and a rewrite such as a reseal,
/// which moves the records after the one it changed, is opened again
/// (#1947).
#[tokio::test(flavor = "multi_thread")]
async fn a_position_reader_follows_a_held_segment_that_changed() {
    let h = harness();
    let (log, _, mut rx) = h.open().await.unwrap();
    log.append(begin("a")).await.unwrap();
    let first = rx.recv().await.unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let mut positions = reader.position_reader();
    positions.read(first.lsn, first.pos).await.unwrap();
    log.append(finished("a")).await.unwrap();
    let second = rx.recv().await.unwrap();
    let read = positions.read(second.lsn, second.pos).await.unwrap();
    assert_eq!(
        (read.lsn, read.pos, &read.record),
        (second.lsn, second.pos, &second.record)
    );

    drop(log);
    let path = h.cfg.dir.join(segment_name(first.pos.segment));
    let (lsn, offset) = rewrite_segment(&path, longer_id).unwrap().offsets[1];
    let moved = Position {
        segment: first.pos.segment,
        offset,
    };
    assert_eq!(lsn, second.lsn);
    assert_ne!(moved, second.pos);
    let read = positions.read(lsn, moved).await.unwrap();
    assert_eq!(
        (read.lsn, read.pos, &read.record),
        (second.lsn, moved, &second.record)
    );
}

/// `fs`, recording the reads, `(offset, len)`, in `reads` and the syncs,
/// `("dir", path)` and `("data", path)`, in `syncs`.
fn recording(
    fs: Arc<dyn Fs>,
    reads: Arc<Mutex<Vec<(u64, usize)>>>,
    syncs: Arc<Mutex<Vec<(&'static str, PathBuf)>>>,
) -> Arc<dyn Fs> {
    hooked(fs, move |call| {
        match call {
            FsCall::ReadAt { offset, len, .. } => reads.lock().unwrap().push((*offset, *len)),
            FsCall::SyncDir(dir) => syncs.lock().unwrap().push(("dir", dir.clone())),
            FsCall::SyncData(path) => syncs.lock().unwrap().push(("data", path.clone())),
            _ => {}
        }
        Then::Forward
    })
}

#[tokio::test]
async fn bounded_reads_stop_at_each_batch_and_resume_without_loss() {
    let mut h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let mut record = samples()[2].clone();
    if let Record::TurnRecord(turn) = &mut record {
        turn.effects[0].response = plain(&vec![b'x'; 16 << 10]);
    }
    let encoded = record.encode();
    let mut image = header_bytes("main", 1);
    let header_len = image.len();
    let frame_len = ENVELOPE_LEN + record.encoded_len();
    for lsn in 1..=257 {
        encode_entry(lsn, &record, &mut image);
    }
    std::fs::write(h.cfg.dir.join(segment_name(1)), &image).unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    h.env.fs = recording(h.env.fs.clone(), calls.clone(), Default::default());
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let mut consumed = Vec::new();
    while consumed.len() < 257 {
        calls.lock().unwrap().clear();
        let from = consumed.len() as u64 + 1;
        let mut batch = Vec::new();
        let mut callbacks = 0;
        reader
            .read_while(from, 257, |c| {
                callbacks += 1;
                if batch.len() == 17 {
                    return Ok(false);
                }
                assert_eq!(c.record.encode(), encoded);
                assert_eq!(
                    c.pos.offset as usize,
                    header_len + (c.lsn as usize - 1) * frame_len
                );
                batch.push(c.lsn);
                Ok(true)
            })
            .await
            .unwrap();
        assert_eq!(callbacks, (258 - from).min(18) as usize);
        let last_visited = from + callbacks as u64 - 1;
        let end = header_len + last_visited as usize * frame_len;
        let reads = calls.lock().unwrap();
        assert_eq!(reads.len(), 1 + last_visited as usize * 2);
        assert!(reads.iter().all(|&(_, len)| len <= frame_len));
        assert_eq!(
            reads.iter().map(|&(off, len)| off as usize + len).max(),
            Some(end)
        );
        assert_eq!(reads.iter().map(|&(_, len)| len).sum::<usize>(), end);
        consumed.extend(batch);
    }
    assert_eq!(consumed, (1..=257).collect::<Vec<_>>());
}

#[tokio::test]
async fn buffered_scan_checks_skipped_frames_and_stops_before_a_corrupt_tail() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let path = h.cfg.dir.join(segment_name(1));
    let mut image = header_bytes("main", 1);
    // Leave eight bytes of the next envelope in the first read. Its body
    // also spans several buffers. The skipped protobuf need not decode.
    let skipped = vec![0xff; (64 << 10) - ENVELOPE_LEN - 8];
    encode_raw_entry(1, kronik_proto::kind::TURN_RECORD, &skipped, &mut image);
    let large = Record::SnapshotMarker(pb::SnapshotMarker {
        snapshot_id: "m".repeat(150_000),
        ..Default::default()
    });
    encode_entry(2, &large, &mut image);
    encode_entry(3, &samples()[2], &mut image);
    *image.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &image).unwrap();
    let reader = LogReader::new(h.env, h.cfg.dir, "main");
    let mut seen = Vec::new();
    reader
        .read_buffered_while(&[1], 2, None, 3, |c| {
            seen.push((c.lsn, c.record));
            Ok(false)
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![(2, large)]);
    assert!(matches!(
        reader
            .read_buffered_while(&[1], 2, None, 3, |_| Ok(true))
            .await,
        Err(LogError::Corrupt(_))
    ));
    image[header_len("main") + ENVELOPE_LEN] ^= 1;
    std::fs::write(path, image).unwrap();
    assert!(matches!(
        reader
            .read_buffered_while(&[1], 2, None, 2, |_| Ok(true))
            .await,
        Err(LogError::Corrupt(_))
    ));
}

/// A buffered read from its first record's known position, as an audit page
/// that starts where the last one stopped, reads the header and then
/// nothing before that record, and still checks the CRC of every record it
/// reads. Bytes there that are not the record, as after a reseal moved it,
/// are not trusted: the segment is read from its start instead (#1948).
#[tokio::test]
async fn a_buffered_read_starts_at_its_first_records_known_position() {
    let mut h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let path = h.cfg.dir.join(segment_name(1));
    let mut image = header_bytes("main", 1);
    let turn = samples().swap_remove(2);
    let mut offset_of = vec![0];
    for lsn in 1..=300 {
        offset_of.push(image.len() as u64);
        encode_entry(lsn, &turn, &mut image);
    }
    std::fs::write(&path, &image).unwrap();
    let reads = Arc::new(Mutex::new(Vec::new()));
    h.env.fs = recording(h.env.fs.clone(), reads.clone(), Default::default());
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let from_offset = async |offset: u64| {
        reads.lock().unwrap().clear();
        let at = Position { segment: 1, offset };
        let mut seen = Vec::new();
        reader
            .read_buffered_while(&[1], 250, Some(at), 300, |c| {
                seen.push((c.lsn, c.pos.offset));
                Ok(true)
            })
            .await
            .map(|()| seen)
    };
    let records: Vec<(Lsn, u64)> = (250..=300)
        .map(|lsn| (lsn, offset_of[lsn as usize]))
        .collect();
    let header = (0, header_len("main"));

    assert_eq!(from_offset(offset_of[250]).await.unwrap(), records);
    let skipped: Vec<_> = reads
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|&(offset, len)| (offset, len) != header && offset < offset_of[250])
        .collect();
    assert!(skipped.is_empty(), "read before record 250: {skipped:?}");

    for moved in [offset_of[100], offset_of[250] + 1] {
        assert_eq!(from_offset(moved).await.unwrap(), records);
        let reads = reads.lock().unwrap();
        assert!(reads.iter().any(|&(offset, _)| offset == offset_of[1]));
    }

    image[offset_of[260] as usize + ENVELOPE_LEN] ^= 1;
    std::fs::write(&path, &image).unwrap();
    assert!(matches!(
        from_offset(offset_of[250]).await,
        Err(LogError::Corrupt(_))
    ));
}

#[tokio::test]
async fn bounded_reads_decode_only_the_requested_and_visited_records() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let mut image = header_bytes("main", 1);
    // A skipped, CRC-valid protobuf is not decoded, as with read().
    encode_raw_entry(1, kronik_proto::kind::TURN_RECORD, &[0xff], &mut image);
    encode_entry(2, &samples()[2], &mut image);
    encode_raw_entry(3, kronik_proto::kind::TURN_RECORD, &[0xff], &mut image);
    std::fs::write(h.cfg.dir.join(segment_name(1)), &image).unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    assert_eq!(reader.lookup(2).await.unwrap(), Some(samples()[2].clone()));
    assert!(matches!(reader.lookup(3).await, Err(LogError::Corrupt(_))));
    let mut seen = Vec::new();
    reader
        .read_while(2, 3, |c| {
            seen.push(c.lsn);
            Ok(false)
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![2]);
    assert!(matches!(
        reader.read_while(3, 3, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(matches!(
        reader.read_while(1, 3, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(matches!(
        reader.read_while(2, 3, |_| Err(corrupt("callback"))).await,
        Err(LogError::Corrupt(message)) if message == "callback"
    ));
    let mut unknown = header_bytes("main", 1);
    encode_raw_entry(1, 0, &[], &mut unknown);
    encode_entry(2, &samples()[2], &mut unknown);
    std::fs::write(h.cfg.dir.join(segment_name(1)), &unknown).unwrap();
    assert!(matches!(reader.lookup(2).await, Err(LogError::Corrupt(_))));
    assert!(matches!(
        reader.read_while(2, 2, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
}

#[tokio::test]
async fn bounded_reads_require_finite_endpoints_but_empty_ranges_do_no_io() {
    let h = harness();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    // The directory does not exist: even listing it would fail.
    reader.read(2, 1, no_records).await.unwrap();
    reader.read(0, 0, no_records).await.unwrap();
    reader
        .read_while(2, 1, |_| panic!("empty range"))
        .await
        .unwrap();
    reader
        .read_while(0, 0, |_| panic!("zero endpoint"))
        .await
        .unwrap();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    assert!(matches!(
        reader.read(1, 1, no_records).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(matches!(
        reader.read_while(1, 1, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
    reader
        .read_while(1, Lsn::MAX, |_| panic!("empty log"))
        .await
        .unwrap();
    let mut image = header_bytes("main", 10);
    encode_entry(10, &samples()[2], &mut image);
    std::fs::write(h.cfg.dir.join(segment_name(10)), &image).unwrap();
    assert!(matches!(
        reader.read(1, 5, no_records).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(matches!(
        reader.read_while(1, 5, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
}

#[tokio::test]
async fn a_finite_read_rejects_a_log_ending_cleanly_before_its_endpoint() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let mut image = header_bytes("main", 1);
    encode_entry(1, &samples()[2], &mut image);
    std::fs::write(h.cfg.dir.join(segment_name(1)), image).unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");

    assert!(matches!(
        reader.read(1, 2, no_records).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(reader.lookup(2).await.unwrap().is_none());
    for upto in [1, Lsn::MAX] {
        let mut seen = Vec::new();
        reader
            .read(1, upto, |c| {
                seen.push(c.lsn);
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(seen, [1]);
    }
}

#[tokio::test]
async fn point_reads_check_the_prefix_again_after_a_change() {
    let h = harness();
    let (log, _, mut rx) = h.open().await.unwrap();
    let large = effect_result_with(vec![5; 128 << 10]);
    let target = finished("a");
    log.append_all(vec![begin("a"), large, target.clone()])
        .await
        .unwrap();
    let first = rx.recv().await.unwrap();
    let second = rx.recv().await.unwrap();
    let last = rx.recv().await.unwrap();
    let path = h.cfg.dir.join(segment_name(1));
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main").with_writer(&log);
    assert_eq!(reader.lookup(3).await.unwrap(), Some(target.clone()));
    assert_eq!(reader.lookup(2).await.unwrap(), Some(second.record));
    assert!(
        matches!(reader.read(3, 3, |_| Err(corrupt("callback"))).await,
        Err(LogError::Corrupt(m)) if m == "callback")
    );
    assert!(reader.lookup(4).await.unwrap().is_none());
    assert!(matches!(
        reader.read(4, 4, no_records).await,
        Err(LogError::Corrupt(_))
    ));
    let foreign = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "fork").with_writer(&log);
    assert!(matches!(foreign.lookup(3).await, Err(LogError::Corrupt(_))));
    let original = std::fs::read(&path).unwrap();
    let mut damaged = original.clone();
    damaged[first.pos.offset as usize + 4] ^= 1;
    std::fs::write(&path, damaged).unwrap();
    assert_eq!(log.append(target.clone()).await.unwrap(), 4);
    assert!(matches!(reader.lookup(4).await, Err(LogError::Corrupt(_))));
    drop(log);
    std::fs::write(&path, original).unwrap();

    let rewrite = rewrite_segment(&path, longer_id).unwrap();
    let (_, moved) = rewrite.offsets[2];
    assert_ne!(moved, last.pos.offset);
    assert_ne!(second.pos.offset, rewrite.offsets[1].1);
    reader
        .read(3, 3, |c| {
            assert_eq!(c.pos.offset, moved);
            assert_eq!(c.record, target);
            Ok(())
        })
        .await
        .unwrap();
    let good = std::fs::read(&path).unwrap();
    for offset in [first.pos.offset, rewrite.offsets[1].1, moved] {
        let mut bad = good.clone();
        bad[offset as usize + 4] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        assert!(matches!(reader.lookup(3).await, Err(LogError::Corrupt(_))));
        assert!(matches!(
            reader.read(3, 3, |_| panic!("damaged prefix")).await,
            Err(LogError::Corrupt(_))
        ));
        std::fs::write(&path, &good).unwrap();
        assert_eq!(reader.lookup(3).await.unwrap(), Some(target.clone()));
    }
}

#[tokio::test]
async fn point_reads_distinguish_a_clean_miss_from_a_hole_or_torn_footer() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let path = h.cfg.dir.join(segment_name(10));
    let mut image = header_bytes("main", 10);
    let target = finished("b");
    encode_entry(10, &target, &mut image);
    let end = image.len();
    encode_raw_entry(0, FOOTER_KIND, b"torn", &mut image);
    image.pop();
    std::fs::write(&path, &image).unwrap();
    assert!(reader.lookup(9).await.unwrap().is_none());
    assert_eq!(reader.lookup(10).await.unwrap(), Some(target.clone()));
    assert!(matches!(reader.lookup(11).await, Err(LogError::Corrupt(_))));
    std::fs::write(h.cfg.dir.join(segment_name(12)), header_bytes("main", 12)).unwrap();
    assert!(matches!(
        reader.read(10, 10, |_| panic!("torn closed footer")).await,
        Err(LogError::Corrupt(_))
    ));
    image.truncate(end);
    std::fs::write(&path, &image).unwrap();
    assert!(reader.lookup(11).await.unwrap().is_none());
    encode_entry(12, &target, &mut image);
    std::fs::write(&path, image).unwrap();
    assert!(matches!(reader.lookup(11).await, Err(LogError::Corrupt(_))));
}

#[tokio::test]
async fn bounded_reads_crc_check_large_skipped_payloads_in_small_chunks() {
    let mut h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let mut image = header_bytes("main", 1);
    let header_len = image.len();
    encode_raw_entry(
        1,
        kronik_proto::kind::TURN_RECORD,
        &vec![0xff; 256 << 10],
        &mut image,
    );
    encode_entry(2, &samples()[2], &mut image);
    let path = h.cfg.dir.join(segment_name(1));
    std::fs::write(&path, &image).unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    h.env.fs = recording(h.env.fs.clone(), calls.clone(), Default::default());
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let mut seen = Vec::new();
    reader
        .read_while(2, 2, |c| {
            seen.push(c.lsn);
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![2]);
    {
        let reads = calls.lock().unwrap();
        assert!(reads.iter().all(|&(_, len)| len <= 64 << 10));
        assert_eq!(reads.iter().filter(|&&(_, len)| len == 64 << 10).count(), 4);
        assert_eq!(
            reads.iter().map(|&(_, len)| len).sum::<usize>(),
            image.len()
        );
    }
    calls.lock().unwrap().clear();
    assert_eq!(reader.lookup(2).await.unwrap(), Some(samples()[2].clone()));
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .all(|&(_, len)| len <= 32 << 10)
    );
    image[header_len + ENVELOPE_LEN + (128 << 10)] ^= 1;
    std::fs::write(&path, &image).unwrap();
    assert!(matches!(reader.lookup(2).await, Err(LogError::Corrupt(_))));
    assert!(matches!(
        reader
            .read_while(2, 2, |_| panic!("corrupt skipped prefix"))
            .await,
        Err(LogError::Corrupt(_))
    ));
}

#[tokio::test]
async fn bounded_reads_preserve_segment_boundaries_and_reject_damaged_frames() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let record = &samples()[2];
    let mut first = header_bytes("main", 10);
    for lsn in 10..=12 {
        encode_entry(lsn, record, &mut first);
    }
    encode_raw_entry(
        0,
        FOOTER_KIND,
        &footer_payload(&FooterIndex::new()).unwrap(),
        &mut first,
    );
    let mut second = header_bytes("main", 13);
    for lsn in 13..=15 {
        encode_entry(lsn, record, &mut second);
    }
    let first_path = h.cfg.dir.join(segment_name(10));
    let second_path = h.cfg.dir.join(segment_name(13));
    std::fs::write(&first_path, &first).unwrap();
    std::fs::write(&second_path, &second).unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let mut seen = Vec::new();
    reader
        .read_while(11, 14, |c| {
            seen.push((c.lsn, c.pos.segment));
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![(11, 10), (12, 10), (13, 13), (14, 13)]);

    for damaged in [
        first[..first.len() - 1].to_vec(),
        {
            let mut bad = first.clone();
            let crc = parse_header(&bad).unwrap().len + 4;
            bad[crc] ^= 1;
            bad
        },
        {
            let mut bad = header_bytes("main", 10);
            encode_entry(10, record, &mut bad);
            encode_entry(12, record, &mut bad);
            bad
        },
        {
            let mut bad = header_bytes("main", 10);
            encode_entry(10, record, &mut bad);
            encode_entry(11, record, &mut bad);
            bad
        },
        {
            let mut bad = header_bytes("main", 10);
            bad.extend_from_slice(&(MAX_RECORD + 1).to_le_bytes());
            bad.extend_from_slice(&[0; ENVELOPE_LEN - 4]);
            bad
        },
    ] {
        std::fs::write(&first_path, &damaged).unwrap();
        assert!(matches!(
            reader.read(10, 15, |_| Ok(())).await,
            Err(LogError::Corrupt(_))
        ));
        assert!(matches!(
            reader.read_while(10, 15, |_| Ok(true)).await,
            Err(LogError::Corrupt(_))
        ));
    }
    std::fs::write(&first_path, &first).unwrap();
    for damaged in [
        second[..second.len() - 1].to_vec(),
        second[..parse_header(&second).unwrap().len].to_vec(),
        {
            let mut bad = second.clone();
            let crc = parse_header(&bad).unwrap().len + 4;
            bad[crc] ^= 1;
            bad
        },
    ] {
        std::fs::write(&second_path, &damaged).unwrap();
        assert!(matches!(
            reader.read_while(13, 15, |_| Ok(true)).await,
            Err(LogError::Corrupt(_))
        ));
        reader.read_while(13, Lsn::MAX, |_| Ok(true)).await.unwrap();
    }
    std::fs::write(&second_path, header_bytes("other", 13)).unwrap();
    assert!(matches!(
        reader.read_while(13, 15, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
    let mut mismatch = header_bytes("main", 14);
    encode_entry(14, record, &mut mismatch);
    std::fs::write(&second_path, &mismatch).unwrap();
    assert!(matches!(
        reader.read_while(13, 15, |_| Ok(true)).await,
        Err(LogError::Corrupt(_))
    ));
}

/// A finite `read` must not report a hole in the active segment as success.
/// `read_while` already failed these; `read` returned the prefix (#1253).
#[tokio::test]
async fn a_finite_read_of_a_damaged_active_segment_is_corrupt() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let record = &samples()[2];
    let mut first = header_bytes("main", 10);
    for lsn in 10..=12 {
        encode_entry(lsn, record, &mut first);
    }
    encode_raw_entry(
        0,
        FOOTER_KIND,
        &footer_payload(&FooterIndex::new()).unwrap(),
        &mut first,
    );
    let mut second = header_bytes("main", 13);
    for lsn in 13..=15 {
        encode_entry(lsn, record, &mut second);
    }
    let first_path = h.cfg.dir.join(segment_name(10));
    let second_path = h.cfg.dir.join(segment_name(13));
    std::fs::write(&first_path, &first).unwrap();
    std::fs::write(&second_path, &second).unwrap();
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");

    let mut damaged = second.clone();
    let crc_at = {
        let start = parse_header(&damaged).unwrap().len;
        let first_entry = parse_entry(&damaged, start).unwrap();
        let hole = parse_entry(&damaged, first_entry.end).unwrap();
        assert_eq!(hole.lsn, 14);
        first_entry.end + 4
    };
    damaged[crc_at] ^= 1;
    std::fs::write(&second_path, &damaged).unwrap();

    let mut delivered = false;
    let err = reader
        .read(13, 15, |_| {
            delivered = true;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("STORAGE_CORRUPT"), "{err}");
    assert!(
        !delivered,
        "a damaged range must not be delivered as a prefix"
    );
    let mut prefix = Vec::new();
    reader
        .read(13, Lsn::MAX, |c| {
            prefix.push(c.lsn);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(prefix, vec![13]);

    // The torn entry is lsn 15, after a read that stops at 14.
    let mut torn = second.clone();
    torn.pop();
    std::fs::write(&second_path, &torn).unwrap();
    assert!(matches!(
        reader.read(13, 15, |_| Ok(())).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(matches!(reader.lookup(15).await, Err(LogError::Corrupt(_))));
    let mut seen = Vec::new();
    reader
        .read(13, 14, |c| {
            seen.push(c.lsn);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(seen, vec![13, 14]);
    prefix.clear();
    reader
        .read(13, Lsn::MAX, |c| {
            prefix.push(c.lsn);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(prefix, vec![13, 14]);

    let mut closed = first.clone();
    let crc_at = parse_header(&closed).unwrap().len + 4;
    closed[crc_at] ^= 1;
    std::fs::write(&first_path, &closed).unwrap();
    assert!(matches!(
        reader.read(10, 15, |_| Ok(())).await,
        Err(LogError::Corrupt(_))
    ));
}

/// `read`, `read_while` and `capture_readset` share the segment open and
/// header check, so a damaged header reads the same through all three.
#[tokio::test]
async fn every_segment_reader_reports_the_same_header_errors() {
    let h = harness();
    std::fs::create_dir_all(&h.cfg.dir).unwrap();
    let path = h.cfg.dir.join(segment_name(10));
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");

    std::fs::write(&path, b"not a segment header").unwrap();
    let no_header = format!(
        "STORAGE_CORRUPT: segment {} has no valid header",
        path.display()
    );
    assert_eq!(
        reader
            .read(10, 10, |_| Ok(()))
            .await
            .unwrap_err()
            .to_string(),
        no_header
    );
    assert_eq!(
        reader
            .read_while(10, 10, |_| Ok(true))
            .await
            .unwrap_err()
            .to_string(),
        no_header
    );
    assert_eq!(
        reader
            .capture_readset(10, 10)
            .await
            .err()
            .unwrap()
            .to_string(),
        no_header
    );

    std::fs::write(&path, header_bytes("main", 11)).unwrap();
    let mismatch = format!(
        "STORAGE_CORRUPT: segment {} header mismatch",
        path.display()
    );
    assert_eq!(
        reader
            .read(10, 10, |_| Ok(()))
            .await
            .unwrap_err()
            .to_string(),
        mismatch
    );
    assert_eq!(
        reader
            .read_while(10, 10, |_| Ok(true))
            .await
            .unwrap_err()
            .to_string(),
        mismatch
    );
    assert_eq!(
        reader
            .capture_readset(10, 10)
            .await
            .err()
            .unwrap()
            .to_string(),
        mismatch
    );
}

#[test]
fn direct_encoding_preserves_every_v1_envelope() {
    let mut image = segment_header("main", 42);
    for (lsn, record) in (42_u64..).zip(samples()) {
        let start = image.len();
        encode_entry(lsn, &record, &mut image);
        let payload = record.encode();
        let mut body = lsn.to_le_bytes().to_vec();
        body.push(record.kind());
        body.extend_from_slice(&payload);
        let entry = &image[start..];
        assert_eq!(u32_at(entry, 0), Some(payload.len() as u32));
        assert_eq!(u32_at(entry, 4), Some(crc32c::crc32c(&body)));
        assert_eq!(&entry[8..], body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lsn_strictly_increases_across_all_record_kinds() {
    let h = harness();
    let (log, opened, mut rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 1);
    let mut lsns = Vec::new();
    // Two rounds over every kind, concurrently, to mix them in batches.
    let log = Arc::new(log);
    let mut tasks = Vec::new();
    for r in samples().into_iter().chain(samples()) {
        let log = log.clone();
        tasks.push(tokio::spawn(async move { log.append(r).await.unwrap() }));
    }
    for t in tasks {
        lsns.push(t.await.unwrap());
    }
    lsns.sort_unstable();
    assert_eq!(lsns, (1..=2 * samples().len() as u64).collect::<Vec<_>>());
    let mut streamed = Vec::new();
    for _ in 0..2 * samples().len() {
        streamed.push(rx.recv().await.unwrap().lsn);
    }
    assert_eq!(
        streamed,
        (1..=2 * samples().len() as u64).collect::<Vec<_>>()
    );
    drop(log);

    let all = h.read_all().await.unwrap();
    let mut prev = 0;
    let mut kinds = std::collections::BTreeSet::new();
    for c in &all {
        assert!(c.lsn > prev, "lsn {} after {prev}", c.lsn);
        prev = c.lsn;
        kinds.insert(c.record.kind());
        let again = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main")
            .read_at(c.pos)
            .await
            .unwrap();
        assert_eq!(again.lsn, c.lsn);
        assert_eq!(again.record, c.record);
    }
    assert_eq!(all.len(), 2 * samples().len());
    assert_eq!(
        kinds.into_iter().collect::<Vec<_>>(),
        kronik_proto::kind::ALL
    );
    let (_log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 2 * samples().len() as u64 + 1);
}

/// A nonzero group-commit window — the production default, while every
/// other test pins it to zero: the writer sleeps the window, then drains
/// what queued into one batch. A lone append cannot resolve before the
/// window has passed, and concurrent appends that queue while the writer
/// sleeps all resolve with unique, contiguous LSNs, keep the applier
/// stream in order and read back unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a_nonzero_group_commit_window_batches_concurrent_appends_correctly() {
    let mut h = harness();
    h.cfg.group_commit_window = Duration::from_millis(20);
    let (log, opened, mut rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 1);
    let log = Arc::new(log);

    // One append on its own: the writer holds every batch for the window.
    let started = h.env.clock.monotonic();
    assert_eq!(
        log.append(Record::Policy(pb::Policy {
            epoch: 1,
            ..Default::default()
        }))
        .await
        .unwrap(),
        1
    );
    assert!(
        h.env.clock.monotonic() - started >= h.cfg.group_commit_window,
        "an append resolved before the window passed"
    );

    // Everything sent while the writer sleeps the next window queues
    // behind it and shares its batch.
    let mut tasks = Vec::new();
    for r in samples().into_iter().chain(samples()) {
        let log = log.clone();
        tasks.push(tokio::spawn(async move { log.append(r).await.unwrap() }));
    }
    let mut lsns = Vec::with_capacity(tasks.len());
    for t in tasks {
        lsns.push(t.await.unwrap());
    }
    lsns.sort_unstable();
    assert_eq!(
        lsns,
        (2..=1 + samples().len() as u64 * 2).collect::<Vec<Lsn>>()
    );

    let total = 1 + samples().len() * 2;
    let mut streamed = Vec::new();
    for _ in 0..total {
        streamed.push(rx.recv().await.unwrap().lsn);
    }
    assert_eq!(streamed, (1..=total as Lsn).collect::<Vec<_>>());
    drop(log);

    let all = h.read_all().await.unwrap();
    assert_eq!(all.len(), total);
    let mut prev = 0;
    for c in &all {
        assert!(c.lsn > prev);
        prev = c.lsn;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn torn_tail_is_truncated_and_appends_continue() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    for r in samples().into_iter().take(3) {
        log.append(r).await.unwrap();
    }
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let full = std::fs::read(&seg).unwrap();
    let mut buf = Vec::new();
    encode_entry(4, &samples()[3], &mut buf);
    let mut torn = full.clone();
    torn.extend_from_slice(&buf[..buf.len() / 2]);
    std::fs::write(&seg, &torn).unwrap();

    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 4);
    assert_eq!(opened.truncated_bytes, (buf.len() / 2) as u64);
    assert_eq!(std::fs::read(&seg).unwrap(), full);
    assert_eq!(log.append(samples()[3].clone()).await.unwrap(), 4);
    drop(log);
    assert_eq!(h.read_all().await.unwrap().len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn segments_roll_and_closed_segment_damage_is_corrupt() {
    let mut h = harness();
    h.cfg.segment_max_bytes = 100;
    let (log, _, _rx) = h.open().await.unwrap();
    for r in samples() {
        log.append(r).await.unwrap();
    }
    drop(log);
    let files = h.segment_files();
    assert!(files.len() > 2, "expected several segments, got {files:?}");
    let all = h.read_all().await.unwrap();
    assert_eq!(
        all.iter().map(|c| c.lsn).collect::<Vec<_>>(),
        (1..=samples().len() as u64).collect::<Vec<_>>()
    );
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let mut from_ten = Vec::new();
    reader
        .read(10, 12, |c| {
            from_ten.push(c.lsn);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(from_ten, vec![10, 11, 12]);

    let mut img = std::fs::read(&files[0]).unwrap();
    let n = img.len();
    img[n - 1] ^= 0xff;
    std::fs::write(&files[0], &img).unwrap();
    assert!(matches!(h.read_all().await, Err(LogError::Corrupt(_))));
    // Opening still works: only the active segment is scanned at open.
    assert!(h.open().await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_record_with_valid_crc_is_storage_corrupt() {
    for (kind, payload) in [
        (
            kronik_proto::kind::TURN_RECORD,
            Record::TurnRecord(pb::TurnRecord {
                execution_id: "e".into(),
                actor: actor(),
                causal_key: causal(),
                input: input(),
                outcome: Some(pb::Outcome::default()),
                ..Default::default()
            })
            .encode(),
        ),
        (
            kronik_proto::kind::PRIVACY_MODE,
            Record::PrivacyMode(pb::PrivacyMode {
                epoch: 1,
                mode: 77,
                audit: None,
                reseal_requested: false,
            })
            .encode(),
        ),
        (99, vec![]),
        (0, vec![]),
    ] {
        let h = harness();
        let (log, _, _rx) = h.open().await.unwrap();
        log.append(samples()[3].clone()).await.unwrap();
        drop(log);
        let seg = h.segment_files().pop().unwrap();
        let mut img = std::fs::read(&seg).unwrap();
        encode_raw_entry(2, kind, &payload, &mut img);
        std::fs::write(&seg, &img).unwrap();
        let res = h.read_all().await;
        assert!(
            matches!(res, Err(LogError::Corrupt(_))),
            "kind {kind}: {res:?}"
        );
    }
}

/// A complete entry whose CRC holds but whose body does not decode is
/// corrupt, not a torn tail. Open refuses it and leaves the file alone,
/// whether or not that LSN was applied.
#[tokio::test(flavor = "multi_thread")]
async fn crc_valid_undecodable_body_is_corrupt_at_open() {
    let mut h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    log.append(samples()[3].clone()).await.unwrap();
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let mut image = std::fs::read(&seg).unwrap();
    // TurnRecord with outcome kind 0: a protobuf that fails validation.
    let payload = Record::TurnRecord(pb::TurnRecord {
        execution_id: "e".into(),
        actor: actor(),
        causal_key: causal(),
        input: input(),
        outcome: Some(pb::Outcome::default()),
        ..Default::default()
    })
    .encode();
    assert!(Record::decode(kronik_proto::kind::TURN_RECORD, &payload).is_err());
    encode_raw_entry(2, kronik_proto::kind::TURN_RECORD, &payload, &mut image);
    std::fs::write(&seg, &image).unwrap();

    h.cfg.acknowledged_through = 2;
    let err = h
        .open()
        .await
        .err()
        .expect("an applied CRC-valid body that does not decode");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert!(
        err.to_string().contains("lsn 2"),
        "the refusal should name the bad record: {err}"
    );
    assert_eq!(std::fs::read(&seg).unwrap(), image, "the file changed");
    assert_eq!(h.segment_files().len(), 1, "open created a segment");

    // Not yet applied: still corrupt, and not a tail to truncate or append after.
    h.cfg.acknowledged_through = 0;
    let err = h
        .open()
        .await
        .err()
        .expect("an unapplied CRC-valid body that does not decode");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert_eq!(std::fs::read(&seg).unwrap(), image, "the file changed");
    assert_eq!(h.segment_files().len(), 1, "open created a segment");
}

#[tokio::test(flavor = "multi_thread")]
async fn torn_header_of_new_segment_is_recreated() {
    let h = harness();
    let (log, _, mut rx) = h.open().await.unwrap();
    log.append(samples()[3].clone()).await.unwrap();
    let committed = rx.recv().await.unwrap();
    drop(log);
    // A crash while rolling left a partial header for lsn 2.
    std::fs::write(h.cfg.dir.join(segment_name(2)), b"KRN").unwrap();
    let (log, opened, _rx) = h.open().await.unwrap();
    assert!(opened.recreated_active);
    assert_eq!(opened.next_lsn, 2);
    assert_eq!(
        opened.last_record,
        Some((committed.lsn, committed.pos)),
        "a torn header still reports the previous segment's last record"
    );
    assert_eq!(log.append(samples()[4].clone()).await.unwrap(), 2);
    drop(log);
    assert_eq!(h.read_all().await.unwrap().len(), 2);
}

/// A roll fsyncs the new segment's header before its first record. That
/// window must not hide the applied record's position.
#[tokio::test(flavor = "multi_thread")]
async fn header_only_active_segment_reports_the_previous_record() {
    let mut h = harness();
    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.last_record, None);
    drop(log);
    let (log, opened, mut rx) = h.open().await.unwrap();
    assert_eq!(
        opened.last_record, None,
        "a header-only first segment is an empty log"
    );
    log.append(samples()[3].clone()).await.unwrap();
    let committed = rx.recv().await.unwrap();
    drop(log);

    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.last_record, Some((committed.lsn, committed.pos)));
    drop(log);

    // The production window: footer fsynced, new header fsynced, no record.
    let path = h.segment_files().pop().unwrap();
    let mut closed = std::fs::read(&path).unwrap();
    let payload = footer_payload(&turn_offsets(&closed)).unwrap();
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut closed);
    std::fs::write(&path, &closed).unwrap();
    let next = committed.lsn + 1;
    let planted = header_bytes(&h.cfg.branch, next);
    std::fs::write(h.cfg.dir.join(segment_name(next)), &planted).unwrap();

    h.cfg.acknowledged_through = committed.lsn;
    let (log, opened, _rx) = h.open().await.unwrap();
    assert!(!opened.recreated_active);
    assert_eq!(opened.truncated_bytes, 0);
    assert_eq!(opened.next_lsn, next);
    assert_eq!(opened.last_record, Some((committed.lsn, committed.pos)));
    assert_eq!(
        std::fs::read(h.cfg.dir.join(segment_name(next))).unwrap(),
        planted,
        "open rewrote the empty segment"
    );
    assert_eq!(log.append(samples()[4].clone()).await.unwrap(), next);
}

type Fsync = (usize, oneshot::Sender<io::Result<()>>);

fn delayed_writer() -> (Harness, mpsc::UnboundedReceiver<Fsync>) {
    let mut h = harness();
    let (tx, rx) = mpsc::unbounded_channel();
    let written = std::sync::atomic::AtomicUsize::new(0);
    h.env.fs = hooked(h.env.fs.clone(), move |call| {
        match call {
            FsCall::WriteAt { offset, len, .. } if *offset != 0 => {
                written.store(*len, Ordering::Relaxed);
            }
            FsCall::SyncData(_) => {
                let bytes = written.swap(0, Ordering::Relaxed);
                if bytes != 0 {
                    let (release, wait) = oneshot::channel();
                    tx.send((bytes, release)).unwrap();
                    return Then::Wait(Box::pin(async move { wait.await.unwrap() }));
                }
            }
            _ => {}
        }
        Then::Forward
    });
    (h, rx)
}

#[tokio::test]
async fn group_bytes_include_envelopes_and_a_large_record_goes_alone() {
    let (h, mut syncs) = delayed_writer();
    let (log, _, mut committed) = h.open().await.unwrap();
    let medium = effect_result_with(vec![1; MAX_BATCH_BYTES / 2 - 128]);
    let large = effect_result_with(vec![2; IN_FLIGHT_BYTES]);
    let m = medium.encoded_len() + ENVELOPE_LEN;
    let l = large.encoded_len() + ENVELOPE_LEN;
    let mut records = vec![medium; 3];
    records.push(large);
    records.push(begin("last"));
    let tail = records[4].encoded_len() + ENVELOPE_LEN;
    let write = log.append_all(records);
    let release = async {
        for (size, before) in [(2 * m, 0), (m, 2), (l, 3), (tail, 4)] {
            let (bytes, sync) = syncs.recv().await.unwrap();
            assert_eq!(bytes, size);
            assert_eq!(log.committed_head(), before);
            assert_eq!(committed.len(), before as usize);
            sync.send(Ok(())).unwrap();
        }
    };
    let (last, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(write, release)
    })
    .await
    .unwrap();
    assert_eq!(last.unwrap(), Some(5));
    for lsn in 1..=5 {
        let entry = committed.try_recv().unwrap();
        assert_eq!(entry.lsn, lsn);
        if lsn == 5 {
            assert_eq!(entry.record, begin("last"));
            assert_eq!(entry.pos.offset, (header_len("main") + 3 * m + l) as u64);
        }
    }
}

#[tokio::test]
async fn a_full_group_blocks_admission_and_preserves_a_barriers_position() {
    let (h, mut syncs) = delayed_writer();
    let (log, _, mut committed) = h.open().await.unwrap();
    let count = MAX_BATCH_RECORDS as u64;
    let record = begin("first");
    let size = ENVELOPE_LEN + record.encoded_len();
    let run = async {
        let write = log.append_all(vec![record; MAX_BATCH_RECORDS + 2]);
        let release = async {
            let (bytes, sync) = syncs.recv().await.unwrap();
            assert_eq!(bytes, size * MAX_BATCH_RECORDS);
            tokio::select! {
                biased;
                result = log.append(begin("cancelled")) => panic!("{result:?}"),
                () = std::future::ready(()) => {}
            }
            assert!(committed.try_recv().is_err());
            sync.send(Ok(())).unwrap();
            let (bytes, sync) = syncs.recv().await.unwrap();
            assert_eq!(bytes, 2 * size);
            sync.send(Ok(())).unwrap();
        };
        let (last, ()) = tokio::join!(write, release);
        assert_eq!(last.unwrap(), Some(count + 2));
        let (left, head, right, ()) = tokio::join!(
            biased;
            log.append(begin("left")),
            log.barrier(),
            log.append(begin("right")),
            async { syncs.recv().await.unwrap().1.send(Ok(())).unwrap() }
        );
        assert_eq!(left.unwrap(), count + 3);
        assert_eq!(head.unwrap(), count + 3);
        assert_eq!(right.unwrap(), count + 4);
    };
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .unwrap();
    let all = h.read_all().await.unwrap();
    assert_eq!(all.len() as u64, count + 4);
    assert_eq!(all.last().unwrap().record, begin("right"));
}

#[tokio::test]
async fn a_failed_group_stops_queued_and_capacity_blocked_appends() {
    let (h, mut syncs) = delayed_writer();
    let (log, _, mut committed) = h.open().await.unwrap();
    let fail = async {
        let (_, sync) = syncs.recv().await.unwrap();
        sync.send(Err(io::Error::other("delayed fsync failed")))
            .unwrap();
    };
    let (bulk, single, barrier, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            biased;
            log.append_all(vec![begin("bulk"); MAX_BATCH_RECORDS + 1]),
            log.append(begin("later")),
            log.barrier(),
            fail
        )
    })
    .await
    .unwrap();
    for err in [bulk.unwrap_err(), single.unwrap_err(), barrier.unwrap_err()] {
        assert!(matches!(err, LogError::Stopped(Stop::Failed(_))));
        assert!(err.to_string().contains("delayed fsync failed"), "{err}");
    }
    assert_eq!(log.committed_head(), 0);
    assert!(committed.try_recv().is_err());
    assert!(syncs.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_log_can_start_after_lsn_one_and_append_in_one_batch() {
    let mut h = harness();
    h.cfg.first_lsn = 101;
    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 101);
    let last = log
        .append_all(samples().into_iter().take(5).collect())
        .await
        .unwrap();
    assert_eq!(last, Some(105));
    assert_eq!(log.append_all(Vec::new()).await.unwrap(), None);
    drop(log);
    let all = h.read_all().await.unwrap();
    assert_eq!(
        all.iter().map(|c| c.lsn).collect::<Vec<_>>(),
        (101..=105).collect::<Vec<_>>()
    );
    let (_log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 106);
}

fn begin(key: &str) -> Record {
    Record::TurnBegin(pb::TurnBegin {
        execution_id: "e".into(),
        actor: Some(pb::ActorRef {
            kind: "counter".into(),
            key: key.into(),
        }),
        causal_key: causal(),
        input: input(),
        ..Default::default()
    })
}

fn finished(key: &str) -> Record {
    Record::TurnRecord(pb::TurnRecord {
        execution_id: "e".into(),
        actor: Some(pb::ActorRef {
            kind: "counter".into(),
            key: key.into(),
        }),
        causal_key: causal(),
        input: input(),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    })
}

fn last_kind(image: &[u8]) -> Option<u8> {
    let header = parse_header(image)?;
    let mut off = header.len;
    let mut kind = None;
    while let Some(e) = parse_entry(image, off) {
        kind = Some(e.kind);
        off = e.end;
    }
    kind
}

fn turn_offsets(image: &[u8]) -> FooterIndex {
    let header = parse_header(image).unwrap();
    let mut off = header.len;
    let mut index = FooterIndex::new();
    while let Some(e) = parse_entry(image, off) {
        if e.kind == FOOTER_KIND {
            break;
        }
        if e.kind == kronik_proto::kind::TURN_BEGIN || e.kind == kronik_proto::kind::TURN_RECORD {
            let record = Record::decode(e.kind, e.payload).unwrap();
            let (kind, key) = turn_actor(&record).unwrap();
            index
                .entry((kind.to_owned(), key.to_owned()))
                .or_default()
                .push(off as u64);
        }
        off = e.end;
    }
    index
}

#[tokio::test(flavor = "multi_thread")]
async fn rolled_segment_ends_with_a_footer_index() {
    let mut h = harness();
    h.cfg.segment_max_bytes = 64;
    let (log, _, _rx) = h.open().await.unwrap();
    for r in samples() {
        log.append(r).await.unwrap();
    }
    drop(log);
    let files = h.segment_files();
    assert!(files.len() > 2, "expected several segments, got {files:?}");
    for path in &files[..files.len() - 1] {
        let image = std::fs::read(path).unwrap();
        assert_eq!(last_kind(&image), Some(FOOTER_KIND), "{}", path.display());
        assert_eq!(footer_index(path).unwrap().unwrap(), turn_offsets(&image));
    }
    assert_eq!(footer_index(files.last().unwrap()).unwrap(), None);
    let all = h.read_all().await.unwrap();
    assert_eq!(
        all.iter().map(|c| c.lsn).collect::<Vec<_>>(),
        (1..=samples().len() as u64).collect::<Vec<_>>()
    );
    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, samples().len() as u64 + 1);
    drop(log);

    // A crash after the footer, before the next segment existed: do not
    // append after the footer.
    let closed = files[files.len() - 2].clone();
    let closed_bytes = std::fs::read(&closed).unwrap();
    let active = files.last().unwrap();
    let start = parse_segment_name(&active.file_name().unwrap().to_string_lossy()).unwrap();
    std::fs::remove_file(active).unwrap();
    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(std::fs::read(&closed).unwrap(), closed_bytes);
    assert_eq!(opened.next_lsn, start);
    assert!(h.cfg.dir.join(segment_name(start)).is_file());
    assert_eq!(log.append(samples()[0].clone()).await.unwrap(), start);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_footer_does_not_change_records_or_the_next_lsn() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    for record in [begin("a"), finished("a"), begin("b"), finished("b")] {
        log.append(record).await.unwrap();
    }
    drop(log);
    let path = h.segment_files().pop().unwrap();
    let bare_image = std::fs::read(&path).unwrap();
    assert_eq!(footer_index(&path).unwrap(), None);
    let header = parse_header(&bare_image).unwrap();
    let payload = footer_payload(&turn_offsets(&bare_image)).unwrap();
    let mut image = bare_image.clone();
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut image);
    std::fs::write(&path, &image).unwrap();
    let with = decode_segment_image(&image, "main", header.start_lsn, 1, Lsn::MAX, false).unwrap();
    let bare =
        decode_segment_image(&bare_image, "main", header.start_lsn, 1, Lsn::MAX, false).unwrap();
    assert_eq!(with.next_lsn, bare.next_lsn);
    assert_eq!(with.records.len(), bare.records.len());
    for (left, right) in with.records.iter().zip(&bare.records) {
        assert_eq!(left.lsn, right.lsn);
        assert_eq!(left.pos, right.pos);
        assert_eq!(left.record, right.record);
    }
    let index = footer_index(&path).unwrap().unwrap();
    assert_eq!(index, turn_offsets(&image));
    let a = &index[&("counter".into(), "a".into())];
    let b = &index[&("counter".into(), "b".into())];
    assert_eq!(a.len(), 2);
    assert_eq!(b.len(), 2);
    assert!(a[0] < a[1] && a[1] < b[0] && b[0] < b[1]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_torn_footer_is_truncated() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    log.append(begin("a")).await.unwrap();
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let full = std::fs::read(&seg).unwrap();
    assert_eq!(footer_index(&seg).unwrap(), None);
    let mut footer = Vec::new();
    encode_raw_entry(0, FOOTER_KIND, b"FIDX", &mut footer);
    let mut torn = full.clone();
    torn.extend_from_slice(&footer[..footer.len() / 2]);
    std::fs::write(&seg, &torn).unwrap();
    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 2);
    assert_eq!(opened.truncated_bytes, (footer.len() / 2) as u64);
    assert_eq!(std::fs::read(&seg).unwrap(), full);
    assert_eq!(log.append(finished("a")).await.unwrap(), 2);
    drop(log);
    assert_eq!(h.read_all().await.unwrap().len(), 2);
}

/// A CRC-valid kind 255 in front of an acknowledged record is not a closing
/// footer: recovery must not fsync that suffix away (#1251). The same suffix
/// past the applied LSN is still a torn tail.
#[tokio::test(flavor = "multi_thread")]
async fn a_kind_255_before_an_acknowledged_record_is_not_truncated() {
    let mut h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    for record in samples().into_iter().take(6) {
        log.append(record).await.unwrap();
    }
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let original = std::fs::read(&seg).unwrap();
    let header = parse_header(&original).unwrap();
    let mut off = header.len;
    let mut cut = None;
    while let Some(e) = parse_entry(&original, off) {
        if e.lsn == 6 {
            cut = Some(off);
            break;
        }
        off = e.end;
    }
    let cut = cut.expect("record 6");
    let mut image = original[..cut].to_vec();
    encode_raw_entry(0, FOOTER_KIND, b"not-a-footer", &mut image);
    image.extend_from_slice(&original[cut..]);
    let n = image.len();
    image[n - 1] ^= 0xff;
    std::fs::write(&seg, &image).unwrap();

    h.cfg.acknowledged_through = 6;
    let err = h
        .open()
        .await
        .err()
        .expect("acknowledged suffix after kind 255");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    let text = err.to_string();
    assert!(
        text.contains("lsn 6") && text.contains("nothing was truncated"),
        "{text}"
    );
    assert_eq!(std::fs::read(&seg).unwrap(), image, "the file changed");
    assert_eq!(h.segment_files().len(), 1, "a new segment was created");

    // Nothing applied: the damaged record is a torn tail, and the kind 255
    // stays as the close of the segment.
    h.cfg.acknowledged_through = 0;
    let (_log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 6);
    assert_eq!(opened.truncated_bytes, (original.len() - cut) as u64);
    assert_eq!(
        std::fs::read(&seg).unwrap(),
        image[..image.len() - (original.len() - cut)]
    );
    assert!(h.cfg.dir.join(segment_name(6)).is_file());
}

/// Junk after a real footer, past the applied LSN, is still truncated. The
/// applied record itself is not.
#[tokio::test(flavor = "multi_thread")]
async fn junk_after_a_footer_past_the_applied_lsn_is_truncated() {
    let mut h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    log.append(begin("a")).await.unwrap();
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let full = std::fs::read(&seg).unwrap();
    let payload = footer_payload(&turn_offsets(&full)).unwrap();
    let mut closed = full.clone();
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut closed);
    let mut image = closed.clone();
    image.extend_from_slice(&[1, 2, 3, 4]);
    std::fs::write(&seg, &image).unwrap();

    h.cfg.acknowledged_through = 1;
    let (_log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 2);
    assert_eq!(opened.truncated_bytes, 4);
    assert_eq!(std::fs::read(&seg).unwrap(), closed);
    assert!(h.cfg.dir.join(segment_name(2)).is_file());
}

/// A segment of two records, closed by its writer's drop, and its bytes.
async fn closed_segment(h: &Harness) -> (PathBuf, Vec<u8>) {
    let (log, _, _rx) = h.open().await.unwrap();
    log.append_all(vec![begin("a"), finished("a")])
        .await
        .unwrap();
    drop(log);
    let path = h.segment_files().pop().unwrap();
    let before = std::fs::read(&path).unwrap();
    (path, before)
}

/// The edit of a reseal, as the tests make it: a longer execution id.
fn longer_id(_lsn: Lsn, record: &mut Record) -> Result<bool, String> {
    if let Record::TurnBegin(turn) = record {
        turn.execution_id = "execution-id-long-enough-to-shift-later-offsets".into();
        return Ok(true);
    }
    Ok(false)
}

/// What must be durable before a rewritten image replaces its segment (a
/// reseal's mark for the shipper) is written while the old segment is still
/// in place, from the new image; when that fails, the segment stays as it
/// was and no temporary file is left.
#[tokio::test(flavor = "multi_thread")]
async fn a_rewrite_marks_the_new_image_before_it_replaces_the_segment() {
    let h = harness();
    let (path, before) = closed_segment(&h).await;
    let refused = rewrite_segment_marked(&path, longer_id, |_image| {
        Err(io::Error::other("the mark could not be made durable"))
    });
    assert!(matches!(refused, Err(LogError::Io(_))), "{refused:?}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!path.with_extension("seg.tmp").exists());

    let mut marked = None;
    let rewritten = rewrite_segment_marked(&path, longer_id, |image| {
        // The old segment is still in place while the mark is written.
        assert_eq!(std::fs::read(&path).unwrap(), before);
        marked = Some(image.to_vec());
        Ok(())
    })
    .unwrap();
    assert!(rewritten.changed);
    let image = std::fs::read(&path).unwrap();
    assert_ne!(image, before);
    assert_eq!(marked.as_deref(), Some(image.as_slice()));
}

/// A prepared rewrite leaves its new image durable beside the segment, which
/// keeps the old image until the new one is installed (#1414); a rewrite
/// that changes nothing has no image to install.
#[tokio::test(flavor = "multi_thread")]
async fn a_prepared_rewrite_replaces_the_segment_only_once_installed() {
    let h = harness();
    let (path, before) = closed_segment(&h).await;
    let tmp = path.with_extension("seg.tmp");
    let untouched = prepare_segment_rewrite(&path, |_lsn, _record| Ok(false), |_| Ok(())).unwrap();
    assert!(!untouched.rewrite.changed);
    assert!(!tmp.exists());
    assert!(!untouched.install().unwrap().changed);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let mut marked = None;
    let prepared = prepare_segment_rewrite(&path, longer_id, |image| {
        marked = Some(image.to_vec());
        Ok(())
    })
    .unwrap();
    assert!(prepared.rewrite.changed);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "replaced before install"
    );
    assert_eq!(std::fs::read(&tmp).ok(), marked);
    let offsets = prepared.rewrite.offsets.clone();
    let installed = prepared.install().unwrap();
    assert!(installed.changed);
    assert_eq!(installed.offsets, offsets);
    assert_eq!(std::fs::read(&path).ok(), marked);
    assert!(!tmp.exists());
}

/// A rewrite whose rename the directory's fsync did not make durable fails:
/// a power loss could still bring the old image back, so nothing may build
/// on the new one (v0.4.1 ignored the error).
#[tokio::test(flavor = "multi_thread")]
async fn a_rewrite_fails_when_its_rename_is_not_made_durable() {
    let h = harness();
    let (path, _) = closed_segment(&h).await;
    FAIL_DIR_SYNC.with(|f| f.set(true));
    let rewritten = rewrite_segment(&path, longer_id);
    FAIL_DIR_SYNC.with(|f| f.set(false));
    assert!(
        matches!(rewritten, Err(LogError::RenameNotDurable(_))),
        "{rewritten:?}"
    );
}

/// A retention delete whose directory cannot be opened and fsynced fails
/// (#1558): the name is gone, but a power loss could still bring it back,
/// so retention must not move the log's first LSN past it. v0.6.5 returned
/// `Ok` when the directory did not open.
#[test]
fn a_segment_delete_fails_when_its_directory_is_not_synced() {
    let dir = tempfile::tempdir().unwrap();
    for start in [1, 5] {
        std::fs::write(dir.path().join(segment_name(start)), b"").unwrap();
    }
    FAIL_DIR_SYNC.with(|f| f.set(true));
    let deleted = delete_segment(dir.path(), 1);
    FAIL_DIR_SYNC.with(|f| f.set(false));
    assert!(deleted.is_err(), "{deleted:?}");
    assert_eq!(segment_starts(dir.path()).unwrap(), [5]);
}

#[tokio::test(flavor = "multi_thread")]
async fn rewrite_rebuilds_offsets_and_a_noop_leaves_a_missing_footer() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    log.append_all(vec![begin("a"), finished("a")])
        .await
        .unwrap();
    drop(log);
    let path = h.segment_files().pop().unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(footer_index(&path).unwrap().is_none());
    let untouched = rewrite_segment(&path, |_lsn, _record| Ok(false)).unwrap();
    assert!(!untouched.changed);
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let rewritten = rewrite_segment(&path, |_lsn, record| {
        if let Record::TurnBegin(turn) = record {
            turn.execution_id = "execution-id-long-enough-to-shift-later-offsets".into();
            return Ok(true);
        }
        Ok(false)
    })
    .unwrap();
    assert!(rewritten.changed);
    let image = std::fs::read(&path).unwrap();
    assert_eq!(last_kind(&image), Some(FOOTER_KIND));
    assert_ne!(image, before);
    assert_eq!(footer_index(&path).unwrap().unwrap(), turn_offsets(&image));
    let again = rewrite_segment(&path, |_lsn, _record| Ok(false)).unwrap();
    assert!(!again.changed);
    assert_eq!(std::fs::read(&path).unwrap(), image);

    decode_segment_image(
        &image,
        "main",
        parse_header(&image).unwrap().start_lsn,
        1,
        Lsn::MAX,
        false,
    )
    .unwrap();
}

#[test]
fn footer_index_rejects_a_footer_that_does_not_parse() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(segment_name(1));
    let mut image = header_bytes("main", 1);
    encode_entry(1, &begin("a"), &mut image);
    encode_raw_entry(0, FOOTER_KIND, b"NOPE", &mut image);
    std::fs::write(&path, &image).unwrap();
    assert!(footer_index(&path).is_err());

    let mut image = header_bytes("main", 1);
    encode_entry(1, &begin("a"), &mut image);
    let mut payload = Vec::new();
    payload.extend_from_slice(b"FIDX");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(b"k");
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(b"a");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&u64::MAX.to_le_bytes());
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut image);
    std::fs::write(&path, &image).unwrap();
    let err = footer_index(&path).unwrap_err();
    assert!(err.to_string().contains("outside the segment"), "{err}");
}

/// A CRC-valid footer whose offset count does not fit in the payload is
/// corrupt. The count must not size an allocation: `u32::MAX` is about 32 GiB.
#[test]
fn footer_index_rejects_a_count_larger_than_the_payload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(segment_name(1));
    let mut image = header_bytes("main", 1);
    encode_entry(1, &begin("a"), &mut image);
    let mut payload = Vec::new();
    payload.extend_from_slice(b"FIDX");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(b"k");
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(b"a");
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut image);
    std::fs::write(&path, &image).unwrap();
    let err = footer_index(&path).unwrap_err().to_string();
    assert!(
        err.starts_with("STORAGE_CORRUPT") && err.contains("truncated"),
        "{err}"
    );
}

/// An `EffectResult` whose body is `body` bytes of response plus a few
/// bytes of envelope fields.
fn effect_result_with(body: Vec<u8>) -> Record {
    Record::EffectResult(pb::EffectResult {
        execution_id: "e".into(),
        effect: Some(pb::EffectRecord {
            response: Some(pb::Sealable::new_plain(None, body)),
            ..effect()
        }),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_subject_key_decodes_but_cannot_be_appended() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    for mut record in [begin("a"), finished("a")] {
        let input = match &mut record {
            Record::TurnBegin(t) => &mut t.input,
            Record::TurnRecord(t) => &mut t.input,
            _ => unreachable!(),
        };
        *input = Some(pb::Input {
            kind: Some(pb::input::Kind::Http(pb::HttpInput {
                idempotency_key: "key".into(),
                headers: vec![pb::Header {
                    name: "Idempotency-Key".into(),
                    value: Some(pb::Sealable::new_plain(Some("user:1".into()), "key")),
                }],
                body: Some(pb::Body {
                    value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                        Some("user:1".into()),
                        "",
                    ))),
                }),
                ..Default::default()
            })),
        });
        assert_eq!(
            Record::decode(record.kind(), &record.encode()).unwrap(),
            record
        );
        assert!(matches!(
            log.append(record.clone()).await,
            Err(LogError::PlainIngressKey)
        ));
        assert!(
            log.append_all(vec![begin("b"), record])
                .await
                .unwrap_err()
                .is_refusal()
        );
    }
    assert_eq!(log.append(begin("a")).await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_append_over_the_limit_is_refused_and_writes_nothing() {
    let mut h = harness();
    h.cfg.max_record_bytes = 4096;
    let (log, _, _rx) = h.open().await.unwrap();
    assert_eq!(log.record_limit(), 4096);
    log.append(samples()[3].clone()).await.unwrap();
    let seg = h.segment_files().pop().unwrap();
    let before = std::fs::read(&seg).unwrap();

    let big = effect_result_with(vec![7; 4096]);
    let bytes = big.encoded_len();
    let err = log.append(big.clone()).await.unwrap_err();
    assert!(
        matches!(err, LogError::TooLarge { kind, bytes: b, limit: 4096 }
            if kind == kronik_proto::kind::EFFECT_RESULT && b == bytes),
        "{err:?}"
    );
    assert!(err.is_refusal(), "{err}");
    // A batch with one record over the limit writes none of them.
    let mut records = vec![begin("valid"); MAX_BATCH_RECORDS + 1];
    records.push(big);
    let err = log.append_all(records).await.unwrap_err();
    assert!(err.is_refusal(), "{err}");
    assert_eq!(
        std::fs::read(&seg).unwrap(),
        before,
        "a refused body was written"
    );

    // No LSN was used and the writer goes on; a body at the limit fits.
    assert_eq!(log.append(samples()[4].clone()).await.unwrap(), 2);
    // Between 128 and 16 383 body bytes every length prefix keeps its size.
    let overhead = effect_result_with(vec![1; 4000]).encoded_len() - 4000;
    let at_limit = effect_result_with(vec![1; 4096 - overhead]);
    assert_eq!(at_limit.encoded_len(), 4096);
    assert_eq!(log.append(at_limit).await.unwrap(), 3);
    drop(log);
    assert_eq!(h.read_all().await.unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_default_limit_is_max_record() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    assert_eq!(log.record_limit(), MAX_RECORD as usize);
    // `vec![0; n]` maps zero pages lazily and `encoded_len` never touches
    // them: this costs no 128 MiB of memory.
    let err = log
        .append(effect_result_with(vec![0; MAX_RECORD as usize]))
        .await
        .unwrap_err();
    assert!(
        matches!(err, LogError::TooLarge { limit, bytes, .. }
            if limit == MAX_RECORD as usize && bytes > limit),
        "{err:?}"
    );
    // A test hook above the format's limit does not raise it.
    let mut cfg = h.cfg.clone();
    cfg.max_record_bytes = u32::MAX;
    assert_eq!(cfg.record_limit(), MAX_RECORD as usize);
}

/// Writes one complete, CRC-valid entry for `record` at the end of the
/// segment file `path` without copying its body a second time.
fn append_raw_entry(path: &Path, lsn: Lsn, record: &Record) {
    use std::io::Write as _;
    let payload = record.encode();
    let mut crc = crc32c::crc32c(&lsn.to_le_bytes());
    crc = crc32c::crc32c_append(crc, &[record.kind()]);
    crc = crc32c::crc32c_append(crc, &payload);
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&(payload.len() as u32).to_le_bytes())
        .unwrap();
    file.write_all(&crc.to_le_bytes()).unwrap();
    file.write_all(&lsn.to_le_bytes()).unwrap();
    file.write_all(&[record.kind()]).unwrap();
    file.write_all(&payload).unwrap();
    file.sync_all().unwrap();
}

/// A release before 0.5 could append a record over `MAX_RECORD`, and its
/// own start then cut that acknowledged record off as a "torn tail". The
/// record is complete and its CRC holds: it is read, never truncated.
#[tokio::test(flavor = "multi_thread")]
async fn a_complete_record_over_the_limit_is_read_and_never_truncated() {
    let h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    log.append(samples()[3].clone()).await.unwrap();
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let body = MAX_RECORD as usize + 4096;
    append_raw_entry(&seg, 2, &effect_result_with(vec![0x5a; body]));
    let len = std::fs::metadata(&seg).unwrap().len();
    assert!(len > u64::from(MAX_RECORD));

    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(
        opened.truncated_bytes, 0,
        "an acknowledged record was cut off"
    );
    assert_eq!(opened.next_lsn, 3);
    assert_eq!(std::fs::metadata(&seg).unwrap().len(), len);
    assert_eq!(log.append(samples()[4].clone()).await.unwrap(), 3);
    drop(log);

    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let mut seen = Vec::new();
    reader
        .read(2, 3, |c| {
            seen.push((c.lsn, c.record.encoded_len(), c.pos));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, 2);
    assert!(seen[0].1 > MAX_RECORD as usize);
    let at = reader.read_at(seen[0].2).await.unwrap();
    assert_eq!((at.lsn, at.record.encoded_len()), (2, seen[0].1));
    let mut bounded = Vec::new();
    reader
        .read_while(2, 3, |c| {
            bounded.push(c.lsn);
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(bounded, vec![2, 3]);
}

/// An incomplete entry, whatever its length says, is still a torn tail;
/// a length that runs past the file sizes no read.
#[tokio::test(flavor = "multi_thread")]
async fn an_incomplete_entry_is_torn_and_its_length_sizes_no_read() {
    let mut h = harness();
    let (log, _, mut rx) = h.open().await.unwrap();
    log.append(samples()[3].clone()).await.unwrap();
    let first = rx.recv().await.unwrap();
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let full = std::fs::read(&seg).unwrap();
    // The envelope of an entry that claims nearly 4 GiB, then 100 bytes.
    let mut torn = full.clone();
    torn.extend_from_slice(&(u32::MAX - 16).to_le_bytes());
    torn.extend_from_slice(&[0xab; 4 + 8 + 1 + 100]);
    std::fs::write(&seg, &torn).unwrap();

    // A positional read of it is corrupt, and no read asks for more bytes
    // than the file has.
    let calls = Arc::new(Mutex::new(Vec::new()));
    let plain_env = h.env.clone();
    h.env.fs = recording(plain_env.fs.clone(), calls.clone(), Default::default());
    let reader = LogReader::new(h.env.clone(), h.cfg.dir.clone(), "main");
    let pos = Position {
        segment: first.pos.segment,
        offset: full.len() as u64,
    };
    assert!(matches!(
        reader.read_at(pos).await,
        Err(LogError::Corrupt(_))
    ));
    assert!(matches!(reader.lookup(2).await, Err(LogError::Corrupt(_))));
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .all(|&(_, len)| len <= torn.len()),
        "{:?}",
        calls.lock().unwrap()
    );
    // The bounded reader treats it as the unacknowledged tail it is.
    reader.read_while(1, Lsn::MAX, |_| Ok(true)).await.unwrap();
    h.env = plain_env;

    let (_log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 2);
    assert_eq!(opened.truncated_bytes, (torn.len() - full.len()) as u64);
    assert_eq!(std::fs::read(&seg).unwrap(), full);
}

/// The state database applied records through `acknowledged_through`, so
/// they were fsynced and acknowledged: a damaged one is corruption, never a
/// torn tail. Past that LSN the torn-tail rule is unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn an_acknowledged_record_is_never_truncated() {
    let mut h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    for r in samples().into_iter().skip(3).take(3) {
        log.append(r).await.unwrap();
    }
    drop(log);
    let seg = h.segment_files().pop().unwrap();
    let mut damaged = std::fs::read(&seg).unwrap();
    let n = damaged.len();
    damaged[n - 1] ^= 0xff;
    std::fs::write(&seg, &damaged).unwrap();

    h.cfg.acknowledged_through = 3;
    let err = h
        .open()
        .await
        .err()
        .expect("an acknowledged record was damaged");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    let text = err.to_string();
    assert!(
        text.contains("lsn 3") && text.contains("nothing was truncated"),
        "{text}"
    );
    assert_eq!(std::fs::read(&seg).unwrap(), damaged, "the file changed");

    // Applied through 2 only: lsn 3 may be the torn last batch.
    h.cfg.acknowledged_through = 2;
    let (_log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, 3);
    assert!(opened.truncated_bytes > 0);

    // A segment whose header is damaged after it held an applied record
    // is not recreated as an empty one.
    let h2 = harness();
    let (log, _, _rx) = h2.open().await.unwrap();
    log.append(samples()[3].clone()).await.unwrap();
    drop(log);
    let seg = h2.segment_files().pop().unwrap();
    let mut header_damaged = std::fs::read(&seg).unwrap();
    header_damaged[0] ^= 0xff;
    std::fs::write(&seg, &header_damaged).unwrap();
    let mut cfg = h2.cfg.clone();
    cfg.acknowledged_through = 1;
    let (tx, _rx) = mpsc::unbounded_channel();
    let (ftx, _frx) = oneshot::channel();
    let err = Log::open(&h2.env, cfg, tx, ftx)
        .await
        .err()
        .expect("refused");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert_eq!(std::fs::read(&seg).unwrap(), header_damaged);
}

/// A header that does not check, on a file longer than the header, is not a
/// torn create: the header is fsynced before any record, so those bytes can
/// be records the state database has not applied. Open refuses and leaves
/// the file alone. A file shorter than a header is still rewritten.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_file_with_a_bad_header_is_not_recreated() {
    let mut h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    let written = [
        samples()[3].clone(),
        samples()[4].clone(),
        samples()[5].clone(),
    ];
    log.append(written[0].clone()).await.unwrap();
    drop(log);

    // Two records in the next segment, the bytes a roll would have fsynced
    // before apply. Planted, so the test does not depend on batching.
    let mut image = header_bytes(&h.cfg.branch, 2);
    encode_entry(2, &written[1], &mut image);
    encode_entry(3, &written[2], &mut image);
    let seg = h.cfg.dir.join(segment_name(2));
    std::fs::write(&seg, &image).unwrap();
    let original = image;
    let header = parse_header(&original).expect("planted segment header");
    assert_eq!(header.start_lsn, 2);
    assert_eq!(header.len, 24 + h.cfg.branch.len());
    assert!(original.len() > header.len);
    assert_eq!(h.segment_files().len(), 2);
    h.cfg.acknowledged_through = header.start_lsn - 1;

    // Magic, version, and the header CRC.
    for at in [0usize, 4, header.len - 1] {
        let mut damaged = original.clone();
        damaged[at] ^= 0xff;
        std::fs::write(&seg, &damaged).unwrap();

        let err = h
            .open()
            .await
            .err()
            .expect("Log::open recreated a long file with a bad header");
        assert!(matches!(err, LogError::Corrupt(_)), "{err}");
        assert!(err.to_string().contains("nothing was truncated"), "{err}");
        assert_eq!(
            std::fs::read(&seg).unwrap(),
            damaged,
            "Log::open changed the file"
        );
        assert_eq!(h.segment_files().len(), 2, "Log::open added a segment");

        let err = Replica::open(&h.env, h.cfg.clone())
            .await
            .err()
            .expect("Replica::open recreated a long file with a bad header");
        assert!(matches!(err, LogError::Corrupt(_)), "{err}");
        assert!(err.to_string().contains("nothing was truncated"), "{err}");
        assert_eq!(
            std::fs::read(&seg).unwrap(),
            damaged,
            "Replica::open changed the file"
        );
        assert_eq!(h.segment_files().len(), 2);
    }

    // The refused open did not replace the records.
    std::fs::write(&seg, &original).unwrap();
    let (_replica, opened) = Replica::open(&h.env, h.cfg.clone()).await.unwrap();
    assert!(!opened.recreated_active);
    assert_eq!(opened.truncated_bytes, 0);
    let next = opened.next_lsn;
    drop(_replica);
    let (log, opened, _rx) = h.open().await.unwrap();
    assert_eq!(opened.next_lsn, next);
    assert_eq!(opened.truncated_bytes, 0);
    drop(log);
    let got = h.read_all().await.unwrap();
    assert_eq!(got.iter().map(|c| c.lsn).collect::<Vec<_>>(), vec![1, 2, 3]);
    assert!(got.iter().skip(1).all(|c| c.pos.segment == 2));
    assert_eq!(
        got.iter().map(|c| &c.record).collect::<Vec<_>>(),
        written.iter().collect::<Vec<_>>()
    );

    // A file shorter than a header, named for the next LSN, is still a torn
    // create. The next append uses that LSN.
    std::fs::write(h.cfg.dir.join(segment_name(next)), b"KRN").unwrap();
    let (log, opened, _rx) = h.open().await.unwrap();
    assert!(opened.recreated_active);
    assert_eq!(opened.next_lsn, next);
    assert_eq!(opened.truncated_bytes, 3);
    assert_eq!(log.append(samples()[6].clone()).await.unwrap(), next);
    drop(log);

    std::fs::write(h.cfg.dir.join(segment_name(next)), b"KRN").unwrap();
    let (_replica, opened) = Replica::open(&h.env, h.cfg.clone()).await.unwrap();
    assert!(opened.recreated_active);
    assert_eq!(opened.next_lsn, next);
    assert_eq!(opened.truncated_bytes, 3);
}

/// A file exactly as long as a header cannot hold a record either: one whose
/// header check fails is rewritten at its start LSN, unless that LSN was
/// applied. One byte longer is `STORAGE_CORRUPT` and is left alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_sized_file_with_a_bad_header_is_recreated() {
    let mut h = harness();
    let (log, _, _rx) = h.open().await.unwrap();
    log.append(samples()[3].clone()).await.unwrap();
    drop(log);

    let seg = h.cfg.dir.join(segment_name(2));
    let mut damaged = header_bytes(&h.cfg.branch, 2);
    let len = damaged.len();
    assert_eq!(len, header_len(&h.cfg.branch));
    damaged[len - 1] ^= 0xff;
    assert!(parse_header(&damaged).is_none());

    // Its start LSN was applied: refused, and the file is unchanged.
    h.cfg.acknowledged_through = 2;
    std::fs::write(&seg, &damaged).unwrap();
    let err = h
        .open()
        .await
        .err()
        .expect("an applied segment was recreated");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert_eq!(std::fs::read(&seg).unwrap(), damaged, "the file changed");

    // One byte past the header, above the applied LSN: still refused.
    h.cfg.acknowledged_through = 1;
    let mut longer = damaged.clone();
    longer.push(0);
    std::fs::write(&seg, &longer).unwrap();
    let err = h.open().await.err().expect("a longer file was recreated");
    assert!(matches!(err, LogError::Corrupt(_)), "{err}");
    assert!(err.to_string().contains("nothing was truncated"), "{err}");
    assert_eq!(std::fs::read(&seg).unwrap(), longer, "the file changed");

    // Exactly a header, above the applied LSN: rewritten at the same LSN.
    std::fs::write(&seg, &damaged).unwrap();
    let (log, opened, _rx) = h.open().await.unwrap();
    assert!(opened.recreated_active);
    assert_eq!(opened.next_lsn, 2);
    assert_eq!(opened.truncated_bytes, len as u64);
    assert_eq!(std::fs::read(&seg).unwrap(), header_bytes(&h.cfg.branch, 2));
    assert_eq!(log.append(samples()[4].clone()).await.unwrap(), 2);
    drop(log);
    let got = h.read_all().await.unwrap();
    assert_eq!(got.iter().map(|c| c.lsn).collect::<Vec<_>>(), vec![1, 2]);
}

#[tokio::test]
async fn canceling_an_unpolled_real_writer_publishes_native_closure_synchronously() {
    struct HeldWriter {
        actual: Arc<dyn kronik_core::env::Spawner>,
        writer: Mutex<Option<BoxFuture<'static, ()>>>,
    }
    impl kronik_core::env::Spawner for HeldWriter {
        fn spawn(&self, name: &'static str, future: BoxFuture<'static, ()>) {
            if name == "log-writer" {
                *self.writer.lock().unwrap() = Some(future);
            } else {
                self.actual.spawn(name, future);
            }
        }
        fn spawn_blocking(&self, name: &'static str, work: Box<dyn FnOnce() + Send + 'static>) {
            self.actual.spawn_blocking(name, work);
        }
    }
    let mut h = harness();
    let held = Arc::new(HeldWriter {
        actual: h.env.spawner.clone(),
        writer: Mutex::new(None),
    });
    h.env.spawner = held.clone();
    let (log, _, _records) = h.open().await.unwrap();
    let publication = Arc::new(Mutex::new(()));
    let writer = log
        .bind_native_execution(publication.clone(), None)
        .unwrap();
    assert!(writer.is_open());
    assert!(
        log.bind_native_execution(Arc::new(Mutex::new(())), None)
            .is_err()
    );
    let unpolled = held.writer.lock().unwrap().take().unwrap();
    drop(unpolled);
    assert!(
        !writer.is_open(),
        "receiver cancellation publishes before Drop returns"
    );
    tokio::time::timeout(Duration::from_secs(2), writer.closed())
        .await
        .unwrap();
    assert!(log.bind_native_execution(publication, None).is_err());
    assert!(matches!(
        log.append(begin("canceled-writer")).await,
        Err(LogError::Stopped(Stop::Shutdown(_)))
    ));
    assert!(h.read_all().await.unwrap().is_empty());
}

/// A process killed without a power loss leaves its last segment's tail,
/// and the name of a segment it created before syncing the directory, in
/// the page cache only. The next open makes both durable before it builds
/// on them: it fsyncs the last segment, active or closed, and the
/// directory, whichever way the segment ended.
#[tokio::test]
async fn open_makes_what_the_last_process_left_durable() {
    for closed in [false, true] {
        let mut h = harness();
        if closed {
            // Every append rolls: the last segment the next open finds is
            // closed by a footer, and that open creates the next one.
            h.cfg.segment_max_bytes = 1;
        }
        {
            let (log, _, _rx) = h.open().await.unwrap();
            for r in samples().into_iter().take(3) {
                log.append(r).await.unwrap();
            }
        }
        let segments = h.segment_files();
        let last = segments.last().unwrap().clone();
        let syncs = Arc::new(Mutex::new(Vec::new()));
        let mut env = h.env.clone();
        env.fs = recording(h.env.fs.clone(), Default::default(), syncs.clone());
        let (tx, _rx) = mpsc::unbounded_channel();
        let (ftx, _frx) = oneshot::channel();
        let (_log, opened) = Log::open(&env, h.cfg.clone(), tx, ftx).await.unwrap();
        assert_eq!(opened.next_lsn, 4, "closed {closed}");
        let syncs = syncs.lock().unwrap().clone();
        assert!(
            syncs.contains(&("data", last.clone())),
            "closed {closed}: the last segment {last:?} was not fsynced: {syncs:?}"
        );
        assert!(
            syncs.contains(&("dir", h.cfg.dir.clone())),
            "closed {closed}: the log directory was not synced: {syncs:?}"
        );
    }
}
