//! A snapshot file goes up compressed in parts, without the file or its
//! compressed form whole in memory (#1379), and an object comes down decoded
//! as its parts arrive, never past what it may decode to (#1631).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;

use kronik_core::env::Env;
use kronik_privacy::key_source::Keys;
use kronik_sched::snapshots::{BlobTotals, Manifest, SnapshotFile};

use super::blobs::PART_BYTES;
use super::{
    KeystoreMode, Remote, SEGMENT_MAX, ShipError, compressing, get_decoded, next_part,
    put_compressed, restore,
};

/// Bytes zstd cannot shrink, so the compressed form is as large as the file.
fn noise(len: u64) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A reader that records the largest read asked of it and the bytes read.
struct Recorder<R> {
    inner: R,
    largest: usize,
    read: u64,
}

impl<R: Read> Read for Recorder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.largest = self.largest.max(buf.len());
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

#[test]
fn the_compressor_reads_fixed_chunks_and_yields_bounded_parts() {
    let file = noise(2 * PART_BYTES + (3 << 20));
    let mut stream = compressing(Recorder {
        inner: file.as_slice(),
        largest: 0,
        read: 0,
    })
    .unwrap();
    let mut parts = Vec::new();
    loop {
        let part = next_part(&mut stream).unwrap();
        let recorder = stream.get_ref().get_ref();
        if parts.is_empty() {
            // The first part leaves before the rest of the file is read.
            assert!(
                recorder.read < file.len() as u64 - PART_BYTES,
                "{} of {} bytes read for the first part",
                recorder.read,
                file.len()
            );
        }
        if part.is_empty() {
            break;
        }
        parts.push(part);
    }
    let recorder = stream.get_ref().get_ref();
    assert!(recorder.largest <= 128 << 10, "read {}", recorder.largest);
    assert_eq!(recorder.read, file.len() as u64);
    let (last, full) = parts.split_last().unwrap();
    assert!(full.len() >= 2, "{} parts", parts.len());
    assert!(full.iter().all(|p| p.len() as u64 == PART_BYTES));
    assert!(!last.is_empty() && last.len() as u64 <= PART_BYTES);
    assert_eq!(
        zstd::stream::decode_all(parts.concat().as_slice()).unwrap(),
        file
    );
}

#[test]
fn put_compressed_stores_what_decompresses_to_the_file() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let env = Env::real(rt.handle().clone());
    let bucket = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let files = tempfile::tempdir().unwrap();
    // Empty, one put, and a multipart upload (its compressed form is above
    // one part).
    for (name, bytes) in [
        ("empty", Vec::new()),
        ("small", b"state ".repeat(1000)),
        ("large", noise(PART_BYTES + (3 << 20))),
    ] {
        let path = files.path().join(name);
        std::fs::write(&path, &bytes).unwrap();
        let rel = format!("main/snapshots/1/{name}.zst");
        let file = SnapshotFile {
            path: name.into(),
            size: bytes.len() as u64,
            blake3: blake3::hash(&bytes).to_hex().to_string(),
        };
        let mut wrong = file.clone();
        wrong.size += 1;
        let result = rt.block_on(put_compressed(
            &env,
            &remote,
            &rel,
            path.clone(),
            Some(wrong),
        ));
        assert!(
            matches!(result, Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData)
        );
        assert!(!rt.block_on(remote.exists(&rel)).unwrap());
        let size = rt
            .block_on(put_compressed(&env, &remote, &rel, path, Some(file)))
            .unwrap();
        let object = rt.block_on(remote.get(&rel)).unwrap();
        assert_eq!(object.len() as u64, size, "{name}");
        assert_eq!(size > PART_BYTES, name == "large", "{name}: {size}");
        assert_eq!(
            zstd::stream::decode_all(object.as_slice()).unwrap(),
            bytes,
            "{name}"
        );
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn bucket() -> (tempfile::TempDir, Remote) {
    let dir = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", dir.path().display()), None).unwrap();
    (dir, remote)
}

fn packed(bytes: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(bytes, 3).unwrap()
}

/// A destination that records the largest write asked of it and what it
/// took, and refuses what would pass `room` bytes, as a full disk does.
#[derive(Default)]
struct Sink {
    largest: usize,
    written: Vec<u8>,
    room: Option<usize>,
}

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self
            .room
            .is_some_and(|room| self.written.len() + buf.len() > room)
        {
            return Err(std::io::ErrorKind::StorageFull.into());
        }
        self.largest = self.largest.max(buf.len());
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn an_object_comes_down_in_pieces_and_is_written_as_it_decodes() {
    let rt = runtime();
    let (_dir, remote) = bucket();
    // Noise: its compressed form is above two parts.
    let content = noise(2 * PART_BYTES + (3 << 20));
    let object = packed(&content);
    let rel = "main/snapshots/1/state.db.zst";
    rt.block_on(remote.put(rel, object.clone())).unwrap();
    let mut pieces = Vec::new();
    rt.block_on(remote.get_each(rel, u64::MAX, |piece| {
        pieces.push(piece.len() as u64);
        Ok(())
    }))
    .unwrap();
    assert_eq!(pieces.iter().sum::<u64>(), object.len() as u64);
    assert!(
        pieces.len() > 1 && pieces.iter().all(|&n| n <= 1 << 20),
        "{} pieces, the largest {:?}",
        pieces.len(),
        pieces.iter().max()
    );
    let mut out = Sink::default();
    let decoded = rt
        .block_on(get_decoded(&remote, rel, content.len() as u64, &mut out))
        .unwrap();
    assert_eq!(decoded.len, content.len() as u64);
    assert_eq!(decoded.hash.finalize(), blake3::hash(&content));
    assert!(out.written == content, "the decoded bytes differ");
    // Written in zstd's output blocks while it decodes, not whole at the end.
    assert!(out.largest <= 1 << 20, "a write of {} bytes", out.largest);
}

/// A few bytes that decode past the cap are a damaged object, and no more
/// than the cap reaches the destination; at the cap exactly, the object
/// decodes.
#[test]
fn an_object_that_decodes_past_the_cap_is_damaged_and_the_rest_is_not_written() {
    let rt = runtime();
    let (_dir, remote) = bucket();
    let max = 1 << 20;
    let bomb = packed(&vec![0; max as usize + 1]);
    assert!(bomb.len() < 1024, "{} bytes", bomb.len());
    let rel = "main/segments/00000000000000000001.seg.zst";
    rt.block_on(remote.put(rel, bomb)).unwrap();
    let mut out = Sink::default();
    let refused = rt.block_on(get_decoded(&remote, rel, max, &mut out)).err();
    assert!(
        matches!(&refused, Some(ShipError::Damaged(m))
            if m.contains(rel) && m.contains(&format!("decodes to more than {max} bytes"))),
        "{refused:?}"
    );
    assert!(out.written.len() as u64 <= max, "{}", out.written.len());

    rt.block_on(remote.put(rel, packed(&vec![0; max as usize])))
        .unwrap();
    let decoded = rt.block_on(get_decoded(&remote, rel, max, Sink::default()));
    assert_eq!(decoded.unwrap().len, max);
}

/// A destination that fails is the data directory's I/O error, with its own
/// error; an object that is not a whole zstd frame is a damaged object that
/// the error names (#1636).
#[test]
fn a_failing_destination_is_an_io_error_and_a_bad_frame_is_damaged() {
    let rt = runtime();
    let (_dir, remote) = bucket();
    let content = noise(1 << 20);
    let frame = packed(&content);
    let rel = "main/snapshots/1/state.db.zst";
    rt.block_on(remote.put(rel, frame.clone())).unwrap();
    let mut full = Sink {
        room: Some(1000),
        ..Sink::default()
    };
    let refused = rt
        .block_on(get_decoded(&remote, rel, u64::MAX, &mut full))
        .err();
    assert!(
        matches!(&refused, Some(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull),
        "{refused:?}"
    );
    for (rel, bytes) in [
        ("code/not-zstd.wasm.zst", b"not a zstd frame".to_vec()),
        ("code/short.wasm.zst", frame[..frame.len() - 3].to_vec()),
        ("code/empty.wasm.zst", Vec::new()),
    ] {
        rt.block_on(remote.put(rel, bytes)).unwrap();
        let refused = rt
            .block_on(get_decoded(&remote, rel, u64::MAX, Sink::default()))
            .err();
        assert!(
            matches!(&refused, Some(ShipError::Damaged(m))
                if m.contains(rel) && m.contains("does not decode")),
            "{rel}: {refused:?}"
        );
    }
}

/// A restore refuses a segment object whose few bytes decode past the cap:
/// as damage that names it, before the segment is written, and with nothing
/// left in the data directory (#1631). The cap is lowered here so that the
/// segment passes it without 4 GiB of zeros.
#[test]
fn a_segment_that_decodes_past_the_cap_fails_the_restore_and_is_not_written() {
    let max = 1 << 20;
    SEGMENT_MAX.with(|cap| cap.set(Some(max)));
    let rt = runtime();
    let (_dir, remote) = bucket();
    let manifest = Manifest {
        format: 1,
        id: "main-00000000000000000001".into(),
        branch: "main".into(),
        lsn: 1,
        engine_version: "test".into(),
        created_wall_ms: 0,
        logical_time_ms: 0,
        segments: Vec::new(),
        files: Vec::new(),
        state_hash: String::new(),
        reason: "manual".into(),
        blobs: BlobTotals::default(),
    };
    rt.block_on(remote.put(
        "main/snapshots/00000000000000000001/manifest.json",
        serde_json::to_vec(&manifest).unwrap(),
    ))
    .unwrap();
    let segment = "main/segments/00000000000000000001.seg.zst";
    rt.block_on(remote.put(segment, packed(&vec![0; max as usize + 1])))
        .unwrap();
    let data = tempfile::tempdir().unwrap();
    let env = Env::real(rt.handle().clone());
    let refused = rt
        .block_on(restore(
            &remote,
            data.path(),
            "main",
            false,
            &env,
            &Keys::default(),
            KeystoreMode::Require,
            false,
            &|_| Ok(()),
        ))
        .err();
    assert!(
        matches!(&refused, Some(ShipError::Damaged(m))
            if m.contains(segment) && m.contains(&format!("decodes to more than {max} bytes"))),
        "{refused:?}"
    );
    assert!(!data.path().join(".restore").exists());
    assert!(!data.path().join("branches").exists());
}
