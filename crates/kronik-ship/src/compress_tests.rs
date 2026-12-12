//! A snapshot file goes up compressed in parts, without the file or its
//! compressed form whole in memory (#1379).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;

use kronik_core::env::Env;

use super::blobs::PART_BYTES;
use super::{Remote, compressing, decompress, next_part, put_compressed};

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
    assert_eq!(decompress("the parts", &parts.concat()).unwrap(), file);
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
        let size = rt
            .block_on(put_compressed(&env, &remote, &rel, &path))
            .unwrap();
        let object = rt.block_on(remote.get(&rel)).unwrap();
        assert_eq!(object.len() as u64, size, "{name}");
        assert_eq!(size > PART_BYTES, name == "large", "{name}: {size}");
        assert_eq!(decompress(&rel, &object).unwrap(), bytes, "{name}");
    }
}
