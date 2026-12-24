//! The append-only log: segment files of Protobuf records with CRC, LSN and a
//! group-commit writer that acknowledges only after `fdatasync`.
//!
//! Format (docs/design/m1-core.md §2, ADR 0011):
//! - Segment `<dir>/<start lsn, 20 digits>.seg`, header: magic `KRNK`, `u32`
//!   format version, `u64` start LSN, `u32` branch length, branch, `u32`
//!   crc32c of the preceding header bytes.
//! - Entries: `[u32 len][u32 crc32c][u64 lsn][u8 kind][protobuf]`, the crc
//!   covering lsn, kind and protobuf. LSNs increase by exactly 1 across all
//!   record kinds and segments.
//! - A closed segment ends with a footer of kind 255. That entry is not an
//!   LSN and not a [`Record`]. Its payload, little-endian, is `FIDX`, `u32`
//!   version 1, then repeated entries of `u16` kind length, kind, `u16` key
//!   length, key, `u32` count, and `count` times `u64` file offset. Offsets
//!   are that actor's `TurnBegin` and `TurnRecord` entries in this segment,
//!   ascending. Actors are sorted by kind, then key. Empty actor strings are
//!   omitted. The envelope LSN is 0. A segment with no footer still reads;
//!   a torn footer is a torn tail and is truncated on open.
//!
//! Recovery (ADR 0004): in the active (last) segment, everything from the
//! first entry that is incomplete (it runs past the end of the file) or
//! fails its CRC or LSN check is a torn tail and is truncated durably,
//! unless that entry is at or below the LSN the caller knows to be
//! acknowledged ([`LogConfig::acknowledged_through`]): that is
//! `STORAGE_CORRUPT`, and nothing is truncated. A valid header with no record
//! is the crash after that header's fsync: the last record is the previous
//! segment's, not none. Any such failure in a closed segment, and any entry
//! that passes its CRC but does not decode or validate, is `STORAGE_CORRUPT`.
//! A header that does not parse, on a file longer than the header, is
//! `STORAGE_CORRUPT` too and the file is left alone: it can hold records
//! fsynced before apply. A file that is not longer than the header cannot
//! hold a record: it is a torn create, or a header-sized file whose check
//! failed, and is rewritten unless its start LSN was applied.
//!
//! Record size: a writer never appends a body larger than [`MAX_RECORD`]
//! ([`LogError::TooLarge`], nothing written). Readers accept a larger entry
//! when it is complete and its CRC holds, because releases before 0.5 could
//! write one (I16); such an entry is never mistaken for a torn tail. A
//! length field never makes a reader allocate more than the file holds. The
//! footer's offset count is the same: one that does not fit in the payload is
//! `STORAGE_CORRUPT`, not an allocation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use kronik_core::authority::AuthLease;
use kronik_core::env::{Env, File, FileRevision, OpenMode};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::Lsn;
use kronik_proto::Record;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

mod native_lifecycle;
pub use native_lifecycle::NativeWriterState;
use native_lifecycle::{NativeInbox, WriterTask};

mod point;
mod readset;
pub use readset::CapturedLogReadset;

mod replica;
pub use replica::{
    Commits, EnvelopeReader, Replica, Replicated, Replication, Reservation, Stop, envelopes_valid,
    split_envelopes,
};

mod metadata_audit;
pub use metadata_audit::{MetadataAuditGap, MetadataWebhookKeyChange, MetadataWebhookReplay};

pub const MAGIC: &[u8; 4] = b"KRNK";
pub const FORMAT_VERSION: u32 = 1;
/// Envelope bytes before the protobuf: len, crc, lsn, kind.
pub const ENVELOPE_LEN: usize = 17;
/// The largest record body a writer appends: everything a turn records (its
/// input, effects, writes, messages, timers, SQL changes and output)
/// together. [`Log::append`] refuses a larger body. Readers still accept a
/// larger complete entry with a valid CRC: releases up to 0.4.1 could write
/// one, and their logs must stay readable (I16).
pub const MAX_RECORD: u32 = 128 << 20;
/// Closed-segment footer index (ADR 0011). Not an LSN and not a [`Record`];
/// readers skip it. See [`footer_index`].
pub const FOOTER_KIND: u8 = 255;
/// Magic at the start of a footer payload.
const FOOTER_MAGIC: &[u8; 4] = b"FIDX";
/// Footer payload version. A different version does not parse.
const FOOTER_VERSION: u32 = 1;

/// Actor `(kind, key)` to that actor's `TurnBegin` and `TurnRecord` offsets
/// in one segment, ascending.
pub type FooterIndex = BTreeMap<(String, String), Vec<u64>>;

/// A deliberate bug for mutation testing of the simulator's harness (ADR 0004
/// §7, `kronik-sim`'s `--mutation`); never set outside it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mutation {
    /// The writer acknowledges a batch before its fsync; a [`Replica`]'s
    /// append returns before its fsync, which its next append does.
    AckBeforeFsync,
    /// Recovery does not truncate a torn tail and appends after it.
    NoTruncateTail,
    /// A new segment's name is not fsynced.
    NoDirSync,
}

/// Reads the local applied LSN for a log directory before a repair.
pub type ReadApplied = fn(&Path) -> Result<Lsn, String>;

/// Log settings.
#[derive(Debug, Clone)]
pub struct LogConfig {
    pub dir: PathBuf,
    pub branch: String,
    /// A segment is closed after reaching this size (default 64 MiB).
    pub segment_max_bytes: u64,
    /// A segment is closed after this age at the next append (default 60 s).
    pub segment_max_age: Duration,
    /// Appends arriving within this window after the first one can share
    /// an fsync up to the batch limits (default window 2 ms).
    pub group_commit_window: Duration,
    /// Deliberate bug for testing the simulator.
    #[doc(hidden)]
    pub mutation: Option<Mutation>,
    /// The LSN of a new log's first record (default 1; a fork's log starts
    /// after its fork point, docs/design/m3-fork.md §2).
    pub first_lsn: Lsn,
    /// Every record up to this LSN is known to have been acknowledged: the
    /// caller's state database has applied it, which happens only after its
    /// fsync (default 0: nothing known). [`Log::open`] never truncates such a
    /// record as a torn tail; an invalid entry at or below it in the active
    /// segment is `STORAGE_CORRUPT` instead.
    /// A header that does not parse on a file longer than the header is
    /// `STORAGE_CORRUPT` even when the segment's start LSN is above this.
    pub acknowledged_through: Lsn,
    /// A replica can follow an intact log without opening the node's store
    /// (ADR 0204). Before repairing a header or tail, also protect through
    /// this LSN. A failed read forbids the repair.
    pub read_applied: Option<ReadApplied>,
    /// Test hook: the largest body [`Log::append`] accepts, so a test can
    /// reach the limit without 128 MiB records. Values above [`MAX_RECORD`]
    /// count as [`MAX_RECORD`].
    #[doc(hidden)]
    pub max_record_bytes: u32,
    /// A cluster leader's log (M16): appends are acknowledged and applied
    /// once a majority holds them, not at the local fsync.
    pub replication: Option<Replicated>,
}

impl LogConfig {
    pub fn new(dir: PathBuf, branch: impl Into<String>) -> LogConfig {
        LogConfig {
            dir,
            branch: branch.into(),
            segment_max_bytes: 64 << 20,
            segment_max_age: Duration::from_secs(60),
            group_commit_window: Duration::from_millis(2),
            mutation: None,
            first_lsn: 1,
            acknowledged_through: 0,
            read_applied: None,
            max_record_bytes: MAX_RECORD,
            replication: None,
        }
    }

    fn protected_through(&self) -> Result<Lsn, LogError> {
        let Some(read) = self.read_applied else {
            return Ok(self.acknowledged_through);
        };
        let applied = read(&self.dir).map_err(|e| {
            corrupt(format!(
                "cannot determine the applied LSN for {}: {e}; nothing was truncated",
                self.dir.display()
            ))
        })?;
        Ok(self.acknowledged_through.max(applied))
    }

    /// The largest record body an append accepts.
    pub fn record_limit(&self) -> usize {
        self.max_record_bytes.min(MAX_RECORD) as usize
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// Maps to the stable code `STORAGE_CORRUPT`.
    #[error("STORAGE_CORRUPT: {0}")]
    Corrupt(String),
    #[error("log I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("log writer stopped: {0}")]
    Stopped(Stop),
    /// Only the proposed configuration was refused. The writer goes on.
    #[error("the second voter did not acknowledge its promotion in time")]
    PromotionTimeout,
    /// A rewritten segment was renamed into place, but the fsync of its
    /// directory failed: whether the old image or the new one survives a
    /// power loss is unknown. The caller must stop, as after a failed log
    /// fsync, and recover at the next start ([`rewrite_segment_marked`]).
    #[error("the rename of a rewritten segment is not durable: {0}")]
    RenameNotDurable(io::Error),
    /// Older logs contain these duplicates. Only reject a new write.
    #[error("a subject request must keep its ingress key only in the header")]
    PlainIngressKey,
    /// An append whose body is over the record limit. Nothing was written,
    /// no LSN was used and the writer goes on: this is a refusal, not a
    /// storage failure.
    #[error("a record of kind {kind} is {bytes} bytes, over the {limit}-byte log record limit")]
    TooLarge {
        kind: u8,
        bytes: usize,
        limit: usize,
    },
}

impl LogError {
    /// Whether the error refused one record and left the log as it was
    /// ([`LogError::TooLarge`] or [`LogError::PlainIngressKey`]), so the
    /// writer is still healthy.
    pub fn is_refusal(&self) -> bool {
        matches!(self, LogError::TooLarge { .. } | LogError::PlainIngressKey)
    }

    /// What this error stops, with its text: a stopped writer keeps the
    /// class of its stop, anything else is a failure.
    pub fn stop(&self) -> Stop {
        match self {
            LogError::Stopped(stop) => stop.clone().map(|_| self.to_string()),
            _ => Stop::Failed(self.to_string()),
        }
    }
}

/// Authorization refusal is not storage failure and must not make the node fatal.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizedAppendError {
    #[error("{0}")]
    Authority(ApiError),
    #[error("{0}")]
    Storage(#[from] LogError),
}

const MAX_BATCH_RECORDS: usize = 64;
const MAX_BATCH_BYTES: usize = 8 << 20;
const IN_FLIGHT_BYTES: usize = 2 * MAX_BATCH_BYTES;
const MIN_CHARGE: usize = IN_FLIGHT_BYTES / MAX_BATCH_RECORDS;

fn corrupt(msg: impl Into<String>) -> LogError {
    LogError::Corrupt(msg.into())
}

/// Where a record lives: its segment (by start LSN) and byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub segment: Lsn,
    pub offset: u64,
}

/// A durable record, as delivered to the applier and by the reader.
#[derive(Debug, Clone)]
pub struct Committed {
    pub lsn: Lsn,
    pub pos: Position,
    pub record: Record,
}

pub fn segment_name(start_lsn: Lsn) -> String {
    format!("{start_lsn:020}.seg")
}

/// The start LSNs of the segments in `dir`, ascending (offline tools:
/// snapshots, retention, restore). A missing directory has none.
pub fn segment_starts(dir: &Path) -> io::Result<Vec<Lsn>> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for e in entries {
        if let Some(start) = parse_segment_name(&e?.file_name().to_string_lossy()) {
            out.push(start);
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// Deletes a closed segment (retention). Never the active one: the caller
/// passes only segments older than the newest. `Ok` only once the
/// directory is fsynced: after an error the name may be gone but not
/// durably, and a power loss can bring the segment back (#1558).
pub fn delete_segment(dir: &Path, start: Lsn) -> io::Result<()> {
    let path = dir.join(segment_name(start));
    std::fs::remove_file(&path)?;
    sync_dir_of(&path)
}

/// The start LSN of the segment file `name`, or `None` when `name` is not
/// one the log opens: [`segment_name`]'s 20 digits and `.seg`, nothing else.
/// Restore holds a bucket's segment objects to the same rule (#1635).
pub fn parse_segment_name(name: &str) -> Option<Lsn> {
    let digits = name.strip_suffix(".seg")?;
    (digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse().ok())
        .flatten()
}

/// Bytes in a segment header for `branch`: 24 plus the branch name.
fn header_len(branch: &str) -> usize {
    24 + branch.len()
}

fn header_bytes(branch: &str, start_lsn: Lsn) -> Vec<u8> {
    let mut h = Vec::with_capacity(header_len(branch));
    h.extend_from_slice(MAGIC);
    h.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    h.extend_from_slice(&start_lsn.to_le_bytes());
    h.extend_from_slice(&(branch.len() as u32).to_le_bytes());
    h.extend_from_slice(branch.as_bytes());
    let crc = crc32c::crc32c(&h);
    h.extend_from_slice(&crc.to_le_bytes());
    h
}

/// Header bytes of a segment starting at `start_lsn`. Tests plant one to
/// stand in for a crash after the header fsync and before the first record.
#[doc(hidden)]
pub fn segment_header(branch: &str, start_lsn: Lsn) -> Vec<u8> {
    header_bytes(branch, start_lsn)
}

struct Header {
    start_lsn: Lsn,
    branch: String,
    len: usize,
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn turn_actor(record: &Record) -> Option<(&str, &str)> {
    let actor = match record {
        Record::TurnBegin(m) => m.actor.as_ref(),
        Record::TurnRecord(m) => m.actor.as_ref(),
        _ => return None,
    }?;
    if actor.kind.is_empty() || actor.key.is_empty() {
        return None;
    }
    Some((actor.kind.as_str(), actor.key.as_str()))
}

fn remember_turn(index: &mut FooterIndex, record: &Record, offset: u64) {
    if let Some((kind, key)) = turn_actor(record) {
        index
            .entry((kind.to_owned(), key.to_owned()))
            .or_default()
            .push(offset);
    }
}

fn footer_payload(index: &FooterIndex) -> Result<Vec<u8>, LogError> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(FOOTER_MAGIC);
    out.extend_from_slice(&FOOTER_VERSION.to_le_bytes());
    for ((kind, key), offsets) in index {
        if kind.is_empty() || key.is_empty() {
            continue;
        }
        let kind_b = kind.as_bytes();
        let key_b = key.as_bytes();
        let kind_len = u16::try_from(kind_b.len())
            .map_err(|_| corrupt(format!("actor kind longer than {}", u16::MAX)))?;
        let key_len = u16::try_from(key_b.len())
            .map_err(|_| corrupt(format!("actor key longer than {}", u16::MAX)))?;
        let count = u32::try_from(offsets.len())
            .map_err(|_| corrupt("footer offset count does not fit in u32"))?;
        out.extend_from_slice(&kind_len.to_le_bytes());
        out.extend_from_slice(kind_b);
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(key_b);
        out.extend_from_slice(&count.to_le_bytes());
        for offset in offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
    }
    if out.len() > MAX_RECORD as usize {
        return Err(corrupt("segment footer exceeds the record limit"));
    }
    Ok(out)
}

fn parse_footer_payload(
    payload: &[u8],
    image_len: u64,
    header_len: u64,
) -> Result<FooterIndex, LogError> {
    if payload.len() < 8 || payload.get(..4) != Some(FOOTER_MAGIC) {
        return Err(corrupt("segment footer is not FIDX"));
    }
    let version = u32_at(payload, 4).ok_or_else(|| corrupt("segment footer is truncated"))?;
    if version != FOOTER_VERSION {
        return Err(corrupt(format!("segment footer version {version}")));
    }
    let mut off = 8;
    let mut index = BTreeMap::new();
    let mut prev_actor: Option<(String, String)> = None;
    while off < payload.len() {
        let kind_len =
            u16_at(payload, off).ok_or_else(|| corrupt("segment footer is truncated"))? as usize;
        off += 2;
        let kind = utf8_at(payload, &mut off, kind_len)?;
        let key_len =
            u16_at(payload, off).ok_or_else(|| corrupt("segment footer is truncated"))? as usize;
        off += 2;
        let key = utf8_at(payload, &mut off, key_len)?;
        let count =
            u32_at(payload, off).ok_or_else(|| corrupt("segment footer is truncated"))? as usize;
        off += 4;
        if kind.is_empty() || key.is_empty() {
            return Err(corrupt("segment footer has an empty actor"));
        }
        // CRC does not bound count; with_capacity aborts if the allocator refuses.
        if count > payload.len().saturating_sub(off) / 8 {
            return Err(corrupt("segment footer is truncated"));
        }
        let mut offsets = Vec::with_capacity(count);
        let mut prev_off = None;
        for _ in 0..count {
            let o = u64_at(payload, off).ok_or_else(|| corrupt("segment footer is truncated"))?;
            off += 8;
            if o < header_len || o >= image_len {
                return Err(corrupt(format!("footer offset {o} is outside the segment")));
            }
            if let Some(prev) = prev_off
                && o <= prev
            {
                return Err(corrupt("footer offsets are not ascending"));
            }
            prev_off = Some(o);
            offsets.push(o);
        }
        let pair = (kind, key);
        if let Some(prev) = &prev_actor
            && pair <= *prev
        {
            return Err(corrupt("footer actors are not sorted"));
        }
        prev_actor = Some(pair.clone());
        index.insert(pair, offsets);
    }
    Ok(index)
}

fn utf8_at(payload: &[u8], off: &mut usize, n: usize) -> Result<String, LogError> {
    let end = off
        .checked_add(n)
        .ok_or_else(|| corrupt("segment footer is truncated"))?;
    let bytes = payload
        .get(*off..end)
        .ok_or_else(|| corrupt("segment footer is truncated"))?;
    *off = end;
    std::str::from_utf8(bytes)
        .map(|s| s.to_owned())
        .map_err(|_| corrupt("segment footer actor is not utf-8"))
}

fn turn_index_from_image(image: &[u8], points: &mut point::Scan) -> Result<FooterIndex, LogError> {
    let header = parse_header(image).ok_or_else(|| corrupt("segment has no valid header"))?;
    let mut index = BTreeMap::new();
    let mut off = header.len;
    let mut expected = header.start_lsn;
    while let Some(e) = parse_entry(image, off) {
        if e.kind == FOOTER_KIND {
            off = e.end;
            continue;
        }
        if e.lsn != expected {
            break;
        }
        if e.kind == kronik_proto::kind::TURN_BEGIN || e.kind == kronik_proto::kind::TURN_RECORD {
            let record = Record::decode(e.kind, e.payload)
                .map_err(|err| corrupt(format!("record at lsn {}: {err}", e.lsn)))?;
            remember_turn(&mut index, &record, off as u64);
        }
        points.advance(expected + 1, off as u64, e.end as u64);
        expected += 1;
        off = e.end;
    }
    Ok(index)
}

/// The actor-to-offset index of a segment file.
///
/// Keys are `(kind, key)`. `None` when the segment has no footer (every
/// segment written before footers, the active segment, or a crash before
/// the footer was fsynced). `Err` when a footer is present but does not
/// parse, or an offset is outside the segment or is not a `TurnBegin` or
/// `TurnRecord` entry in it.
pub fn footer_index(path: &Path) -> Result<Option<FooterIndex>, LogError> {
    let image = std::fs::read(path)?;
    let header = parse_header(&image)
        .ok_or_else(|| corrupt(format!("segment {} has no valid header", path.display())))?;
    let mut off = header.len;
    let mut expected = header.start_lsn;
    let mut parsed = None;
    let mut turns = BTreeSet::new();
    while let Some(e) = parse_entry(&image, off) {
        if e.kind == FOOTER_KIND {
            parsed = Some(parse_footer_payload(
                e.payload,
                image.len() as u64,
                header.len as u64,
            )?);
            off = e.end;
            continue;
        }
        if e.lsn != expected {
            break;
        }
        if e.kind == kronik_proto::kind::TURN_BEGIN || e.kind == kronik_proto::kind::TURN_RECORD {
            turns.insert(off as u64);
        }
        expected += 1;
        off = e.end;
    }
    let Some(index) = parsed else {
        return Ok(None);
    };
    for offsets in index.values() {
        for o in offsets {
            if !turns.contains(o) {
                return Err(corrupt(format!(
                    "footer offset {o} is not a turn in this segment"
                )));
            }
        }
    }
    Ok(Some(index))
}

fn encoded_header_len(image: &[u8]) -> Option<usize> {
    24usize.checked_add(u32_at(image, 16)? as usize)
}

/// `None` for a missing, torn or foreign header.
fn parse_header(image: &[u8]) -> Option<Header> {
    if image.get(..4)? != MAGIC || u32_at(image, 4)? != FORMAT_VERSION {
        return None;
    }
    let start_lsn = u64_at(image, 8)?;
    let end = encoded_header_len(image)? - 4;
    let branch = std::str::from_utf8(image.get(20..end)?).ok()?.to_owned();
    if u32_at(image, end)? != crc32c::crc32c(&image[..end]) {
        return None;
    }
    Some(Header {
        start_lsn,
        branch,
        len: end + 4,
    })
}

/// Encodes one entry.
pub fn encode_entry(lsn: Lsn, record: &Record, out: &mut Vec<u8>) {
    encode_envelope(lsn, record.kind(), out, |out| record.encode_into(out));
}

/// Encodes an entry from raw parts (tests write invalid bodies with it).
pub fn encode_raw_entry(lsn: Lsn, kind: u8, payload: &[u8], out: &mut Vec<u8>) {
    encode_envelope(lsn, kind, out, |out| out.extend_from_slice(payload));
}

fn encode_envelope(lsn: Lsn, kind: u8, out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&lsn.to_le_bytes());
    out.push(kind);
    body(out);
    let len = (out.len() - start - ENVELOPE_LEN) as u32;
    out[start..start + 4].copy_from_slice(&len.to_le_bytes());
    let crc = crc32c::crc32c(&out[start + 8..]);
    out[start + 4..start + 8].copy_from_slice(&crc.to_le_bytes());
}

struct RawEntry<'a> {
    lsn: Lsn,
    kind: u8,
    payload: &'a [u8],
    end: usize,
}

fn entry_end(image: &[u8], off: usize) -> Option<usize> {
    off.checked_add(ENVELOPE_LEN)?
        .checked_add(usize::try_from(u32_at(image, off)?).ok()?)
}

/// The entry at `off`, or `None` when it is incomplete (it runs past the end
/// of `image`) or its CRC fails. A body larger than [`MAX_RECORD`] is
/// accepted when it is complete and its CRC holds: a release before 0.5
/// could append one. The length only selects a slice of `image`; it never
/// sizes an allocation.
fn parse_entry(image: &[u8], off: usize) -> Option<RawEntry<'_>> {
    #[cfg(test)]
    PARSED_ENTRIES.set(PARSED_ENTRIES.get() + 1);
    let end = entry_end(image, off)?;
    let crc = u32_at(image, off.checked_add(4)?)?;
    let body = image.get(off.checked_add(8)?..end)?;
    if crc32c::crc32c(body) != crc {
        return None;
    }
    Some(RawEntry {
        lsn: u64_at(body, 0)?,
        kind: body[8],
        payload: &body[9..],
        end,
    })
}

/// The result of parsing one segment image.
struct SegmentScan {
    /// Offset just past the last valid entry.
    valid_end: u64,
    /// Whether bytes follow `valid_end`.
    has_tail: bool,
    /// The LSN the next entry would carry.
    next_lsn: Lsn,
    /// The last valid entry is a footer, so the segment is closed.
    ends_with_footer: bool,
    /// Last valid record `(lsn, file offset)`, when the image holds one.
    last: Option<(Lsn, u64)>,
}

/// Parses entries of a segment whose header is valid and hands each record
/// to `f`. Stops at the first invalid entry (`has_tail`); entries with lsn
/// < `from` are skipped without decoding, entries above `upto` end the
/// scan. A footer is not an LSN.
fn scan_entries<E: From<LogError>>(
    image: &[u8],
    header: &Header,
    from: Lsn,
    upto: Lsn,
    mut f: impl FnMut(Committed) -> Result<(), E>,
) -> Result<SegmentScan, E> {
    let mut off = header.len;
    let mut expected = header.start_lsn;
    let mut ends_with_footer = false;
    let mut last = None;
    while let Some(e) = parse_entry(image, off) {
        if e.kind == FOOTER_KIND {
            off = e.end;
            ends_with_footer = true;
            continue;
        }
        if e.lsn != expected {
            break;
        }
        if e.lsn > upto {
            return Ok(SegmentScan {
                valid_end: off as u64,
                has_tail: false,
                next_lsn: expected,
                ends_with_footer,
                last,
            });
        }
        ends_with_footer = false;
        let record_off = off as u64;
        if e.lsn >= from {
            let record = Record::decode(e.kind, e.payload)
                .map_err(|err| corrupt(format!("record at lsn {}: {err}", e.lsn)))?;
            f(Committed {
                lsn: e.lsn,
                pos: Position {
                    segment: header.start_lsn,
                    offset: record_off,
                },
                record,
            })?;
        } else if e.kind == 0 || !kronik_proto::kind::ALL.contains(&e.kind) {
            return Err(corrupt(format!("record at lsn {} has kind {}", e.lsn, e.kind)).into());
        }
        last = Some((e.lsn, record_off));
        expected += 1;
        off = e.end;
    }
    Ok(SegmentScan {
        valid_end: off as u64,
        has_tail: off < image.len(),
        next_lsn: expected,
        ends_with_footer,
        last,
    })
}
/// The callback of a scan that needs only the segment metadata.
fn no_records(_: Committed) -> Result<(), LogError> {
    Ok(())
}

/// One segment, decoded. Startup replay overlaps this with apply.
#[derive(Debug)]
pub struct DecodedSegment {
    pub records: Vec<Committed>,
    /// The LSN the next segment must start at.
    pub next_lsn: Lsn,
}

/// Decodes a segment image. `allow_tail` is true only for the active
/// segment, whose torn tail is truncated rather than corrupt.
pub fn decode_segment_image(
    image: &[u8],
    branch: &str,
    expected_start: Lsn,
    from: Lsn,
    upto: Lsn,
    allow_tail: bool,
) -> Result<DecodedSegment, LogError> {
    let mut records = Vec::new();
    let next_lsn =
        scan_segment_image(image, branch, expected_start, from, upto, allow_tail, |c| {
            records.push(c);
            Ok::<_, LogError>(())
        })?;
    Ok(DecodedSegment { records, next_lsn })
}

/// [`decode_segment_image`] that hands each record to `f` as it is decoded
/// instead of collecting them, and returns the LSN the next segment must
/// start at. `f` may have seen records of a segment that turns out corrupt.
pub fn scan_segment_image<E: From<LogError>>(
    image: &[u8],
    branch: &str,
    expected_start: Lsn,
    from: Lsn,
    upto: Lsn,
    allow_tail: bool,
    f: impl FnMut(Committed) -> Result<(), E>,
) -> Result<Lsn, E> {
    scan_segment_prefix(image, branch, expected_start, from, upto, allow_tail, f)
        .map(|(next, _)| next)
}

/// Like [`scan_segment_image`], also returning the original bytes through
/// `upto`, without any incomplete tail or later records.
pub fn scan_segment_prefix<'a, E: From<LogError>>(
    image: &'a [u8],
    branch: &str,
    expected_start: Lsn,
    from: Lsn,
    upto: Lsn,
    allow_tail: bool,
    f: impl FnMut(Committed) -> Result<(), E>,
) -> Result<(Lsn, &'a [u8]), E> {
    let header = parse_header(image)
        .ok_or_else(|| corrupt(format!("segment {expected_start} has no valid header")))?;
    if header.start_lsn != expected_start || header.branch != branch {
        return Err(corrupt(format!("segment {expected_start} header mismatch")).into());
    }
    let scan = scan_entries(image, &header, from, upto, f)?;
    if scan.has_tail && !allow_tail {
        return Err(corrupt(format!(
            "closed segment {expected_start} is invalid at offset {}",
            scan.valid_end
        ))
        .into());
    }
    Ok((scan.next_lsn, &image[..scan.valid_end as usize]))
}

/// What [`rewrite_segment`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentRewrite {
    /// False when no record changed: the file was left as it was.
    pub changed: bool,
    /// `(lsn, offset)` of every record, after the rewrite when `changed`.
    pub offsets: Vec<(Lsn, u64)>,
}

/// Rewrites a closed segment in place: the new image is written beside the
/// old one, fsynced and renamed over it (docs/design/m8-privacy.md §8).
/// LSNs, record order and the header stay. `edit` may change a record and
/// returns whether it did; checksums are recomputed for changed records.
///
/// If any record changed, the old footer is dropped and a new one is written
/// at the end with the new offsets, then fsynced with the image. If nothing
/// changed, the file is left alone, including a missing footer: a no-op
/// rewrite must not invent one. An edit that would push a record that fit
/// over [`MAX_RECORD`] fails with [`LogError::TooLarge`] and leaves the file
/// alone.
///
/// The rename is durable before this returns: a failed fsync of the
/// directory fails the rewrite with [`LogError::RenameNotDurable`], so
/// nothing that follows (the offsets in `state.db`, a reseal's progress)
/// treats the new image as the segment's while a power loss could still
/// bring the old one back.
///
/// The active segment must not be passed here: the writer holds it open.
pub fn rewrite_segment(
    path: &Path,
    edit: impl FnMut(Lsn, &mut Record) -> Result<bool, String>,
) -> Result<SegmentRewrite, LogError> {
    rewrite_segment_marked(path, edit, |_| Ok(()))
}

/// [`rewrite_segment`], calling `before_rename` with the new image once it
/// is durable beside the old one and before it replaces it: what must be
/// durable before the segment changes is written there, such as a reseal's
/// mark for the shipper (docs/design/m8-privacy.md §8), which a power loss
/// right after the rename must not lose. An error from it leaves the
/// segment as it was.
pub fn rewrite_segment_marked(
    path: &Path,
    edit: impl FnMut(Lsn, &mut Record) -> Result<bool, String>,
    before_rename: impl FnOnce(&[u8]) -> std::io::Result<()>,
) -> Result<SegmentRewrite, LogError> {
    prepare_segment_rewrite(path, edit, before_rename)?.install()
}

/// A rewritten segment's new image, durable beside the segment, which still
/// holds the old one until [`PreparedRewrite::install`]
/// ([`prepare_segment_rewrite`]).
#[derive(Debug)]
pub struct PreparedRewrite {
    /// What the rewrite did, as it will be once installed.
    pub rewrite: SegmentRewrite,
    path: PathBuf,
}

impl PreparedRewrite {
    /// Renames the new image over the segment and fsyncs the directory, as
    /// [`rewrite_segment`] does; nothing when no record changed.
    pub fn install(self) -> Result<SegmentRewrite, LogError> {
        if self.rewrite.changed {
            std::fs::rename(self.path.with_extension("seg.tmp"), &self.path)?;
            sync_dir_of(&self.path).map_err(LogError::RenameNotDurable)?;
        }
        Ok(self.rewrite)
    }
}

/// [`rewrite_segment_marked`] up to the rename: the new image is durable
/// beside the segment and `before_rename` has run, and the segment is still
/// the old image. What still sends the old image elsewhere, such as a
/// leader's appends to its followers, can be stopped before
/// [`PreparedRewrite::install`] (#1414).
pub fn prepare_segment_rewrite(
    path: &Path,
    mut edit: impl FnMut(Lsn, &mut Record) -> Result<bool, String>,
    before_rename: impl FnOnce(&[u8]) -> std::io::Result<()>,
) -> Result<PreparedRewrite, LogError> {
    let image = std::fs::read(path)?;
    let header = parse_header(&image)
        .ok_or_else(|| corrupt(format!("segment {} has no valid header", path.display())))?;
    let mut off = header.len;
    let mut expected = header.start_lsn;
    let mut out = image[..header.len].to_vec();
    let mut offsets = Vec::new();
    let mut index = BTreeMap::new();
    let mut changed = false;
    while let Some(e) = parse_entry(&image, off) {
        if e.kind == FOOTER_KIND {
            off = e.end;
            continue;
        }
        if e.lsn != expected {
            break;
        }
        if e.kind == 0 || !kronik_proto::kind::ALL.contains(&e.kind) {
            return Err(corrupt(format!(
                "record at lsn {} has kind {}",
                e.lsn, e.kind
            )));
        }
        let mut record = Record::decode(e.kind, e.payload)
            .map_err(|err| corrupt(format!("record at lsn {}: {err}", e.lsn)))?;
        let edited = edit(e.lsn, &mut record).map_err(corrupt)?;
        if edited {
            // A record that fit stays within the limit; one a release
            // before 0.5 wrote over it may only keep its size class.
            let bytes = record.encoded_len();
            if bytes > MAX_RECORD as usize && e.payload.len() <= MAX_RECORD as usize {
                return Err(LogError::TooLarge {
                    kind: record.kind(),
                    bytes,
                    limit: MAX_RECORD as usize,
                });
            }
        }
        let new_off = out.len() as u64;
        offsets.push((e.lsn, new_off));
        remember_turn(&mut index, &record, new_off);
        if edited {
            changed = true;
            encode_entry(e.lsn, &record, &mut out);
        } else {
            out.extend_from_slice(&image[off..e.end]);
        }
        expected += 1;
        off = e.end;
    }
    if off < image.len() {
        return Err(corrupt(format!(
            "segment {} is invalid at offset {off}",
            path.display()
        )));
    }
    let path = path.to_path_buf();
    if !changed {
        return Ok(PreparedRewrite {
            rewrite: SegmentRewrite {
                changed: false,
                offsets,
            },
            path,
        });
    }
    let payload = footer_payload(&index)?;
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut out);
    let tmp = path.with_extension("seg.tmp");
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&out)?;
        f.sync_all()?;
    }
    if let Err(e) = before_rename(&out) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(PreparedRewrite {
        rewrite: SegmentRewrite {
            changed: true,
            offsets,
        },
        path,
    })
}

/// fsyncs the directory of `path`: the names in it are durable then.
fn sync_dir_of(path: &Path) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    #[cfg(test)]
    if FAIL_DIR_SYNC.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("injected directory fsync failure"));
    }
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
thread_local! {
    /// Fails [`sync_dir_of`] and a follower trim's directory sync on this thread.
    static FAIL_DIR_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PARSED_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

async fn list_segments(env: &Env, dir: &Path) -> Result<Vec<Lsn>, LogError> {
    let mut starts: Vec<Lsn> = env
        .fs
        .read_dir(dir.to_path_buf())
        .await?
        .iter()
        .filter_map(|n| parse_segment_name(n))
        .collect();
    starts.sort_unstable();
    Ok(starts)
}

async fn read_file(env: &Env, path: PathBuf) -> Result<Vec<u8>, LogError> {
    let file = env.fs.open(path, OpenMode::Read).await?;
    let len = file.len().await?;
    Ok(file.read_at(0, len as usize).await?)
}

fn scanned_last(start: Lsn, scan: &SegmentScan) -> Option<(Lsn, Position)> {
    scan.last.map(|(lsn, offset)| {
        (
            lsn,
            Position {
                segment: start,
                offset,
            },
        )
    })
}

async fn last_record_in(
    env: &Env,
    dir: &Path,
    start: Lsn,
) -> Result<Option<(Lsn, Position)>, LogError> {
    let image = read_file(env, dir.join(segment_name(start))).await?;
    let Some(header) = parse_header(&image) else {
        return Ok(None);
    };
    if header.start_lsn != start {
        return Ok(None);
    }
    Ok(scanned_last(
        start,
        &scan_entries(&image, &header, Lsn::MAX, Lsn::MAX, no_records)?,
    ))
}

/// What `Log::open` found.
#[derive(Debug, Clone)]
pub struct Opened {
    /// The LSN the next append gets.
    pub next_lsn: Lsn,
    /// Bytes truncated from the active segment's torn tail.
    pub truncated_bytes: u64,
    pub segments: usize,
    /// The active segment's header was torn and has been rewritten.
    pub recreated_active: bool,
    /// The first LSN the log holds (the oldest segment's start; later than
    /// 1 after compaction or for a fork's log).
    pub first_lsn: Lsn,
    /// The last valid record at open, when the log holds one. A header-only
    /// active segment reports the previous segment's last record. After
    /// replay drains to [`Self::next_lsn`] this is the applied head's file
    /// position.
    pub last_record: Option<(Lsn, Position)>,
}

type Receipt = oneshot::Receiver<Result<Lsn, LogError>>;

struct Append {
    /// None: a barrier, which is answered with the log's head but written
    /// nowhere.
    record: Option<Record>,
    bytes: usize,
    done: oneshot::Sender<Result<Lsn, LogError>>,
    _slot: OwnedSemaphorePermit,
    _authority: Option<AuthLease>,
}

#[derive(Default)]
struct Batch {
    appends: Vec<Append>,
    bytes: usize,
}

/// Handle to the group-commit writer task. Cheap to clone.
#[derive(Clone)]
pub struct Log {
    tx: mpsc::UnboundedSender<Append>,
    capacity: Arc<Semaphore>,
    native_writer: Arc<NativeWriterState>,
    positions: point::Index,
    /// The writer task's fsynced head, shared so readers can tell whether
    /// the applier has drained every committed record.
    committed_head: Arc<AtomicU64>,
    /// The largest body an append accepts ([`LogConfig::record_limit`]).
    max_record: usize,
}

struct Segment {
    start_lsn: Lsn,
    file: Arc<dyn File>,
    offset: u64,
    opened_at: Duration,
    /// `TurnBegin` and `TurnRecord` offsets in this segment, for the footer
    /// written when it rolls. Empty actor strings are not recorded.
    index: FooterIndex,
    positions: point::Index,
}

async fn create_segment(env: &Env, cfg: &LogConfig, start_lsn: Lsn) -> Result<Segment, LogError> {
    let file = env
        .fs
        .open(
            cfg.dir.join(segment_name(start_lsn)),
            OpenMode::ReadWriteCreate,
        )
        .await?;
    file.set_len(0).await?;
    let header = header_bytes(&cfg.branch, start_lsn);
    let offset = header.len() as u64;
    file.write_at(0, Bytes::from(header)).await?;
    file.sync_data().await?;
    if cfg.mutation != Some(Mutation::NoDirSync) {
        env.fs.sync_dir(cfg.dir.clone()).await?;
    }
    Ok(Segment {
        start_lsn,
        file,
        offset,
        opened_at: env.clock.monotonic(),
        index: BTreeMap::new(),
        positions: point::Index::default(),
    })
}

/// What recovery can use of the active segment, without changing it.
/// Only a torn create returns `None`. Recovery recreates it at `start`.
fn scan_active(
    cfg: &LogConfig,
    path: &Path,
    start: Lsn,
    image: &[u8],
) -> Result<Option<SegmentScan>, LogError> {
    let Some(header) = parse_header(image) else {
        if start <= cfg.protected_through()? {
            // A segment is created, header fsynced, before its
            // first record; this one held an acknowledged record.
            return Err(corrupt(format!(
                "segment {} has no valid header, but lsn {start} in it was \
                 acknowledged and applied; nothing was truncated",
                path.display()
            )));
        }
        let header_len = header_len(&cfg.branch);
        if image.len() > header_len {
            // A longer file can hold records apply has not reached.
            return Err(corrupt(format!(
                "segment {} has no valid header and is {} bytes, longer than a header \
                 ({header_len} bytes); a header failure on a file that can hold a \
                 record is corruption, not a torn create, and nothing was truncated",
                path.display(),
                image.len()
            )));
        }
        return Ok(None);
    };
    if header.start_lsn != start || header.branch != cfg.branch {
        return Err(corrupt(format!(
            "segment {} has start lsn {} and branch {:?}",
            path.display(),
            header.start_lsn,
            header.branch
        )));
    }
    // A CRC-valid body that does not decode is corrupt, not a
    // torn tail, including below the applied LSN. Decode every
    // entry so open refuses it and leaves the file alone.
    let scan = scan_entries(image, &header, header.start_lsn, Lsn::MAX, no_records)?;
    // Kind 255 consumes no LSN, so a CRC-valid one must not
    // license truncating an acknowledged suffix.
    if !scan.has_tail {
        return Ok(Some(scan));
    }
    let through = cfg.protected_through()?;
    if scan.next_lsn <= through {
        return Err(corrupt(format!(
            "the active segment {} is invalid at offset {} (lsn {}), \
             but records through lsn {through} were acknowledged and \
             applied: an acknowledged record is damaged, not a torn \
             tail, and nothing was truncated. Keep the data \
             directory; restore it from a shipped copy or a backup",
            path.display(),
            scan.valid_end,
            scan.next_lsn,
        )));
    }
    Ok(Some(scan))
}

/// The next LSN as [`Log::open`] would find it, for offline snapshot
/// selection. Read only the active segment from [`segment_starts`] and
/// leave any torn header or tail for the open to repair.
pub fn recovery_next_lsn(cfg: &LogConfig, starts: &[Lsn]) -> Result<Lsn, LogError> {
    let Some(&start) = starts.last() else {
        return Ok(cfg.first_lsn);
    };
    let path = cfg.dir.join(segment_name(start));
    let image = std::fs::read(&path)?;
    Ok(scan_active(cfg, &path, start, &image)?.map_or(start, |scan| scan.next_lsn))
}

/// Opens the segments in `cfg.dir`, makes what the page cache holds durable
/// and truncates a torn tail durably (see the module comment): the active
/// segment and what was found.
pub(crate) async fn recover(env: &Env, cfg: &LogConfig) -> Result<(Segment, Opened), LogError> {
    env.fs.create_dir_all(cfg.dir.clone()).await?;
    let starts = list_segments(env, &cfg.dir).await?;
    // A process that died without a power loss (killed, out of memory)
    // leaves in the page cache what it had not fsynced: the tail of its
    // last segment, a footer, even the name of a segment it created and
    // whose directory it had not synced yet. This process reads all of
    // it, replays it and appends to it, so it makes it durable first: a
    // power loss later must not take back a record this process applied
    // or a segment it appends to. Only the last segment can hold such
    // bytes: a segment is closed by an fsynced footer before the next
    // one is created. Synced before it is read: after a failed fsync the
    // kernel may have dropped the pages, which nothing then builds on.
    // Read-only: a segment that vanished fails here rather than coming
    // back empty.
    if let Some(&last) = starts.last() {
        env.fs
            .open(cfg.dir.join(segment_name(last)), OpenMode::Read)
            .await?
            .sync_data()
            .await?;
    }
    env.fs.sync_dir(cfg.dir.clone()).await?;
    let mut truncated_bytes = 0;
    let mut recreated_active = false;
    let mut extra_segment = false;
    let mut last_record = None;
    let (segment, next_lsn) = match starts.last() {
        None => {
            extra_segment = true;
            (
                create_segment(env, cfg, cfg.first_lsn).await?,
                cfg.first_lsn,
            )
        }
        Some(&start) => {
            let path = cfg.dir.join(segment_name(start));
            let source = env.fs.open(path.clone(), OpenMode::Read).await?;
            let (len, mut revision) = source.extent(None).await?;
            let image = source.read_at(0, len as usize).await?;
            match scan_active(cfg, &path, start, &image)? {
                None => {
                    // Not longer than a header, so it cannot hold a record:
                    // a torn create, or a header-sized file whose check
                    // failed. The head, if any, is the previous segment's
                    // last record.
                    recreated_active = true;
                    truncated_bytes = image.len() as u64;
                    if let Some(&prev) = starts.iter().rev().nth(1) {
                        last_record = last_record_in(env, &cfg.dir, prev).await?;
                    }
                    (create_segment(env, cfg, start).await?, start)
                }
                Some(scan) => {
                    last_record = scanned_last(start, &scan);
                    // Header fsynced, no record yet: the applied head is still
                    // the previous segment's. A later apply does not publish it.
                    if last_record.is_none()
                        && let Some(&prev) = starts.iter().rev().nth(1)
                    {
                        last_record = last_record_in(env, &cfg.dir, prev).await?;
                    }
                    if scan.ends_with_footer {
                        // Junk past the applied LSN: truncate it so a later
                        // read does not see a corrupt closed segment.
                        if scan.has_tail {
                            let file = env.fs.open(path, OpenMode::ReadWriteCreate).await?;
                            truncated_bytes = image.len() as u64 - scan.valid_end;
                            file.set_len(scan.valid_end).await?;
                            file.sync_data().await?;
                        }
                        extra_segment = true;
                        (
                            create_segment(env, cfg, scan.next_lsn).await?,
                            scan.next_lsn,
                        )
                    } else {
                        let file = env.fs.open(path, OpenMode::ReadWriteCreate).await?;
                        let mut offset = scan.valid_end;
                        if scan.has_tail && cfg.mutation == Some(Mutation::NoTruncateTail) {
                            offset = image.len() as u64;
                        } else if scan.has_tail {
                            truncated_bytes = image.len() as u64 - scan.valid_end;
                            file.set_len(scan.valid_end).await?;
                            file.sync_data().await?;
                            revision = source.extent(None).await.ok().and_then(|(_, rev)| rev);
                        }
                        let end = scan.valid_end as usize;
                        let positions = point::Index::default();
                        let mut points = point::Scan::default();
                        let index = turn_index_from_image(
                            image
                                .get(..end)
                                .ok_or_else(|| corrupt("segment valid end is past the file"))?,
                            &mut points,
                        )?;
                        if let Some(revision) = revision {
                            positions.remember(start, revision, points);
                        }
                        (
                            Segment {
                                start_lsn: start,
                                file,
                                offset,
                                opened_at: env.clock.monotonic(),
                                index,
                                positions,
                            },
                            scan.next_lsn,
                        )
                    }
                }
            }
        }
    };
    let segments = starts.len() + usize::from(extra_segment);
    let first_lsn = starts.first().copied().unwrap_or(cfg.first_lsn);
    Ok((
        segment,
        Opened {
            next_lsn,
            truncated_bytes,
            segments,
            recreated_active,
            first_lsn,
            last_record,
        },
    ))
}

impl Log {
    /// The writer task's fsynced head: every record up to this LSN is
    /// durably committed. Zero only before the first record exists.
    pub fn committed_head(&self) -> Lsn {
        self.committed_head.load(Ordering::Acquire)
    }

    /// The largest record body an append accepts: [`MAX_RECORD`] unless a
    /// test lowered it ([`LogConfig::max_record_bytes`]).
    pub fn record_limit(&self) -> usize {
        self.max_record
    }

    /// Refuses an inadmissible record before it reaches the writer, so
    /// nothing is written and no LSN is used.
    fn admit_record(&self, record: &Record) -> Result<usize, LogError> {
        if record.plain_ingress_subject().is_some() {
            return Err(LogError::PlainIngressKey);
        }
        let bytes = record.encoded_len();
        if bytes > self.max_record {
            return Err(LogError::TooLarge {
                kind: record.kind(),
                bytes,
                limit: self.max_record,
            });
        }
        Ok(ENVELOPE_LEN + bytes)
    }

    /// Opens the log, truncates a torn tail durably and starts the writer.
    /// Every durable record is sent to `committed` in LSN order after its
    /// fsync; `fatal` fires if the writer stops on an I/O error (the daemon
    /// must then exit and recover on restart, never retry an fsync), or a
    /// cluster leader's on the end of its leadership.
    pub async fn open(
        env: &Env,
        cfg: LogConfig,
        committed: mpsc::UnboundedSender<Committed>,
        fatal: oneshot::Sender<Stop>,
    ) -> Result<(Log, Opened), LogError> {
        let (segment, opened) = recover(env, &cfg).await?;
        let positions = segment.positions.clone();
        let next_lsn = opened.next_lsn;
        let (tx, rx) = mpsc::unbounded_channel();
        let native_writer = Arc::new(NativeWriterState::new());
        let rx = NativeInbox::new(rx, native_writer.clone());
        let committed_head = Arc::new(AtomicU64::new(next_lsn.saturating_sub(1)));
        let max_record = cfg.record_limit();
        env.spawn(
            "log-writer",
            WriterTask {
                life: native_writer.clone(),
                writer: Box::pin(writer(
                    env.clone(),
                    cfg,
                    segment,
                    rx,
                    next_lsn,
                    Arc::clone(&committed_head),
                    committed,
                    fatal,
                )),
            },
        );
        Ok((
            Log {
                tx,
                capacity: Arc::new(Semaphore::new(IN_FLIGHT_BYTES)),
                native_writer,
                positions,
                committed_head,
                max_record,
            },
            opened,
        ))
    }

    /// What an append gets once the writer takes none: why it stopped, so
    /// neither a lost leadership (#2029) nor a dropped writer task (#2448)
    /// reads as a storage failure. Only a writer that panicked has no stop.
    fn ended(&self) -> LogError {
        let stop = self.native_writer.stop().cloned();
        LogError::Stopped(stop.unwrap_or_else(|| "writer task ended".into()))
    }

    async fn reserve(&self, bytes: usize) -> Result<OwnedSemaphorePermit, LogError> {
        let charge = bytes.clamp(MIN_CHARGE, IN_FLIGHT_BYTES);
        self.capacity
            .clone()
            .acquire_many_owned(charge as u32)
            .await
            .map_err(|_| self.ended())
    }

    async fn enqueue(&self, record: Option<Record>, bytes: usize) -> Result<Receipt, LogError> {
        let slot = self.reserve(bytes).await?;
        let (done, rx) = oneshot::channel();
        self.tx
            .send(Append {
                record,
                bytes,
                done,
                _slot: slot,
                _authority: None,
            })
            .map_err(|_| self.ended())?;
        Ok(rx)
    }

    /// Appends records in order; resolves with the last LSN once all are
    /// fsynced. Records queued together share writes and fsyncs. One record
    /// over the limit refuses them all ([`LogError::TooLarge`]): none is
    /// written.
    pub async fn append_all(&self, records: Vec<Record>) -> Result<Option<Lsn>, LogError> {
        for record in &records {
            self.admit_record(record)?;
        }
        let mut waiting = VecDeque::<Receipt>::with_capacity(records.len().min(MAX_BATCH_RECORDS));
        for record in records {
            if waiting.len() == MAX_BATCH_RECORDS
                && let Some(rx) = waiting.pop_front()
            {
                rx.await.map_err(|_| self.ended())??;
            }
            let bytes = ENVELOPE_LEN + record.encoded_len();
            waiting.push_back(self.enqueue(Some(record), bytes).await?);
        }
        let mut last = None;
        for rx in waiting {
            let lsn = rx.await.map_err(|_| self.ended())??;
            last = Some(lsn);
        }
        Ok(last)
    }

    /// Appends a record; resolves with its LSN once it is fsynced. A body
    /// over the limit is refused ([`LogError::TooLarge`]) and not written.
    pub async fn append(&self, record: Record) -> Result<Lsn, LogError> {
        let bytes = self.admit_record(&record)?;
        let rx = self.enqueue(Some(record), bytes).await?;
        rx.await.map_err(|_| self.ended())?
    }

    /// Waits for every append queued before it and resolves with the log's
    /// last LSN, writing nothing. The caller already serializes the appends
    /// it wants behind it.
    pub async fn barrier(&self) -> Result<Lsn, LogError> {
        let rx = self.enqueue(None, 0).await?;
        rx.await.map_err(|_| self.ended())?
    }

    /// Capacity waits precede the revocation fence; an admitted writer owns the effect.
    pub async fn append_authorized(
        &self,
        record: Record,
        authority: AuthLease,
    ) -> Result<Lsn, AuthorizedAppendError> {
        let bytes = self.admit_record(&record)?;
        let slot = tokio::select! {
            biased;
            () = authority.cancelled() => return Err(AuthorizedAppendError::Authority(
                authority.check().err().unwrap_or_else(|| ApiError::new(
                    ErrorCode::Unauthenticated, "Mutation authority was revoked while waiting for log capacity",
                )),
            )),
            slot = self.reserve(bytes) => slot?,
        };
        let (done, receive) = oneshot::channel();
        let mut pending = Some(Append {
            record: Some(record),
            bytes,
            done,
            _slot: slot,
            _authority: Some(authority.clone()),
        });
        let mut stopped = false;
        authority
            .admit(&mut || {
                let append = pending.take().ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::Internal,
                        "Mutation authority admitted an operation more than once",
                    )
                })?;
                self.tx.send(append).map_err(|_| {
                    stopped = true;
                    ApiError::new(
                        ErrorCode::Unavailable,
                        "Log writer stopped before mutation enqueue",
                    )
                })
            })
            .map_err(|error| {
                if stopped {
                    AuthorizedAppendError::Storage(self.ended())
                } else {
                    AuthorizedAppendError::Authority(error)
                }
            })?;
        if pending.is_some() {
            return Err(AuthorizedAppendError::Authority(ApiError::new(
                ErrorCode::Internal,
                "Mutation authority did not enqueue the operation",
            )));
        }
        receive
            .await
            .map_err(|_| self.ended())?
            .map_err(AuthorizedAppendError::Storage)
    }
}

// The writer loop's plumbing: env, segment state and the commit channels are
// all genuinely distinct; bundling them would only obscure the send/receive
// order at the call site.
#[allow(clippy::too_many_arguments)]
async fn writer(
    env: Env,
    cfg: LogConfig,
    mut seg: Segment,
    mut rx: NativeInbox<Append>,
    mut next_lsn: Lsn,
    committed_head: Arc<AtomicU64>,
    committed: mpsc::UnboundedSender<Committed>,
    fatal: oneshot::Sender<Stop>,
) {
    // One batch for every group commit, emptied by each: a fresh one grew
    // by doubling every time, and above 32 KiB the release build's allocator
    // maps and unmaps each step (docs/perf.md).
    let mut batch = Batch::default();
    // A cluster leader holds what it wrote until a majority has it: the
    // commit index arrives on `commits`.
    let mut replicated = cfg.replication.as_ref().map(|r| {
        let commit = next_lsn.saturating_sub(1);
        (
            r.take_commits(),
            Pending::new(commit, committed_head.clone()),
        )
    });
    // A promotion may wait for a remote fsync, then give its LSN to a
    // new term. Finish the preceding entries first and reserve no suffix.
    let configuration = |a: &Append| {
        cfg.replication.is_some() && matches!(a.record, Some(Record::ClusterConfig(_)))
    };
    let mut next = None;
    loop {
        let first = match (next.take(), replicated.as_mut()) {
            (Some(a), _) => Some(a),
            (None, None) => rx.recv().await,
            (None, Some((commits, pending))) => {
                tokio::select! {
                    biased;
                    update = recv_commit(commits) => {
                        match update {
                            Ok(commit) => {
                                pending.settle(commit, &committed);
                                continue;
                            }
                            Err(msg) => {
                                // Leadership is gone: what is not committed
                                // is in doubt. Stop like after a failed fsync.
                                rx.close_for(&msg);
                                pending.fail(&msg);
                                while let Ok(a) = rx.try_recv() {
                                    let _ = a.done.send(Err(LogError::Stopped(msg.clone())));
                                }
                                let _ = fatal.send(msg);
                                return;
                            }
                        }
                    }
                    a = rx.recv() => a,
                }
            }
        };
        let Some(first) = first else {
            return;
        };
        if !cfg.group_commit_window.is_zero() {
            env.clock.sleep(cfg.group_commit_window).await;
        }
        let alone = configuration(&first);
        batch.bytes = first.bytes;
        batch.appends.push(first);
        if !alone {
            while batch.appends.len() < MAX_BATCH_RECORDS && batch.bytes < MAX_BATCH_BYTES {
                let Ok(a) = rx.try_recv() else { break };
                if configuration(&a) || batch.bytes + a.bytes > MAX_BATCH_BYTES {
                    next = Some(a);
                    break;
                }
                batch.bytes += a.bytes;
                batch.appends.push(a);
            }
        }
        let result = write_batch(
            &env,
            &cfg,
            &mut seg,
            &mut next_lsn,
            &mut batch,
            &committed,
            replicated.as_mut(),
        )
        .await;
        match &cfg.replication {
            None => committed_head.store(next_lsn.saturating_sub(1), Ordering::Release),
            Some(r) => r.hook.persisted(next_lsn.saturating_sub(1)),
        }
        if let Err(msg) = result {
            rx.close_for(&msg);
            // Never retry a failed write or fsync: fail every waiter and stop.
            for a in batch.appends.drain(..).chain(next.take()) {
                let _ = a.done.send(Err(LogError::Stopped(msg.clone())));
            }
            if let Some((_, pending)) = replicated.as_mut() {
                pending.fail(&msg);
            }
            while let Ok(a) = rx.try_recv() {
                let _ = a.done.send(Err(LogError::Stopped(msg.clone())));
            }
            let _ = fatal.send(msg);
            return;
        }
    }
}

async fn recv_commit(commits: &mut Option<replica::Commits>) -> Result<Lsn, Stop> {
    match commits {
        Some(rx) => rx
            .recv()
            .await
            .unwrap_or_else(|| Err("the replication of this log stopped".into())),
        None => Err("this log's replication was opened twice".into()),
    }
}

/// What a cluster leader wrote and fsynced but a majority does not hold
/// yet, in LSN order: records with their waiters, and barriers.
struct Pending {
    commit: Lsn,
    /// Where others read `commit` ([`Log::committed_head`]).
    head: Arc<AtomicU64>,
    queue: VecDeque<PendingWrite>,
}

struct PendingWrite {
    lsn: Lsn,
    pos: Position,
    append: Append,
    /// The term record commits, but the configuration it replaced did not.
    replaced: bool,
}

impl PendingWrite {
    fn deliver(self, committed: &mpsc::UnboundedSender<Committed>) {
        if let Some(record) = self.append.record {
            let _ = committed.send(Committed {
                lsn: self.lsn,
                pos: self.pos,
                record,
            });
        }
        let result = if self.replaced {
            Err(LogError::PromotionTimeout)
        } else {
            Ok(self.lsn)
        };
        let _ = self.append.done.send(result);
    }
}

impl Pending {
    fn new(commit: Lsn, head: Arc<AtomicU64>) -> Pending {
        Pending {
            commit,
            head,
            queue: VecDeque::new(),
        }
    }

    /// Applies and answers everything through `commit`.
    fn settle(&mut self, commit: Lsn, committed: &mpsc::UnboundedSender<Committed>) {
        if commit > self.commit {
            self.commit = commit;
            self.head.store(commit, Ordering::Release);
        }
        while self.queue.front().is_some_and(|w| w.lsn <= self.commit) {
            let Some(w) = self.queue.pop_front() else {
                break;
            };
            w.deliver(committed);
        }
    }

    fn fail(&mut self, msg: &Stop) {
        for w in self.queue.drain(..) {
            let _ = w.append.done.send(Err(LogError::Stopped(msg.clone())));
        }
    }
}

/// Appends the footer at the segment's current end and fsyncs it. The caller
/// then switches to a new segment; nothing is appended after the footer.
async fn write_footer(seg: &Segment) -> Result<(), LogError> {
    let payload = footer_payload(&seg.index)?;
    let mut buf = Vec::new();
    encode_raw_entry(0, FOOTER_KIND, &payload, &mut buf);
    let mut points = point::Scan::default();
    points.end = seg.offset + buf.len() as u64;
    let revision = seg.positions.revision(seg.start_lsn);
    let versions = seg
        .file
        .write_tracked(seg.offset, Bytes::from(buf), revision)
        .await?;
    seg.file.sync_data().await?;
    seg.positions
        .append(seg.start_lsn, seg.offset, false, versions, points);
    Ok(())
}

/// Writes and fsyncs `batch`'s records and answers its barriers with the last
/// LSN written before each, which leaves `batch` empty. On an error every
/// append still in the batch is answered with it. The reservation of a batch
/// can wait for the end of a leadership transfer: what commits meanwhile is
/// applied and answered, and is not in doubt if the leadership goes (#1999).
async fn write_batch(
    env: &Env,
    cfg: &LogConfig,
    seg: &mut Segment,
    next_lsn: &mut Lsn,
    batch: &mut Batch,
    committed: &mpsc::UnboundedSender<Committed>,
    mut replicated: Option<&mut (Option<replica::Commits>, Pending)>,
) -> Result<(), Stop> {
    if batch.bytes == 0 {
        batch.deliver(seg, *next_lsn, committed, replicated.map(|(_, p)| p), false);
        return Ok(());
    }
    let has_entries = *next_lsn > seg.start_lsn;
    let age = env.clock.monotonic().saturating_sub(seg.opened_at);
    if has_entries && (seg.offset >= cfg.segment_max_bytes || age >= cfg.segment_max_age) {
        if let Err(e) = write_footer(seg).await {
            return Err(format!("segment footer failed: {e}").into());
        }
        match create_segment(env, cfg, *next_lsn).await {
            Ok(mut new) => {
                new.positions = seg.positions.clone();
                *seg = new;
            }
            Err(e) => return Err(format!("segment roll failed: {e}").into()),
        }
    }
    let first_lsn = *next_lsn;
    let mut lsn = first_lsn;
    let mut buf = Vec::with_capacity(batch.bytes);
    let mut points = point::Scan::default();
    for a in &batch.appends {
        if let Some(record) = &a.record {
            let offset = seg.offset + buf.len() as u64;
            remember_turn(&mut seg.index, record, offset);
            encode_entry(lsn, record, &mut buf);
            lsn += 1;
            points.advance(lsn, offset, seg.offset + buf.len() as u64);
        }
    }
    let written = lsn - first_lsn;
    let mut buf = Bytes::from(buf);
    let mut replaced = false;
    if let (Some(r), Some((commits, pending))) = (&cfg.replication, replicated.as_mut()) {
        let mut reservation = r.hook.reserve(first_lsn, written, buf.clone());
        let reserved = loop {
            tokio::select! {
                biased;
                update = recv_commit(commits) => match update {
                    Ok(commit) => pending.settle(commit, committed),
                    Err(e) => break Err(e),
                },
                reserved = &mut reservation => break reserved,
            }
        };
        match reserved {
            Ok(Reservation::Append) => {}
            Ok(Reservation::ReplacePromotion(term)) => {
                let [a] = batch.appends.as_mut_slice() else {
                    return Err("a promotion shared a batch".into());
                };
                if !matches!(a.record, Some(Record::ClusterConfig(_))) {
                    return Err("a promotion would replace another record".into());
                }
                // Neither record contributes to the turn index. The applier
                // gets the term, but it is not the caller's configuration.
                let record = Record::ClusterTerm(term);
                let mut bytes = Vec::new();
                encode_entry(first_lsn, &record, &mut bytes);
                buf = Bytes::from(bytes);
                points = point::Scan::default();
                points.advance(lsn, seg.offset, seg.offset + buf.len() as u64);
                a.record = Some(record);
                replaced = true;
            }
            Err(e) => {
                // Not the leader any more: nothing was written and no LSN used.
                return Err(e.map(|e| format!("the log may not append: {e}")));
            }
        }
    }
    let len = buf.len() as u64;
    let revision = seg.positions.revision(seg.start_lsn);
    let mut res = seg.file.write_tracked(seg.offset, buf, revision).await;
    if cfg.mutation == Some(Mutation::AckBeforeFsync) && replicated.is_none() && res.is_ok() {
        batch.deliver(seg, first_lsn, committed, None, false);
    }
    if res.is_ok() {
        let started = env.clock.monotonic();
        res = seg.file.sync_data().await.and(res);
        kronik_metrics::observe(
            "kronik_log_fsync_duration_seconds",
            &[],
            env.clock.monotonic().saturating_sub(started),
        );
    }
    let versions = res.map_err(|e| Stop::Failed(format!("log write/fsync failed: {e}")))?;
    seg.positions.append(
        seg.start_lsn,
        seg.offset,
        first_lsn == seg.start_lsn,
        versions,
        points,
    );
    batch.deliver(
        seg,
        first_lsn,
        committed,
        replicated.map(|(_, p)| p),
        replaced,
    );
    seg.offset += len;
    *next_lsn += written;
    kronik_metrics::add("kronik_log_records_appended_total", &[], written);
    Ok(())
}

impl Batch {
    fn deliver(
        &mut self,
        seg: &Segment,
        mut next_lsn: Lsn,
        committed: &mpsc::UnboundedSender<Committed>,
        mut pending: Option<&mut Pending>,
        replaced: bool,
    ) {
        let mut pos = Position {
            segment: seg.start_lsn,
            offset: seg.offset,
        };
        for append in self.appends.drain(..) {
            let lsn = if append.record.is_some() {
                let lsn = next_lsn;
                next_lsn += 1;
                lsn
            } else {
                next_lsn.saturating_sub(1)
            };
            let write = PendingWrite {
                lsn,
                pos,
                append,
                replaced,
            };
            pos.offset += write.append.bytes as u64;
            if let Some(p) = pending.as_mut() {
                p.queue.push_back(write);
            } else {
                write.deliver(committed);
            }
        }
        if let Some(p) = pending {
            p.settle(p.commit, committed);
        }
    }
}

fn require_endpoint(next_lsn: Option<Lsn>, upto: Lsn) -> Result<(), LogError> {
    if upto != Lsn::MAX && next_lsn.is_none_or(|next| next <= upto) {
        return Err(corrupt(format!("log has no record at lsn {upto}")));
    }
    Ok(())
}

/// Reads durable records. Safe to use while the writer appends, as long as
/// `upto` is at most the last acknowledged LSN.
#[derive(Clone)]
pub struct LogReader {
    env: Env,
    dir: PathBuf,
    branch: String,
    positions: point::Index,
}

impl LogReader {
    pub fn new(env: Env, dir: PathBuf, branch: impl Into<String>) -> LogReader {
        LogReader {
            env,
            dir,
            branch: branch.into(),
            positions: point::Index::default(),
        }
    }

    /// The directory the segments live in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    /// Segment start LSNs, ascending. Uses the env filesystem so the
    /// simulator sees the same directory the writer does.
    pub async fn starts(&self) -> Result<Vec<Lsn>, LogError> {
        list_segments(&self.env, &self.dir).await
    }

    /// Whether the segment that starts at `start` is in the directory: one
    /// lookup, where [`Self::starts`] lists and sorts every segment. Retention
    /// deletes the oldest segment first, so while this one is there,
    /// retention deleted no record from `start` on.
    pub async fn has_segment(&self, start: Lsn) -> Result<bool, LogError> {
        let path = self.dir.join(segment_name(start));
        Ok(self.env.fs.exists(path).await?)
    }

    /// The raw bytes of the segment that starts at `start`.
    pub async fn read_image(&self, start: Lsn) -> Result<Vec<u8>, LogError> {
        read_file(&self.env, self.dir.join(segment_name(start))).await
    }

    /// The validated header of the segment that starts at `start`.
    fn segment_header(&self, image: &[u8], start: Lsn, path: &Path) -> Result<Header, LogError> {
        let header = parse_header(image)
            .ok_or_else(|| corrupt(format!("segment {} has no valid header", path.display())))?;
        if header.start_lsn != start || header.branch != self.branch {
            return Err(corrupt(format!(
                "segment {} header mismatch",
                path.display()
            )));
        }
        Ok(header)
    }

    /// Opens the segment that starts at `start` and takes its length and header.
    async fn open_segment(
        &self,
        start: Lsn,
        track: bool,
    ) -> Result<(PathBuf, Arc<dyn File>, u64, Header, Option<FileRevision>), LogError> {
        // The native writer has one configured namespace. Never allocate a
        // header buffer from an untrusted on-disk branch length.
        let path = self.dir.join(segment_name(start));
        let file = self.env.fs.open(path.clone(), OpenMode::Read).await?;
        let (length, revision) = if track {
            file.extent(self.positions.revision(start)).await?
        } else {
            (file.len().await?, None)
        };
        let image = file.read_at(0, 24 + self.branch.len()).await?;
        let header = self.segment_header(&image, start, &path)?;
        Ok((path, file, length, header, revision))
    }

    /// Calls `f` for every record with `from <= lsn <= upto`, in LSN order.
    ///
    /// A finite `upto` must exist, even if the log ends at a clean record
    /// boundary. A missing or torn record is [`LogError::Corrupt`]; `f` may
    /// already have seen earlier records. `Lsn::MAX` reads the valid prefix
    /// of a torn active tail. Empty ranges (`from > upto` or `upto == 0`)
    /// do no I/O.
    ///
    /// A finite single-LSN read or [`Self::lookup`] uses sparse positions from
    /// [`Self::with_writer`] or earlier reads. Without a verified position it
    /// checks the prefix in bounded chunks, not a whole segment image.
    pub async fn read(
        &self,
        from: Lsn,
        upto: Lsn,
        f: impl FnMut(Committed) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        if from > upto || upto == 0 {
            return Ok(());
        }
        require_endpoint(self.scan(from, upto, f).await?, upto)
    }

    /// Looks up an LSN that need not exist. A clean miss is `None`; a
    /// damaged entry still fails the lookup as it does in [`Self::read`].
    pub async fn lookup(&self, lsn: Lsn) -> Result<Option<Record>, LogError> {
        let mut found = None;
        self.scan(lsn, lsn, |c| {
            found = Some(c.record);
            Ok(())
        })
        .await?;
        Ok(found)
    }

    async fn scan(
        &self,
        from: Lsn,
        upto: Lsn,
        mut f: impl FnMut(Committed) -> Result<(), LogError>,
    ) -> Result<Option<Lsn>, LogError> {
        if from == upto && upto != Lsn::MAX {
            let Some(record) = Box::pin(self.point(upto)).await? else {
                return Ok(None);
            };
            f(record)?;
            return Ok(Some(upto + 1));
        }
        let starts = list_segments(&self.env, &self.dir).await?;
        let mut expected: Option<Lsn> = None;
        for (i, &start) in starts.iter().enumerate() {
            let last = i + 1 == starts.len();
            if let Some(&next) = starts.get(i + 1)
                && next <= from
            {
                continue;
            }
            if start > upto {
                break;
            }
            let path = self.dir.join(segment_name(start));
            let image = read_file(&self.env, path.clone()).await?;
            let header = self.segment_header(&image, start, &path)?;
            if let Some(exp) = expected
                && exp != start
            {
                return Err(corrupt(format!(
                    "segment {} starts at lsn {start}, expected {exp}",
                    path.display()
                )));
            }
            let mut records = Vec::new();
            let scan = scan_entries(&image, &header, from, upto, |c| {
                records.push(c);
                Ok::<_, LogError>(())
            })?;
            if scan.has_tail && !last {
                return Err(corrupt(format!(
                    "closed segment {} is invalid at offset {}",
                    path.display(),
                    scan.valid_end
                )));
            }
            // A finite range must not treat a hole in the active segment as
            // a torn tail: the caller cannot tell the prefix from the range.
            if scan.has_tail && upto != Lsn::MAX && scan.next_lsn <= upto {
                return Err(corrupt(format!(
                    "segment {} is invalid at offset {}",
                    path.display(),
                    scan.valid_end
                )));
            }
            expected = Some(scan.next_lsn);
            for c in records {
                f(c)?;
            }
            if scan.next_lsn > upto {
                break;
            }
        }
        Ok(expected)
    }

    /// Calls `f` in LSN order, stopping immediately when it returns false.
    /// Reads and decodes one frame at a time, not the rest of the segment.
    /// Earlier frames and footers are CRC checked in bounded chunks without
    /// decoding. Resume at the last consumed LSN + 1; a callback may leave
    /// its last record unconsumed. Only the visited prefix is validated,
    /// and callbacks may have run before a later corruption is reported.
    /// A finite `upto` must exist: a missing or torn acknowledged record
    /// is corrupt. `Lsn::MAX` permits an unacknowledged active-segment tail.
    /// Empty ranges (`from > upto` or `upto == 0`) do no I/O.
    pub async fn read_while(
        &self,
        from: Lsn,
        upto: Lsn,
        mut f: impl FnMut(Committed) -> Result<bool, LogError>,
    ) -> Result<(), LogError> {
        self.read_while_with_namespace(from, upto, |_, record| f(record))
            .await
    }

    /// Supplies the validated header namespace from the same held file as each CRC-checked frame.
    pub async fn read_while_with_namespace(
        &self,
        from: Lsn,
        upto: Lsn,
        f: impl FnMut(&str, Committed) -> Result<bool, LogError>,
    ) -> Result<(), LogError> {
        if from > upto || upto == 0 {
            return Ok(());
        }
        let starts = self.starts().await?;
        self.read_listed_while(&starts, from, None, upto, None, f)
            .await
    }

    /// Like [`Self::read_while`], but for long sequential scans. Reuse the
    /// listing from [`Self::starts`] that established the retained range and
    /// read ahead up to 64 KiB in the current segment. A stop still ends
    /// validation and decoding immediately, before opening another segment.
    /// `at` is record `from`'s position, when the caller knows it: the read
    /// starts there, and neither reads nor checks the records before it in
    /// its segment (#1948). Bytes there that are not record `from`, as after
    /// a reseal moved it, are not trusted: the segment is read from its start.
    pub async fn read_buffered_while(
        &self,
        starts: &[Lsn],
        from: Lsn,
        at: Option<Position>,
        upto: Lsn,
        mut f: impl FnMut(Committed) -> Result<bool, LogError>,
    ) -> Result<(), LogError> {
        self.read_listed_while(starts, from, at, upto, Some(64 << 10), |_, c| f(c))
            .await
    }

    async fn read_listed_while(
        &self,
        starts: &[Lsn],
        from: Lsn,
        at: Option<Position>,
        upto: Lsn,
        chunk_size: Option<usize>,
        mut f: impl FnMut(&str, Committed) -> Result<bool, LogError>,
    ) -> Result<(), LogError> {
        if from > upto || upto == 0 {
            return Ok(());
        }
        let mut expected = None;
        for (index, &start) in starts.iter().enumerate() {
            if starts.get(index + 1).is_some_and(|&next| next <= from) {
                continue;
            }
            if start > upto {
                break;
            }
            let (path, file, length, header, _) = self.open_segment(start, false).await?;
            let mut resume = at
                .filter(|at| at.segment == start)
                .map(|at| (at.offset, from));
            let progress = loop {
                let progress = readset::read_segment(
                    file.as_ref(),
                    length,
                    &header,
                    &path,
                    start,
                    from,
                    upto,
                    index + 1 == starts.len(),
                    expected,
                    resume.take(),
                    chunk_size,
                    None,
                    &mut f,
                )
                .await?;
                if !progress.moved {
                    break progress;
                }
            };
            if progress.stopped {
                return Ok(());
            }
            expected = Some(progress.next_lsn);
        }
        require_endpoint(expected, upto)
    }

    /// Reads records at known positions, keeping a segment open from one
    /// read to the next ([`PositionReader`]).
    pub fn position_reader(&self) -> PositionReader<'_> {
        PositionReader {
            log: self,
            held: None,
        }
    }

    /// Reads the record at a known position.
    pub async fn read_at(&self, pos: Position) -> Result<Committed, LogError> {
        let path = self.dir.join(segment_name(pos.segment));
        let file = self.env.fs.open(path, OpenMode::Read).await?;
        read_entry_at(file.as_ref(), pos, None).await
    }

    /// Reads the actual native header namespace and CRC-checked record from the
    /// SAME file. This does not accept another reader format or namespace alias.
    pub async fn read_at_with_namespace(
        &self,
        pos: Position,
    ) -> Result<(String, Committed), LogError> {
        let path = self.dir.join(segment_name(pos.segment));
        let file = self.env.fs.open(path, OpenMode::Read).await?;
        let image = file.read_at(0, 24 + self.branch.len()).await?;
        let header = parse_header(&image)
            .ok_or_else(|| corrupt(format!("invalid native segment header at {pos:?}")))?;
        if header.start_lsn != pos.segment
            || header.branch != self.branch
            || pos.offset < header.len as u64
        {
            return Err(corrupt(format!(
                "native segment header mismatch at {pos:?}"
            )));
        }
        let record = read_entry_at(file.as_ref(), pos, None).await?;
        Ok((header.branch, record))
    }
}

/// Reads records at the positions `state.db` gives, as
/// [`LogReader::read_at`] does, but keeps the segment it read last open,
/// with the length it had then, for the next read (#1947). A walk that reads
/// each segment's records together, such as a history page newest first,
/// opens each segment once, not once a record, and holds one file at a
/// time, as `read_at` does.
pub struct PositionReader<'a> {
    log: &'a LogReader,
    /// The segment read last: its start, its file and its length when opened.
    held: Option<(Lsn, Arc<dyn File>, u64)>,
}

impl PositionReader<'_> {
    /// The record at `pos`, which should be record `lsn`. When the held
    /// segment does not have it there, because the writer appended it after
    /// the open or a rewrite such as a reseal replaced the file, the segment
    /// is opened again: the answer, errors included, is then
    /// [`LogReader::read_at`]'s.
    pub async fn read(&mut self, lsn: Lsn, pos: Position) -> Result<Committed, LogError> {
        if let Some((segment, file, length)) = &self.held
            && *segment == pos.segment
            && let Ok(read) = read_entry_at(file.as_ref(), pos, Some(*length)).await
            && read.lsn == lsn
        {
            return Ok(read);
        }
        let path = self.log.dir.join(segment_name(pos.segment));
        let file = self.log.env.fs.open(path, OpenMode::Read).await?;
        let length = file.len().await?;
        let read = read_entry_at(file.as_ref(), pos, Some(length)).await;
        self.held = Some((pos.segment, file, length));
        read
    }
}

/// The length field never sizes a read past the end of the file: a damaged
/// one is `STORAGE_CORRUPT`, not an allocation. A body over [`MAX_RECORD`]
/// that is complete and passes its CRC reads (a release before 0.5 wrote it).
/// `file_len` is the file's length when the caller took it, or `None` to
/// take it here.
async fn read_entry_at(
    file: &dyn File,
    pos: Position,
    file_len: Option<u64>,
) -> Result<Committed, LogError> {
    let head = file.read_at(pos.offset, ENVELOPE_LEN).await?;
    let len = u32_at(&head, 0).ok_or_else(|| corrupt("short entry header"))?;
    let file_len = match file_len {
        Some(file_len) => file_len,
        None => file.len().await?,
    };
    let end = pos.offset.checked_add(ENVELOPE_LEN as u64 + u64::from(len));
    if end.is_none_or(|end| end > file_len) {
        return Err(corrupt(format!(
            "entry length {len} at {pos:?} runs past the end of the segment ({file_len} bytes)"
        )));
    }
    let mut image = head;
    image.extend(
        file.read_at(pos.offset + ENVELOPE_LEN as u64, len as usize)
            .await?,
    );
    let e = parse_entry(&image, 0).ok_or_else(|| corrupt(format!("bad entry at {pos:?}")))?;
    let record = Record::decode(e.kind, e.payload)
        .map_err(|err| corrupt(format!("record at lsn {}: {err}", e.lsn)))?;
    Ok(Committed {
        lsn: e.lsn,
        pos,
        record,
    })
}

#[cfg(test)]
mod tests;
