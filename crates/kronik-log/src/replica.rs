//! A log in a cluster (M16, ADR 0168): the leader's writer holds appends
//! until a majority has them ([`Replication`]), and a follower writes the
//! leader's entries byte for byte at the same LSNs ([`Replica`]). Entries
//! travel as their envelopes, `[u32 len][u32 crc32c][u64 lsn][u8 kind]
//! [protobuf]`, so every replica's segments hold the same entries; segment
//! boundaries and footers stay each replica's own.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use kronik_core::env::{BoxFuture, Env, File, OpenMode};
use kronik_core::ids::Lsn;
use kronik_proto::Record;
use tokio::sync::mpsc;

use crate::{
    FOOTER_KIND, LogConfig, LogError, Opened, Segment, corrupt, create_segment, encode_entry,
    list_segments, parse_entry, parse_header, read_file, recover, remember_turn, segment_name,
    turn_index_from_image, write_footer,
};

/// Why a log writer, or the cluster group (M16) that feeds a leader's
/// writer, stopped. It is chosen where the stop happens and passed on as it
/// is, so that whoever learns of it decides from the variant and never from
/// the words (#1179).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Stop {
    /// The leadership a cluster leader's writer appended under went, or its
    /// group was told to stop. What the writer holds is in doubt, as after a
    /// failed fsync, but no storage failed: the member opens the log again
    /// as a follower, and a client sends what it waits for again to the
    /// new leader (`NOT_LEADER`).
    #[error("{0}")]
    LostLeadership(String),
    /// The writer's task was dropped before the writer stopped: the runtime
    /// it ran on shut down, or a member stopped the scope of a shard's node
    /// (docs/design/m16-cluster.md §8). Nothing failed in storage: the
    /// process or the node is going away, and the next start recovers the
    /// log as after a crash (#2448).
    #[error("{0}")]
    Shutdown(String),
    /// Anything else: the daemon must restart and recover.
    #[error("{0}")]
    Failed(String),
}

impl Stop {
    pub fn is_lost_leadership(&self) -> bool {
        matches!(self, Stop::LostLeadership(_))
    }

    /// The same stop with its text changed by `f`.
    pub fn map(self, f: impl FnOnce(String) -> String) -> Stop {
        match self {
            Stop::LostLeadership(m) => Stop::LostLeadership(f(m)),
            Stop::Shutdown(m) => Stop::Shutdown(f(m)),
            Stop::Failed(m) => Stop::Failed(f(m)),
        }
    }
}

/// A message is a failure unless its maker says otherwise.
impl From<String> for Stop {
    fn from(message: String) -> Stop {
        Stop::Failed(message)
    }
}

impl From<&str> for Stop {
    fn from(message: &str) -> Stop {
        Stop::Failed(message.to_owned())
    }
}

/// What a leader's writer must put at the reserved indexes.
pub enum Reservation {
    Append,
    /// A sole voter's promotion timed out before it was written. Its new
    /// term starts at this index instead; fail only the promotion (#1828).
    ReplacePromotion(kronik_proto::log::v1::ClusterTerm),
}

/// A cluster leader's side of its log writer.
pub trait Replication: Send + Sync + 'static {
    /// Called before a batch is written: `count` entries from `first`,
    /// encoded in `entries`. A configuration always has a batch of its own.
    /// An error means this replica may no longer append: nothing is
    /// written and the writer stops with that error.
    fn reserve(
        &self,
        first: Lsn,
        count: u64,
        entries: Bytes,
    ) -> BoxFuture<'static, Result<Reservation, Stop>>;
    /// Entries through `last` are durable here.
    fn persisted(&self, last: Lsn);
}

/// Commit index updates for a leader's writer; an `Err` ends the leadership.
pub type Commits = mpsc::UnboundedReceiver<Result<Lsn, Stop>>;

/// Makes a [`crate::Log`] a cluster leader's log: its appends resolve, and
/// reach the applier, at the commit index that arrives on `commits`, not at
/// the local fsync. An `Err` on `commits` ends the leadership: the writer
/// fails every append it holds and stops, like after a failed fsync.
#[derive(Clone)]
pub struct Replicated {
    pub hook: Arc<dyn Replication>,
    commits: Arc<Mutex<Option<Commits>>>,
}

impl Replicated {
    pub fn new(hook: Arc<dyn Replication>, commits: Commits) -> Replicated {
        Replicated {
            hook,
            commits: Arc::new(Mutex::new(Some(commits))),
        }
    }

    pub(crate) fn take_commits(&self) -> Option<Commits> {
        self.commits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl std::fmt::Debug for Replicated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Replicated")
    }
}

/// Checks envelopes received from a leader: complete, CRC intact,
/// consecutive LSNs from `first`, and record kinds this binary knows.
/// Returns the number of entries.
pub fn envelopes_valid(first: Lsn, bytes: &[u8]) -> Result<u64, LogError> {
    Ok(split_offsets(first, bytes)?.len() as u64)
}

/// `(lsn, start, end)` of each envelope in `bytes`.
fn split_offsets(first: Lsn, bytes: &[u8]) -> Result<Vec<(Lsn, usize, usize)>, LogError> {
    let mut out = Vec::new();
    let mut off = 0;
    let mut lsn = first;
    while off < bytes.len() {
        let e = parse_entry(bytes, off)
            .ok_or_else(|| corrupt(format!("replicated entry {lsn} is torn or fails its CRC")))?;
        if e.lsn != lsn {
            return Err(corrupt(format!(
                "replicated entry has lsn {}, expected {lsn}",
                e.lsn
            )));
        }
        if e.kind == 0 || e.kind == FOOTER_KIND || !kronik_proto::kind::ALL.contains(&e.kind) {
            return Err(corrupt(format!(
                "replicated entry {lsn} has kind {}",
                e.kind
            )));
        }
        out.push((lsn, off, e.end));
        lsn += 1;
        off = e.end;
    }
    Ok(out)
}

/// Splits concatenated envelopes into one `Bytes` per entry, by LSN.
pub fn split_envelopes(first: Lsn, bytes: &Bytes) -> Result<Vec<(Lsn, Bytes)>, LogError> {
    Ok(split_offsets(first, bytes)?
        .into_iter()
        .map(|(lsn, a, b)| (lsn, bytes.slice(a..b)))
        .collect())
}

/// A follower's log: entries arrive with their LSNs, and a leader may cut
/// off a suffix that never committed. One task drives it; every call is
/// durable when it returns.
pub struct Replica {
    env: Env,
    cfg: LogConfig,
    seg: Segment,
    next_lsn: Lsn,
    first_lsn: Lsn,
}

impl Replica {
    /// Opens the log like [`crate::Log::open`] (a torn tail is truncated),
    /// without a writer task.
    pub async fn open(env: &Env, cfg: LogConfig) -> Result<(Replica, Opened), LogError> {
        let (seg, opened) = recover(env, &cfg).await?;
        Ok((
            Replica {
                env: env.clone(),
                next_lsn: opened.next_lsn,
                first_lsn: opened.first_lsn,
                seg,
                cfg,
            },
            opened,
        ))
    }

    /// The LSN the next entry gets.
    pub fn next_lsn(&self) -> Lsn {
        self.next_lsn
    }

    /// The first LSN the log holds.
    pub fn first_lsn(&self) -> Lsn {
        self.first_lsn
    }

    pub fn dir(&self) -> &PathBuf {
        &self.cfg.dir
    }

    async fn roll_if_due(&mut self) -> Result<(), LogError> {
        let has_entries = self.next_lsn > self.seg.start_lsn;
        let age = self
            .env
            .clock
            .monotonic()
            .saturating_sub(self.seg.opened_at);
        if has_entries
            && (self.seg.offset >= self.cfg.segment_max_bytes || age >= self.cfg.segment_max_age)
        {
            write_footer(&self.seg).await?;
            self.seg = create_segment(&self.env, &self.cfg, self.next_lsn).await?;
        }
        Ok(())
    }

    /// Appends envelopes that start at `first`, which must be the next LSN,
    /// and fsyncs them. Returns the last LSN.
    pub async fn append(&mut self, first: Lsn, envelopes: Bytes) -> Result<Lsn, LogError> {
        if first != self.next_lsn {
            return Err(corrupt(format!(
                "replicated entries start at {first}, the log continues at {}",
                self.next_lsn
            )));
        }
        let parts = split_offsets(first, &envelopes)?;
        if parts.is_empty() {
            return Ok(self.next_lsn.saturating_sub(1));
        }
        self.roll_if_due().await?;
        for (lsn, a, b) in &parts {
            let kind = envelopes[*a + 16];
            if kind == kronik_proto::kind::TURN_BEGIN || kind == kronik_proto::kind::TURN_RECORD {
                let payload = &envelopes[*a + crate::ENVELOPE_LEN..*b];
                let record = Record::decode(kind, payload)
                    .map_err(|err| corrupt(format!("replicated record at lsn {lsn}: {err}")))?;
                remember_turn(&mut self.seg.index, &record, self.seg.offset + *a as u64);
            }
        }
        let len = envelopes.len() as u64;
        // The planted bug returns before this fsync, which the next append
        // then does (`kronik-sim`'s `tests/cluster.rs` must catch it).
        let late = self.cfg.mutation == Some(crate::Mutation::AckBeforeFsync);
        if late {
            self.seg.file.sync_data().await?;
        }
        self.seg.file.write_at(self.seg.offset, envelopes).await?;
        if !late {
            self.seg.file.sync_data().await?;
        }
        self.seg.offset += len;
        self.next_lsn += parts.len() as u64;
        Ok(self.next_lsn - 1)
    }

    /// Appends one record of this replica's own (a leader's first entry of
    /// its term, a configuration) at the next LSN, durably. Returns its LSN
    /// and envelope.
    pub async fn append_record(&mut self, record: &Record) -> Result<(Lsn, Bytes), LogError> {
        let lsn = self.next_lsn;
        let mut buf = Vec::new();
        encode_entry(lsn, record, &mut buf);
        let bytes = Bytes::from(buf);
        self.append(lsn, bytes.clone()).await?;
        Ok((lsn, bytes))
    }

    /// Removes every entry from `from` on, durably: later segments go
    /// first, then the one that holds `from` is cut there and becomes the
    /// active segment again.
    ///
    /// The kept prefix must parse, with contiguous LSNs, up to `from`. A
    /// footer is the cut only when it is the last valid entry and the next
    /// LSN is `from`. Otherwise this is [`LogError::Corrupt`] and nothing
    /// is removed (#1252).
    pub async fn truncate(&mut self, from: Lsn) -> Result<(), LogError> {
        if from >= self.next_lsn {
            return Ok(());
        }
        if from < self.first_lsn {
            return Err(corrupt(format!(
                "truncation from {from} reaches before the log's first entry {}",
                self.first_lsn
            )));
        }
        let dir = self.cfg.dir.clone();
        let starts = list_segments(&self.env, &dir).await?;
        let keep = starts.iter().rev().find(|s| **s < from).copied();
        // Known before any removal: a prefix that does not parse up to
        // `from` is corruption, not a shorter log.
        let cut = match keep {
            Some(start) => {
                let image = read_file(&self.env, dir.join(segment_name(start))).await?;
                Some((start, truncation_cut(&image, start, from)?, image))
            }
            None => None,
        };
        for s in starts.iter().rev().filter(|s| **s >= from) {
            self.env.fs.remove_file(dir.join(segment_name(*s))).await?;
        }
        // The removals are durable before the cut: a power loss must not
        // bring back a later segment after a gap.
        self.env.fs.sync_dir(dir.clone()).await?;
        match cut {
            Some((start, off, image)) => {
                let path = dir.join(segment_name(start));
                let file = self.env.fs.open(path, OpenMode::ReadWriteCreate).await?;
                file.set_len(off as u64).await?;
                file.sync_data().await?;
                let index = turn_index_from_image(
                    image
                        .get(..off)
                        .ok_or_else(|| corrupt("segment cut is past the file"))?,
                    &mut crate::point::Scan::default(),
                )?;
                self.seg = Segment {
                    start_lsn: start,
                    file,
                    offset: off as u64,
                    opened_at: self.env.clock.monotonic(),
                    index,
                    positions: crate::point::Index::default(),
                };
            }
            None => {
                self.seg = create_segment(&self.env, &self.cfg, from).await?;
            }
        }
        self.next_lsn = from;
        Ok(())
    }

    /// Deletes the closed segments that hold nothing from `first` on, the
    /// oldest first and at most `most` of them, and returns the first LSN the
    /// log holds then: retention on a follower.
    ///
    /// That LSN moves only after the directory sync of the deletion, so a
    /// crash can still bring the name back. A sync that failed after the
    /// unlink leaves the name gone and this LSN behind the files. The next
    /// call reads the directory first and, if that name is not there, reports
    /// the first segment that is, even when it deletes nothing.
    pub async fn trim(&mut self, first: Lsn, most: usize) -> Result<Lsn, LogError> {
        let dir = self.cfg.dir.clone();
        let starts = list_segments(&self.env, &dir).await?;
        // The listing, not the remembered LSN: the file may already be gone.
        if !starts.contains(&self.first_lsn) {
            let Some(&start) = starts.first() else {
                return Err(corrupt("the log directory has no segment"));
            };
            self.first_lsn = start;
        }
        for w in starts.windows(2).take(most).take_while(|w| w[1] <= first) {
            let path = dir.join(segment_name(w[0]));
            self.env.fs.remove_file(path).await?;
            // Each on its own: a power loss must not keep a segment before
            // one that went. The LSN moves only after this sync.
            #[cfg(test)]
            if crate::FAIL_DIR_SYNC.with(std::cell::Cell::get) {
                return Err(std::io::Error::other("injected directory fsync failure").into());
            }
            self.env.fs.sync_dir(dir.clone()).await?;
            self.first_lsn = w[1];
        }
        Ok(self.first_lsn)
    }

    /// Replaces the whole log with an empty one whose next entry is `first`:
    /// a snapshot stands for what came before. The newest segments go first,
    /// so a reset that a crash cut short leaves a shorter log, never a gap.
    pub async fn reset(&mut self, first: Lsn) -> Result<(), LogError> {
        let dir = self.cfg.dir.clone();
        for s in list_segments(&self.env, &dir).await?.into_iter().rev() {
            self.env.fs.remove_file(dir.join(segment_name(s))).await?;
            self.env.fs.sync_dir(dir.clone()).await?;
        }
        self.seg = create_segment(&self.env, &self.cfg, first).await?;
        self.first_lsn = first;
        self.next_lsn = first;
        Ok(())
    }
}

/// Reads envelopes back from disk for a follower that is behind what a
/// leader keeps in memory.
/// Remembers one verified prefix. Appends may extend it; after changing
/// existing entries call [`Self::forget`] or [`Self::forget_segment`].
pub struct EnvelopeReader {
    env: Env,
    dir: PathBuf,
    cached: Option<EnvelopeSegment>,
}

struct EnvelopeSegment {
    start: Lsn,
    closed_image: Option<Vec<u8>>,
    next: Lsn,
    offset: usize,
}

struct ActiveWindow {
    file: Arc<dyn File>,
    base: usize,
    length: usize,
}

impl ActiveWindow {
    async fn read_through(&self, image: &mut Vec<u8>, end: usize) -> Result<(), LogError> {
        let held = image.len();
        if end <= held || held == self.length {
            return Ok(());
        }
        let chunk = held.clamp(16 << 10, 1 << 20);
        let size = (end - held).max(chunk).min(self.length - held);
        let more = self.file.read_at((self.base + held) as u64, size).await?;
        if more.len() != size {
            return Err(corrupt("short read of an active segment"));
        }
        if held == 0 {
            *image = more;
        } else {
            image.extend_from_slice(&more);
        }
        Ok(())
    }
}

impl EnvelopeReader {
    pub fn new(env: Env, dir: PathBuf) -> EnvelopeReader {
        EnvelopeReader {
            env,
            dir,
            cached: None,
        }
    }

    /// Discard the verified prefix after a truncation or snapshot install,
    /// even if the new entries have the same LSNs as the old ones.
    pub fn forget(&mut self) {
        self.cached = None;
    }

    /// Drops the image and verified position of the segment a privacy
    /// reseal rewrote in place. A segment it did not cache is left unread.
    pub fn forget_segment(&mut self, start: Lsn) {
        if self.cached.as_ref().is_some_and(|s| s.start == start) {
            self.forget();
        }
    }

    /// Envelopes from `from` through at most `upto`, within one segment, of at
    /// most `max_bytes` together: an entry that would take them past it is
    /// left for the next read, and not copied. With `at_least_one`, the first
    /// entry comes even when it alone is larger; without it, such an entry
    /// is left too and the read has no entries. Returns the bytes and the
    /// number of entries, or `None` when `from` is no longer in the log.
    ///
    /// An entry that does not parse, or whose LSN does not continue, before
    /// `upto` is [`LogError::Corrupt`]: the prefix is not the range. A read
    /// that stops at `max_bytes` is `Ok` and resumes at the next LSN. A torn
    /// tail of the active segment strictly after `upto`, and a closed segment
    /// that ends on its footer, are `Ok`. A segment with no footer still
    /// reads (ADR 0011).
    pub async fn read(
        &mut self,
        from: Lsn,
        upto: Lsn,
        max_bytes: usize,
        at_least_one: bool,
    ) -> Result<Option<(Bytes, u64)>, LogError> {
        if from > upto {
            return Ok(Some((Bytes::new(), 0)));
        }
        let starts = list_segments(&self.env, &self.dir).await?;
        let Some(start) = starts.iter().rev().find(|s| **s <= from).copied() else {
            return Ok(None);
        };
        let closed = starts.last() != Some(&start);
        let cached = self
            .cached
            .take()
            .filter(|s| s.start == start && s.closed_image.is_some() == closed);
        let resume = cached
            .as_ref()
            .filter(|s| s.next <= from)
            .map(|s| (s.next, s.offset));
        let path = || self.dir.join(segment_name(start));
        let (mut image, active) = if closed {
            let image = match cached.and_then(|s| s.closed_image) {
                Some(image) => image,
                None => read_file(&self.env, path()).await?,
            };
            (image, None)
        } else {
            let file = self.env.fs.open(path(), OpenMode::Read).await?;
            let base = resume.map_or(0, |(_, offset)| offset);
            let length = (file.len().await? as usize)
                .checked_sub(base)
                .ok_or_else(|| corrupt(format!("segment {start} ends before offset {base}")))?;
            let window = ActiveWindow { file, base, length };
            let mut image = Vec::new();
            if resume.is_none() {
                window.read_through(&mut image, 1).await?;
                if let Some(len) = crate::encoded_header_len(&image) {
                    window.read_through(&mut image, len).await?;
                }
            }
            (image, Some(window))
        };
        let (base, length) = active
            .as_ref()
            .map_or((0, image.len()), |w| (w.base, w.length));
        let (mut expected, mut off) = match resume {
            Some((lsn, offset)) => (lsn, offset - base),
            None => {
                let header = parse_header(&image)
                    .filter(|header| header.start_lsn == start)
                    .ok_or_else(|| corrupt(format!("segment {start} has no valid header")))?;
                (start, header.len)
            }
        };
        let mut begin = None;
        let mut count = 0u64;
        while off < length && expected <= upto {
            let invalid = || {
                corrupt(format!(
                    "segment {start} is invalid at offset {}",
                    base + off
                ))
            };
            if let Some(window) = &active {
                if image.len() - off < crate::ENVELOPE_LEN {
                    window
                        .read_through(&mut image, off + crate::ENVELOPE_LEN)
                        .await?;
                }
                let end = crate::entry_end(&image, off).ok_or_else(invalid)?;
                if end > image.len() {
                    window.read_through(&mut image, end).await?;
                }
            }
            let e = parse_entry(&image, off).ok_or_else(invalid)?;
            if e.kind == FOOTER_KIND {
                // Nothing is appended after a footer. One that is not the
                // last byte is not this segment's close.
                if e.end != length {
                    return Err(invalid());
                }
                break;
            }
            if e.lsn != expected {
                return Err(invalid());
            }
            if e.lsn >= from {
                let b = *begin.get_or_insert(off);
                if e.end - b > max_bytes && (count > 0 || !at_least_one) {
                    break;
                }
                count += 1;
            }
            expected += 1;
            off = e.end;
            if begin.is_some_and(|b| off - b >= max_bytes) {
                break;
            }
        }
        let result = begin.map(|b| (Bytes::copy_from_slice(&image[b..off]), count));
        self.cached = Some(EnvelopeSegment {
            start,
            closed_image: closed.then_some(image),
            next: expected,
            offset: base + off,
        });
        Ok(result)
    }
}

/// Offset at which a truncation at `from` cuts `image`.
///
/// The kept prefix parses, with contiguous LSNs, up to `from`. A footer is
/// that cut only when it is the last valid entry and the next LSN is `from`.
/// A kind 255 that is not that footer is not a cut: do not fsync away bytes
/// the caller did not ask to drop.
fn truncation_cut(image: &[u8], start: Lsn, from: Lsn) -> Result<usize, LogError> {
    let header = parse_header(image).ok_or_else(|| {
        corrupt(format!(
            "segment {start} has no valid header; nothing was truncated"
        ))
    })?;
    if header.start_lsn != start {
        return Err(corrupt(format!(
            "segment {start} has start lsn {}; nothing was truncated",
            header.start_lsn
        )));
    }
    let mut off = header.len;
    let mut expected = header.start_lsn;
    while off < image.len() {
        let Some(e) = parse_entry(image, off) else {
            break;
        };
        if e.kind == FOOTER_KIND {
            if expected == from && parse_entry(image, e.end).is_none() {
                return Ok(off);
            }
            return Err(corrupt(format!(
                "segment {start} has a kind 255 entry at offset {off} before lsn {from}; nothing was truncated"
            )));
        }
        if e.lsn != expected {
            return Err(corrupt(format!(
                "segment {start} has lsn {} at offset {off}, expected {expected}; nothing was truncated",
                e.lsn
            )));
        }
        if e.lsn >= from {
            return Ok(off);
        }
        expected += 1;
        off = e.end;
    }
    if expected == from {
        return Ok(off);
    }
    Err(corrupt(format!(
        "segment {start} is invalid at offset {off} before lsn {from}; nothing was truncated"
    )))
}

#[cfg(test)]
mod tests;
