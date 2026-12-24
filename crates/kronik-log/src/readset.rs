//! Fixed-range record readsets retaining the actual EnvFs files, never authority.
use super::*;

struct CapturedSegment {
    start: Lsn,
    path: PathBuf,
    file: Arc<dyn File>,
    length: u64,
    header: Header,
    last: bool,
}

/// A finite held set of original log files and validated headers/lengths.
/// Handles survive replacement/unlink in both native and memory Fs. This is
/// source DATA, not permission, a complete physical census or a deletion proof.
pub struct CapturedLogReadset {
    from: Lsn,
    through: Lsn,
    files: Vec<CapturedSegment>,
}

impl LogReader {
    /// Capture while the caller retains its actual source/retention guards.
    /// A fixed zero cut is an empty data view, never a positive source frame.
    pub async fn capture_readset(
        &self,
        from: Lsn,
        through: Lsn,
    ) -> Result<CapturedLogReadset, LogError> {
        if through == Lsn::MAX {
            return Err(corrupt(
                "a captured readset requires a finite acknowledged cut",
            ));
        }
        if from > through || through == 0 {
            return Ok(CapturedLogReadset::empty(from, through));
        }
        let starts = self.starts().await?;
        self.capture_listed_readset(&starts, from, through).await
    }

    /// [`Self::capture_readset`] over the listing from [`Self::starts`] that
    /// the caller already took. Opens only the segments in the requested range.
    pub async fn capture_listed_readset(
        &self,
        starts: &[Lsn],
        from: Lsn,
        through: Lsn,
    ) -> Result<CapturedLogReadset, LogError> {
        if through == Lsn::MAX {
            return Err(corrupt(
                "a captured readset requires a finite acknowledged cut",
            ));
        }
        if from > through || through == 0 {
            return Ok(CapturedLogReadset::empty(from, through));
        }
        let mut files = Vec::new();
        let first = starts
            .partition_point(|&start| start <= from)
            .saturating_sub(1);
        for (index, &start) in starts.iter().enumerate().skip(first) {
            if start > through {
                break;
            }
            let (path, file, length, header, _) = self.open_segment(start, false).await?;
            files.push(CapturedSegment {
                start,
                path,
                file,
                length,
                header,
                last: index + 1 == starts.len(),
            });
        }
        Ok(CapturedLogReadset {
            from,
            through,
            files,
        })
    }
}

impl CapturedLogReadset {
    /// An empty range: no file is held.
    fn empty(from: Lsn, through: Lsn) -> Self {
        CapturedLogReadset {
            from,
            through,
            files: Vec::new(),
        }
    }

    pub fn from(&self) -> Lsn {
        self.from
    }
    pub fn through(&self) -> Lsn {
        self.through
    }
    pub fn retained_from(&self) -> Option<Lsn> {
        self.files.first().map(|file| file.start)
    }

    /// The canonical CRC/header/dense-frame walker on the SAME held files.
    /// Only the visited prefix is decoded, as for the ordinary LogReader.
    pub async fn read_while_with_namespace(
        &self,
        from: Lsn,
        through: Lsn,
        mut consume: impl FnMut(&str, Committed) -> Result<bool, LogError>,
    ) -> Result<(), LogError> {
        if from < self.from || through > self.through {
            return Err(corrupt(
                "the requested range exceeds its fixed captured log readset",
            ));
        }
        if from > through || through == 0 {
            return Ok(());
        }
        let mut expected = None;
        for (index, segment) in self.files.iter().enumerate() {
            if self
                .files
                .get(index + 1)
                .is_some_and(|next| next.start <= from)
            {
                continue;
            }
            if segment.start > through {
                break;
            }
            let progress = read_segment(
                segment.file.as_ref(),
                segment.length,
                &segment.header,
                &segment.path,
                segment.start,
                from,
                through,
                segment.last,
                expected,
                None,
                None,
                None,
                &mut consume,
            )
            .await?;
            if progress.stopped {
                return Ok(());
            }
            expected = Some(progress.next_lsn);
        }
        if expected.is_none_or(|next| next <= through) {
            return Err(corrupt(format!("log has no record at lsn {through}")));
        }
        Ok(())
    }

    /// Reads from a known file offset. `Ok(false)` when the bytes at `at`
    /// are not record `expected`: a reseal moved them, and the offset must
    /// not be trusted. An offset past the file, on a footer, or not a
    /// complete envelope is that case, not a corrupt segment. Does not read
    /// earlier records in the segment.
    pub async fn read_from_offset(
        &self,
        at: Position,
        expected: Lsn,
        through: Lsn,
        mut consume: impl FnMut(&str, Committed) -> Result<bool, LogError>,
    ) -> Result<bool, LogError> {
        if expected < self.from || through > self.through {
            return Err(corrupt(
                "the requested range exceeds its fixed captured log readset",
            ));
        }
        if expected > through || through == 0 {
            return Ok(true);
        }
        let Some(index) = self.files.iter().position(|file| file.start == at.segment) else {
            // The next record rolled into the segment that starts at it.
            if self.files.iter().any(|file| file.start == expected) {
                self.read_while_with_namespace(expected, through, consume)
                    .await?;
                return Ok(true);
            }
            return Ok(false);
        };
        let mut chain = None;
        let mut resume = Some((at.offset, expected));
        for segment in self.files.iter().skip(index) {
            if segment.start > through {
                break;
            }
            let progress = read_segment(
                segment.file.as_ref(),
                segment.length,
                &segment.header,
                &segment.path,
                segment.start,
                expected,
                through,
                segment.last,
                chain,
                resume.take(),
                None,
                None,
                &mut consume,
            )
            .await?;
            if progress.moved {
                return Ok(false);
            }
            if progress.stopped {
                return Ok(true);
            }
            chain = Some(progress.next_lsn);
        }
        if chain.is_none_or(|next| next <= through) {
            return Err(corrupt(format!("log has no record at lsn {through}")));
        }
        Ok(true)
    }
}

pub(super) struct SegmentProgress {
    pub(super) next_lsn: Lsn,
    pub(super) stopped: bool,
    /// The resume offset does not hold the expected record. Not a torn tail.
    pub(super) moved: bool,
}

/// Sequential input for the frame walker. By default each read is exact:
/// bounded consumers must not fetch any part of the next frame. Long scans
/// can instead amortize a trip to the blocking pool across many small frames.
struct FrameInput<'a> {
    file: &'a dyn File,
    length: u64,
    next: u64,
    chunk_size: Option<usize>,
    buffered: Bytes,
}

impl FrameInput<'_> {
    async fn take(&mut self, len: usize) -> io::Result<Bytes> {
        let mut joined = Vec::new();
        while self.buffered.len() < len - joined.len() && self.next < self.length {
            // Only a read spanning buffers needs a copy. Keep the extra
            // memory bounded even when the frame itself is very large.
            if !self.buffered.is_empty() {
                if joined.is_empty() {
                    joined.reserve_exact(len);
                }
                joined.extend_from_slice(&self.buffered);
            }
            let size = (self.chunk_size.unwrap_or(len) as u64).min(self.length - self.next);
            self.buffered = self.file.read_at(self.next, size as usize).await?.into();
            self.next += self.buffered.len() as u64;
            if self.buffered.len() < size as usize {
                break;
            }
        }
        let tail = self
            .buffered
            .split_to((len - joined.len()).min(self.buffered.len()));
        if joined.is_empty() {
            return Ok(tail);
        }
        joined.extend_from_slice(&tail);
        Ok(joined.into())
    }
}

/// Shared with the live LogReader, not a second decoder or a pathname reopen.
// One segment read's plumbing: the parameters are the reader's own state
// and the caller's callback, not a public surface worth a struct.
#[allow(clippy::too_many_arguments)]
pub(super) async fn read_segment(
    file: &dyn File,
    file_len: u64,
    header: &Header,
    path: &Path,
    start: Lsn,
    from: Lsn,
    through: Lsn,
    last: bool,
    expected: Option<Lsn>,
    resume_at: Option<(u64, Lsn)>,
    chunk_size: Option<usize>,
    mut point: Option<&mut point::Scan>,
    consume: &mut impl FnMut(&str, Committed) -> Result<bool, LogError>,
) -> Result<SegmentProgress, LogError> {
    if let Some(expected) = expected
        && expected != start
    {
        return Err(corrupt(format!(
            "segment {} starts at lsn {start}, expected {expected}",
            path.display()
        )));
    }
    let (mut off, mut next_lsn) = match resume_at {
        Some((offset, lsn)) => (offset, lsn),
        None => (header.len as u64, start),
    };
    if let Some((offset, lsn)) = resume_at {
        // A reseal can shrink the file and write a footer over the old offset.
        let envelope_fits = offset < file_len && file_len - offset >= ENVELOPE_LEN as u64;
        let moved = if envelope_fits {
            let envelope = file.read_at(offset, ENVELOPE_LEN).await?;
            envelope.len() != ENVELOPE_LEN
                || envelope[16] == FOOTER_KIND
                || u64_at(&envelope, 8).is_none_or(|got| got != lsn)
        } else {
            true
        };
        if moved {
            return Ok(SegmentProgress {
                next_lsn: lsn,
                stopped: true,
                moved: true,
            });
        }
    }
    if let Some((lsn, offset)) = point.as_ref().and_then(|p| p.resume) {
        next_lsn = lsn;
        off = offset;
    }
    let mut input = FrameInput {
        file,
        length: file_len,
        next: off,
        chunk_size,
        buffered: Bytes::new(),
    };
    while off < file_len {
        if next_lsn > through && (last || point.as_ref().is_none_or(|p| off < p.verified_end)) {
            return Ok(SegmentProgress {
                next_lsn,
                stopped: true,
                moved: false,
            });
        }
        if file_len - off < ENVELOPE_LEN as u64 {
            break;
        }
        let envelope = input.take(ENVELOPE_LEN).await?;
        if envelope.len() != ENVELOPE_LEN {
            break;
        }
        let (Some(len), Some(stored_crc), Some(lsn)) = (
            u32_at(&envelope, 0),
            u32_at(&envelope, 4),
            u64_at(&envelope, 8),
        ) else {
            break;
        };
        // Only what the file holds: a body over MAX_RECORD that is complete
        // and passes its CRC reads (a release before 0.5 could write one).
        if ENVELOPE_LEN as u64 + len as u64 > file_len - off {
            break;
        }
        let kind = envelope[16];
        if kind != FOOTER_KIND && lsn != next_lsn {
            break;
        }
        let mut crc = crc32c::crc32c(&envelope[8..]);
        let mut payload = Bytes::new();
        if kind != FOOTER_KIND && (from..=through).contains(&lsn) {
            payload = input.take(len as usize).await?;
            if payload.len() != len as usize {
                break;
            }
            crc = crc32c::crc32c_append(crc, &payload);
        } else {
            let mut read = 0;
            while read < len as usize {
                let size = (len as usize - read).min(64 << 10);
                let chunk = input.take(size).await?;
                if chunk.len() != size {
                    break;
                }
                crc = crc32c::crc32c_append(crc, &chunk);
                read += size;
            }
            if read != len as usize {
                break;
            }
        }
        if crc != stored_crc {
            break;
        }
        let end = off + ENVELOPE_LEN as u64 + u64::from(len);
        if kind == FOOTER_KIND {
            if let Some(scan) = &mut point {
                scan.advance(next_lsn, off, end);
            }
            off = end;
            continue;
        }
        if lsn > through {
            if let Some(scan) = &mut point
                && kind != 0
                && kronik_proto::kind::ALL.contains(&kind)
            {
                scan.advance(lsn.saturating_add(1), off, end);
            }
            return Ok(SegmentProgress {
                next_lsn,
                stopped: true,
                moved: false,
            });
        }
        if lsn >= from {
            let record = Record::decode(kind, &payload)
                .map_err(|error| corrupt(format!("record at lsn {lsn}: {error}")))?;
            if !consume(
                &header.branch,
                Committed {
                    lsn,
                    pos: Position {
                        segment: start,
                        offset: off,
                    },
                    record,
                },
            )? {
                return Ok(SegmentProgress {
                    next_lsn,
                    stopped: true,
                    moved: false,
                });
            }
        } else if kind == 0 || !kronik_proto::kind::ALL.contains(&kind) {
            return Err(corrupt(format!("record at lsn {lsn} has kind {kind}")));
        }
        next_lsn += 1;
        if let Some(scan) = &mut point {
            scan.advance(next_lsn, off, end);
        }
        off = end;
    }
    let missing = through != Lsn::MAX && next_lsn <= through;
    if (off < file_len && (!last || missing)) || (last && point.is_none() && missing) {
        return Err(corrupt(format!(
            "segment {} is invalid at offset {off}",
            path.display()
        )));
    }
    Ok(SegmentProgress {
        next_lsn,
        stopped: false,
        moved: false,
    })
}

#[cfg(test)]
mod tests;
