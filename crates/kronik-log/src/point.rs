//! Sparse, revision-bound checkpoints for single-LSN reads.

use std::sync::Mutex;

use kronik_core::env::FileRevision;
use kronik_core::sync::lock;

use super::*;

const BLOCK: u64 = 32 << 10;
const SEGMENTS: usize = 8;

#[derive(Default, Clone)]
pub(super) struct Index(Arc<Mutex<VecDeque<Prefix>>>);

struct Prefix {
    start: Lsn,
    revision: FileRevision,
    end: u64,
    checkpoints: Vec<(Lsn, u64)>,
}

#[derive(Default)]
pub(super) struct Scan {
    pub resume: Option<(Lsn, u64)>,
    pub verified_end: u64,
    pub end: u64,
    checkpoints: Vec<(Lsn, u64)>,
}

impl Scan {
    pub fn advance(&mut self, next: Lsn, offset: u64, end: u64) {
        if end > self.verified_end && offset / BLOCK != end / BLOCK {
            self.checkpoints.push((next, end));
        }
        self.end = end;
    }
}

impl Index {
    pub fn revision(&self, start: Lsn) -> Option<FileRevision> {
        lock(&self.0)
            .iter()
            .find(|p| p.start == start)
            .map(|p| p.revision.clone())
    }

    fn scan(&self, start: Lsn, revision: Option<&FileRevision>, lsn: Lsn) -> Scan {
        let held = lock(&self.0);
        let Some(prefix) = held
            .iter()
            .find(|p| p.start == start && Some(&p.revision) == revision)
        else {
            return Scan::default();
        };
        let n = prefix.checkpoints.partition_point(|&(next, _)| next <= lsn);
        Scan {
            resume: prefix.checkpoints[..n].last().copied(),
            verified_end: prefix.end,
            ..Scan::default()
        }
    }

    pub fn remember(&self, start: Lsn, revision: FileRevision, scan: Scan) {
        let mut held = lock(&self.0);
        if let Some(prefix) = held
            .iter_mut()
            .find(|p| p.start == start && p.revision == revision)
        {
            if scan.end > prefix.end {
                prefix.checkpoints.extend(
                    scan.checkpoints
                        .into_iter()
                        .filter(|&(_, off)| off > prefix.end),
                );
                prefix.end = scan.end;
            }
        } else if scan.resume.is_none() {
            held.retain(|p| p.start != start);
            if held.len() == SEGMENTS {
                let newest = held.iter().map(|p| p.start).max();
                if let Some(i) = held.iter().rposition(|p| Some(p.start) != newest) {
                    held.remove(i);
                }
            }
            held.push_front(Prefix {
                start,
                revision,
                end: scan.end,
                checkpoints: scan.checkpoints,
            });
        }
    }

    pub fn append(
        &self,
        start: Lsn,
        offset: u64,
        first: bool,
        versions: Option<(FileRevision, FileRevision)>,
        scan: Scan,
    ) {
        let Some((before, after)) = versions else {
            return;
        };
        if before.size() != offset || after.size() != scan.end {
            return;
        }
        if first {
            self.remember(start, after, scan);
            return;
        }
        let mut held = lock(&self.0);
        if let Some(prefix) = held
            .iter_mut()
            .find(|p| p.start == start && p.revision == before)
        {
            prefix.revision = after;
            if prefix.end == offset {
                prefix.end = scan.end;
                prefix.checkpoints.extend(scan.checkpoints);
            }
        }
    }
}

impl LogReader {
    /// Share the positions already established by recovery and the writer.
    pub fn with_writer(mut self, log: &Log) -> Self {
        self.positions = log.positions.clone();
        self
    }

    pub(super) async fn point(&self, lsn: Lsn) -> Result<Option<Committed>, LogError> {
        let starts = self.starts().await?;
        let Some(start) = starts.iter().rev().copied().find(|&start| start <= lsn) else {
            return Ok(None);
        };
        let (path, file, length, header, revision) = self.open_segment(start, true).await?;
        let mut scan = self.positions.scan(start, revision.as_ref(), lsn);
        let mut found = None;
        readset::read_segment(
            file.as_ref(),
            length,
            &header,
            &path,
            start,
            lsn,
            lsn,
            starts.last() == Some(&start),
            None,
            None,
            Some(BLOCK as usize),
            Some(&mut scan),
            &mut |_, c| {
                found = Some(c);
                Ok(true)
            },
        )
        .await?;
        if let Some(revision) = revision
            && scan.end > scan.verified_end
        {
            self.positions.remember(start, revision, scan);
        }
        Ok(found)
    }
}
