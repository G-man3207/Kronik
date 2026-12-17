//! `GET /v1/audit` (docs/design/m28-otel.md §6.2): the audit lines of
//! main's log, as an audit sink receives them, built from the log also when
//! the export is off. Scope `admin`: the lines name tokens and callers.

use std::collections::VecDeque;
use std::sync::Mutex;

use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::sync::lock;
use kronik_log::Position;
use kronik_otel::audit::{Keys, Mapper};
use kronik_sched::ExportResume;

use crate::types::{AuditResponse, NativeAuditResponse};
use crate::{Api, ApiResponse, Query, Result, internal, ok};

/// The pagers that resume at once: past it the oldest goes first, and a
/// page from any other LSN reads its segment from the start.
const RESUMES: usize = 16;

/// Where recent pages left off: the position of the record after the last
/// one each read, by its LSN (#1948). A page that starts at one of those
/// LSNs reads from there, not from the start of its segment, so paging
/// through a segment does not read and CRC-check its prefix again for every
/// page. A reseal moves the records of the segments it rewrites, so the
/// positions hold while the node's count of rewritten segments is the one
/// they were found under.
#[derive(Default)]
pub(crate) struct Resumes(Mutex<(u64, VecDeque<ExportResume>)>);

impl Resumes {
    /// Record `lsn`'s position, if a page found it under `rewrites`.
    fn find(&self, lsn: u64, rewrites: u64) -> Option<Position> {
        let held = lock(&self.0);
        let (found_under, resumes) = &*held;
        resumes
            .iter()
            .find(|r| *found_under == rewrites && r.lsn == lsn)
            .map(|r| Position {
                segment: r.segment,
                offset: r.offset,
            })
    }

    /// Keeps `resume` in place of the oldest. `rewrites` is the node's count
    /// when the page that found it started, before it read the log: a reseal
    /// during that read moves the count, so the position is not found.
    fn keep(&self, resume: ExportResume, rewrites: u64) {
        let mut held = lock(&self.0);
        let (found_under, resumes) = &mut *held;
        if *found_under != rewrites {
            *found_under = rewrites;
            resumes.clear();
        }
        resumes.retain(|r| r.lsn != resume.lsn);
        if resumes.len() == RESUMES {
            resumes.pop_front();
        }
        resumes.push_back(resume);
    }
}

impl Api {
    /// The first retained record's LSN.
    pub(crate) fn log_first(&self) -> Result<u64> {
        match self.node.storage_config() {
            Some(s) => self.node.log_first(s),
            None => Ok(1),
        }
    }

    /// `GET /v1/audit`.
    pub(crate) async fn audit_lines(&self, q: &Query) -> Result<ApiResponse> {
        let limit = q.limit()?;
        let rewrites = self.node.segments_rewritten();
        // Take the cut before listing so a concurrent roll cannot put the
        // last requested record in a segment missing from this listing.
        let applied = self.node.applied_lsn();
        let reader = self.node.reader();
        let starts = reader.starts().await.map_err(internal)?;
        let first = starts.first().copied().unwrap_or(1);
        let from = match q.num("from")? {
            Some(f) if f < first => return Err(range_gone(f, first)),
            Some(f) => f,
            None => first,
        };
        let scrubber = self.node.secret_scrubber()?;
        let fallback;
        let mapper = match &self.audit_mapper {
            Some(m) => m.as_ref(),
            None => {
                fallback = Mapper {
                    keys: Keys::Omit,
                    sealer: self.node.sealer().clone(),
                    branch: self.node.branch().to_owned(),
                };
                &fallback
            }
        };
        let mut lines = Vec::new();
        let mut next = Ok(None);
        let mut last_read = None;
        let at = self.audit_resumes.find(from, rewrites);
        reader
            .read_buffered_while(&starts, from, at, applied, |c| {
                let more = match mapper.lines(c.lsn, &c.record, &scrubber) {
                    Ok(more) => more,
                    Err(e) => {
                        next = Err(e);
                        return Ok(false);
                    }
                };
                // A page ends between records. Leave a non-fitting record
                // for the next page, unless it is the first with any lines.
                if !lines.is_empty() && lines.len() + more.len() > limit {
                    next = Ok(Some(c.lsn));
                    return Ok(false);
                }
                lines.extend(more);
                let full = lines.len() >= limit;
                if full {
                    next = Ok((c.lsn < applied).then(|| c.lsn + 1));
                }
                last_read = Some(c);
                Ok(!full)
            })
            .await
            .map_err(internal)?;
        if let Some(last_read) = &last_read {
            self.audit_resumes
                .keep(ExportResume::after(last_read), rewrites);
        }
        ok(&AuditResponse::Native(NativeAuditResponse {
            next: next?,
            applied_lsn: applied,
            lines,
        }))
    }
}

/// `AUDIT_RANGE_GONE`: `lsn` is before the first retained record.
pub(crate) fn range_gone(lsn: u64, first: u64) -> ApiError {
    ApiError::new(
        ErrorCode::AuditRangeGone,
        format!("LSN {lsn} is before the first retained record, LSN {first}"),
    )
    .with_hint(format!(
        "Start at LSN {first} or later; retention deleted what came before."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Record `lsn` at offset `100 * lsn` of segment 1.
    fn resume(lsn: u64) -> ExportResume {
        ExportResume {
            segment: 1,
            offset: 100 * lsn,
            lsn,
        }
    }

    fn at(offset: u64) -> Option<Position> {
        Some(Position { segment: 1, offset })
    }

    /// A position found before a reseal rewrote a segment is not used
    /// after it, and past `RESUMES` the oldest goes first (#1948).
    #[test]
    fn a_resume_holds_until_a_segment_is_rewritten() {
        let resumes = Resumes::default();
        resumes.keep(resume(7), 0);
        assert_eq!(resumes.find(7, 0), at(700));
        assert_eq!(resumes.find(8, 0), None);
        assert_eq!(resumes.find(7, 1), None);

        resumes.keep(resume(8), 1);
        assert_eq!(resumes.find(8, 1), at(800));
        assert_eq!(resumes.find(7, 1), None);

        for lsn in 9..9 + RESUMES as u64 {
            resumes.keep(resume(lsn), 1);
        }
        assert_eq!(resumes.find(8, 1), None);
        assert_eq!(resumes.find(9, 1), at(900));
    }
}
