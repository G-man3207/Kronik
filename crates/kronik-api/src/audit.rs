//! `GET /v1/audit` (docs/design/m28-otel.md §6.2): the audit lines of
//! main's log, as an audit sink receives them, built from the log also when
//! the export is off. Scope `admin`: the lines name tokens and callers.

use kronik_core::error::{ApiError, ErrorCode};
use kronik_otel::audit::{Keys, Mapper};

use crate::types::{AuditResponse, NativeAuditResponse};
use crate::{Api, ApiResponse, Query, Result, internal, ok};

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
        let values = self.node.secret_values()?;
        let secrets = kronik_sched::effects::secret_patterns(&values);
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
        reader
            .read_buffered_while(&starts, from, applied, |c| {
                let more = match mapper.lines(c.lsn, &c.record, &secrets) {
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
                if lines.len() >= limit {
                    next = Ok((c.lsn < applied).then(|| c.lsn + 1));
                    return Ok(false);
                }
                Ok(true)
            })
            .await
            .map_err(internal)?;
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
