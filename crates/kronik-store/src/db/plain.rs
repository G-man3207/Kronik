//! Tagged plaintext in the applied, retained log (M8 §6.5).

use std::collections::BTreeMap;

use kronik_core::ids::Lsn;
use kronik_log::{Committed, LogError, LogReader};
use rusqlite::{Connection, OptionalExtension, params};

use super::{StateDb, i, sealables};
use crate::{Store, StoreError};

#[derive(Default)]
pub(crate) struct PlainCounts(BTreeMap<(Lsn, String), i64>);

impl PlainCounts {
    pub(crate) fn add(&mut self, c: &mut Committed) {
        let mut count = |subject: &str| {
            *self
                .0
                .entry((c.pos.segment, subject.to_owned()))
                .or_default() += 1;
        };
        if let Some(subject) = c.record.plain_ingress_subject() {
            count(subject);
        }
        crate::sql::repair_legacy_subjects(&mut c.record);
        kronik_proto::sealables::record_mut(&mut c.record, &mut |s| {
            if let Some(subject) = sealables::plain_subject(Some(s)) {
                count(subject);
            }
        });
    }

    fn insert(&self, tx: &Connection) -> Result<(), StoreError> {
        if !self.0.is_empty() {
            let mut st = tx.prepare_cached(
                "INSERT INTO plain_log (subject, segment, n) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (subject, segment) DO UPDATE SET n = n + excluded.n",
            )?;
            for ((segment, subject), n) in &self.0 {
                st.execute(params![subject, i(*segment), n])?;
            }
        }
        Ok(())
    }

    pub(super) fn write(&self, tx: &Connection, through: Lsn) -> Result<(), StoreError> {
        self.insert(tx)?;
        tx.prepare_cached("INSERT OR REPLACE INTO meta (k, v) VALUES ('plain_lsn', ?1)")?
            .execute([i(through)])?;
        Ok(())
    }
}

impl Store {
    /// At startup discard counts below retention and rebuild a missing or stale
    /// index from the local log, before applying new records.
    pub async fn index_plain_log(&self, reader: &LogReader, first: Lsn) -> Result<(), StoreError> {
        let applied = self.applied.get();
        {
            let db = self.db();
            db.conn
                .execute("DELETE FROM plain_log WHERE segment < ?1", [i(first)])?;
            let through = db
                .conn
                .query_row("SELECT v FROM meta WHERE k = 'plain_lsn'", [], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?;
            if through == Some(i(applied)) {
                return Ok(());
            }
            db.conn.execute("DELETE FROM plain_log", [])?;
        }
        let mut counts = PlainCounts::default();
        if first <= applied {
            let log_error = |e: LogError| super::corrupt(format!("indexing the retained log: {e}"));
            let starts = reader.starts().await.map_err(log_error)?;
            reader
                .read_buffered_while(&starts, first, None, applied, |mut c| {
                    counts.add(&mut c);
                    if counts.0.len() >= 4096 {
                        self.db()
                            .flush_plain_counts(&counts)
                            .map_err(|e| LogError::Corrupt(e.to_string()))?;
                        counts.0.clear();
                    }
                    Ok(true)
                })
                .await
                .map_err(log_error)?;
        }
        let mut db = self.db();
        let tx = db.conn.transaction()?;
        counts.write(&tx, applied)?;
        tx.commit()?;
        Ok(())
    }
}

impl StateDb {
    fn flush_plain_counts(&mut self, counts: &PlainCounts) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        counts.insert(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// The subject's tagged plain values in the retained log, not its state rows.
    pub fn plain_values_of(&self, subject: &str) -> Result<u64, StoreError> {
        Ok(self
            .conn
            .prepare_cached("SELECT coalesce(sum(n), 0) FROM plain_log WHERE subject = ?1")?
            .query_row([subject], |r| r.get::<_, i64>(0))? as u64)
    }
}
