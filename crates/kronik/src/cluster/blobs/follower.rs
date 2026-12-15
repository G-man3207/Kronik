//! The erasures of one follower log (ADR 0190). An append can be refused,
//! and even an entry that reached disk can be replaced before it commits.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use kronik_blob::BlobMeta;
use kronik_cluster::group::{BeforeTruncate, FollowerLog};
use kronik_cluster::raft::NodeId;
use kronik_core::env::{BoxFuture, Env};
use kronik_core::ids::Lsn;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_sched::snapshots;

use super::super::{BlobFrom, locked, snapshots::BRANCH};

/// Snapshot erasures are committed. Keep the log's contributions by LSN
/// so removing a suffix leaves an earlier key version protected.
#[derive(Default)]
pub(super) struct Erased {
    snapshot: HashMap<String, u32>,
    log: BTreeMap<Lsn, (String, u32)>,
    through: HashMap<String, u32>,
}

fn remember(map: &mut HashMap<String, u32>, subject: &str, version: u32) {
    let v = map.entry(subject.to_owned()).or_default();
    *v = (*v).max(version);
}

impl Erased {
    pub(super) fn covers(&self, meta: &BlobMeta) -> bool {
        meta.subject
            .as_ref()
            .and_then(|s| self.through.get(s))
            .is_some_and(|v| meta.key_version <= *v)
    }

    fn prefix(&self, at: Lsn) -> HashMap<String, u32> {
        let mut kept = self.snapshot.clone();
        for (s, v) in self.log.range(..at).map(|(_, e)| e) {
            remember(&mut kept, s, *v);
        }
        kept
    }
}

pub(in crate::cluster) struct Follower {
    env: Env,
    data: PathBuf,
    source: Box<dyn Fn(NodeId) -> Result<BlobFrom, String> + Send + Sync>,
    erased: Mutex<Erased>,
    /// Held by this shard's node and while its state goes.
    pub(in crate::cluster) state: Arc<tokio::sync::Mutex<()>>,
}

impl Follower {
    pub(in crate::cluster) fn new(
        env: Env,
        data: PathBuf,
        source: impl Fn(NodeId) -> Result<BlobFrom, String> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            env,
            data,
            source: Box::new(source),
            erased: Mutex::default(),
            state: Arc::default(),
        })
    }

    fn reader(&self) -> kronik_log::LogReader {
        let log = self.data.join("branches").join(BRANCH).join("log");
        kronik_log::LogReader::new(self.env.clone(), log, BRANCH)
    }

    pub(in crate::cluster) async fn copy(
        &self,
        from: NodeId,
        metas: Vec<BlobMeta>,
    ) -> Result<(), String> {
        if metas.is_empty() {
            return Ok(());
        }
        let get = (self.source)(from)?;
        super::follow(&self.data.join("blobs"), &self.erased, metas, |m, at| {
            get(m, at)
        })
        .await
    }

    pub(in crate::cluster) fn snapshot(&self, erasures: Vec<(String, u32)>) -> Result<(), String> {
        let mut known = locked(&self.erased);
        self.delete(&erasures)?;
        for (s, v) in erasures {
            remember(&mut known.snapshot, &s, v);
            remember(&mut known.through, &s, v);
        }
        Ok(())
    }

    fn delete(&self, erased: &[(String, u32)]) -> Result<(), String> {
        let deleted = super::erase(&self.data.join("blobs"), erased)
            .map_err(|e| format!("deleting an erased subject's blobs: {e}"))?;
        if deleted > 0 {
            tracing::info!(
                files = deleted,
                "deleted this follower's copies of an erased subject's blobs"
            );
        }
        Ok(())
    }

    /// A node that led here before left state that no node now scrubs (I7).
    pub(in crate::cluster) async fn discard_state(&self) -> Result<(), String> {
        let state = self.state.clone().lock_owned().await;
        let data = self.data.clone();
        tokio::task::spawn_blocking(move || {
            let _state = state;
            snapshots::discard_state(&data, BRANCH)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("deleting the state from before an erasure: {e}"))
    }

    /// A new leader need never send the retained prefix again. Find its
    /// references and those in snapshots, as well as any the normal fetch
    /// skipped in the replacement itself. Only a cut across an erasure pays
    /// for the scan.
    async fn repair(
        self: Arc<Self>,
        from: NodeId,
        at: Lsn,
        replacement: Option<(Lsn, Bytes)>,
    ) -> Result<Option<BeforeTruncate>, String> {
        let (lost, kept) = {
            let known = locked(&self.erased);
            if known.log.range(at..).next().is_none() {
                return Ok(None);
            }
            (known.through.clone(), known.prefix(at))
        };
        let mut wanted = BTreeMap::new();
        let mut note = |meta: BlobMeta| {
            if let Some(s) = &meta.subject
                && lost.get(s).is_some_and(|v| meta.key_version <= *v)
                && kept.get(s).is_none_or(|v| meta.key_version > *v)
            {
                wanted.insert(meta.id, meta);
            }
        };
        for dir in snapshots::held_dirs(&self.data, BRANCH) {
            let needs = snapshots::needs(&dir).map_err(|e| e.to_string())?;
            super::metas(&needs.blobs).into_iter().for_each(&mut note);
        }
        if let Some((first, entries)) = replacement {
            self.reader()
                .read_while(1, Lsn::MAX, |c| {
                    if c.lsn >= at {
                        return Ok(false);
                    }
                    super::metas(kronik_proto::blobs::refs(&c.record))
                        .into_iter()
                        .for_each(&mut note);
                    Ok(true)
                })
                .await
                .map_err(|e| e.to_string())?;
            for (_, entry) in
                kronik_log::split_envelopes(first, &entries).map_err(|e| e.to_string())?
            {
                let record = Record::decode(entry[16], &entry[kronik_log::ENVELOPE_LEN..])
                    .map_err(|e| e.to_string())?;
                super::metas(kronik_proto::blobs::refs(&record))
                    .into_iter()
                    .for_each(&mut note);
            }
        }
        let root = self.data.join("blobs");
        let mut staged = Vec::new();
        for meta in wanted.into_values() {
            let get = (self.source)(from)?;
            // As for a normal fetch, a collected blob can be gone at the
            // leader. A transport or integrity failure retries the append.
            if let Some(part) = super::stage(&root, &meta, |off| get(&meta, off)).await? {
                staged.push((meta, part));
            }
        }
        Ok(Some(Box::new(move || {
            let mut known = locked(&self.erased);
            known.log.split_off(&at);
            known.through = known.prefix(at);
            // Publish durably *before* cutting the log. On a crash in
            // between, recovery sees the old erasure and deletes again.
            for (meta, part) in staged {
                if !known.covers(&meta) {
                    super::install(&root, part.path(), &meta.id).map_err(|e| e.to_string())?;
                    part.done();
                }
            }
            Ok(())
        })))
    }
}

impl FollowerLog for Follower {
    fn recover(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            // A crash mid-repair can leave an unnamed download. A follower
            // need not open a node (whose BlobStore also sweeps parts).
            super::sweep_parts(&self.data.join("blobs")).map_err(|e| e.to_string())?;
            let mut known = Erased::default();
            for (s, v) in snapshots::held_erasures(&self.data, BRANCH).map_err(|e| e.to_string())? {
                remember(&mut known.snapshot, &s, v);
            }
            self.reader()
                .read_while(1, Lsn::MAX, |c| {
                    if let Record::Erasure(e) = c.record {
                        known.log.insert(c.lsn, (e.subject, e.key_version));
                    }
                    Ok(true)
                })
                .await
                .map_err(|e| e.to_string())?;
            known.through = known.prefix(Lsn::MAX);
            if let Some((&last, _)) = known.log.last_key_value() {
                // No node owns the log at open. An in-place restart still
                // holds the stopped node's state lock.
                snapshots::discard_before_erasure(&self.data, BRANCH, last)?;
            }
            let deletions: Vec<_> = known.through.clone().into_iter().collect();
            self.delete(&deletions)?;
            *locked(&self.erased) = known;
            Ok(())
        })
    }

    fn prepare_truncate(
        self: Arc<Self>,
        from: NodeId,
        at: Lsn,
        replacement: Option<(Lsn, Bytes)>,
    ) -> BoxFuture<'static, Result<Option<BeforeTruncate>, String>> {
        Box::pin(self.repair(from, at, replacement))
    }

    fn written(&self, erasures: Vec<(Lsn, pb::Erasure)>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.discard_state().await?;
            let mut known = locked(&self.erased);
            let mut deleted = Vec::new();
            for (lsn, e) in erasures {
                remember(&mut known.through, &e.subject, e.key_version);
                let entry = (e.subject, e.key_version);
                known.log.insert(lsn, entry.clone());
                deleted.push(entry);
            }
            self.delete(&deleted)
        })
    }
}

#[cfg(test)]
mod tests;
