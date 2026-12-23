//! Ordinary native reader resource registration, not source qualification or writer authority.
use crate::node::Node;
use kronik_core::authority::Authority;
use kronik_core::error::{ApiError, ErrorCode};
use kronik_core::ids::Lsn;
use std::fs::{self, File, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn unavailable(message: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Unavailable, message.to_string())
}

fn identity(metadata: std::io::Result<Metadata>) -> Result<(u64, u64), ApiError> {
    let metadata = metadata.map_err(unavailable)?;
    if !metadata.is_dir() {
        return Err(unavailable("native source root is not a directory"));
    }
    Ok((metadata.dev(), metadata.ino()))
}

pub(super) struct ExportDirectory {
    data: PathBuf,
    root: (u64, u64),
    log: (u64, u64),
    _held: File,
}

impl ExportDirectory {
    fn open(node: &Node, data: PathBuf) -> Result<Arc<Self>, ApiError> {
        node.native_execution.check()?;
        let owner = node
            .lifecycle
            .data_ownership()
            .ok_or_else(|| unavailable("native source has no original directory ownership"))?;
        let root = identity(owner.directory_resource().metadata())?;
        let path = fs::canonicalize(&data).map_err(unavailable)?;
        let wal = fs::canonicalize(node.reader().dir()).map_err(unavailable)?;
        if identity(fs::metadata(&path))? != root || !wal.starts_with(path) {
            return Err(unavailable(
                "native WAL is outside its original owned source directory",
            ));
        }
        let held = File::open(wal).map_err(unavailable)?;
        Ok(Arc::new(Self {
            data,
            root,
            log: identity(held.metadata())?,
            _held: held,
        }))
    }

    fn retained(&self, log: &Path, first: Option<Lsn>) -> Result<bool, ApiError> {
        if identity(fs::metadata(&self.data))? != self.root
            || identity(fs::metadata(log))? != self.log
        {
            return Err(unavailable(
                "native source directory no longer names its original owned resource",
            ));
        }
        match first {
            Some(start) => log
                .join(kronik_log::segment_name(start))
                .try_exists()
                .map_err(unavailable),
            None => Ok(false),
        }
    }
}

impl Node {
    pub(super) async fn export_prefix_retained(
        self: &Arc<Self>,
        first: Option<Lsn>,
    ) -> Result<bool, ApiError> {
        let Some(storage) = self.cfg.storage.as_ref().filter(|_| self.cfg.shard == 0) else {
            return match first {
                Some(start) => self.reader.has_segment(start).await.map_err(unavailable),
                None => Ok(false),
            };
        };
        let directory = self
            .export_directory
            .get_or_try_init(|| async {
                let owner = self.clone();
                let data = storage.data_dir.clone();
                self.env
                    .blocking("native-record-reader-roots", move || {
                        ExportDirectory::open(&owner, data)
                    })
                    .await
                    .ok_or_else(|| unavailable("native source root capture was interrupted"))?
            })
            .await?
            .clone();
        let node = self.clone();
        self.env
            .blocking("export-prefix", move || {
                directory.retained(node.reader().dir(), first)
            })
            .await
            .ok_or_else(|| unavailable("native source retention check was interrupted"))?
    }
}
