//! The blob store (M25/M26, ADR 0117): content-addressed files for large
//! HTTP bodies, large effect responses and apps' blobs, outside the log.
//!
//! ```text
//! <data>/blobs/objects/<2 hex>/<name>   immutable blob files, 256 shard directories
//! <data>/blobs/tmp/<16 hex>.part        files being written
//! <data>/branches/<fork>/blobs/...      a fork's own space, the same layout
//! ```
//!
//! `<name>` is `b3-<64 hex>` for a blob without a subject (BLAKE3 of its
//! content) and `b3s-<64 hex>` for a subject's blob (BLAKE3 keyed per subject,
//! ADR 0118). A file is a 512-byte header and frames of 64 KiB of plaintext,
//! each with a CRC32C, or sealed with XChaCha20-Poly1305 ([`format`]).
//!
//! Durability (ADR 0117 §4): content is synced before its name exists (a
//! writer's [`BlobWriter::finish`] syncs the part file, then renames it), and
//! a name is synced before any record refers to it ([`BlobStore::ensure_durable`]).
//! A crash leaves at most loose bytes: a part file, which the next
//! [`BlobStore::open`] deletes, or an object nothing references, which the
//! collector removes. It never leaves a reference without its bytes.
//!
//! All I/O goes through [`kronik_core::env::Env`], so the simulator can crash
//! the store at every step. The crate holds no key: callers pass the keys of a
//! subject's blob ([`BlobKeys`], [`KeyAccess`]).

use std::io;

mod budget;
mod erase;
pub mod format;
mod id;
mod lease;
mod reseal;
mod store;
mod sweep;

pub use budget::SpaceBudget;
pub use id::{BlobId, BlobMeta};
pub use lease::{Lease, Leases};
pub use reseal::Resealed;
pub use store::{
    BlobKeys, BlobReader, BlobStore, BlobWriter, ErasedThrough, KeyAccess, KeyAnswer, LiveWriter,
    Mutation, NoKeys, Space, StoreConfig,
};
pub use sweep::{Roots, SweepOptions, SweepReport, Unrooted};

/// Why a blob operation failed.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// The caller lost authority during a collector pass.
    #[error(transparent)]
    Authority(#[from] kronik_core::error::ApiError),
    /// A blob is not in the store (`BLOB_MISSING` for a committed reference).
    #[error("blob {0} is not in the blob store")]
    NotFound(BlobId),
    /// A blob file failed a check: `STORAGE_CORRUPT`, never wrong bytes.
    #[error("STORAGE_CORRUPT: blob {id}: {why}")]
    Corrupt { id: BlobId, why: String },
    /// The blob store's free-space estimate is below `[blobs] disk_reserve`.
    #[error("the blob store has {free} bytes free, below its reserve of {reserve}")]
    StoreFull { free: u64, reserve: u64 },
    /// The blob belongs to an erased subject (`SUBJECT_ERASED`).
    #[error("SUBJECT_ERASED: the blob belonged to an erased subject")]
    Erased,
    /// A sealed blob's key is not in this node's keystore (`KEYSTORE_INCOMPLETE`).
    /// Holds the subject; the message does not name it, since it reaches
    /// callers without `pii:read` (#1713).
    #[error(
        "KEYSTORE_INCOMPLETE: a sealed blob cannot be opened: its subject's key is not in this node's privacy keystore"
    )]
    KeyMissing(String),
    /// A writer went over its limit.
    #[error("the blob is over its limit of {limit} bytes")]
    TooLarge { limit: u64 },
    /// A writer went over its space's budget ([`SpaceBudget`]): a preview's
    /// blob space is full.
    #[error("the blob space holds at most {limit} bytes of blobs")]
    SpaceFull { limit: u64 },
    /// A malformed identity, reference or argument.
    #[error("invalid blob: {0}")]
    Invalid(String),
    /// The failed operation and its original error, including `StorageFull`.
    #[error("blob store I/O failed: {context}: {source}")]
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl From<kronik_core::env::EntropyError> for BlobError {
    fn from(error: kronik_core::env::EntropyError) -> Self {
        Self::io("getting randomness for a blob", error.into())
    }
}

impl BlobError {
    /// Keeps the cause of an I/O failure alongside the operation that failed.
    pub fn io(context: &'static str, source: io::Error) -> Self {
        Self::Io { context, source }
    }

    fn encoding(why: String) -> Self {
        Self::io("encoding a blob", io::Error::other(why))
    }

    fn key_unavailable(why: String) -> Self {
        Self::io("reading a blob key", io::Error::other(why))
    }

    /// A reserve refusal or a full file system, both `BLOB_STORE_FULL` (ADR 0117 §9).
    pub fn is_store_full(&self) -> bool {
        match self {
            Self::StoreFull { .. } => true,
            Self::Io { source, .. } => source.kind() == io::ErrorKind::StorageFull,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::io::{Error, ErrorKind};

    use super::*;

    #[test]
    fn a_full_disk_reports_the_failed_operation_not_a_reserve_reading() {
        let error = BlobError::io(
            "writing a blob",
            Error::new(ErrorKind::StorageFull, "disk full"),
        );
        assert_eq!(
            error.to_string(),
            "blob store I/O failed: writing a blob: disk full"
        );
        let source = error.source().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(source.kind(), ErrorKind::StorageFull);
        assert!(error.is_store_full());
    }
}
