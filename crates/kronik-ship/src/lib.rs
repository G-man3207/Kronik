//! Shipping to and restoring from S3-compatible object storage via
//! `object_store` (docs/design/m6-storage.md §4, §6). Every object but a
//! snapshot's manifest is compressed with zstd.
//!
//! ```text
//! <prefix>/<branch>/segments/<start-lsn>.seg.zst
//! <prefix>/<branch>/snapshots/<lsn>/manifest.json
//! <prefix>/<branch>/snapshots/<lsn>/<file>.zst
//! <prefix>/code/<blake3>.wasm.zst
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use kronik_core::env::Env;
use kronik_core::ids::{CodeHash, Lsn};
use kronik_privacy::key_source::{KeySource, KeySourceError, Keys, Wrapped};
use kronik_sched::blob_gc::snapshot_roots;
use kronik_sched::snapshots::{self, Manifest, SnapshotFile};
use object_store::aws::{AmazonS3ConfigKey, AwsCredential, AwsCredentialProvider};
use object_store::path::Path as Key;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutPayload, StaticCredentialProvider};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod names;
pub mod recovery;

mod blobs;
#[cfg(test)]
mod bucket_tests;
pub mod cluster;
#[cfg(test)]
mod compress_tests;
#[cfg(test)]
mod credential_tests;
#[cfg(test)]
mod install_tests;

pub use blobs::{BlobRestore, check_file, missing_blob_names, shipped_blob_names};
pub use names::{snapshot_destinations, validate_restore_branch};

#[derive(Debug, thiserror::Error)]
pub enum ShipError {
    #[error("ship: {0}")]
    Config(String),
    #[error("object storage: {0}")]
    Store(#[from] object_store::Error),
    #[error("ship I/O: {0}")]
    Io(#[from] std::io::Error),
    /// A restore's I/O error after a staged tree took a live name: what it
    /// moved aside and had not replaced is back, and the previous copy of a
    /// tree it replaced went with `.restore` (#1532).
    #[error("restore I/O: {0}")]
    Replaced(std::io::Error),
    /// A restore's I/O error that left a live tree it moved aside in
    /// `.restore/previous`, the only copy, which the next restore puts back
    /// first (#1532).
    #[error("restore I/O: {0}")]
    KeptAside(std::io::Error),
    #[error("restore: {0}")]
    Restore(String),
    /// The destination already holds state and the restore was not forced.
    #[error(
        "restore: {} already holds state; restore into an empty data directory or pass --force",
        .0.display()
    )]
    NotEmpty(PathBuf),
    /// The bucket's copy is damaged: an object is not what its manifest or
    /// its name says, a manifest names an unsound path, an object's zstd
    /// frame does not decode (#1636), or a segment does not decode.
    #[error("restore: {0}")]
    Damaged(String),
    /// The bucket lists no snapshot.
    #[error("restore: {0}")]
    NoSnapshot(String),
    /// The bucket's log ends before its oldest snapshot, or a segment does
    /// not start right after the one before it. The bucket has to be
    /// repaired (ADR 0146).
    #[error("restore: {0}")]
    LogShort(String),
    /// The master key is missing or another key than the keystore
    /// backup's.
    #[error(transparent)]
    Key(kronik_privacy::PrivacyError),
    #[error(transparent)]
    Keystore(kronik_privacy::PrivacyError),
    #[error(transparent)]
    KeySource(#[from] KeySourceError),
    /// A sealed value in the restored data has no key in the keystore the
    /// bucket can provide.
    #[error("KEYSTORE_INCOMPLETE: {0}")]
    KeystoreIncomplete(String),
    /// The remote refused credentials that were resolved before a restore
    /// dropped its privileges: they cannot be refreshed any more.
    #[error(
        "object storage: {0}; the credentials were resolved before the restore dropped its privileges and cannot be refreshed, so run it again with credentials that last as long as the restore takes"
    )]
    CredentialsExpired(object_store::Error),
    /// A `file://` target's directory itself failed: this process may not
    /// write it (`file_unwritable`), or it is gone (`file`). Every other
    /// failure of such a target, a missing object above all, is the store's,
    /// as for S3.
    #[error("the ship target {}: {error}", dir.display())]
    Local {
        dir: PathBuf,
        error: object_store::Error,
    },
    /// A blob that the restored records or snapshot reference is not in the
    /// bucket, or damaged there (restore).
    #[error("BLOB_MISSING: {0}")]
    BlobMissing(String),
}

impl ShipError {
    /// A stable code for logs and statuses. Never the error's text: a store's
    /// error carries its URL and the provider's response body, which can echo
    /// credentials or personal data (m28 review M9).
    pub fn code(&self) -> &'static str {
        use object_store::Error as E;
        match self {
            ShipError::Config(_) => "s3_config",
            ShipError::Io(_) | ShipError::Replaced(_) | ShipError::KeptAside(_) => "io",
            ShipError::Restore(_)
            | ShipError::NotEmpty(_)
            | ShipError::Damaged(_)
            | ShipError::NoSnapshot(_)
            | ShipError::LogShort(_) => "restore",
            ShipError::Key(_) => "master_key",
            ShipError::Keystore(_) => "keystore",
            ShipError::KeySource(_) => "key_source",
            ShipError::KeystoreIncomplete(_) => "keystore_incomplete",
            ShipError::Local { error, .. } => {
                if unwritable(error) {
                    "file_unwritable"
                } else {
                    "file"
                }
            }
            ShipError::BlobMissing(_) => "blob_missing",
            ShipError::Store(e) | ShipError::CredentialsExpired(e) => match e {
                E::NotFound { .. } => "s3_not_found",
                E::PermissionDenied { .. } => "s3_forbidden",
                E::Unauthenticated { .. } => "s3_unauthenticated",
                E::Precondition { .. } | E::NotModified { .. } => "s3_precondition",
                E::AlreadyExists { .. } => "s3_conflict",
                E::NotImplemented { .. } => "s3_unsupported",
                _ => "s3",
            },
        }
    }
}

impl ShipError {
    /// The way out of a failure, when there is a well-known one: for a
    /// `file://` target this process may not write, the hardened unit's
    /// writable directories.
    pub fn hint(&self) -> Option<&'static str> {
        match self {
            ShipError::Local { error, .. } if unwritable(error) => Some(
                "a hardened systemd unit (ProtectSystem=strict) writes only its own directories: \
                 add the target with ReadWritePaths= in a drop-in (systemctl edit kronik), \
                 outside /root, /home and /tmp, and restart",
            ),
            _ => None,
        }
    }

    /// The directory of a failed `file://` target.
    pub fn target_dir(&self) -> Option<&Path> {
        match self {
            ShipError::Local { dir, .. } => Some(dir),
            _ => None,
        }
    }
}

/// Whether a store's error comes from a file this process may not write:
/// permission denied, or a read-only file system (a systemd unit's
/// `ProtectSystem=strict` mounts everything but its own directories so).
fn unwritable(error: &object_store::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) || io.raw_os_error() == Some(30); // EROFS
        }
        source = e.source();
    }
    false
}

/// zstd level for shipped objects.
const LEVEL: i32 = 3;

/// How often `kronik serve` ships (m6-storage §4).
pub const SHIP_INTERVAL: Duration = Duration::from_secs(10);

/// A bucket (or a local directory, for tests) with a key prefix.
#[derive(Clone)]
pub struct Remote {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    /// A `file://` remote's directory: its failures are the directory's.
    local: Option<PathBuf>,
    /// An S3 remote's provider of credentials, kept so that they can be
    /// resolved ([`Remote::resolve_credentials`]); none for a remote that is
    /// not signed.
    credentials: Option<AwsCredentialProvider>,
    /// Set when this remote signs with credentials that were resolved before
    /// ([`Remote::open_with`]) and are temporary (they carry a session token):
    /// a refusal because they ran out is then reported as that.
    stale_hint: bool,
}

/// Whether the provider's answer says that temporary credentials ran out:
/// S3's and STS's own codes, as they appear in the body of the error.
fn credentials_ran_out(error: &object_store::Error) -> bool {
    let text = error.to_string();
    [
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
        "TokenRefreshRequired",
        "InvalidToken",
    ]
    .iter()
    .any(|code| text.contains(code))
}

/// What a remote needs in order to be reached after the process has given up
/// the privileges it had when it read it: the credentials of an S3 remote,
/// read once now (an environment's, a token file's, an instance's or a pod's)
/// and held in memory, so that nothing is read from a file again. A `file://`
/// remote has none.
pub struct RemoteCredentials(Option<Resolved>);

/// One set of credentials, as the provider gave it. The secret parts are
/// zeroed when this is dropped; the copy that a [`Remote`] built from it keeps
/// in its signer lives as long as the remote does.
struct Resolved {
    key_id: String,
    secret_key: Zeroizing<String>,
    token: Option<Zeroizing<String>>,
}

impl Resolved {
    fn aws(&self) -> AwsCredential {
        AwsCredential {
            key_id: self.key_id.clone(),
            secret_key: (*self.secret_key).clone(),
            token: self.token.as_ref().map(|t| (**t).clone()),
        }
    }
}

impl std::fmt::Debug for RemoteCredentials {
    /// Never the credentials themselves.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "RemoteCredentials(resolved)"
        } else {
            "RemoteCredentials(none)"
        })
    }
}

impl RemoteCredentials {
    /// No credentials: a `file://` remote, or an S3 remote opened as it is.
    pub fn none() -> Self {
        Self(None)
    }

    /// Credentials the caller already has. A session token marks them as
    /// temporary: a refusal that says they ran out is then reported as that.
    pub fn new(key_id: String, secret_key: String, session_token: Option<String>) -> Self {
        Self(Some(Resolved {
            key_id,
            secret_key: Zeroizing::new(secret_key),
            token: session_token.map(Zeroizing::new),
        }))
    }
}

impl Remote {
    /// `s3://bucket/prefix` (credentials and region from the standard
    /// `AWS_*` environment; `endpoint` for S3-compatible servers, where
    /// `http://` is allowed) or `file:///dir/prefix`.
    pub fn open(url: &str, endpoint: Option<&str>) -> Result<Remote, ShipError> {
        Self::open_with(url, endpoint, &RemoteCredentials::none())
    }

    /// [`Remote::open`] with credentials that were resolved before
    /// ([`Remote::resolve_credentials`]): an S3 remote signs with them and
    /// reads no other source, so a process that no longer may read a token
    /// file still reaches its bucket.
    pub fn open_with(
        url: &str,
        endpoint: Option<&str>,
        resolved: &RemoteCredentials,
    ) -> Result<Remote, ShipError> {
        Self::connect(url, endpoint, resolved, true)
    }

    /// [`Remote::open`] for a caller that only reads (`kronik restore`'s dry
    /// run and its credentials step): a `file://` directory that does not
    /// exist is [`ShipError::Local`], not created.
    pub fn open_existing(url: &str, endpoint: Option<&str>) -> Result<Remote, ShipError> {
        Self::connect(url, endpoint, &RemoteCredentials::none(), false)
    }

    /// The remote of `url`; `create` makes a missing `file://` directory.
    fn connect(
        url: &str,
        endpoint: Option<&str>,
        resolved: &RemoteCredentials,
        create: bool,
    ) -> Result<Remote, ShipError> {
        // reqwest's rustls has no bundled provider; ring is the process's
        // (an error means one is installed already).
        let _ = rustls::crypto::ring::default_provider().install_default();
        if let Some(rest) = url.strip_prefix("s3://") {
            let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
            if bucket.is_empty() {
                return Err(ShipError::Config(format!("no bucket in {url}")));
            }
            let mut b = object_store::aws::AmazonS3Builder::from_env().with_bucket_name(bucket);
            if std::env::var_os("AWS_REGION").is_none()
                && std::env::var_os("AWS_DEFAULT_REGION").is_none()
            {
                b = b.with_region("us-east-1");
            }
            if let Some(e) = endpoint {
                b = b.with_endpoint(e).with_allow_http(e.starts_with("http://"));
            }
            let mut stale_hint = false;
            if let Some(credential) = &resolved.0 {
                stale_hint = credential.token.is_some();
                b = b.with_credentials(Arc::new(StaticCredentialProvider::new(credential.aws())));
            }
            // A remote that is read without signing (`AWS_SKIP_SIGNATURE`, a
            // public bucket) has no credentials to resolve; asking the provider
            // would only try the metadata of an instance.
            let unsigned = b
                .get_config_value(&AmazonS3ConfigKey::SkipSignature)
                .is_some_and(|value| value == "true");
            let s3 = b.build()?;
            return Ok(Remote {
                credentials: (!unsigned).then(|| s3.credentials().clone()),
                store: Arc::new(s3),
                prefix: prefix.trim_matches('/').to_owned(),
                local: None,
                stale_hint,
            });
        }
        if let Some(path) = url.strip_prefix("file://") {
            if create {
                std::fs::create_dir_all(path)?;
            }
            // A put returns once the file and its directory are on disk, as
            // an S3 put returns once the object is durable: a round records
            // what it uploaded, and does not send a closed segment again.
            let fs = object_store::local::LocalFileSystem::new_with_prefix(path)
                .map_err(|error| ShipError::Local {
                    dir: PathBuf::from(path),
                    error,
                })?
                .with_fsync(true);
            return Ok(Remote {
                store: Arc::new(fs),
                prefix: String::new(),
                local: Some(PathBuf::from(path)),
                credentials: None,
                stale_hint: false,
            });
        }
        Err(ShipError::Config(format!(
            "{url}: expected s3://bucket/prefix or file:///path"
        )))
    }

    /// Reads the credentials of an S3 remote now, whatever they come from
    /// (the environment, a web identity or pod token file, the metadata of an
    /// instance), for [`Remote::open_with`]. A process that is going to give
    /// up the privilege to read such a source calls this first. The
    /// credentials last as long as their source made them last; temporary
    /// ones that run out end the operation with the provider's refusal and a
    /// hint (see `ShipError::CredentialsExpired`).
    pub async fn resolve_credentials(&self) -> Result<RemoteCredentials, ShipError> {
        let Some(provider) = &self.credentials else {
            return Ok(RemoteCredentials::none());
        };
        let credential = provider.get_credential().await?;
        Ok(RemoteCredentials(Some(Resolved {
            key_id: credential.key_id.clone(),
            secret_key: Zeroizing::new(credential.secret_key.clone()),
            token: credential.token.clone().map(Zeroizing::new),
        })))
    }

    /// A store's error. When this remote signs with temporary credentials that
    /// were resolved before, and the provider's answer says that they ran out,
    /// it is reported as that, with the way out. A refusal for another reason
    /// (a policy, a missing bucket) is not blamed on them.
    fn store_error(&self, error: object_store::Error) -> ShipError {
        if let Some(dir) = &self.local
            && (unwritable(&error) || !dir.is_dir())
        {
            return ShipError::Local {
                dir: dir.clone(),
                error,
            };
        }
        if self.stale_hint && credentials_ran_out(&error) {
            ShipError::CredentialsExpired(error)
        } else {
            ShipError::Store(error)
        }
    }

    fn key(&self, rel: &str) -> Key {
        if self.prefix.is_empty() {
            Key::from(rel)
        } else {
            Key::from(format!("{}/{rel}", self.prefix))
        }
    }

    /// Stores `bytes` under `rel` (below the prefix).
    pub async fn put(&self, rel: &str, bytes: Vec<u8>) -> Result<(), ShipError> {
        self.store
            .put(&self.key(rel), PutPayload::from(bytes))
            .await
            .map_err(|e| self.store_error(e))?;
        Ok(())
    }

    /// Publishes only when the name is absent. A collision is not an ACK.
    pub async fn put_create(&self, rel: &str, payload: PutPayload) -> Result<bool, ShipError> {
        match self
            .store
            .put_opts(&self.key(rel), payload, PutMode::Create.into())
            .await
        {
            Ok(_) => Ok(true),
            Err(object_store::Error::AlreadyExists { .. }) => Ok(false),
            Err(error) => Err(self.store_error(error)),
        }
    }

    /// The whole object under `rel`, without a size limit. Use
    /// [`Remote::get_bounded`] for objects from an untrusted bucket.
    pub async fn get(&self, rel: &str) -> Result<Vec<u8>, ShipError> {
        let response = self
            .store
            .get(&self.key(rel))
            .await
            .map_err(|e| self.store_error(e))?;
        Ok(Vec::from(
            response.bytes().await.map_err(|e| self.store_error(e))?,
        ))
    }

    /// The object under `rel`, at most `max` bytes. A larger object fails
    /// with [`ShipError::Restore`] naming the object and the limit. Check
    /// the GET itself since the object can change after a listing.
    pub async fn get_bounded(&self, rel: &str, max: u64) -> Result<Vec<u8>, ShipError> {
        let mut bytes = Vec::new();
        self.get_each(rel, max, |piece| {
            bytes.extend_from_slice(piece);
            Ok(())
        })
        .await?;
        Ok(bytes)
    }

    /// The object under `rel` as the store sends it, one GET as
    /// [`Remote::get`] makes: `each` takes every piece in turn, so the object
    /// is never held whole (#1631). One that the store says is larger than
    /// `max` bytes is refused before any of it is read, and one that turns
    /// out larger once it passes `max`.
    async fn get_each(
        &self,
        rel: &str,
        max: u64,
        mut each: impl FnMut(&[u8]) -> Result<(), ShipError>,
    ) -> Result<(), ShipError> {
        let larger =
            || ShipError::Restore(format!("the bucket's {rel} is larger than {max} bytes"));
        let response = self
            .store
            .get(&self.key(rel))
            .await
            .map_err(|e| self.store_error(e))?;
        if response.meta.size > max {
            return Err(larger());
        }
        let mut read = 0u64;
        let mut pieces = response.into_stream();
        while let Some(piece) = std::future::poll_fn(|cx| pieces.as_mut().poll_next(cx)).await {
            let piece = piece.map_err(|e| self.store_error(e))?;
            read += piece.len() as u64;
            if read > max {
                return Err(larger());
            }
            each(&piece)?;
        }
        Ok(())
    }

    /// Object names directly under `rel/` and sub-directory names.
    pub async fn list(&self, rel: &str) -> Result<(Vec<String>, Vec<String>), ShipError> {
        let prefix = self.key(rel);
        let r = self
            .store
            .list_with_delimiter(Some(&prefix))
            .await
            .map_err(|e| self.store_error(e))?;
        let name = |p: &Key| p.filename().unwrap_or_default().to_owned();
        Ok((
            r.objects.iter().map(|o| name(&o.location)).collect(),
            r.common_prefixes.iter().map(name).collect(),
        ))
    }

    /// Visits prefix-relative object names without collecting the recursive listing.
    pub async fn list_each(
        &self,
        rel: &str,
        mut visit: impl FnMut(&str) -> Result<(), ShipError>,
    ) -> Result<(), ShipError> {
        self.visit_objects(rel, |_, name| std::future::ready(visit(name)))
            .await
    }

    /// Keep the store's key as well as the relative name. Passing a listed
    /// name through `key` again would escape it twice (an actor's `~` is
    /// already `%7E` in the listing).
    async fn visit_objects<Fut: Future<Output = Result<(), ShipError>>>(
        &self,
        rel: &str,
        mut visit: impl FnMut(&Key, &str) -> Fut,
    ) -> Result<(), ShipError> {
        let prefix = self.key(rel);
        let leading = if prefix.as_ref().is_empty() {
            String::new()
        } else {
            format!("{prefix}/")
        };
        let mut objects = self.store.list(Some(&prefix));
        while let Some(object) = std::future::poll_fn(|cx| objects.as_mut().poll_next(cx)).await {
            let object = object.map_err(|e| self.store_error(e))?;
            let name = object
                .location
                .as_ref()
                .strip_prefix(&leading)
                .ok_or_else(|| {
                    ShipError::Config("object listing escaped its requested prefix".into())
                })?;
            visit(&object.location, name).await?;
        }
        Ok(())
    }

    /// Remove the whole snapshot once its manifest is gone (#1728).
    async fn delete_tree(&self, env: &Env, base: &str) -> Result<(), ShipError> {
        if let Some(root) = &self.local {
            // A file bucket lists even empty directories. Remove the tree
            // without following links inside it and sync its parent before
            // ship.json forgets it, including on a retry after the unlink.
            let dir = root.join(self.key(base).as_ref());
            return blocking_ship(env, "ship-prune", move || {
                match std::fs::remove_dir_all(&dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                if let Some(parent) = dir.parent()
                    && let Err(e) = sync_path(parent)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(e.into());
                }
                Ok(())
            })
            .await;
        }
        self.visit_objects(base, |key, _| self.delete_key(key.clone()))
            .await
    }

    /// A cheap check that the bucket is reachable and the credentials work
    /// (`kronik doctor`).
    pub async fn check(&self) -> Result<(), ShipError> {
        self.list("").await.map(|_| ())
    }
}

fn compress(bytes: &[u8]) -> Result<Vec<u8>, ShipError> {
    Ok(zstd::stream::encode_all(bytes, LEVEL)?)
}

/// What a bucket object decodes into ([`get_decoded`]): at most `max` bytes
/// reach `out`, hashed as they pass.
struct Capped<W> {
    out: W,
    max: u64,
    len: u64,
    hash: blake3::Hasher,
    /// The frame decoded to more than `max` bytes.
    over: bool,
    /// `out`'s own error: the data directory's, not the object's.
    failed: Option<std::io::Error>,
}

impl<W> Capped<W> {
    /// Why decoding the object `rel` stopped with `e`: `out` failed, the
    /// frame passed `max`, or it does not decode.
    fn error(&mut self, rel: &str, e: std::io::Error) -> ShipError {
        if let Some(e) = self.failed.take() {
            ShipError::Io(e)
        } else if self.over {
            ShipError::Damaged(format!(
                "the bucket object {rel:?} decodes to more than {} bytes",
                self.max
            ))
        } else {
            ShipError::Damaged(format!(
                "the bucket object {rel:?} does not decode as zstd: {e}"
            ))
        }
    }
}

impl<W: std::io::Write> std::io::Write for Capped<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() as u64 > self.max - self.len {
            self.over = true;
            return Err(std::io::Error::other("past the cap"));
        }
        let n = match self.out.write(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Err(e),
            Err(e) => {
                self.failed = Some(e);
                return Err(std::io::Error::other("the destination failed"));
            }
        };
        self.hash.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush().map_err(|e| {
            self.failed = Some(e);
            std::io::Error::other("the destination failed")
        })
    }
}

/// Decodes the zstd object `rel` into `out` as it arrives (#1631):
/// neither the object nor what it decodes to is held whole, and decoding
/// stops before more than `max` bytes would reach `out`. More is a damaged
/// object, as a frame that does not decode is (#1636); an error of `out` is
/// the data directory's. The object itself is not bounded: it only passes
/// through, and what it decodes to is.
async fn get_decoded<W: std::io::Write>(
    remote: &Remote,
    rel: &str,
    max: u64,
    out: W,
) -> Result<Capped<W>, ShipError> {
    use std::io::Write as _;
    let mut decoder = zstd::stream::write::Decoder::new(Capped {
        out,
        max,
        len: 0,
        hash: blake3::Hasher::new(),
        over: false,
        failed: None,
    })?;
    remote
        .get_each(rel, u64::MAX, |piece| {
            decoder
                .write_all(piece)
                .map_err(|e| decoder.get_mut().error(rel, e))
        })
        .await?;
    decoder
        .do_finish()
        .map_err(|e| decoder.get_mut().error(rel, e))?;
    Ok(decoder.into_inner())
}

/// A deploy carries the component as base64 within the API's 64 MiB request
/// limit. Allow that much for the decoded component alone (#1729).
const COMPONENT_MAX_BYTES: u64 = 64 << 20;

/// One uncompressed manifest, including the path, size and BLAKE3 of every
/// actor database. Even at 512 bytes per entry, half a million fit (#1729).
const MANIFEST_MAX_BYTES: u64 = 256 << 20;

/// The most a segment object may decode to (#1631). A segment is closed once
/// it holds `[log] segment_max_mb` and the batch that crossed it, of records
/// of at most [`kronik_log::MAX_RECORD`]: far below this with the default of
/// 64 MiB, and `kronik audit verify` reads a segment up to the same size. The
/// cap does not come from the restore's configuration, which need not be the
/// one the bucket's segments were written with.
const SEGMENT_MAX_BYTES: u64 = 1 << 32;

/// [`SEGMENT_MAX_BYTES`], or less in a test, so that a segment can pass the
/// cap without 4 GiB of output.
fn segment_max_bytes() -> u64 {
    #[cfg(test)]
    if let Some(max) = SEGMENT_MAX.with(std::cell::Cell::get) {
        return max;
    }
    SEGMENT_MAX_BYTES
}

#[cfg(test)]
thread_local! {
    static SEGMENT_MAX: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Semantic database revision, bound to the supported persistent file lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
pub enum KeystoreRevision {
    #[serde(rename = "kronik.keystore-revision/v1")]
    V1 {
        revision: u64,
        device: u64,
        inode: u64,
    },
}

/// Reads a persistent semantic revision and its supported file lineage without KMS I/O.
pub async fn current_keystore_revision(
    env: &Env,
    data: &Path,
    keystore: &Arc<kronik_privacy::keystore::Keystore>,
) -> Result<KeystoreRevision, ShipError> {
    let path = data.join("keys").join("keystore.db");
    let store = keystore.clone();
    env.blocking("keystore-backup-revision", move || {
        let file = std::fs::metadata(path)?;
        let revision = store.revision().map_err(ShipError::Keystore)?;
        Ok::<_, ShipError>(KeystoreRevision::V1 {
            revision,
            device: file.dev(),
            inode: file.ino(),
        })
    })
    .await
    .ok_or_else(|| ShipError::Io(std::io::Error::other("keystore revision work was dropped")))?
}

/// What has been uploaded (`<data>/ship.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipState {
    /// Uploaded closed segments, plus any expired partial upload awaiting deletion.
    pub segments: BTreeSet<Lsn>,
    /// The active segment's start and the size of its last uploaded prefix.
    pub active: Option<(Lsn, u64)>,
    pub snapshots: BTreeSet<Lsn>,
    /// BLAKE3 of the published manifest, including every file's path, size and digest.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    snapshot_manifests_v1: BTreeMap<Lsn, String>,
    pub code: BTreeSet<String>,
    /// Wall time of the last uploaded keystore backup, by the shipper's
    /// clock; its name can be larger (see [`ship_keystore`]).
    #[serde(default)]
    pub keystore_backup_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keystore_name: Option<u64>,
    /// Unknown for legacy weak stamps, which must force a new semantic backup.
    #[serde(default)]
    pub keystore_revision: Option<KeystoreRevision>,
    /// Digest of independently published wrapped ciphertext (rewraps too).
    #[serde(default)]
    pub wrapped_hash: Option<String>,
}

impl ShipState {
    fn path(data: &Path) -> PathBuf {
        data.join("ship.json")
    }

    pub fn load(data: &Path) -> Result<ShipState, ShipError> {
        let bytes = match std::fs::read(Self::path(data)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
        };
        serde_json::from_slice(&bytes).map_err(|error| {
            ShipError::Config(format!(
                "invalid persisted shipping state at line {}, column {}",
                error.line(),
                error.column()
            ))
        })
    }

    pub fn snapshot_shipped(&self, m: &Manifest) -> bool {
        manifest_hash(m).is_ok_and(|hash| self.has_manifest(m.lsn, hash))
    }

    fn has_manifest(&self, lsn: Lsn, hash: blake3::Hash) -> bool {
        self.snapshots.contains(&lsn)
            && self
                .snapshot_manifests_v1
                .get(&lsn)
                .is_some_and(|saved| hash.to_hex().as_str() == saved)
    }

    /// The LSN through which the bucket has the log's closed segments: the
    /// last one before the first that it lacks. The active segment never
    /// counts: it can still grow.
    pub fn through(&self, data: &Path, branch: &str) -> Result<Lsn, ShipError> {
        let log_dir = data.join("branches").join(branch).join("log");
        let starts = kronik_log::segment_starts(&log_dir)?;
        let Some((active, closed)) = starts.split_last() else {
            return Ok(0);
        };
        let missing = closed.iter().find(|s| !self.segments.contains(s));
        Ok(missing.unwrap_or(active).saturating_sub(1))
    }

    async fn ship_component(
        &mut self,
        env: &Env,
        remote: &Remote,
        data: &Path,
        code: &Path,
        name: &str,
        report: &mut ShipReport,
    ) -> Result<(), ShipError> {
        if self.code.contains(name) {
            return Ok(());
        }
        let path = code.join(name);
        report.bytes +=
            put_compressed(env, remote, &format!("code/{name}.zst"), path, None).await?;
        report.objects += 1;
        self.code.insert(name.to_owned());
        self.save(data)
    }

    fn save(&self, data: &Path) -> Result<(), ShipError> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = Self::path(data);
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| ShipError::Config(format!("encode shipping state: {error}")))?;
        let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp = data.join(format!(".ship-state-{}-{serial}.tmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let held = file.metadata()?;
        let result = (|| -> Result<(), ShipError> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            let named = std::fs::symlink_metadata(&temp)?;
            if !named.is_file() || (held.dev(), held.ino()) != (named.dev(), named.ino()) {
                return Err(std::io::Error::other(
                    "owned shipping-state temporary changed before publication",
                )
                .into());
            }
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if !metadata.is_file() => {
                    return Err(std::io::Error::other(
                        "shipping-state target is not a regular file",
                    )
                    .into());
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            std::fs::rename(&temp, &path)?;
            std::fs::File::open(data)?.sync_all()?;
            Ok(())
        })();
        if result.is_err()
            && std::fs::symlink_metadata(&temp).is_ok_and(|metadata| {
                metadata.is_file() && (held.dev(), held.ino()) == (metadata.dev(), metadata.ino())
            })
        {
            std::fs::remove_file(&temp)?;
        }
        result
    }
}

/// One round's work.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ShipReport {
    pub objects: u64,
    pub bytes: u64,
    pub deleted: u64,
}

/// The blob side of a round (ADR 0122): what was uploaded, opened when a
/// round first needs it, and the local index.
struct BlobRound<'a> {
    data: &'a Path,
    shipped: Option<blobs::Shipped>,
    index: Option<blobs::Index>,
    branch: &'a str,
    require_blobs: bool,
}

impl BlobRound<'_> {
    fn index(&mut self) -> Result<&blobs::Index, ShipError> {
        if self.index.is_none() {
            let state = self
                .data
                .join("branches")
                .join(self.branch)
                .join("state.db");
            self.index = Some(blobs::Index::open(&state)?);
        }
        self.index
            .as_ref()
            .ok_or_else(|| ShipError::Config("the blob index is not open".into()))
    }

    fn shipped(&mut self) -> Result<&blobs::Shipped, ShipError> {
        if self.shipped.is_none() {
            self.shipped = Some(blobs::Shipped::open(self.data)?);
        }
        self.shipped
            .as_ref()
            .ok_or_else(|| ShipError::Config("ship-blobs.db is not open".into()))
    }

    /// Step 1: the blobs `ids` reference, before what references them.
    async fn ship(
        &mut self,
        remote: &Remote,
        ids: Vec<kronik_blob::BlobId>,
        report: &mut ShipReport,
        fault: &(dyn Fn(&str) -> std::io::Result<()> + Sync),
    ) -> Result<(), ShipError> {
        if ids.is_empty() {
            return Ok(());
        }
        self.index()?;
        self.shipped()?;
        let (Some(index), Some(shipped)) = (&self.index, &self.shipped) else {
            return Ok(());
        };
        for id in ids {
            match blobs::ship_blob(remote, self.data, shipped, index, &id).await? {
                blobs::BlobShipped::Uploaded(bytes) => {
                    report.objects += 1;
                    report.bytes += bytes;
                    fault("blob")?;
                }
                blobs::BlobShipped::Nothing => {}
                blobs::BlobShipped::Missing { first } => {
                    // The node reads it as missing too: the reference ships
                    // without it rather than stopping every later segment
                    // and snapshot (ADR 0122, amended 2026-11-14).
                    if first {
                        tracing::error!(
                            blob = %id,
                            "a referenced blob's file is missing (BLOB_MISSING)"
                        );
                        kronik_metrics::inc("kronik_blob_missing_total", &[]);
                    }
                    if self.require_blobs {
                        return Err(ShipError::BlobMissing(id.to_string()));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SegmentWindow {
    version: u8,
    first: Lsn,
    last: Lsn,
}

impl SegmentWindow {
    fn select(&self, starts: &mut Vec<Lsn>) -> Result<(), ShipError> {
        starts.retain(|s| (self.first..=self.last).contains(s));
        if starts.first() != Some(&self.first) || starts.last() != Some(&self.last) {
            return Err(ShipError::LogShort(
                "the published segment window is incomplete".into(),
            ));
        }
        Ok(())
    }
}

impl Remote {
    async fn segment_starts(&self, branch: &str) -> Result<Vec<Lsn>, ShipError> {
        let (names, _) = self.list(&format!("{branch}/segments")).await?;
        let mut starts = Vec::new();
        for name in names {
            if let Some(seg) = name.strip_suffix(".zst") {
                starts.push(names::segment_start(seg)?);
            }
        }
        starts.sort_unstable();
        Ok(starts)
    }

    async fn segment_window(&self, key: &str) -> Result<Option<SegmentWindow>, ShipError> {
        let Some(bytes) = Bucket::Remote(self).get(key, 128).await? else {
            return Ok(None);
        };
        let invalid = || ShipError::Damaged("invalid segment-window.json".into());
        let window: SegmentWindow = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if window.version != 1 || window.first == 0 || window.first > window.last {
            return Err(invalid());
        }
        Ok(Some(window))
    }

    async fn publish_window(
        &self,
        key: &str,
        starts: &[Lsn],
        report: &mut ShipReport,
    ) -> Result<(), ShipError> {
        let (Some(&first), Some(&last)) = (starts.first(), starts.last()) else {
            return Err(ShipError::LogShort("no retained segment to publish".into()));
        };
        let window = SegmentWindow {
            version: 1,
            first,
            last,
        };
        let bytes = serde_json::to_vec(&window).map_err(std::io::Error::from)?;
        report.objects += 1;
        report.bytes += bytes.len() as u64;
        self.put(key, bytes).await
    }
}

/// A segment the round will upload and the blobs and code its records need.
struct PreparedSegment {
    size: u64,
    next: Lsn,
    dirty: bool,
    ids: Vec<kronik_blob::BlobId>,
    code: BTreeSet<String>,
    compressed: Vec<u8>,
}

/// What reading one listed segment found.
enum SegmentToUpload {
    /// The file was removed after the round listed the directory.
    Missing,
    /// Already shipped, or the active segment has not grown.
    Current,
    Upload(PreparedSegment),
}

/// Reads `path` off a runtime worker. A missing file is
/// [`SegmentToUpload::Missing`]: retention can delete a listed segment
/// before this read (#1188). Decoding and compression happen here, only
/// for a segment the round will upload.
fn read_segment_for_upload(
    path: &Path,
    data: &Path,
    branch: &str,
    range: std::ops::RangeInclusive<Lsn>,
    closed: bool,
    already: bool,
    active: Option<(Lsn, u64)>,
) -> Result<SegmentToUpload, ShipError> {
    let (start, through) = range.into_inner();
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SegmentToUpload::Missing);
        }
        Err(error) => return Err(error.into()),
    };
    let dirty = closed && kronik_sched::reupload_ready(data, start, &bytes);
    if closed && already && !dirty {
        return Ok(SegmentToUpload::Current);
    }
    let mut ids = BTreeSet::new();
    let mut code = BTreeSet::new();
    let (next, prefix) =
        kronik_log::scan_segment_prefix(&bytes, branch, start, 0, through, !closed, |c| {
            for r in kronik_proto::blobs::refs(&c.record) {
                if let Ok(id) = kronik_blob::BlobId::parse(&r.hash) {
                    ids.insert(id);
                }
            }
            note_deployment_hashes(&c.record, &mut code)
        })
        .map_err(|e| ShipError::Restore(format!("segment {start}: {e}")))?;
    let image = if through == Lsn::MAX {
        &bytes[..]
    } else {
        if next <= through {
            return Err(ShipError::Restore(format!(
                "segment {start} ends before committed lsn {through}"
            )));
        }
        prefix
    };
    let size = image.len() as u64;
    if !closed && active == Some((start, size)) {
        return Ok(SegmentToUpload::Current);
    }
    Ok(SegmentToUpload::Upload(PreparedSegment {
        size,
        next,
        dirty,
        ids: ids.into_iter().collect(),
        code,
        compressed: compress(image)?,
    }))
}

/// Runs `work` on `env`'s blocking pool. The shipper's segment reads, record
/// scans and zstd compression go through here, so none of them occupies a
/// runtime worker (#1188).
async fn blocking_ship<T: Send + 'static>(
    env: &Env,
    name: &'static str,
    work: impl FnOnce() -> Result<T, ShipError> + Send + 'static,
) -> Result<T, ShipError> {
    match env.blocking(name, work).await {
        Some(result) => result,
        None => Err(ShipError::Io(std::io::Error::other(
            "shipping work was dropped",
        ))),
    }
}

struct UploadReader {
    file: std::fs::File,
    snapshot: Option<(SnapshotFile, blake3::Hasher)>,
}

impl std::io::Read for UploadReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.file.read(buf)?;
        if let Some((expected, hash)) = &mut self.snapshot {
            hash.update(&buf[..n]);
            if hash.count() > expected.size
                || (n == 0 && !buf.is_empty() && !expected.matches(hash))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "snapshot file {} does not match the manifest",
                        expected.path
                    ),
                ));
            }
        }
        Ok(n)
    }
}

/// A zstd stream of `reader`'s bytes, which reads them in zstd's own input
/// chunk size (`ZSTD_CStreamInSize`, 128 KiB).
fn compressing<R: std::io::Read>(
    reader: R,
) -> Result<zstd::stream::read::Encoder<'static, std::io::BufReader<R>>, ShipError> {
    Ok(zstd::stream::read::Encoder::new(reader, LEVEL)?)
}

/// Up to [`blobs::PART_BYTES`] more of `stream`; shorter only at its end.
fn next_part(stream: &mut impl std::io::Read) -> Result<Vec<u8>, ShipError> {
    use std::io::Read as _;
    let mut part = Vec::new();
    stream
        .by_ref()
        .take(blobs::PART_BYTES)
        .read_to_end(&mut part)?;
    Ok(part)
}

/// Compresses the file at `path` into the object under `rel` and returns the
/// object's size. zstd reads the file in fixed chunks on `env`'s blocking
/// pool and its output goes up in parts of [`blobs::PART_BYTES`]: one put
/// when it fits in one part, a multipart upload above, as blobs go up
/// ([`Remote::put_file`]). Neither the file nor its compressed form is held
/// whole, so a large `state.db` does not have to fit in memory (#1379).
async fn put_compressed(
    env: &Env,
    remote: &Remote,
    rel: &str,
    path: PathBuf,
    snapshot: Option<SnapshotFile>,
) -> Result<u64, ShipError> {
    let (mut stream, mut part) = blocking_ship(env, "ship-compress", move || {
        let mut stream = compressing(UploadReader {
            file: std::fs::File::open(path)?,
            snapshot: snapshot.map(|file| (file, blake3::Hasher::new())),
        })?;
        let part = next_part(&mut stream)?;
        Ok((stream, part))
    })
    .await?;
    let mut size = part.len() as u64;
    if size < blobs::PART_BYTES {
        remote.put(rel, part).await?;
        return Ok(size);
    }
    let mut upload = remote
        .store
        .put_multipart(&remote.key(rel))
        .await
        .map_err(|e| remote.store_error(e))?;
    while !part.is_empty() {
        if let Err(e) = upload.put_part(PutPayload::from(part)).await {
            let _ = upload.abort().await;
            return Err(remote.store_error(e));
        }
        let next = blocking_ship(env, "ship-compress", move || {
            let part = next_part(&mut stream)?;
            Ok((stream, part))
        })
        .await;
        match next {
            Ok(next) => (stream, part) = next,
            Err(e) => {
                let _ = upload.abort().await;
                return Err(e);
            }
        }
        size += part.len() as u64;
    }
    upload.complete().await.map_err(|e| remote.store_error(e))?;
    Ok(size)
}

fn manifest_hash(m: &Manifest) -> std::io::Result<blake3::Hash> {
    let mut hash = blake3::Hasher::new();
    serde_json::to_writer_pretty(&mut hash, m)?;
    Ok(hash.finalize())
}

async fn publish_snapshot(
    env: &Env,
    remote: &Remote,
    base: &str,
    dir: &Path,
    m: &Manifest,
    paths: impl IntoIterator<Item = PathBuf>,
    report: &mut ShipReport,
) -> Result<(), ShipError> {
    for (f, path) in m.files.iter().zip(paths) {
        let rel = format!("{base}/{}.zst", f.path);
        report.bytes += put_compressed(env, remote, &rel, path, Some(f.clone())).await?;
        report.objects += 1;
    }
    let manifest = std::fs::read(dir.join("manifest.json"))?;
    if serde_json::from_slice::<Manifest>(&manifest).map_err(std::io::Error::from)? != *m {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("snapshot {} manifest changed during shipping", m.lsn),
        )
        .into());
    }
    report.bytes += manifest.len() as u64;
    report.objects += 1;
    remote.put(&format!("{base}/manifest.json"), manifest).await
}

impl Remote {
    async fn remove_obsolete_files(&self, base: &str, m: &Manifest) -> Result<(), ShipError> {
        let mut keep = BTreeSet::from([self.key(&format!("{base}/manifest.json"))]);
        for file in &m.files {
            keep.insert(self.key(&format!("{base}/{}.zst", file.path)));
        }
        self.visit_objects(base, |key, _| {
            let obsolete = (!keep.contains(key)).then(|| key.clone());
            async move {
                if let Some(key) = obsolete {
                    self.delete_key(key).await?;
                }
                Ok(())
            }
        })
        .await
    }
}

/// Uploads components and blobs before the segments and snapshots that
/// reference them, including deployments made after the `code/` listing.
/// Ships closed segments once, the active segment when it grew (so an idle
/// node's last records leave within one round), and snapshots (files, then
/// the manifest). Lists snapshots before the log so the uploaded log reaches
/// them. Prunes expired snapshots and the log prefix only after a kept
/// snapshot covers it, then removes obsolete blobs.
///
/// A closed segment `state` already lists is not opened unless a reseal mark
/// names it. Outside a log replacement, an active segment of the recorded
/// length is not opened. The reads, the record scan and compression run on
/// `env`'s blocking pool (ADR 0122 §3).
pub async fn ship_once(
    env: &Env,
    remote: &Remote,
    data: &Path,
    branch: &str,
    state: &mut ShipState,
) -> Result<ShipReport, ShipError> {
    ship_once_with_fault(env, remote, data, branch, state, &|_| Ok(())).await
}

/// [`ship_once`], stopping with `fault`'s error where it names a step:
/// `reupload` after each resealed blob's upload, `blob` after each blob
/// upload, `blob-deleted` after a blob's object is deleted and before its
/// record goes, `segment-read` before a segment file is read, `segment`
/// after each segment upload, `snapshot` after each snapshot upload,
/// `snapshot-manifest-delete` after withdrawing a replaced or pruned manifest,
/// `snapshot-published` before cleaning up a replacement,
/// `snapshot-delete` and `segment-delete` after each remote deletion,
/// `blob-delete` before the remote blobs gone locally are deleted. Tests
/// stop a round anywhere with it (M26 §8).
pub async fn ship_once_with_fault(
    env: &Env,
    remote: &Remote,
    data: &Path,
    branch: &str,
    state: &mut ShipState,
    fault: &(dyn Fn(&str) -> std::io::Result<()> + Sync),
) -> Result<ShipReport, ShipError> {
    cluster::require_single(remote).await?;
    ship_round(
        env,
        remote,
        data,
        branch,
        state,
        Source::Single(None),
        fault,
    )
    .await
}

enum Source<'a> {
    Single(Option<&'a Weak<kronik_sched::Node>>),
    Cluster(&'a cluster::Leader),
}

async fn ship_round(
    env: &Env,
    remote: &Remote,
    data: &Path,
    branch: &str,
    state: &mut ShipState,
    source: Source<'_>,
    fault: &(dyn Fn(&str) -> std::io::Result<()> + Sync),
) -> Result<ShipReport, ShipError> {
    let mut report = ShipReport::default();
    let code = match source {
        Source::Single(_) => data,
        Source::Cluster(leader) => &leader.member,
    }
    .join("code");
    if matches!(source, Source::Single(_)) {
        for entry in std::fs::read_dir(&code)? {
            let file = entry?.file_name();
            if let Some(name) = file.to_str()
                && name.ends_with(".wasm")
            {
                state
                    .ship_component(env, remote, data, &code, name, &mut report)
                    .await?;
            }
        }
    }
    let mut round = BlobRound {
        data,
        shipped: None,
        index: None,
        branch,
        require_blobs: matches!(source, Source::Cluster(_)),
    };
    // Blobs resealed in place replace their plain objects first (M26 §9.4).
    if kronik_store::ship_blobs::reupload_dir(data).exists() {
        round.shipped()?;
        if let Some(shipped) = &round.shipped {
            let (objects, bytes) = blobs::reupload_marked(remote, data, shipped, fault).await?;
            report.objects += objects;
            report.bytes += bytes;
        }
    }
    let local = snapshots::try_list(data, branch, state.snapshots.is_empty());
    let sampled_ms = env.clock.wall_ms();
    let through = match source {
        Source::Cluster(leader) => leader.live()?.committed_head(),
        Source::Single(Some(node)) => node
            .upgrade()
            .ok_or_else(|| std::io::Error::other("shipping node stopped"))?
            .replicated_head()
            .unwrap_or(Lsn::MAX),
        Source::Single(None) => Lsn::MAX,
    };
    let log_dir = data.join("branches").join(branch).join("log");
    let starts = kronik_log::segment_starts(&log_dir)?;
    let seg_rel = |s: Lsn| format!("{branch}/segments/{}.zst", kronik_log::segment_name(s));
    let first = starts.first().copied().unwrap_or(1);
    let window = format!("{branch}/segment-window.json");
    let mut replacing = false;
    if matches!(source, Source::Single(_)) && first > 1 {
        replacing = remote.segment_window(&window).await?.is_some();
        if !replacing
            && !state.segments.contains(&first)
            && state.active.map(|a| a.0) != Some(first)
        {
            let stored = remote.segment_starts(branch).await?;
            if stored.last().is_some_and(|&last| last < first) {
                remote.publish_window(&window, &stored, &mut report).await?;
                replacing = true;
            }
        }
    }
    let mut reached = through;
    if let Some((stale, _)) = state.active
        && stale < first
    {
        state.segments.insert(stale);
        state.active = None;
    }
    for (i, &start) in starts.iter().enumerate() {
        if start > through {
            break;
        }
        let closed = starts
            .get(i + 1)
            .is_some_and(|&next| next <= through.saturating_add(1));
        let path = log_dir.join(kronik_log::segment_name(start));
        let already = state.segments.contains(&start);
        if closed && already && !kronik_sched::reupload_marked(data, start) {
            continue;
        }
        if !closed && !replacing {
            match std::fs::metadata(&path) {
                Ok(meta) if state.active == Some((start, meta.len())) => continue,
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => {}
            }
        }
        fault("segment-read")?;
        let end = if closed && through != Lsn::MAX {
            starts[i + 1].saturating_sub(1)
        } else {
            through
        };
        let active = state.active.filter(|_| !replacing);
        let read = blocking_ship(env, "ship-segment", {
            let path = path.clone();
            let data = data.to_path_buf();
            let branch = branch.to_owned();
            move || {
                read_segment_for_upload(&path, &data, &branch, start..=end, closed, already, active)
            }
        })
        .await?;
        let prepared = match read {
            SegmentToUpload::Missing => {
                if matches!(source, Source::Cluster(_))
                    || replacing
                    || (!already && !remote.segment_starts(branch).await?.is_empty())
                {
                    return Err(ShipError::LogShort(
                        "a committed segment disappeared during shipping".into(),
                    ));
                }
                tracing::warn!(
                    start,
                    "a segment listed for this round is gone before it was read; the round continues"
                );
                continue;
            }
            SegmentToUpload::Current => continue,
            SegmentToUpload::Upload(prepared) => prepared,
        };
        if replacing {
            if closed {
                if prepared.next != starts[i + 1] {
                    return Err(ShipError::LogShort(format!(
                        "segment {start} does not meet the next segment at lsn {}",
                        starts[i + 1]
                    )));
                }
            } else {
                reached = prepared.next.saturating_sub(1);
            }
        }
        for hash in prepared.code {
            state
                .ship_component(
                    env,
                    remote,
                    data,
                    &code,
                    &format!("{hash}.wasm"),
                    &mut report,
                )
                .await?;
        }
        // The blobs its records reference go first (ADR 0122 §3, step 1).
        round.ship(remote, prepared.ids, &mut report, fault).await?;
        report.bytes += prepared.compressed.len() as u64;
        report.objects += 1;
        remote.put(&seg_rel(start), prepared.compressed).await?;
        fault("segment")?;
        if prepared.dirty {
            kronik_sched::clear_reupload(data, start)?;
        }
        if closed {
            state.segments.insert(start);
            if state.active.is_some_and(|(s, _)| s == start) {
                state.active = None;
            }
        } else {
            state.active = Some((start, prepared.size));
        }
        state.save(data)?;
    }
    let local = local?;
    let mut roots = BTreeSet::new();
    let mut covered = false;
    for (dir, m) in &local {
        let ids = snapshot_roots(dir, m)?;
        roots.extend(ids.iter().copied());
        let covers = m.lsn >= first.saturating_sub(1) && m.lsn <= reached;
        let hash = manifest_hash(m)?;
        if state.has_manifest(m.lsn, hash) {
            covered |= covers;
            continue;
        }
        let paths = match names::snapshot_destinations(dir, &m.files) {
            Ok(paths) => paths,
            Err(error) if state.snapshots.contains(&m.lsn) => return Err(error),
            Err(_) => {
                tracing::warn!(
                    lsn = m.lsn,
                    "snapshot manifest names unusable files; not shipped"
                );
                continue;
            }
        };
        let deployments = blocking_ship(env, "ship-snapshot-code", {
            let dir = dir.clone();
            move || snapshot_code_hashes(&dir)
        })
        .await?;
        for hash in deployments {
            state
                .ship_component(
                    env,
                    remote,
                    data,
                    &code,
                    &format!("{hash}.wasm"),
                    &mut report,
                )
                .await?;
        }
        // The blobs its state roots go first (step 1).
        round.ship(remote, ids, &mut report, fault).await?;
        let base = format!("{branch}/snapshots/{:020}", m.lsn);
        let (files, dirs) = remote.list(&base).await?;
        let published = files.iter().any(|name| name == "manifest.json");
        let pending = format!("{base}/.replacement");
        let marker = format!("{base}/manifest.json");
        let matches = published
            && state.snapshots.contains(&m.lsn)
            && !state.snapshot_manifests_v1.contains_key(&m.lsn)
            && blake3::hash(&remote.get_bounded(&marker, MANIFEST_MAX_BYTES).await?) == hash;
        if state.snapshot_manifests_v1.remove(&m.lsn).is_some() {
            state.save(data)?;
        }
        if !matches {
            if published {
                remote
                    .delete_object(&format!("{pending}/manifest.json"))
                    .await?;
                publish_snapshot(
                    env,
                    remote,
                    &pending,
                    dir,
                    m,
                    paths.iter().cloned(),
                    &mut report,
                )
                .await?;
                remote.delete_object(&marker).await?;
                fault("snapshot-manifest-delete")?;
            }
            publish_snapshot(env, remote, &base, dir, m, paths, &mut report).await?;
        }
        if !files.is_empty() || !dirs.is_empty() {
            fault("snapshot-published")?;
            remote
                .delete_object(&format!("{pending}/manifest.json"))
                .await?;
            remote.remove_obsolete_files(&base, m).await?;
        }
        state.snapshots.insert(m.lsn);
        state.snapshot_manifests_v1.insert(m.lsn, hash.to_string());
        state.save(data)?;
        fault("snapshot")?;
        covered |= covers;
    }
    let kept: BTreeSet<Lsn> = local.iter().map(|(_, m)| m.lsn).collect();
    let pruned: Vec<Lsn> = state.snapshots.difference(&kept).copied().collect();
    if !covered
        && (replacing || !pruned.is_empty() || state.segments.first().is_some_and(|&s| s < first))
    {
        return Err(std::io::Error::other(format!(
            "no published snapshot covers retention up to the log starting at lsn {first}"
        ))
        .into());
    }
    if replacing {
        let stored = remote.segment_starts(branch).await?;
        let (expired, retained) = stored.split_at(stored.partition_point(|&s| s < first));
        if reached < first || retained != &starts[..starts.partition_point(|&s| s <= through)] {
            return Err(ShipError::LogShort(
                "the replacement log is incomplete".into(),
            ));
        }
        remote
            .publish_window(&window, retained, &mut report)
            .await?;
        state.segments.extend(expired);
    }
    for lsn in pruned {
        // Manifest first, so a half-deleted snapshot is never complete; one
        // gone already (a lifecycle rule, a round that stopped here) is the
        // state wanted.
        let base = format!("{branch}/snapshots/{lsn:020}");
        if state.snapshot_manifests_v1.remove(&lsn).is_some() {
            state.save(data)?;
        }
        remote
            .delete_object(&format!("{base}/.replacement/manifest.json"))
            .await?;
        remote
            .delete_object(&format!("{base}/manifest.json"))
            .await?;
        fault("snapshot-manifest-delete")?;
        remote.delete_tree(env, &base).await?;
        state.snapshots.remove(&lsn);
        report.deleted += 1;
        state.save(data)?;
        fault("snapshot-delete")?;
    }
    while let Some(&start) = state.segments.first()
        && start < first
    {
        remote.delete_object(&seg_rel(start)).await?;
        state.segments.remove(&start);
        report.deleted += 1;
        state.save(data)?;
        fault("segment-delete")?;
    }
    if replacing {
        remote.delete_object(&window).await?;
        report.deleted += 1;
    }
    // Older rounds forgot a snapshot after deleting only its top-level
    // objects. Look only under snapshot names this branch no longer keeps.
    // An untracked snapshot with a manifest may still be a recovery point.
    let snapshots = format!("{branch}/snapshots");
    let (_, dirs) = remote.list(&snapshots).await?;
    for dir in dirs {
        let Some(lsn) = names::snapshot_lsn(&dir) else {
            continue;
        };
        if kept.contains(&lsn) {
            continue;
        }
        let base = format!("{snapshots}/{dir}");
        if !remote.exists(&format!("{base}/manifest.json")).await?
            && !remote
                .exists(&format!("{base}/.replacement/manifest.json"))
                .await?
        {
            remote.delete_tree(env, &base).await?;
            report.deleted += 1;
        }
    }
    // Step 6: remote blobs gone locally, now that the remote segments and
    // snapshots are a subset of the local ones, whose references are roots.
    if blobs::Shipped::path(data).exists() {
        fault("blob-delete")?;
        // A snapshot that retention removed during this round may still be
        // in the bucket (the deletions above used the list read before):
        // its blobs are not roots any more, so this step waits a round.
        let pruned = local.iter().any(|(dir, _)| !dir.exists());
        round.index()?;
        round.shipped()?;
        if let (false, Some(index), Some(shipped)) = (pruned, &round.index, &round.shipped) {
            report.deleted +=
                blobs::delete_gone(remote, data, shipped, index, &roots, fault).await?;
            kronik_metrics::set(
                "kronik_blob_ship_pending",
                &[],
                index.pending(shipped)? as f64,
            );
        }
    }
    if let Source::Cluster(leader) = source {
        leader
            .publish(state, &local, &starts, through, sampled_ms)
            .await?;
    }
    Ok(report)
}
/// At most one backup a minute after a keystore change, and one a day
/// even when nothing changed (docs/design/m8-privacy.md §10).
pub const KEYSTORE_BACKUP_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// The daily backup, independent of changes.
pub const KEYSTORE_BACKUP_DAILY: Duration = Duration::from_secs(86_400);

/// Uploads `keystore/<name>.bin` (the export bytes, not zstd) and deletes
/// backups older than `retention`. The newest is always kept. The master
/// key is never uploaded.
///
/// The name is `wall_ms`, or one more than the largest name in `keystore/`
/// when the clock reads earlier (#1638): restore opens the largest name, so
/// a clock that stepped back must not file a later keyset under a smaller
/// one. Such a clock may also read before the last backup, and then cannot
/// tell how long ago that was: a backup is due at once, and the intervals
/// after it are measured from this clock.
// Keep the loaded source and keystore explicit; no per-backup key loader.
#[allow(clippy::too_many_arguments)]
pub async fn ship_keystore(
    env: &Env,
    remote: &Remote,
    data: &Path,
    state: &mut ShipState,
    wall_ms: u64,
    retention: Duration,
    nonce: [u8; 24],
    source: &KeySource,
    keystore: &Arc<kronik_privacy::keystore::Keystore>,
) -> Result<ShipReport, ShipError> {
    cluster::require_single(remote).await?;
    backup_keystore(
        env, remote, data, state, wall_ms, retention, nonce, source, keystore,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn backup_keystore(
    env: &Env,
    remote: &Remote,
    data: &Path,
    state: &mut ShipState,
    wall_ms: u64,
    retention: Duration,
    nonce: [u8; 24],
    source: &KeySource,
    keystore: &Arc<kronik_privacy::keystore::Keystore>,
) -> Result<ShipReport, ShipError> {
    let mut report = ShipReport::default();
    let wrapped = source.wrapped_bytes()?;
    if let Some(bytes) = &wrapped {
        let hash = blake3::hash(bytes).to_hex().to_string();
        if state.wrapped_hash.as_deref() != Some(&hash) {
            remote.put("wrapped/current.wrapped", bytes.clone()).await?;
            state.wrapped_hash = Some(hash);
            state.save(data)?;
            report.objects += 1;
            report.bytes += bytes.len() as u64;
        }
    }
    let revision = current_keystore_revision(env, data, keystore).await?;
    let (listed, _) = remote.list("keystore").await?;
    let mut names: Vec<u64> = listed
        .iter()
        .filter_map(|n| n.strip_suffix(".bin")?.parse().ok())
        .collect();
    // A clock that reads before the last backup is as good as a day past it.
    let since = state
        .keystore_backup_ms
        .map(|t| wall_ms.checked_sub(t).unwrap_or(u64::MAX));
    let changed = state.keystore_revision != Some(revision);
    let interval_ok = state.keystore_revision.is_none()
        || since.is_none_or(|s| s >= KEYSTORE_BACKUP_MIN_INTERVAL.as_millis() as u64);
    let daily_due = since.is_some_and(|s| s >= KEYSTORE_BACKUP_DAILY.as_millis() as u64);
    let missing = state
        .keystore_name
        .is_some_and(|last| !names.contains(&last));
    if (changed && interval_ok) || daily_due || missing {
        let name = names
            .iter()
            .max()
            .map_or(wall_ms, |&newest| wall_ms.max(newest.saturating_add(1)));
        let store = keystore.clone();
        let blob = env
            .blocking("keystore-backup-export", move || {
                store.export_backup(nonce).map_err(ShipError::Keystore)
            })
            .await
            .ok_or_else(|| {
                ShipError::Io(std::io::Error::other("keystore export work was dropped"))
            })??;
        report.bytes += blob.len() as u64;
        report.objects += 1;
        // The .bin commits its pair: an interrupted wrapper upload cannot
        // publish a backup without the ciphertext needed to open it.
        if let Some(bytes) = &wrapped {
            remote
                .put(&format!("keystore/{name}.wrapped"), bytes.clone())
                .await?;
            report.objects += 1;
            report.bytes += bytes.len() as u64;
        }
        remote.put(&format!("keystore/{name}.bin"), blob).await?;
        names.push(name);
        state.keystore_backup_ms = Some(wall_ms);
        state.keystore_name = Some(name);
        state.keystore_revision = Some(revision);
        state.save(data)?;
        tracing::info!(wall_ms, backup = name, "shipped a keystore backup");
    }
    names.sort_unstable();
    let Some(&newest) = names.last() else {
        return Ok(report);
    };
    let cutoff = wall_ms.saturating_sub(retention.as_millis() as u64);
    // ponytail: a backup's age is its name, so one named ahead of a clock
    // that stepped back stays until the clock is `retention` past its name;
    // age backups by the store's last-modified time if that wait matters.
    for w in names {
        if w < cutoff && w != newest {
            // An object gone already (a lifecycle rule) is the state wanted.
            remote.delete_object(&format!("keystore/{w}.bin")).await?;
            if wrapped.is_some() {
                remote
                    .delete_object(&format!("keystore/{w}.wrapped"))
                    .await?;
            }
            report.deleted += 1;
        }
    }
    Ok(report)
}

/// Holds retention at what the bucket has, by `<data>/ship.json`, before the
/// node's first round (ADR 0084): the bucket may be out of reach then. A state
/// that cannot be read stalls the shipper, so it holds the whole log.
pub fn hold_log(node: &kronik_sched::Node, data: &Path, branch: &str) {
    let through = ShipState::load(data)
        .and_then(|state| state.through(data, branch))
        .unwrap_or(0);
    node.ship_hold().set(through, node.env().clock.wall_ms());
}

/// Ships every `interval` until the node stops (a task of `kronik serve`
/// when `[ship] enabled`), and moves the node's hold (set by [`hold_log`])
/// with what the bucket has. The shipper must not keep the node alive.
#[allow(clippy::too_many_arguments)]
pub async fn ship_loop(
    env: Env,
    remote: Remote,
    data: PathBuf,
    branch: String,
    interval: Duration,
    source: Arc<KeySource>,
    keystore: Arc<kronik_privacy::keystore::Keystore>,
    node: Weak<kronik_sched::Node>,
) {
    loop {
        if let Err(error) = cluster::require_single(&remote).await {
            tracing::warn!(
                code = error.code(),
                "cannot verify single-shard ship target"
            );
            env.clock.sleep(interval).await;
            continue;
        }
        let mut state = match ShipState::load(&data) {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(
                    code = error.code(),
                    "shipping state unavailable; sidecar stalled"
                );
                env.clock.sleep(interval).await;
                continue;
            }
        };
        let mut reload = false;
        let round_ms = env.clock.wall_ms();
        match ship_round(
            &env,
            &remote,
            &data,
            &branch,
            &mut state,
            Source::Single(Some(&node)),
            &|_| Ok(()),
        )
        .await
        {
            Ok(r) if r.objects + r.deleted > 0 => {
                tracing::info!(
                    objects = r.objects,
                    bytes = r.bytes,
                    deleted = r.deleted,
                    "shipped"
                );
            }
            Ok(_) => {}
            Err(error) => {
                // A local directory names nothing secret; a store's text may
                // echo credentials, so it is never logged (m28 review M9).
                tracing::warn!(
                    code = error.code(),
                    target = error.target_dir().map(|d| d.display().to_string()),
                    hint = error.hint(),
                    "shipping failed; retrying next round"
                );
                reload = true;
            }
        }
        if reload {
            state = match ShipState::load(&data) {
                Ok(state) => state,
                Err(error) => {
                    tracing::warn!(
                        code = error.code(),
                        "shipping state unavailable; sidecar stalled"
                    );
                    env.clock.sleep(interval).await;
                    continue;
                }
            };
        }
        // What is durable in the bucket may go, also after a round that
        // stopped midway; only a whole one has caught up, with what the node
        // had when it started.
        let Some(live) = node.upgrade() else {
            return;
        };
        match state.through(&data, &branch) {
            Ok(through) if reload => live.ship_hold().advance(through),
            Ok(through) => live.ship_hold().set(through, round_ms),
            Err(error) => tracing::warn!(
                code = error.code(),
                "the log cannot be listed; the ship hold stays where it is"
            ),
        }
        drop(live);
        let nonce = match env.random_bytes() {
            Ok(nonce) => nonce,
            Err(error) => {
                tracing::warn!(
                    code = "entropy",
                    %error,
                    "keystore backup failed; retrying next round"
                );
                env.clock.sleep(interval).await;
                continue;
            }
        };
        let retention = Duration::from_millis(kronik_sched::keystore_retention_ms(&data));
        match backup_keystore(
            &env,
            &remote,
            &data,
            &mut state,
            env.clock.wall_ms(),
            retention,
            nonce,
            &source,
            &keystore,
        )
        .await
        {
            Ok(r) if r.objects + r.deleted > 0 => {
                tracing::info!(
                    objects = r.objects,
                    deleted = r.deleted,
                    "keystore backup round"
                );
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(
                code = e.code(),
                target = e.target_dir().map(|d| d.display().to_string()),
                hint = e.hint(),
                "keystore backup failed; retrying next round"
            ),
        }
        env.clock.sleep(interval).await;
    }
}

/// What a restore installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RestoreReport {
    pub snapshot_lsn: Lsn,
    pub snapshot_id: String,
    pub state_hash: String,
    pub segments: usize,
    pub log_first_lsn: Lsn,
    /// The last LSN of the restored log: the newest record in the bucket's
    /// segments, and the LSN `kronik serve` applies the log through.
    pub log_last_lsn: Lsn,
    /// Snapshots newer than [`RestoreReport::log_last_lsn`] were not
    /// installed, because the bucket's log does not reach them. Empty when
    /// the newest snapshot was restored.
    pub snapshots_skipped: Vec<Lsn>,
    pub components: usize,
    /// The name of the keystore backup installed into `keys/keystore.db`
    /// (`keystore/<name>.bin`): the wall time it was shipped at, or larger
    /// when the shipper's clock had stepped back (see [`ship_keystore`]).
    /// `None` when the bucket had no backup, or with `--without-keystore`. A backup that is there but can't be
    /// installed fails the restore.
    #[serde(default)]
    pub keystore_backup_ms: Option<u64>,
    /// `installed`, `none_in_bucket`, or `skipped` (`--without-keystore`).
    pub keystore: &'static str,
    /// With `--allow-missing-keys`: the subjects whose sealed values have
    /// no key in the installed keystore and stay unreadable.
    pub keys_missing: Vec<String>,
    /// The blobs the restored state and log reference (ADR 0122 §5).
    pub blobs: BlobRestore,
    /// Where this install set aside the destination's local forks, if any.
    #[serde(skip)]
    pub fork_archive: Option<PathBuf>,
}

/// `kronik restore` (m6-storage §6): the newest remote snapshot, every
/// remote segment and component into `data`, then the snapshot installed
/// as the branch's state. The daemon must not run on `data`; an existing
/// `state.db` is refused unless `force`.
/// What a restore does with the bucket's privacy keystore backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreMode {
    /// Install the newest backup; refuse when a sealed value's key is
    /// missing from it (`KEYSTORE_INCOMPLETE`).
    Require,
    /// Install the newest backup even when it lacks some keys
    /// (`--allow-missing-keys`): those subjects' sealed values stay
    /// unreadable and are listed; every other subject's stay readable.
    AllowMissingKeys,
    /// Install no backup (`--without-keystore`): every sealed value of
    /// every subject stays unreadable.
    Without,
}

/// The directory that `held` locks must still be the one `data` names.
pub fn directory_identity(
    data: &Path,
    held: &kronik_privacy::key_source::DataOwnership,
) -> Result<(), ShipError> {
    let descriptor = held.directory_resource().metadata()?;
    let named = std::fs::metadata(data)?;
    if !descriptor.is_dir() || (descriptor.dev(), descriptor.ino()) != (named.dev(), named.ino()) {
        return Err(ShipError::Restore(
            "the locked destination directory was replaced".into(),
        ));
    }
    Ok(())
}

/// The file a restore leaves in the branch directory, with the last LSN of
/// the restored log (`through_lsn`): the next `kronik serve` records a
/// system `AuditEvent` `restore` from it, then deletes it (M28 review H4:
/// a restore is a mutation, and LSNs after it repeat ones an audit sink
/// has already seen).
pub const RESTORE_MARKER: &str = "restored.json";

/// Restores a branch from `remote` into `data`. `allow_missing_blobs` is
/// `--allow-missing-blobs` ([`RootPhase::allow_missing_blobs`]). `fault`
/// runs before each step of moving the staged restore into place, between
/// moving a live directory aside and replacing it (`log-aside`, `sql-aside`,
/// `snapshot-aside`, `blobs-aside`), and once after (`committed`), so tests
/// can interrupt it there; production passes a no-op.
// The normal restore parameters plus one deterministic fault-injection seam.
#[allow(clippy::too_many_arguments)]
pub async fn restore(
    remote: &Remote,
    data: &Path,
    branch: &str,
    force: bool,
    env: &Env,
    keys: &Keys,
    mode: KeystoreMode,
    allow_missing_blobs: bool,
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<RestoreReport, ShipError> {
    validate_restore_branch(branch)?;
    restore_inner(
        remote,
        data,
        branch,
        force,
        env,
        keys,
        mode,
        allow_missing_blobs,
        fault,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn restore_inner(
    remote: &Remote,
    data: &Path,
    branch: &str,
    force: bool,
    env: &Env,
    keys: &Keys,
    mode: KeystoreMode,
    allow_missing_blobs: bool,
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<RestoreReport, ShipError> {
    // The directories this restore may create, innermost first: a refusal
    // removes them again, so "nothing was written" holds for a destination
    // that did not exist.
    let created: Vec<PathBuf> = std::iter::once(data.join("keys"))
        .chain(data.ancestors().map(Path::to_path_buf))
        .take_while(|d| !d.exists())
        .collect();
    std::fs::create_dir_all(data)?;
    let ownership = kronik_privacy::key_source::lock_data(data)?;
    if data.join("branches").join(branch).join("state.db").exists() && !force {
        return Err(already_holds_state(data));
    }
    // One process, one authority: the root phase and the owner's phase run
    // here in the order they would run across a privilege drop.
    let phase = match root_phase(remote, data, env, keys, mode).await {
        Ok(phase) => phase.allow_missing_blobs(allow_missing_blobs),
        Err(e) => {
            // Empty only: never anything else that appeared meanwhile.
            for d in &created {
                let _ = std::fs::remove_dir(d);
            }
            return Err(e);
        }
    };
    restore_staged(
        remote, data, branch, force, env, phase, &ownership, &created, fault,
    )
    .await
}

fn already_holds_state(data: &Path) -> ShipError {
    ShipError::NotEmpty(data.to_path_buf())
}

/// What a restore does with the authority of its caller, which on a nonroot
/// installation is root: the master key (from a file or a KMS provider that
/// only root may use) and the keystore backup, decrypted to check that it can
/// be installed. Nothing is written, and nothing in the data directory is
/// opened but the envelope of a KMS source, which is read by name. Of the
/// bucket it handles the wrapped key of a KMS source (one JSON document), the
/// newest keystore backup (an authenticated blob) and the names of the
/// backups, parsed as numbers; manifests, segments, snapshots and components
/// are left to [`restore_as_owner`]. The key stays in the protected memory of
/// [`kronik_privacy::MasterKey`], so that it can be carried across a drop of
/// privileges; everything else needs no authority at all.
pub struct RootPhase {
    /// The key, when the source gave one. A restore needs no key unless a
    /// keystore backup or the snapshot's secret store does, so a source that
    /// could not be read is kept as it is for the moment it is needed.
    master: Option<Result<kronik_privacy::MasterKey, KeySourceError>>,
    wrapped: Option<(PathBuf, Vec<u8>)>,
    keystore: Result<Arc<KeystoreBackup>, &'static str>,
    snapshot_limit: Lsn,
    shard_head: Option<Lsn>,
    mode: KeystoreMode,
    /// The stores of the data directory are checked against the key before
    /// anything is downloaded (a KMS source, or a backup to install), not once
    /// the snapshot is known to hold a secret store.
    check_stores_first: bool,
    /// `--allow-missing-blobs`.
    allow_missing_blobs: bool,
}

impl RootPhase {
    /// `--allow-missing-blobs` (ADR 0122 §5): install even when blobs are
    /// missing from the bucket or fail their check. They are listed in the
    /// report, and the node reads them as `BLOB_MISSING`.
    pub fn allow_missing_blobs(mut self, allow: bool) -> RootPhase {
        self.allow_missing_blobs = allow;
        self
    }
}

/// Where the root phase of a restore reads the bucket (see [`root_phase_from`]).
pub enum Bucket<'a> {
    /// Any remote, through its object store.
    Remote(&'a Remote),
    /// A `file://` bucket, by descriptor (see [`Bucket::local`]).
    Local(kronik_privacy::owned_tree::Dir),
}

/// The largest objects the root phase reads from a bucket, local or remote,
/// into root's memory: a keystore backup, and a wrapped key (a small JSON
/// document).
const KEYSTORE_MAX_BYTES: u64 = 4 << 30;
const WRAPPED_MAX_BYTES: u64 = 1 << 20;

impl Bucket<'static> {
    /// The `file://` bucket at `path`, as a process with root's authority
    /// reads a bucket that another user may own (a nonroot installation's
    /// `/var/lib/kronik-ship` is the service user's): reached from `/` by
    /// descriptor without following a symbolic link anywhere, and never
    /// created. Below it, a directory is never a link nor on another file
    /// system, and an object is read only as a regular file with one link,
    /// never a FIFO, a socket or a device: by path, object_store's local store
    /// follows links, which could stand for a file that only root may read,
    /// and opens a FIFO, which hangs the restore. The directories on the way
    /// may be anyone's: with no link followed, a directory of the bucket's
    /// owner leads only to more of that owner's files, which is what a bucket
    /// is.
    pub fn local(path: &Path) -> Result<Bucket<'static>, ShipError> {
        kronik_privacy::owned_tree::Dir::open_absolute(
            path,
            kronik_privacy::owned_tree::Ancestors::Any,
            None,
        )
        .map(Bucket::Local)
        .map_err(|e| ShipError::Restore(format!("the bucket {}: {e}", path.display())))
    }
}

impl Bucket<'_> {
    /// [`Remote::check`]: the bucket can be listed. A local bucket lists its
    /// directory by descriptor, reading no entry.
    pub async fn check(&self) -> Result<(), ShipError> {
        match self {
            Bucket::Remote(remote) => remote.check().await,
            Bucket::Local(root) => root
                .entries()
                .map(|_| ())
                .map_err(|e| ShipError::Restore(format!("the bucket: {e}"))),
        }
    }

    /// The directory of the object `rel` and its name, or `None` when a
    /// directory on the way is missing.
    fn local_parent<'r>(
        root: &kronik_privacy::owned_tree::Dir,
        rel: &'r str,
    ) -> Result<Option<(kronik_privacy::owned_tree::Dir, &'r str)>, ShipError> {
        let mut parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
        let name = parts
            .pop()
            .ok_or_else(|| ShipError::Restore(format!("{rel:?} names no object")))?;
        let mut dir = root.try_clone()?;
        for part in parts {
            dir = match dir.open_dir(std::ffi::OsStr::new(part)) {
                Ok(next) => next,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(ShipError::Restore(format!("the bucket's {rel}: {e}"))),
            };
        }
        Ok(Some((dir, name)))
    }

    /// The object `rel`, or `None` when there is none; at most `max` bytes,
    /// from a remote bucket as from a local one (#1631).
    async fn get(&self, rel: &str, max: u64) -> Result<Option<Vec<u8>>, ShipError> {
        match self {
            Bucket::Remote(remote) => match remote.get_bounded(rel, max).await {
                Ok(bytes) => Ok(Some(bytes)),
                Err(ShipError::Store(object_store::Error::NotFound { .. })) => Ok(None),
                Err(e) => Err(e),
            },
            Bucket::Local(root) => {
                let Some((dir, name)) = Self::local_parent(root, rel)? else {
                    return Ok(None);
                };
                match dir.read_regular(std::ffi::OsStr::new(name), max) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(ShipError::Restore(format!("the bucket's {rel}: {e}"))),
                }
            }
        }
    }

    /// The names of the objects directly under `rel/` (none when it is missing).
    async fn list(&self, rel: &str) -> Result<Vec<String>, ShipError> {
        match self {
            Bucket::Remote(remote) => Ok(remote.list(rel).await?.0),
            Bucket::Local(root) => {
                let Some((parent, name)) = Self::local_parent(root, rel)? else {
                    return Ok(Vec::new());
                };
                let dir = match parent.open_dir(std::ffi::OsStr::new(name)) {
                    Ok(dir) => dir,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                    Err(e) => return Err(ShipError::Restore(format!("the bucket's {rel}: {e}"))),
                };
                Ok(dir
                    .entries()
                    .map_err(|e| ShipError::Restore(format!("the bucket's {rel}: {e}")))?
                    .into_iter()
                    .filter(|(_, kind)| *kind == kronik_privacy::owned_tree::Kind::File)
                    .filter_map(|(name, _)| name.into_string().ok())
                    .collect())
            }
        }
    }
}

/// The part of a restore that needs the caller's authority (see [`RootPhase`]).
pub async fn root_phase(
    remote: &Remote,
    data: &Path,
    env: &Env,
    keys: &Keys,
    mode: KeystoreMode,
) -> Result<RootPhase, ShipError> {
    root_phase_from(&Bucket::Remote(remote), data, env, keys, mode).await
}

/// [`root_phase`], reading the bucket through `bucket`: a restore that runs
/// as root into another user's installation reads a `file://` bucket with
/// [`Bucket::local`].
pub async fn root_phase_from(
    bucket: &Bucket<'_>,
    data: &Path,
    env: &Env,
    keys: &Keys,
    mode: KeystoreMode,
) -> Result<RootPhase, ShipError> {
    // The keystore backup is checked before anything is downloaded, so a
    // missing or wrong key fails fast (m8-privacy §10).
    let mut wrapped = None;
    let mut check_stores_first = false;
    let master = if keys.source.is_kms() {
        let bytes = match bucket
            .get("wrapped/current.wrapped", WRAPPED_MAX_BYTES)
            .await?
        {
            Some(bytes) => bytes,
            None => {
                let backups = bucket.list("keystore").await?;
                let wall = backups
                    .iter()
                    .filter_map(|n| n.strip_suffix(".bin")?.parse::<u64>().ok())
                    .max()
                    .ok_or_else(|| {
                        ShipError::Restore("no wrapped master key in the bucket".into())
                    })?;
                bucket
                    .get(&format!("keystore/{wall}.wrapped"), WRAPPED_MAX_BYTES)
                    .await?
                    .ok_or_else(|| {
                        ShipError::Restore(format!(
                            "the bucket has no wrapped master key for keystore backup {wall}"
                        ))
                    })?
            }
        };
        Wrapped::parse(&bytes, keys)?;
        let master = kronik_privacy::key_source::unwrap_envelope(env, keys, &bytes).await?;
        // On a forced restore the target's envelope is never silently replaced
        // with a different seed, even when both use the configured provider.
        let target = keys.envelope_path(data)?;
        if kronik_privacy::key_source::exists_in(data, &target)? {
            let old = kronik_privacy::key_source::read_envelope_in(data, &target)?;
            let old = kronik_privacy::key_source::unwrap_envelope(env, keys, &old).await?;
            if !master.same_key(&old) {
                return Err(ShipError::Key(kronik_privacy::PrivacyError::KeyMismatch(
                    "the restored envelope differs from the destination's master key".into(),
                )));
            }
        }
        wrapped = Some((target, bytes));
        check_stores_first = true;
        Some(Ok(master))
    } else if mode != KeystoreMode::Without {
        let backups = bucket.list("keystore").await?;
        let has_backup = backups.iter().any(|n| {
            n.strip_suffix(".bin")
                .is_some_and(|n| n.parse::<u64>().is_ok())
        });
        match KeySource::load_master(env, keys.clone(), data).await {
            Ok(master) => {
                check_stores_first = has_backup;
                Some(Ok(master))
            }
            // Needed now: the backup cannot be decrypted without it.
            Err(e) if has_backup => return Err(e.into()),
            // Needed only if the snapshot turns out to hold a secret store.
            Err(e) => Some(Err(e)),
        }
    } else {
        None
    };
    let keystore = check_keystore_backup(
        bucket,
        master.as_ref().and_then(|m| m.as_ref().ok()),
        mode == KeystoreMode::Without,
    )
    .await?;
    Ok(RootPhase {
        master,
        wrapped,
        keystore,
        mode,
        check_stores_first,
        allow_missing_blobs: false,
        snapshot_limit: Lsn::MAX,
        shard_head: None,
    })
}

/// The rest of a restore, run by the data directory's owner under the lock
/// that was taken before the drop: it downloads into `.restore` inside the
/// data directory, checks the stores against the key, imports the keystore and
/// moves everything into place. It needs no authority beyond the owner's, and
/// it refuses a directory that is no longer the one that was locked.
pub async fn restore_as_owner(
    remote: &Remote,
    data: &Path,
    branch: &str,
    force: bool,
    env: &Env,
    phase: RootPhase,
    ownership: &kronik_privacy::key_source::DataOwnership,
) -> Result<RestoreReport, ShipError> {
    validate_restore_branch(branch)?;
    directory_identity(data, ownership)?;
    // Only `keys` can be new: the directory itself was locked, so it was there.
    let created: Vec<PathBuf> = std::iter::once(data.join("keys"))
        .take_while(|d| !d.exists())
        .collect();
    let result = restore_staged(
        remote,
        data,
        branch,
        force,
        env,
        phase,
        ownership,
        &created,
        &|_| Ok(()),
    )
    .await;
    directory_identity(data, ownership)?;
    result
}

#[allow(clippy::too_many_arguments)]
async fn restore_staged(
    remote: &Remote,
    data: &Path,
    branch: &str,
    force: bool,
    env: &Env,
    phase: RootPhase,
    ownership: &kronik_privacy::key_source::DataOwnership,
    created: &[PathBuf],
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<RestoreReport, ShipError> {
    let branch_dir = data.join("branches").join(branch);
    if branch_dir.join("state.db").exists() && !force {
        return Err(already_holds_state(data));
    }
    // Everything is downloaded, checked and written in a staging directory
    // first: a restore that fails there leaves the data directory as it was,
    // and moving the result into place is only renames (install_staged).
    // One DATA phase retains the real root owner and stage readset until install.
    let keystore_restore = ownership.begin_keystore_restore().map_err(ShipError::Key)?;
    let stage = data.join(".restore");
    // The stage holds the only copy of a live tree: it stays, and the next
    // restore puts that tree back before it deletes anything.
    let kept_aside = |what: String, kind| {
        ShipError::KeptAside(std::io::Error::new(
            kind,
            format!(
                "{what}: the previous tree is kept in {}",
                stage.join(PREVIOUS).display()
            ),
        ))
    };
    if stage.exists() {
        // An earlier restore killed between moving a live tree aside and
        // replacing it left the only copy of that tree here.
        put_back(data, &stage).map_err(|back| kept_aside(back.to_string(), back.kind()))?;
        std::fs::remove_dir_all(&stage)?;
    }
    let staged =
        stage_after_keys(remote, data, &stage, branch, env, phase, &keystore_restore).await;
    // Whether a staged tree has taken a live name: a failure after that
    // leaves a directory that is no longer the one that served (#1532).
    let replaced = std::cell::Cell::new(false);
    let result = match staged {
        Ok(s) => install_staged(
            data,
            &stage,
            branch,
            &branch_dir,
            s,
            keystore_restore,
            &replaced,
            fault,
        ),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&stage);
            // Empty only: never anything else that appeared meanwhile.
            for d in created {
                let _ = std::fs::remove_dir(d);
            }
            Err(e)
        }
    };
    if let Err(e) = &result
        && let Err(back) = put_back(data, &stage)
    {
        return Err(kept_aside(format!("{e}; {back}"), back.kind()));
    }
    let _ = std::fs::remove_dir_all(&stage);
    match result {
        Err(ShipError::Io(e)) if replaced.get() => Err(ShipError::Replaced(e)),
        result => result,
    }
}

/// Where in the stage an install moves a live directory before the staged
/// one takes its name (#1372).
const PREVIOUS: &str = "previous";

/// The name in `<stage>/previous` of the live directory `to`: its path
/// below `data`, with `%` and `/` escaped so that it is one component.
fn aside_name(data: &Path, to: &Path) -> std::io::Result<String> {
    to.strip_prefix(data)
        .ok()
        .and_then(Path::to_str)
        .map(|r| r.replace('%', "%25").replace('/', "%2F"))
        .ok_or_else(|| {
            std::io::Error::other(format!("{} is not in the data directory", to.display()))
        })
}

/// Moves each live directory that an install moved aside into
/// `<stage>/previous` back to its name, when the staged tree did not take
/// that name (a failure or a kill between the two renames). One whose name
/// is taken was replaced, and goes with the stage. A link at `stage` or
/// `<stage>/previous` is not followed.
fn put_back(data: &Path, stage: &Path) -> std::io::Result<()> {
    let previous = stage.join(PREVIOUS);
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if !is_dir(stage) || !is_dir(&previous) {
        return Ok(());
    }
    for entry in std::fs::read_dir(&previous)? {
        let entry = entry?;
        let name = entry.file_name();
        let rel = name
            .to_str()
            .map(|n| PathBuf::from(n.replace("%2F", "/").replace("%25", "%")))
            .filter(|r| {
                r.components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
            })
            .ok_or_else(|| std::io::Error::other(format!("{name:?} in {}", previous.display())))?;
        let live = data.join(rel);
        let back = || -> std::io::Result<()> {
            if live.try_exists()? {
                return Ok(());
            }
            let parent = live.parent().unwrap_or(data);
            std::fs::create_dir_all(parent)?;
            std::fs::rename(entry.path(), &live)?;
            sync_path(parent)
        };
        back().map_err(|e| {
            std::io::Error::new(e.kind(), format!("putting back {}: {e}", live.display()))
        })?;
    }
    Ok(())
}

/// What [`stage_after_keys`] downloaded and checked.
struct Staged {
    m: Manifest,
    segments: Vec<String>,
    components: Vec<String>,
    keystore: &'static str,
    /// `--without-keystore`: the data directory's keystore is removed.
    without_keystore: bool,
    keystore_backup_ms: Option<u64>,
    keystore_master: Option<kronik_privacy::MasterKey>,
    keys_missing: Vec<String>,
    /// The last LSN of the staged log (0 when the bucket has no segments).
    through_lsn: Lsn,
    /// Snapshots newer than `through_lsn`; their records are not in the bucket.
    snapshots_skipped: Vec<Lsn>,
    wrapped_path: Option<PathBuf>,
    blobs: BlobRestore,
}

/// What the keystore step needs from the staged log and snapshot.
struct KeystoreStep {
    backup: Result<Arc<KeystoreBackup>, &'static str>,
    needed: kronik_store::db::SubjectKeys,
    erasures: Vec<(String, u32, u64)>,
    allow: bool,
    /// Subjects' blobs staged, to check with their keys (identity, sealed
    /// frames) once the backup is imported.
    blobs: Vec<(kronik_blob::BlobMeta, PathBuf)>,
    /// Every (subject, key version) that a restored blob reference names,
    /// staged or not (M26 §9.6): its key must be in the backup, or the
    /// subject erased through that version.
    blob_keys: BTreeSet<(String, u32)>,
}

/// What the keystore step decided.
struct KeystoreStaged {
    status: &'static str,
    backup_ms: Option<u64>,
    missing: Vec<String>,
    master: Option<kronik_privacy::MasterKey>,
}

/// Everything after the key phase: the downloads into `stage`, the checks of
/// the stores against the key, the keystore step and the copies that make the
/// move into place only renames.
async fn stage_after_keys(
    remote: &Remote,
    data: &Path,
    stage: &Path,
    branch: &str,
    env: &Env,
    phase: RootPhase,
    keystore_restore: &kronik_privacy::keystore::KeystoreRestore,
) -> Result<Staged, ShipError> {
    let RootPhase {
        master,
        wrapped,
        keystore,
        mode,
        check_stores_first,
        allow_missing_blobs,
        snapshot_limit,
        shard_head,
    } = phase;
    let (master, deferred) = match master {
        Some(Ok(master)) => (Some(master), None),
        Some(Err(why)) => (None, Some(why)),
        None => (None, None),
    };
    // The stores of the data directory against the key: here, by the owner of
    // the directory, and before anything is downloaded when the key was
    // needed for the backup or the envelope.
    if check_stores_first && let Some(master) = &master {
        kronik_privacy::key_source::validate_staged_stores(master, &data.join("keys"))?;
    }
    let wrapped_path = if let Some((path, bytes)) = wrapped {
        kronik_privacy::key_source::write_envelope(
            env,
            &stage.join("master.wrapped"),
            &bytes,
            true,
        )?;
        Some(path)
    } else {
        None
    };
    let mut needed = kronik_store::db::SubjectKeys::new();
    let mut erasures: Vec<(String, u32, u64)> = Vec::new();
    // The components the segments' deployment records name (m6-storage §6
    // step 3): a deployment after the snapshot is in the log only.
    let mut deployed: BTreeSet<String> = BTreeSet::new();
    let log = stage.join("log");
    std::fs::create_dir_all(&log)?;
    let mut segments = Vec::new();
    // The last LSN the staged log reaches; a snapshot past it is unusable.
    let mut through_lsn: Lsn = 0;
    // Every blob the staged log references (ADR 0122 §5).
    let mut blob_refs: BTreeMap<String, kronik_proto::log::v1::BlobRef> = BTreeMap::new();
    let mut objects = remote.segment_starts(branch).await?;
    if shard_head.is_none()
        && let Some(window) = remote
            .segment_window(&format!("{branch}/segment-window.json"))
            .await?
    {
        window.select(&mut objects)?;
    }
    // Only the highest segment is the active one, whose torn tail `kronik
    // serve` truncates. Bytes after the last record of any earlier, closed
    // segment are damage: startup would refuse the log (#1531).
    let active = objects.last().copied();
    if let (Some(head), Some(start)) = (shard_head, active)
        && start > head
    {
        return Err(ShipError::Damaged(format!(
            "segment {start} starts beyond published lsn {head}"
        )));
    }
    for start in objects {
        if !segments.is_empty() && start != through_lsn + 1 {
            return Err(ShipError::LogShort(format!(
                "the bucket's log is not continuous: a segment starts at lsn {start}, expected {}",
                through_lsn + 1
            )));
        }
        let seg = kronik_log::segment_name(start);
        let rel = format!("{branch}/segments/{seg}.zst");
        // Held whole for the scan below, so it is bounded (#1631).
        let bytes = get_decoded(remote, &rel, segment_max_bytes(), Vec::new())
            .await?
            .out;
        let allow_tail = shard_head.is_none() && Some(start) == active;
        let mut published_len = bytes.len();
        let mut unpublished_erasure = None;
        kronik_log::scan_segment_image(&bytes, branch, start, 0, Lsn::MAX, allow_tail, |mut c| {
            if Some(start) == active && shard_head.is_some_and(|head| c.lsn > head) {
                published_len = published_len.min(c.pos.offset as usize);
                if matches!(c.record, kronik_proto::Record::Erasure(_)) {
                    unpublished_erasure = Some(c.lsn);
                }
                return Ok(());
            }
            through_lsn = through_lsn.max(c.lsn);
            if let kronik_proto::Record::Erasure(e) = &c.record {
                let wall = e.audit.as_ref().map_or(0, |a| a.wall_time_ms);
                erasures.push((e.subject.clone(), e.key_version, wall));
            }
            note_deployment_hashes(&c.record, &mut deployed)?;
            for r in kronik_proto::blobs::refs(&c.record) {
                blob_refs.entry(r.hash.clone()).or_insert_with(|| r.clone());
            }
            kronik_proto::sealables::record_mut(
                &mut c.record,
                &mut kronik_store::db::note_sealed(&mut needed),
            );
            Ok::<_, kronik_log::LogError>(())
        })
        .map_err(|e| ShipError::Damaged(format!("segment {seg}: {e}")))?;
        if let Some(lsn) = unpublished_erasure {
            return Err(ShipError::Restore(format!(
                "published position {through_lsn} predates erasure at lsn {lsn}"
            )));
        }
        std::fs::write(log.join(&seg), &bytes[..published_len])?;
        segments.push(seg);
    }
    // 2. Only now do we know which snapshot directories the log reaches.
    let local = kronik_log::segment_starts(&log)?;
    let RestoreSnapshots {
        newest: (base, m),
        older,
        skipped,
    } = restore_snapshots(
        remote,
        branch,
        &log,
        &local,
        through_lsn.min(snapshot_limit),
    )
    .await?;
    if !skipped.is_empty() {
        tracing::warn!(
            taking = m.lsn,
            skipped = ?skipped,
            "the newest snapshot is past the log; restoring the newest covered one"
        );
    }
    let first = local.first().copied().unwrap_or(through_lsn + 1);
    if first > m.lsn + 1 {
        return Err(ShipError::Restore(format!(
            "the bucket's log starts at lsn {first}, after the snapshot at {}",
            m.lsn
        )));
    }
    // Staged as the whole snapshot tree that the install puts in place (#1630).
    let snap = stage.join("snapshots").join(format!("{:020}", m.lsn));
    let listed = download_snapshot(remote, &snap, &base, &m).await?;
    if mode != KeystoreMode::Without && snap.join("secrets.db").exists() {
        // The snapshot holds a secret store, so the key is needed after all.
        match (&master, deferred) {
            (Some(master), _) if !check_stores_first => {
                kronik_privacy::key_source::validate_staged_stores(master, &data.join("keys"))?;
            }
            (None, Some(why)) => return Err(why.into()),
            _ => {}
        }
    }
    // Validate the snapshot's encrypted secret store before touching the target.
    if let Some(master) = &master {
        master.validate_stores(&snap).map_err(ShipError::Key)?;
    }
    // The snapshot's state: sealed values whose records retention deleted.
    for ((subject, _), sample) in kronik_store::snapshot::sealed_keys(&snap)
        .map_err(|e| ShipError::Restore(format!("the snapshot's state.db: {e}")))?
    {
        kronik_store::db::note_key(&mut needed, &subject, &sample);
    }
    // The blobs: downloaded into the stage and checked without keys; a
    //    subject's blob also with its keys in the keystore step.
    let (mut blob_report, keyed) =
        blobs::stage(remote, stage, &snap, listed, &blob_refs, &erasures).await?;
    // The keys every subject's blob reference names (M26 §9.6): the log's
    // and the staged ones (the snapshot's index among them).
    let blob_keys: BTreeSet<(String, u32)> = blob_refs
        .values()
        .filter_map(|r| Some((r.subject.clone()?, r.key_version)))
        .chain(
            keyed
                .iter()
                .filter_map(|(meta, _)| Some((meta.subject.clone()?, meta.key_version))),
        )
        .collect();
    // 3. The keystore: the backup, with the log's erasures applied again,
    //    must hold every key a sealed value needs.
    let step = KeystoreStep {
        backup: keystore,
        needed,
        erasures,
        allow: mode == KeystoreMode::AllowMissingKeys,
        blobs: keyed,
        blob_keys,
    };
    let KeystoreStaged {
        status: keystore,
        backup_ms: keystore_backup_ms,
        master: keystore_master,
        missing: keys_missing,
    } = stage_keystore(keystore_restore, step, &mut blob_report)?;
    let blob_report = blobs::finish(blob_report, allow_missing_blobs)?;
    // A rebase switch after the snapshot whose base is before it: the first
    // start rebuilds the shadow from a snapshot at or before that base
    // (docs/design/m13-rebase.md section 6).
    if let Some((base, o)) = &older {
        let dir = stage.join("snapshots").join(format!("{:020}", o.lsn));
        download_snapshot(remote, &dir, base, o).await?;
    }
    // 4. Components: the ones the snapshot's deployments and the segments'
    //    deployments name, and no others (m6-storage §6 step 3). An object
    //    under code/ that no deployment names is not installed; a
    //    component a deployment names that the bucket does not hold fails
    //    the restore here, before anything moves into place.
    let code = stage.join("code");
    std::fs::create_dir_all(&code)?;
    let (comps, _) = remote.list("code").await?;
    let mut listed: BTreeSet<&str> = BTreeSet::new();
    for c in &comps {
        let Some(name) = c.strip_suffix(".zst") else {
            continue;
        };
        listed.insert(names::component_hash(name)?);
    }
    let mut wanted = snapshot_code_hashes(&snap)?;
    wanted.extend(deployed);
    let mut components = Vec::new();
    for hash in &wanted {
        if !listed.contains(hash.as_str()) {
            return Err(ShipError::Restore(format!(
                "the bucket's code/ holds no {hash}.wasm, which a deployment names"
            )));
        }
        let name = format!("{hash}.wasm");
        let rel = format!("code/{name}.zst");
        let file = std::fs::File::create_new(code.join(&name))?;
        let decoded = get_decoded(remote, &rel, COMPONENT_MAX_BYTES, file).await?;
        names::component_content(hash, decoded.hash.finalize())?;
        components.push(name);
    }
    // 5. The state and actor databases, copied now so that moving the
    //    restore into place is only renames.
    kronik_store::snapshot::stage_state(&snap, &stage.join("branch"))
        .map_err(|e| ShipError::Restore(format!("staging the snapshot's state: {e}")))?;
    if snap.join("secrets.db").exists() {
        std::fs::copy(snap.join("secrets.db"), stage.join("secrets.db"))?;
    }
    Ok(Staged {
        m,
        segments,
        components,
        keystore,
        without_keystore: mode == KeystoreMode::Without,
        keystore_backup_ms,
        keystore_master,
        keys_missing,
        through_lsn,
        snapshots_skipped: skipped,
        wrapped_path,
        blobs: blob_report,
    })
}

/// The keystore step of a restore: imports the decrypted backup into the
/// restore phase's stage, applies the log's erasures again and checks that it
/// holds every key the restored sealed values need.
fn stage_keystore(
    restore: &kronik_privacy::keystore::KeystoreRestore,
    step: KeystoreStep,
    blob_report: &mut blobs::StagedBlobs,
) -> Result<KeystoreStaged, ShipError> {
    let KeystoreStep {
        backup,
        needed,
        erasures,
        allow,
        blobs: keyed,
        blob_keys,
    } = step;
    let subjects_of = |pairs: &[(String, u32)]| {
        let mut s: Vec<String> = pairs.iter().map(|(s, _)| s.clone()).collect();
        s.dedup();
        s
    };
    let master = backup.as_ref().ok().map(|backup| backup.master.clone());
    let (status, backup_ms, missing) = match backup {
        Ok(k) => {
            let ks = kronik_privacy::keystore::Keystore::restore_staged(
                restore,
                Path::new(".restore"),
                &k.master,
                &k.blob,
            )
            .map_err(ShipError::Key)?;
            for (subject, version, wall) in &erasures {
                ks.erase_through(subject, *version, *wall)
                    .map_err(ShipError::Key)?;
            }
            // Subjects' blobs against their keys: the keyed identity, and
            // the frames of a sealed file (ADR 0122 §5).
            {
                let sealer = kronik_privacy::sealer::Sealer::new(ks.clone());
                let access = sealer.blob_key_access();
                for (meta, path) in &keyed {
                    if let Err(reason) = blobs::check_file(path, meta, &access) {
                        std::fs::remove_file(path)?;
                        blob_report.restored -= 1;
                        blob_report.bytes -= meta.size;
                        match reason {
                            None => blob_report.erased += 1,
                            Some(why) => blob_report.failed.push((meta.id.to_string(), why)),
                        }
                    }
                }
            }
            let mut missing = Vec::new();
            for ((subject, version), sample) in &needed {
                if !ks
                    .covers(subject, *version, sample)
                    .map_err(ShipError::Key)?
                {
                    missing.push((subject.clone(), *version));
                }
            }
            // A subject's blob is readable with its key, or gone with its
            // erasure: a reference to one without either would be unreadable
            // (M26 §9.6).
            {
                let sealer = kronik_privacy::sealer::Sealer::new(ks.clone());
                let access = sealer.blob_key_access();
                for (subject, version) in &blob_keys {
                    match kronik_blob::KeyAccess::identity_key(&access, subject, *version) {
                        kronik_blob::KeyAnswer::Found(_) | kronik_blob::KeyAnswer::Erased => {}
                        kronik_blob::KeyAnswer::Missing => {
                            if !missing.contains(&(subject.clone(), *version)) {
                                missing.push((subject.clone(), *version));
                            }
                        }
                        kronik_blob::KeyAnswer::Unavailable(why) => {
                            return Err(ShipError::Restore(format!(
                                "the restored keystore cannot answer for {subject} (key \
                                 {version}): {why}"
                            )));
                        }
                    }
                }
            }
            if !missing.is_empty() && !allow {
                let shown: Vec<String> = missing
                    .iter()
                    .map(|(s, v)| format!("{s} (key {v})"))
                    .collect();
                let smaller: Vec<String> = k
                    .smaller
                    .iter()
                    .map(|n| format!("keystore/{n}.bin"))
                    .collect();
                let others = if smaller.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; the bucket also holds backups with smaller names, which a shipper \
                         whose clock had stepped back may have written later: {}",
                        list_some(&smaller)
                    )
                };
                return Err(ShipError::KeystoreIncomplete(format!(
                    "the bucket's newest keystore backup (keystore/{}.bin) lacks the keys of {}: \
                     their sealed values and blobs would be unreadable{others}",
                    k.wall,
                    list_some(&shown)
                )));
            }
            restore.close_stage(ks).map_err(ShipError::Key)?;
            ("installed", Some(k.wall), subjects_of(&missing))
        }
        Err("none_in_bucket") if !needed.is_empty() || !blob_keys.is_empty() => {
            // A blob reference of a subject that the log erased through its
            // version needs no key (M26 §9.6).
            let erased = |subject: &str, version: u32| {
                erasures
                    .iter()
                    .any(|(s, v, _)| s == subject && *v >= version)
            };
            let mut pairs: Vec<(String, u32)> = needed.keys().cloned().collect();
            for (subject, version) in &blob_keys {
                if !erased(subject, *version) && !pairs.contains(&(subject.clone(), *version)) {
                    pairs.push((subject.clone(), *version));
                }
            }
            pairs.sort();
            if pairs.is_empty() {
                return Ok(KeystoreStaged {
                    status: "none_in_bucket",
                    backup_ms: None,
                    missing: Vec::new(),
                    master,
                });
            }
            if !allow {
                let shown: Vec<String> = pairs
                    .iter()
                    .map(|(s, v)| format!("{s} (key {v})"))
                    .collect();
                return Err(ShipError::KeystoreIncomplete(format!(
                    "the restored data holds sealed values or blobs of {}, and the bucket has no \
                     keystore backup",
                    list_some(&shown)
                )));
            }
            ("none_in_bucket", None, subjects_of(&pairs))
        }
        Err(status) => (status, None, Vec::new()),
    };
    Ok(KeystoreStaged {
        status,
        backup_ms,
        missing,
        master,
    })
}

fn snapshot_code_hashes(dir: &Path) -> Result<BTreeSet<String>, ShipError> {
    kronik_store::snapshot::deployment_code_hashes(dir)
        .map_err(|e| ShipError::Restore(format!("the snapshot's state.db: {e}")))
}

/// The code hashes named by a deployment or a rollback via replay.
fn note_deployment_hashes(
    record: &kronik_proto::Record,
    out: &mut BTreeSet<String>,
) -> Result<(), kronik_log::LogError> {
    let deployment = match record {
        kronik_proto::Record::Deployment(d) => Some(d),
        _ => record
            .rebase_switch()
            .and_then(|(_, s)| s.deployment.as_ref()),
    };
    let Some(d) = deployment else {
        return Ok(());
    };
    for kind in &d.kinds {
        let hash = CodeHash::from_slice(&kind.code_hash).ok_or_else(|| {
            kronik_log::LogError::Corrupt(format!(
                "a deployment of {} names a code hash that is not 32 bytes",
                kind.kind
            ))
        })?;
        out.insert(hash.hex());
    }
    Ok(())
}

/// Removes the precompiled artifacts (`*.cwasm`) of a code directory.
fn remove_precompiled(code: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(code)? {
        let entry = entry?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "cwasm")
        {
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(&path)?;
            } else {
                std::fs::remove_file(&path)?;
            }
        }
    }
    Ok(())
}

/// "a, b, c and 4 more".
fn list_some(items: &[String]) -> String {
    let shown = items.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    match items.len() {
        n if n > 5 => format!("{shown} and {} more", n - 5),
        _ => shown,
    }
}

fn archive_forks(data: &Path) -> std::io::Result<Option<PathBuf>> {
    let branches = data.join("branches");
    let mut forks = Vec::new();
    for entry in std::fs::read_dir(&branches)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "main" {
            continue;
        }
        let dir = entry.path();
        match dir.metadata() {
            Ok(meta) if !meta.is_dir() => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        if dir.join("proposal.json").try_exists()?
            || dir.join(kronik_sched::blob_gc::FORK_ROOTS).try_exists()?
        {
            forks.push(name);
        }
    }
    if forks.is_empty() {
        return Ok(None);
    }

    let mut n = 1u64;
    let archive = loop {
        let path = data.join(format!("pre-restore-forks-{n}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => break path,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    };
    sync_path(data)?;
    for name in forks {
        std::fs::rename(branches.join(&name), archive.join(name))?;
    }
    sync_path(&archive)?;
    sync_path(&branches)?;
    Ok(Some(archive))
}

fn sync_path(path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_INSTALL_SYNC.with(|fail| fail.get()) {
        return Err(std::io::Error::other("injected failure before fsync"));
    }
    std::fs::File::open(path)?.sync_all()?;
    #[cfg(test)]
    {
        INSTALL_SYNCS.with(|syncs| syncs.borrow_mut().push(path.to_path_buf()));
        if let Ok(bytes) = std::fs::read(path.join("state.db")) {
            DIR_STATE.with(|seen| seen.borrow_mut().push((path.to_path_buf(), bytes)));
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static INSTALL_SYNCS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static FAIL_INSTALL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // `(directory, state.db bytes)` at each fsync of a directory that holds
    // `state.db`: the live branch is synced once while the previous file is
    // still the name, and once after the replacement takes it.
    static DIR_STATE: std::cell::RefCell<Vec<(PathBuf, Vec<u8>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn install_syncs() -> Vec<PathBuf> {
    INSTALL_SYNCS.with(|syncs| syncs.borrow().clone())
}

#[cfg(test)]
fn dir_state_at_sync() -> Vec<(PathBuf, Vec<u8>)> {
    DIR_STATE.with(|seen| seen.borrow().clone())
}

#[cfg(test)]
struct FailInstallSync;

#[cfg(test)]
impl FailInstallSync {
    fn arm() -> Self {
        FAIL_INSTALL_SYNC.with(|fail| fail.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for FailInstallSync {
    fn drop(&mut self) {
        FAIL_INSTALL_SYNC.with(|fail| fail.set(false));
    }
}

/// Installs a follower's copy of a SQLite store in `keys/` in the same
/// order as restore. The caller has exclusive access, has created `keys/`
/// and has closed and synced `staged`, a self-contained database file
/// (a snapshot, a serialized database or a checkpointed keystore).
pub fn install_key_store(keys: &Path, name: &str, staged: &Path) -> std::io::Result<()> {
    replace_key_store(keys, name, Some(staged), &|_| Ok(()))
}

/// Only restore can request removal instead of replacement (#1374).
fn replace_key_store(
    keys: &Path,
    name: &str,
    staged: Option<&Path>,
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let unlink = |path: PathBuf| match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    };
    // SQLite would replay the old WAL into the new file (#1529, #1874).
    // Sync even when both names are absent: a previous attempt may have
    // unlinked them and stopped before the directory sync.
    for suffix in ["-wal", "-shm"] {
        let sidecar = format!("{name}{suffix}");
        unlink(keys.join(&sidecar))?;
        fault(&sidecar)?;
    }
    sync_path(keys)?;
    fault(&format!("{name}-cleared"))?;
    let live = keys.join(name);
    match staged {
        Some(from) => std::fs::rename(from, live)?,
        None => unlink(live)?,
    }
    fault(name)?;
    sync_path(keys)
}

/// Moves a checked staging directory into place, with renames only. Each
/// staged file is fsynced before it is renamed, and the destination
/// directory is fsynced after, so a power loss after this returns keeps
/// the bytes. The previous `state.db` stays until the new file's bytes and
/// name are durable (m6-storage §6). The restore marker is durable before
/// that name is what a reader opens. `replaced` is set once the first staged
/// tree, the log, has taken its live name.
// The install's inputs plus the replaced witness and the fault seam.
#[allow(clippy::too_many_arguments)]
fn install_staged(
    data: &Path,
    stage: &Path,
    branch: &str,
    branch_dir: &Path,
    s: Staged,
    keystore_restore: kronik_privacy::keystore::KeystoreRestore,
    replaced: &std::cell::Cell<bool>,
    fault: &dyn Fn(&str) -> std::io::Result<()>,
) -> Result<RestoreReport, ShipError> {
    #[cfg(test)]
    {
        INSTALL_SYNCS.with(|syncs| syncs.borrow_mut().clear());
        DIR_STATE.with(|seen| seen.borrow_mut().clear());
    }
    // The previous tree is moved aside into the stage, not deleted, until the
    // staged one has its name: a failure or a kill between the two renames
    // leaves both, and [`put_back`] returns the previous one. What was moved
    // aside goes with the stage once the install is done.
    let replace_dir = |step: &str, from: &Path, to: &Path| -> std::io::Result<()> {
        if let Some(p) = to.parent() {
            std::fs::create_dir_all(p)?;
        }
        if to.exists() {
            let previous = stage.join(PREVIOUS);
            std::fs::create_dir_all(&previous)?;
            std::fs::rename(to, previous.join(aside_name(data, to)?))?;
            fault(&format!("{step}-aside"))?;
        }
        std::fs::rename(from, to)
    };
    let replace_file = |from: &Path, to: &Path| -> std::io::Result<()> {
        if let Some(p) = to.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::rename(from, to)
    };
    // Bytes and the names inside the stage, before any live name is
    // replaced. A failure here leaves the previous state.db.
    fault("sync")?;
    for path in kronik_store::snapshot::sync_order(stage)? {
        sync_path(&path)?;
    }
    std::fs::create_dir_all(branch_dir)?;
    // Seam only: the previous state.db is not removed here.
    fault("state")?;
    fault("log")?;
    let log_dir = branch_dir.join("log");
    replace_dir("log", &stage.join("log"), &log_dir)?;
    replaced.set(true);
    sync_path(&log_dir)?;
    fault("sql")?;
    let sql_dir = branch_dir.join("sql");
    replace_dir("sql", &stage.join("branch").join("sql"), &sql_dir)?;
    sync_path(&sql_dir)?;
    fault("snapshot")?;
    // The branch's snapshots are replaced as a whole, as the log and sql/
    // are: one this restore did not write (a later one the node took) would
    // be the newest, and the next start would install it over the restored
    // state (#1630).
    let snap_root = snapshots::snapshots_dir(data, branch);
    replace_dir("snapshot", &stage.join("snapshots"), &snap_root)?;
    sync_path(snap_root.parent().unwrap_or(data))?;
    fault("code")?;
    let code = data.join("code");
    std::fs::create_dir_all(&code)?;
    // A precompiled artifact is loaded as native code (ADR 0001): restore
    // installs none and removes those the directory holds, so that every
    // component is compiled again from the bytes that were checked.
    remove_precompiled(&code)?;
    for c in &s.components {
        std::fs::rename(stage.join("code").join(c), code.join(c))?;
    }
    sync_path(&code)?;
    fault("blobs")?;
    if stage.join("blobs").exists() {
        replace_dir("blobs", &stage.join("blobs"), &data.join("blobs"))?;
        sync_path(&data.join("blobs"))?;
    }
    fault("keys")?;
    let keys = data.join("keys");
    // A store is what the stage holds, or none (#1374): a snapshot without a
    // secret store leaves no secrets, and `--without-keystore` no keys, that
    // a forced restore found here.
    let mut stores = vec!["secrets.db"];
    if s.keystore == "installed" || s.without_keystore {
        stores.push("keystore.db");
    }
    for name in stores {
        let from = stage.join(name);
        let staged = from.try_exists()?.then_some(from.as_path());
        if staged.is_some() {
            std::fs::create_dir_all(&keys)?;
        } else if !keys.try_exists()? {
            continue;
        }
        // Durable before the new state.db takes its name.
        replace_key_store(&keys, name, staged, fault)?;
    }
    if s.keystore == "installed" {
        tracing::info!(wall = ?s.keystore_backup_ms, "restore: installed a keystore backup");
    }
    if let Some(path) = &s.wrapped_path {
        replace_file(&stage.join("master.wrapped"), path)?;
        if let Some(parent) = path.parent() {
            sync_path(parent)?;
        }
    }
    if !s.keys_missing.is_empty() {
        tracing::warn!(
            subjects = ?s.keys_missing,
            "restore: --allow-missing-keys: these subjects' sealed values stay unreadable"
        );
    }
    // Nothing was shipped from here yet.
    let _ = std::fs::remove_file(ShipState::path(data));
    for suffix in ["", "-wal", "-shm"] {
        let mut path = blobs::Shipped::path(data).into_os_string();
        path.push(suffix);
        let _ = std::fs::remove_file(path);
    }
    // The marker is durable before the new state is in place (perf review
    // R4): restored state without it would let an audit cursor past the
    // restored log skip the new history.
    let marker = serde_json::json!({ "through_lsn": s.through_lsn }).to_string();
    snapshots::write_synced(&branch_dir.join(RESTORE_MARKER), marker.as_bytes())?;
    fault("commit")?;
    let fork_archive = if branch == "main" {
        archive_forks(data)?
    } else {
        None
    };
    // The old WAL is named for state.db. It must be durably gone before the
    // replacement takes that name, or the next open would replay it into the
    // restored file. The previous state.db stays until this rename.
    for name in ["state.db-wal", "state.db-shm"] {
        let path = branch_dir.join(name);
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
    }
    sync_path(branch_dir)?;
    std::fs::rename(
        stage.join("branch").join("state.db"),
        branch_dir.join("state.db"),
    )?;
    sync_path(branch_dir)?;
    sync_path(&data.join("branches"))?;
    sync_path(data)?;
    drop(
        keystore_restore
            .finish(s.keystore_master.as_ref())
            .map_err(ShipError::Key)?,
    );
    fault("committed")?;
    let first = kronik_log::segment_starts(&log_dir)?
        .first()
        .copied()
        .unwrap_or(s.m.lsn + 1);
    Ok(RestoreReport {
        snapshot_lsn: s.m.lsn,
        snapshot_id: s.m.id,
        state_hash: s.m.state_hash,
        segments: s.segments.len(),
        log_first_lsn: first,
        log_last_lsn: s.through_lsn,
        snapshots_skipped: s.snapshots_skipped,
        components: s.components.len(),
        keystore_backup_ms: s.keystore_backup_ms,
        keystore: s.keystore,
        keys_missing: s.keys_missing,
        blobs: s.blobs,
        fork_archive,
    })
}

/// The snapshots to download and the LSNs to report as skipped (ADR 0146).
struct RestoreSnapshots {
    newest: (String, Manifest),
    /// The newest snapshot at or before the base of a later rebase switch.
    older: Option<(String, Manifest)>,
    skipped: Vec<Lsn>,
}

/// Check every covered manifest, newest first. Keep only the ones the
/// restored node needs, since each can be as large as `MANIFEST_MAX_BYTES`.
async fn restore_snapshots(
    remote: &Remote,
    branch: &str,
    log: &Path,
    starts: &[Lsn],
    through_lsn: Lsn,
) -> Result<RestoreSnapshots, ShipError> {
    let (_, dirs) = remote.list(&format!("{branch}/snapshots")).await?;
    let mut lsns: Vec<_> = dirs
        .into_iter()
        .filter_map(|dir| names::snapshot_lsn(&dir))
        .collect();
    lsns.sort_unstable();
    lsns.dedup();
    // A directory beyond the log tells us all we need without a GET (#1816).
    let skipped = lsns.split_off(lsns.partition_point(|&lsn| lsn <= through_lsn));

    let mut newest = None;
    let mut base = None;
    let mut older = None;
    for lsn in lsns.into_iter().rev() {
        let Some(m) = snapshot_manifest(remote, branch, lsn).await? else {
            continue;
        };
        if newest.is_none() {
            base = rebase_base_after(log, branch, starts, lsn)?;
            newest = Some(m);
        } else if older.is_none() && base.is_some_and(|b| lsn <= b) {
            older = Some(m);
        }
    }
    let newest = newest.ok_or_else(|| match skipped.first() {
        Some(oldest) => ShipError::LogShort(format!(
            "the bucket's log ends at lsn {through_lsn}, before its oldest snapshot at \
             {oldest}: no snapshot in the bucket is covered by its log"
        )),
        None => ShipError::NoSnapshot("no snapshot in the bucket".into()),
    })?;
    Ok(RestoreSnapshots {
        newest,
        older,
        skipped,
    })
}

/// Retention deletes the manifest first, so a listed directory can have
/// none. Any other read or parse failure stops the restore.
async fn snapshot_manifest(
    remote: &Remote,
    branch: &str,
    lsn: Lsn,
) -> Result<Option<(String, Manifest)>, ShipError> {
    let dir = format!("{lsn:020}");
    let mut base = format!("{branch}/snapshots/{dir}");
    let mut rel = format!("{base}/manifest.json");
    let bucket = Bucket::Remote(remote);
    let bytes = match bucket.get(&rel, MANIFEST_MAX_BYTES).await? {
        Some(bytes) => bytes,
        None => {
            base.push_str("/.replacement");
            rel = format!("{base}/manifest.json");
            let Some(bytes) = bucket.get(&rel, MANIFEST_MAX_BYTES).await? else {
                return Ok(None);
            };
            bytes
        }
    };
    let m = serde_json::from_slice::<Manifest>(&bytes)
        .map_err(|e| ShipError::Restore(format!("the manifest of snapshot {dir}: {e}")))?;
    if m.lsn != lsn {
        return Err(ShipError::Damaged(format!(
            "{rel} declares lsn {} but its directory names lsn {lsn}",
            m.lsn
        )));
    }
    Ok(Some((base, m)))
}

/// Downloads and checks one remote snapshot into `snap_dir`.
async fn download_snapshot(
    remote: &Remote,
    snap_dir: &Path,
    base: &str,
    m: &Manifest,
) -> Result<Vec<kronik_blob::BlobId>, ShipError> {
    // Nothing is fetched or written for a manifest whose paths are unsound.
    let destinations = names::snapshot_destinations(snap_dir, &m.files)?;
    for (f, dest) in m.files.iter().zip(&destinations) {
        let rel = format!("{base}/{}.zst", f.path);
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        // Written as it decodes, never more than the manifest's size: a
        // state.db that shipped without fitting in memory (#1379) restores
        // without it too (#1631). A new file, never a link followed.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)?;
        let decoded = get_decoded(remote, &rel, f.size, file).await?;
        if !f.matches(&decoded.hash) {
            return Err(ShipError::Damaged(format!(
                "{} does not match the manifest",
                f.path
            )));
        }
    }
    std::fs::write(
        snap_dir.join("manifest.json"),
        serde_json::to_vec_pretty(m).unwrap_or_default(),
    )?;
    snapshot_roots(snap_dir, m).map_err(|e| match e.kind() {
        std::io::ErrorKind::InvalidData => ShipError::Damaged(e.to_string()),
        _ => ShipError::Io(e),
    })
}

/// The lowest `base_lsn` of a `StateRebase` switch after `after` whose base
/// is before `after`, in the restored log.
fn rebase_base_after(
    log_dir: &Path,
    branch: &str,
    starts: &[u64],
    after: u64,
) -> Result<Option<u64>, ShipError> {
    let mut lowest: Option<u64> = None;
    for (i, &start) in starts.iter().enumerate() {
        if starts.get(i + 1).is_some_and(|n| *n <= after) {
            continue;
        }
        let image = std::fs::read(log_dir.join(kronik_log::segment_name(start)))?;
        let last = i + 1 == starts.len();
        kronik_log::scan_segment_image(&image, branch, start, after + 1, u64::MAX, last, |c| {
            if let Some((_, sw)) = c.record.rebase_switch()
                && sw.base_lsn < after
            {
                lowest = Some(lowest.map_or(sw.base_lsn, |l| l.min(sw.base_lsn)));
            }
            Ok::<_, kronik_log::LogError>(())
        })
        .map_err(|e| ShipError::Restore(e.to_string()))?;
    }
    Ok(lowest)
}

/// A keystore backup that decrypted under the node's key, ready to install.
struct KeystoreBackup {
    wall: u64,
    blob: Vec<u8>,
    master: kronik_privacy::MasterKey,
    /// The names of the bucket's other backups, largest first. A refusal
    /// names them: a shipper of an earlier release could have filed a later
    /// keyset under a smaller name once its clock stepped back (#1638).
    smaller: Vec<u64>,
}

/// The newest `keystore/<wall>.bin`, checked against
/// the master key before restore writes anything: a backup that is there
/// but can't be installed fails the restore, unless `without` (then the
/// restored node starts without the subjects' keys, and sealed values stay
/// unreadable). Otherwise the status: `none_in_bucket` or `skipped`. A
/// missing `keystore/` lists empty; a listing that fails is the restore's
/// error, not a bucket without a backup.
async fn check_keystore_backup(
    bucket: &Bucket<'_>,
    master: Option<&kronik_privacy::MasterKey>,
    without: bool,
) -> Result<Result<Arc<KeystoreBackup>, &'static str>, ShipError> {
    let names = bucket.list("keystore").await?;
    // The newest backup, not the newest before the snapshot: keys are only
    // ever added, a backup shipped after the snapshot holds the keys of its
    // values too, and erasures after it are applied again from the log. The
    // shipper never names a backup below one in the bucket, so the newest
    // has the largest name.
    let mut walls: Vec<u64> = names
        .iter()
        .filter_map(|n| n.strip_suffix(".bin")?.parse::<u64>().ok())
        .collect();
    walls.sort_unstable_by(|a, b| b.cmp(a));
    walls.dedup();
    let Some(wall) = walls.first().copied() else {
        tracing::info!("restore: no keystore backup in the bucket");
        return Ok(Err("none_in_bucket"));
    };
    if without {
        tracing::warn!(
            wall,
            "restore: --without-keystore: keystore backup {wall} not installed"
        );
        return Ok(Err("skipped"));
    }
    let master = master.ok_or_else(|| {
        ShipError::Key(kronik_privacy::PrivacyError::KeyMissing(
            "the keystore backup needs a configured master key".into(),
        ))
    })?;
    let blob = bucket
        .get(&format!("keystore/{wall}.bin"), KEYSTORE_MAX_BYTES)
        .await?
        .ok_or_else(|| ShipError::Restore(format!("keystore backup {wall} vanished")))?;
    match kronik_privacy::keystore::Keystore::read_backup(master, &blob) {
        Ok(_) => Ok(Ok(Arc::new(KeystoreBackup {
            wall,
            blob,
            master: master.clone(),
            smaller: walls.split_off(1),
        }))),
        Err(kronik_privacy::PrivacyError::Decrypt(_)) => Err(ShipError::Key(
            kronik_privacy::PrivacyError::KeyMismatch(format!(
                "the keystore backup {wall} does not decrypt with this master key \
                 (another key, or a damaged backup)"
            )),
        )),
        Err(e) => Err(ShipError::Key(e)),
    }
}
