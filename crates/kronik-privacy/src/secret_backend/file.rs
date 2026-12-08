//! The retained encrypted store implements the same immutable backend contract.
use std::sync::Arc;

use kronik_core::authority::AuthLease;
use kronik_core::env::{BoxFuture, Env};
use zeroize::Zeroizing;

use super::{BackendError, Fetched, SecretBackend, VersionPage};
use crate::{PrivacyError, SecretStore, SecretValue, valid_name};

pub struct FileBackend {
    env: Env,
    store: Arc<SecretStore>,
}
impl FileBackend {
    pub fn new(env: Env, store: Arc<SecretStore>) -> Self {
        Self { env, store }
    }
}
fn error(error: PrivacyError) -> BackendError {
    match error {
        PrivacyError::Decrypt(_) => BackendError::VersionGone,
        PrivacyError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            BackendError::Denied
        }
        PrivacyError::Io { .. } => BackendError::Unavailable,
        PrivacyError::Sqlite(rusqlite::Error::SqliteFailure(code, _)) => match code.code {
            rusqlite::ErrorCode::PermissionDenied
            | rusqlite::ErrorCode::AuthorizationForStatementDenied => BackendError::Denied,
            rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase => {
                BackendError::Invalid
            }
            _ => BackendError::Unavailable,
        },
        _ => BackendError::Invalid,
    }
}
fn fetched(path: String, value: SecretValue) -> Fetched {
    Fetched {
        value: Zeroizing::new(value.value),
        source_version: value.meta.version.to_string(),
        canonical_ref: path,
    }
}
fn version(id: &str) -> Result<u64, BackendError> {
    let version: u64 = id.parse().map_err(|_| BackendError::Invalid)?;
    if version == 0
        || version > kronik_proto::secret::MAX_SECRET_VERSION
        || id.starts_with('0')
        || !id.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(BackendError::Invalid);
    }
    Ok(version)
}

/// Projects physical FILE claims without allocating a logical ledger version.
pub fn source_highwater(
    name: &str,
    rows: &[kronik_proto::log::v1::SecretVersion],
    floor: Option<crate::SecretDeletionFloor>,
) -> Result<u64, BackendError> {
    let mut high = floor.map_or(0, |floor| floor.through_version);
    for row in rows
        .iter()
        .filter(|row| row.name == name && row.backend == "file")
    {
        high = high.max(version(&row.source_version)?);
    }
    if high > kronik_proto::secret::MAX_SECRET_VERSION {
        return Err(BackendError::Invalid);
    }
    Ok(high)
}
impl SecretBackend for FileBackend {
    fn fetch<'a>(
        &'a self,
        path: &'a str,
        id: Option<&'a str>,
        original: AuthLease,
    ) -> BoxFuture<'a, Result<Fetched, BackendError>> {
        Box::pin(async move {
            original.check().map_err(|_| BackendError::Unauthorized)?;
            if !valid_name(path) {
                return Err(BackendError::Invalid);
            }
            let version = id.map(version).transpose()?;
            let store = self.store.clone();
            let path = path.to_owned();
            let result = self
                .env
                .blocking("secret-fetch", move || {
                    let read = match version {
                        Some(version) => store.version(&path, version),
                        None => store.current(&path),
                    };
                    let missing = if version.is_some() {
                        BackendError::VersionGone
                    } else {
                        BackendError::NotFound
                    };
                    read.map_err(error)?
                        .map(|value| fetched(path, value))
                        .ok_or(missing)
                })
                .await
                .ok_or(BackendError::Unavailable)?;
            original.check().map_err(|_| BackendError::Unauthorized)?;
            result
        })
    }
    fn versions<'a>(
        &'a self,
        path: &'a str,
        cursor: Option<&'a str>,
        original: AuthLease,
    ) -> BoxFuture<'a, Result<VersionPage, BackendError>> {
        Box::pin(async move {
            original.check().map_err(|_| BackendError::Unauthorized)?;
            if !valid_name(path) {
                return Err(BackendError::Invalid);
            }
            let after = cursor.map(version).transpose()?.unwrap_or(0);
            let store = self.store.clone();
            let path = path.to_owned();
            let result = self
                .env
                .blocking("secret-versions", move || {
                    let page = store
                        .metadata_page(Some((&path, after)), false)
                        .map_err(error)?;
                    let full = page.len() == 256;
                    let same_name = page.iter().all(|row| row.meta.name == path);
                    let ids: Vec<String> = page
                        .into_iter()
                        .take_while(|row| row.meta.name == path)
                        .map(|row| row.meta.version.to_string())
                        .collect();
                    let next = if full && same_name {
                        ids.last().cloned()
                    } else {
                        None
                    };
                    Ok(VersionPage {
                        canonical_ref: path,
                        ids,
                        next,
                        unreadable: Vec::new(),
                    })
                })
                .await
                .ok_or(BackendError::Unavailable)?;
            original.check().map_err(|_| BackendError::Unauthorized)?;
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MasterKey, key_source::providers::test_authority};
    use rusqlite::Connection;

    /// A missing row is `NotFound` for the current value and `VersionGone`
    /// for a retained version.
    #[tokio::test]
    async fn a_missing_row_is_not_found_for_the_current_value_and_gone_for_a_version() {
        let master = MasterKey::from_bytes([7; 32]).unwrap();
        let store =
            Arc::new(SecretStore::open(Connection::open_in_memory().unwrap(), &master).unwrap());
        let backend = FileBackend::new(Env::real(tokio::runtime::Handle::current()), store.clone());
        assert!(matches!(
            backend.fetch("token", None, test_authority()).await,
            Err(BackendError::NotFound)
        ));
        assert!(matches!(
            backend.fetch("token", Some("1"), test_authority()).await,
            Err(BackendError::VersionGone)
        ));
        for version in 1u8..=2 {
            store
                .set_at(
                    "token",
                    u64::from(version),
                    &[version; 3],
                    [version; 24],
                    12,
                    "admin",
                    "set",
                )
                .unwrap();
        }
        assert!(matches!(
            backend.fetch("token", Some("0x1"), test_authority()).await,
            Err(BackendError::Invalid)
        ));
        // The current value is the newest version; an older one stays readable.
        for (asked, expected) in [(None, 2u8), (Some("2"), 2), (Some("1"), 1)] {
            let fetched = backend
                .fetch("token", asked, test_authority())
                .await
                .unwrap();
            assert_eq!(&*fetched.value, &[expected; 3]);
            assert_eq!(fetched.source_version, expected.to_string());
        }
        assert!(matches!(
            backend.fetch("token", Some("3"), test_authority()).await,
            Err(BackendError::VersionGone)
        ));
    }
}
