//! Credentials that are read once, before a restore gives up the privileges it
//! needed to read them, and used for every request after that.

use super::*;

fn resolved(token: Option<&str>) -> RemoteCredentials {
    RemoteCredentials(Some(Resolved {
        key_id: "AKIATESTKEYID".into(),
        secret_key: Zeroizing::new("test-secret-key".into()),
        token: token.map(|t| Zeroizing::new(t.into())),
    }))
}

fn s3(credentials: &RemoteCredentials) -> Remote {
    Remote::open_with(
        "s3://bucket/prefix",
        Some("http://127.0.0.1:9"),
        credentials,
    )
    .unwrap()
}

fn generic(text: &str) -> object_store::Error {
    object_store::Error::Generic {
        store: "S3",
        source: text.into(),
    }
}

#[tokio::test]
async fn a_remote_signs_with_the_credentials_it_was_given_and_reads_no_other_source() {
    let remote = s3(&resolved(Some("session-token")));
    let provider = remote.credentials.as_ref().unwrap();
    let credential = provider.get_credential().await.unwrap();
    assert_eq!(credential.key_id, "AKIATESTKEYID");
    assert_eq!(credential.secret_key, "test-secret-key");
    assert_eq!(credential.token.as_deref(), Some("session-token"));
}

#[tokio::test]
async fn what_a_remote_resolves_is_what_it_signs_with() {
    let first = s3(&resolved(Some("session-token")));
    let again = first.resolve_credentials().await.unwrap();
    let second = s3(&again);
    let credential = second
        .credentials
        .as_ref()
        .unwrap()
        .get_credential()
        .await
        .unwrap();
    assert_eq!(credential.key_id, "AKIATESTKEYID");
    assert_eq!(credential.secret_key, "test-secret-key");
    assert_eq!(credential.token.as_deref(), Some("session-token"));
}

#[tokio::test]
async fn a_file_remote_has_no_credentials_to_resolve() {
    let directory = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", directory.path().display()), None).unwrap();
    let resolved = remote.resolve_credentials().await.unwrap();
    assert_eq!(format!("{resolved:?}"), "RemoteCredentials(none)");
    // And opening it with them is opening it.
    Remote::open_with(
        &format!("file://{}", directory.path().display()),
        None,
        &resolved,
    )
    .unwrap();
}

/// A `file://` put returns only once the file and its directory are synced,
/// as an S3 put returns once the object is durable (#1373): a round records
/// what a put returned and never sends a recorded closed segment again.
/// `object_store`'s local store syncs nothing unless it is told to.
#[test]
fn a_file_remote_syncs_each_put_before_it_returns() {
    let directory = tempfile::tempdir().unwrap();
    let remote = Remote::open(&format!("file://{}", directory.path().display()), None).unwrap();
    let store = format!("{:?}", remote.store);
    assert!(store.contains("fsync: true"), "{store}");
}

#[test]
fn only_the_providers_own_answer_that_a_token_ran_out_is_blamed_on_the_credentials() {
    let temporary = s3(&resolved(Some("session-token")));
    for text in [
        "ExpiredToken: The provided token has expired.",
        "<Code>ExpiredTokenException</Code>",
        "RequestExpired",
        "TokenRefreshRequired",
        "InvalidToken",
    ] {
        assert!(
            matches!(
                temporary.store_error(generic(text)),
                ShipError::CredentialsExpired(_)
            ),
            "{text}"
        );
    }
    // A refusal for another reason is not blamed on them.
    for text in [
        "AccessDenied: not allowed to perform s3:ListBucket",
        "NoSuchBucket",
        "SignatureDoesNotMatch",
    ] {
        assert!(
            matches!(temporary.store_error(generic(text)), ShipError::Store(_)),
            "{text}"
        );
    }
    // Long-lived credentials (no session token) cannot "run out" in this sense.
    let permanent = s3(&resolved(None));
    assert!(matches!(
        permanent.store_error(generic("ExpiredToken")),
        ShipError::Store(_)
    ));
    // Neither can a remote that read its credentials itself.
    let own = Remote::open("s3://bucket", Some("http://127.0.0.1:9")).unwrap();
    assert!(matches!(
        own.store_error(generic("ExpiredToken")),
        ShipError::Store(_)
    ));
}

#[test]
fn the_message_names_the_expiry_and_what_to_do_and_no_secret() {
    let remote = s3(&resolved(Some("session-token")));
    let error = remote.store_error(generic("ExpiredToken: The provided token has expired."));
    let text = error.to_string();
    for needle in [
        "ExpiredToken",
        "resolved before the restore dropped its privileges",
        "cannot be refreshed",
        "credentials that last as long as the restore takes",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    for secret in ["test-secret-key", "session-token", "AKIATESTKEYID"] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
    assert_eq!(error.code(), "s3");
}

#[test]
fn the_credentials_are_never_printed() {
    let shown = format!("{:?}", resolved(Some("session-token")));
    assert_eq!(shown, "RemoteCredentials(resolved)");
    for secret in ["test-secret-key", "session-token", "AKIATESTKEYID"] {
        assert!(!shown.contains(secret));
    }
}

/// A `file://` target's failure is the directory's when this process may
/// not write it (a hardened unit's read-only file system, a permission):
/// its own code, the directory and the unit's way out. Any other failure,
/// a missing object above all, is the store's as for S3, so the paths that
/// tolerate a missing object still do; the directory gone is `file`.
#[test]
fn a_file_targets_failure_names_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("bucket");
    let remote = Remote::open(&format!("file://{}", target.display()), None).unwrap();
    let local = |kind: std::io::ErrorKind| object_store::Error::Generic {
        store: "LocalFileSystem",
        source: Box::new(std::io::Error::from(kind)),
    };
    for kind in [
        std::io::ErrorKind::PermissionDenied,
        std::io::ErrorKind::ReadOnlyFilesystem,
    ] {
        let e = remote.store_error(local(kind));
        assert_eq!(e.code(), "file_unwritable", "{kind:?}");
        assert_eq!(e.target_dir(), Some(target.as_path()));
        assert!(e.hint().unwrap().contains("ReadWritePaths="));
        assert!(e.to_string().contains(&target.display().to_string()), "{e}");
    }
    let missing_object = || object_store::Error::NotFound {
        path: "main/segments/00000000000000000038.seg.zst".into(),
        source: Box::new(std::io::Error::from(std::io::ErrorKind::NotFound)),
    };
    let e = remote.store_error(missing_object());
    assert!(
        matches!(e, ShipError::Store(object_store::Error::NotFound { .. })),
        "{e:?}"
    );
    assert_eq!(e.code(), "s3_not_found");
    assert!(e.target_dir().is_none() && e.hint().is_none());
    // The directory itself is gone.
    std::fs::remove_dir(&target).unwrap();
    let gone = remote.store_error(missing_object());
    assert_eq!(gone.code(), "file");
    assert_eq!(gone.target_dir(), Some(target.as_path()));
    // An S3 remote's failures stay the store's.
    let s3 = Remote::open("s3://bucket/prefix", None).unwrap();
    let e = s3.store_error(local(std::io::ErrorKind::PermissionDenied));
    assert_eq!(e.code(), "s3");
    assert!(e.target_dir().is_none());
}
