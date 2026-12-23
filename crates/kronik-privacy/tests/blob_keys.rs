//! A subject's sealed blob end to end: written with the sealer's blob keys,
//! read with its key access, and unreadable once the subject is erased.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use kronik_blob::{BlobError, BlobStore, KeyAccess as _, KeyAnswer, Space, StoreConfig};
use kronik_core::env::{EntropyError, Env};
use kronik_privacy::MasterKey;
use kronik_privacy::keystore::Keystore;
use kronik_privacy::sealer::{KeystoreSlot, Sealer};

fn fill(bytes: &mut [u8]) -> Result<(), EntropyError> {
    bytes.fill(3);
    Ok(())
}

#[tokio::test]
async fn sealed_blobs_open_with_the_sealers_keys_until_erased() {
    let dir = tempfile::tempdir().unwrap();
    let sealer = Sealer::new(Arc::new(
        Keystore::open_memory(&MasterKey::from_bytes([2; 32]).unwrap()).unwrap(),
    ));
    sealer.set_on(true);
    let store = BlobStore::open(
        Env::real(tokio::runtime::Handle::current()),
        dir.path(),
        StoreConfig::default(),
    )
    .await
    .unwrap();
    let document = b"a document of user:1 ".repeat(5000);
    let keys = sealer.blob_keys("user:1", &fill, 1).unwrap();
    let mut w = store
        .writer(Space::Main, Some(keys), u64::MAX, store.leases().take("t"))
        .await
        .unwrap();
    w.write(&document).await.unwrap();
    let meta = w.finish().await.unwrap();
    assert_eq!(
        (meta.subject.as_deref(), meta.key_version),
        (Some("user:1"), 1)
    );
    let access = sealer.blob_key_access();
    let r = store.reader(&Space::Main, &meta, &access).await.unwrap();
    assert!(r.is_sealed());
    assert_eq!(r.read_at(0, document.len()).await.unwrap(), document);
    r.verify(&access).await.unwrap();

    assert!(matches!(
        store
            .reader(&Space::Main, &meta, &Sealer::plain().blob_key_access())
            .await,
        Err(BlobError::KeyMissing(_))
    ));
    sealer.erase("user:1", 2).unwrap();
    assert!(matches!(
        store
            .reader(&Space::Main, &meta, &sealer.blob_key_access())
            .await,
        Err(BlobError::Erased)
    ));
}

/// A shared sealer with an empty slot cannot answer, so a plaintext blob of
/// an erased subject is not readable. The same copy, once installed, answers
/// erased.
#[tokio::test]
async fn an_empty_keystore_copy_does_not_open_a_plaintext_subject_blob() {
    let dir = tempfile::tempdir().unwrap();
    let master = MasterKey::from_bytes([4; 32]).unwrap();
    let own = Sealer::new(Arc::new(Keystore::open_memory(&master).unwrap()));
    let store = BlobStore::open(
        Env::real(tokio::runtime::Handle::current()),
        dir.path(),
        StoreConfig::default(),
    )
    .await
    .unwrap();
    let document = b"plain text of user:1".to_vec();
    let keys = own.blob_keys("user:1", &fill, 1).unwrap();
    assert!(keys.seal.is_none(), "mode off writes plaintext");
    let mut w = store
        .writer(Space::Main, Some(keys), u64::MAX, store.leases().take("t"))
        .await
        .unwrap();
    w.write(&document).await.unwrap();
    let meta = w.finish().await.unwrap();
    let open = store
        .reader(&Space::Main, &meta, &own.blob_key_access())
        .await
        .unwrap();
    assert!(!open.is_sealed());
    assert_eq!(open.read_at(0, document.len()).await.unwrap(), document);

    own.erase("user:1", 2).unwrap();
    let slot = Arc::new(KeystoreSlot::default());
    let shard = Sealer::shared(slot.clone());
    assert!(matches!(
        shard
            .blob_key_access()
            .identity_key("user:1", meta.key_version),
        KeyAnswer::Unavailable(why) if why.contains("granted")
    ));
    assert!(matches!(
        store
            .reader(&Space::Main, &meta, &shard.blob_key_access())
            .await,
        Err(BlobError::Io { source, .. }) if source.to_string().contains("granted")
    ));

    let backup = own.keystore().unwrap().export_backup([9; 24]).unwrap();
    slot.set(Arc::new(
        Keystore::copy_of_backup(&master, &backup).unwrap(),
    ));
    assert!(matches!(
        shard
            .blob_key_access()
            .identity_key("user:1", meta.key_version),
        KeyAnswer::Erased
    ));
    assert!(matches!(
        store
            .reader(&Space::Main, &meta, &shard.blob_key_access())
            .await,
        Err(BlobError::Erased)
    ));
}
