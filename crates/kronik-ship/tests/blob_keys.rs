//! M26 slice B15, the restore's key check for blobs (docs/design/m26-blobs.md
//! §9.6): every (subject, key version) that a restored blob reference names
//! must have its key in the installed keystore backup, or the subject must be
//! erased through that version; otherwise the restore fails with
//! `KEYSTORE_INCOMPLETE` before anything is installed. With privacy mode on,
//! the restored keys also authenticate the sealed blobs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{audit, destination, guest, restore_main, rt, tempdir};
use kronik_blob::format::{HEADER_LEN, Header};
use kronik_blob::{BlobMeta, NoKeys, Space};
use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_proto::log::v1 as pb;
use kronik_sched::snapshots::StorageConfig;
use kronik_sched::{BlobsConfig, Ingress, Node, NodeConfig, start_local};
use kronik_ship::{KeystoreMode, Remote, ShipError, ShipState, restore, ship_keystore, ship_once};
use tokio::runtime::Runtime;

fn start(rt: &Runtime, dir: &Path) -> Arc<Node> {
    rt.block_on(async {
        let mut storage = StorageConfig::new(dir.to_path_buf());
        storage.history = Duration::ZERO;
        start_local(
            Env::real(tokio::runtime::Handle::current()),
            dir,
            NodeConfig {
                storage: Some(storage),
                blobs: Some(BlobsConfig {
                    gc_interval: Duration::ZERO,
                    ..BlobsConfig::default()
                }),
                ..NodeConfig::default()
            },
        )
        .await
        .unwrap()
    })
}

/// A subject's blob of `size` bytes: the response of a request of `subject`.
fn subject_blob(rt: &Runtime, node: &Node, subject: &str, size: u64) -> pb::BlobRef {
    let input = pb::HttpInput {
        method: "POST".into(),
        path: "/media/a/write".into(),
        query: format!("size={size}&chunk=65536"),
        body: Some(pb::Body {
            value: Some(pb::body::Value::Inline(pb::Sealable::new_plain(
                Some(subject.into()),
                Vec::new(),
            ))),
        }),
        ..Default::default()
    };
    let r = rt.block_on(async {
        match node
            .ingress(
                ActorRef::parse("media/a").unwrap(),
                input,
                Some(subject.into()),
            )
            .unwrap()
        {
            Ingress::Started(w) | Ingress::Joined(w) => w.wait().await.unwrap(),
            Ingress::Done(r) => *r,
        }
    });
    assert!(r.committed(), "{r:?}");
    match r.outcome.output {
        Some(pb::outcome::Output::Http(h)) => match h.body.and_then(|b| b.value) {
            Some(pb::body::Value::Blob(b)) => b,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
}

fn source(rt: &Runtime, dir: &Path) -> Arc<Node> {
    let node = start(rt, dir);
    rt.block_on(node.deploy(
        &guest("media"),
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    ))
    .unwrap();
    node
}

fn ship(rt: &Runtime, node: &Node, dir: &Path, remote: &Remote) -> Vec<u8> {
    rt.block_on(node.snapshot("manual", node.local_operator_authority().unwrap()))
        .unwrap();
    let mut state = ShipState::load(dir).unwrap();
    let env = Env::real(rt.handle().clone());
    rt.block_on(ship_once(&env, remote, dir, "main", &mut state))
        .unwrap();
    // The keystore backup, with the subject's key the blob was keyed with.
    rt.block_on(ship_keystore(
        &env,
        remote,
        dir,
        &mut state,
        1_700_000_000_000,
        Duration::from_secs(30 * 86_400),
        [7; 24],
        node.key_source().unwrap(),
        node.sealer().keystore().unwrap(),
    ))
    .unwrap();
    std::fs::read(dir.join("keys/master.key")).unwrap()
}

/// §9.6: with the bucket's keystore backups, the subject's blob restores;
/// without them, the key its reference names is nowhere, and the restore
/// fails with `KEYSTORE_INCOMPLETE` naming the subject and installs nothing,
/// unless missing keys are allowed.
#[test]
fn a_restored_blob_reference_needs_its_subjects_key() {
    let src = tempdir("blob-keys-src-");
    let bucket = tempdir("blob-keys-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let rt = rt();
    let node = source(&rt, src.path());
    let blob = subject_blob(&rt, &node, "user:1", 100_000);
    assert!(blob.hash.starts_with("b3s:"), "{blob:?}");
    let key = ship(&rt, &node, src.path(), &remote);
    drop(node);

    let restore_into = |mode: KeystoreMode| {
        let dst = destination("blob-keys-dst-", &key);
        let restorer = crate::rt();
        let r = restorer.block_on(restore(
            &remote,
            dst.path(),
            "main",
            false,
            &Env::real(restorer.handle().clone()),
            &Default::default(),
            mode,
            false,
            &|_| Ok(()),
        ));
        (dst, r)
    };
    let (dst, r) = restore_into(KeystoreMode::Require);
    let r = r.unwrap();
    assert!(r.blobs.missing.is_empty(), "{r:?}");
    drop(dst);

    let (names, _) = rt.block_on(remote.list("keystore")).unwrap();
    assert!(!names.is_empty(), "no keystore backup was shipped");
    for n in names {
        rt.block_on(remote.delete_object(&format!("keystore/{n}")))
            .unwrap();
    }
    let (dst, r) = restore_into(KeystoreMode::Require);
    let err = r.unwrap_err();
    assert!(
        matches!(&err, ShipError::KeystoreIncomplete(why) if why.contains("user:1")),
        "{err}"
    );
    assert!(!dst.path().join("branches/main/state.db").exists());
    drop(dst);
    let (_dst, r) = restore_into(KeystoreMode::AllowMissingKeys);
    r.unwrap();
}

#[test]
fn restore_excludes_a_blob_that_fails_header_authentication() {
    let src = tempdir("sealed-src-");
    let bucket = tempdir("sealed-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let rt = rt();
    let node = source(&rt, src.path());
    rt.block_on(node.set_privacy_mode(
        pb::PrivacyState::On,
        audit(),
        false,
        node.local_operator_authority().unwrap(),
    ))
    .unwrap();
    let bad = subject_blob(&rt, &node, "user:1", 100_000);
    let good = subject_blob(&rt, &node, "user:1", 70_000);
    let key = ship(&rt, &node, src.path(), &remote);
    drop(node);

    let meta = BlobMeta::from_pb(&bad).unwrap();
    let object = bucket
        .path()
        .join("blobs")
        .join(meta.id.shard())
        .join(meta.id.file_name());
    let mut bytes = std::fs::read(&object).unwrap();
    let mut header = Header::decode(&bytes[..HEADER_LEN]).unwrap();
    assert!(header.sealed);
    header.tag[0] ^= 1;
    bytes[..HEADER_LEN].copy_from_slice(&header.encode());
    std::fs::write(&object, bytes).unwrap();
    kronik_ship::check_file(&object, &meta, &NoKeys).unwrap();

    let dst = destination("sealed-dst-", &key);
    let err = restore_main(&remote, dst.path()).unwrap_err();
    assert!(
        matches!(&err, ShipError::BlobMissing(why) if why.contains(&bad.hash)),
        "{err}"
    );
    assert!(!dst.path().join("branches/main/state.db").exists());
    assert!(!dst.path().join("blobs").exists());

    let report = rt
        .block_on(restore(
            &remote,
            dst.path(),
            "main",
            false,
            &Env::real(rt.handle().clone()),
            &Default::default(),
            KeystoreMode::Require,
            true,
            &|_| Ok(()),
        ))
        .unwrap();
    assert_eq!(report.blobs.missing, [bad.hash]);
    assert_eq!(report.blobs.erased, 0);
    assert_eq!(report.blobs.restored, 1);
    assert_eq!(report.blobs.bytes, good.size);

    let restored = start(&rt, dst.path());
    let store = restored.blob_store().unwrap();
    assert!(
        !store
            .object_path(&Space::Main, &meta.id)
            .try_exists()
            .unwrap()
    );
    let neighbor = rt
        .block_on(restored.blob_inspect(&good.hash, true))
        .unwrap();
    assert_eq!(neighbor.sealed, Some(true));
    assert_eq!(neighbor.verified, Some(Ok(())));
}
