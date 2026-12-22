use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use kronik_blob::{BlobError, BlobMeta, BlobReader, KeyAccess, KeyAnswer};
use kronik_core::env::{Env, OpenMode};
use kronik_core::error::{ApiError, ErrorCode};
use kronik_privacy::sealer::Opened;
use kronik_proto::log::v1 as pb;
use kronik_store::snapshot;

use crate::ProductionIndex;
use crate::privacy::ForkPrivacy;

fn missing_key() -> ApiError {
    ApiError::new(
        ErrorCode::KeystoreIncomplete,
        "The privacy keystore does not cover this shard's replay history",
    )
}

pub(super) async fn check(
    env: &Env,
    data: &Path,
    index: &mut ProductionIndex,
    privacy: &ForkPrivacy,
) -> Result<(), ApiError> {
    let sealer = &privacy.sealer;
    let check_erasure = |subject: &str, version| {
        if sealer.erasure_floor(subject).map_err(|_| missing_key())? < Some(version) {
            return Err(missing_key());
        }
        Ok(())
    };
    let unreadable = |s: &pb::Sealable| matches!(sealer.open(s), Opened::Unreadable { .. });
    let roots = if let Some(base) = &index.base {
        let invalid = |_| {
            ApiError::new(
                ErrorCode::StorageCorrupt,
                "Cannot read replay assets from the shard snapshot",
            )
        };
        if snapshot::holds_erased_sql(&base.dir).map_err(invalid)? {
            return Err(ApiError::new(
                ErrorCode::SubjectErased,
                "The shard snapshot still contains erased SQL rows",
            ));
        }
        for (subject, version) in snapshot::erasures(&base.dir).map_err(invalid)? {
            check_erasure(&subject, version)?;
        }
        for ((subject, _), sample) in snapshot::sealed_keys(&base.dir).map_err(invalid)? {
            if unreadable(&pb::Sealable {
                subject: Some(subject),
                value: Some(pb::sealable::Value::Sealed(sample)),
            }) {
                return Err(missing_key());
            }
        }
        snapshot::state_blob_roots(&base.dir.join("state.db")).map_err(invalid)?
    } else {
        Vec::new()
    };
    for (_, subject, version) in &index.erasures {
        check_erasure(subject, *version)?;
    }
    let mut blobs = BTreeMap::new();
    for r in &roots {
        blobs.insert(r.hash.as_str(), r);
    }
    for c in Arc::make_mut(&mut index.records) {
        let mut missing = false;
        kronik_proto::sealables::record_mut(&mut c.record, &mut |s| missing |= unreadable(s));
        if missing {
            return Err(missing_key());
        }
        for r in kronik_proto::blobs::refs(&c.record) {
            if blobs.insert(r.hash.as_str(), r).is_some_and(|old| old != r) {
                return Err(ApiError::new(
                    ErrorCode::StorageCorrupt,
                    "Conflicting references to a replay blob",
                ));
            }
        }
    }
    let keys = sealer.blob_key_access();
    for r in blobs.into_values() {
        check_blob(env, data, r, &keys).await?;
    }
    Ok(())
}

async fn check_blob(
    env: &Env,
    data: &Path,
    r: &pb::BlobRef,
    keys: &dyn KeyAccess,
) -> Result<(), ApiError> {
    let corrupt = || ApiError::new(ErrorCode::StorageCorrupt, "Invalid replay blob");
    let unavailable = || ApiError::new(ErrorCode::Unavailable, "Cannot read a replay blob");
    let meta = BlobMeta::from_pb(r).map_err(|_| corrupt())?;
    if let Some(subject) = &meta.subject {
        match keys.identity_key(subject, meta.key_version) {
            KeyAnswer::Erased => return Ok(()),
            KeyAnswer::Missing => return Err(missing_key()),
            KeyAnswer::Unavailable(_) => return Err(unavailable()),
            KeyAnswer::Found(_) => {}
        }
    }
    let path = data
        .join("blobs/objects")
        .join(meta.id.shard())
        .join(meta.id.file_name());
    let file = env.fs.open(path, OpenMode::Read).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::new(
                ErrorCode::BlobMissing,
                "A replay blob is missing from this shard",
            )
        } else {
            unavailable()
        }
    })?;
    let verified = match BlobReader::open(file, &meta, keys).await {
        Ok(reader) => reader.verify(keys).await,
        Err(e) => Err(e),
    };
    match verified {
        Ok(()) | Err(BlobError::Erased) => Ok(()),
        Err(BlobError::KeyMissing(_)) => Err(missing_key()),
        Err(BlobError::Corrupt { .. }) => Err(corrupt()),
        Err(_) => Err(unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kronik_blob::{BlobStore, Space, StoreConfig};
    use kronik_log::{Committed, Position};
    use kronik_privacy::{MasterKey, keystore::Keystore, sealer::Sealer};
    use kronik_proto::Record;

    fn privacy() -> ForkPrivacy {
        let master = MasterKey::from_bytes([7; 32]).unwrap();
        let keys = Keystore::open_memory(&master).unwrap();
        let sealer = Arc::new(Sealer::new(Arc::new(keys)));
        sealer.set_on(true);
        ForkPrivacy {
            sealer,
            no_pii: true,
        }
    }

    fn histories(dir: &Path, turn: pb::TurnRecord) -> [ProductionIndex; 2] {
        let record = Committed {
            lsn: 1,
            pos: Position {
                segment: 1,
                offset: 0,
            },
            record: Record::TurnRecord(pb::TurnRecord {
                execution_id: "r".into(),
                actor: Some(pb::ActorRef {
                    kind: "media".into(),
                    key: "a".into(),
                }),
                causal_key: Some(kronik_core::causal::root("r".into())),
                input: Some(pb::Input {
                    kind: Some(pb::input::Kind::Http(pb::HttpInput::default())),
                }),
                outcome: Some(pb::Outcome {
                    kind: pb::OutcomeKind::Committed as i32,
                    ..Default::default()
                }),
                ..turn
            }),
        };
        let store = kronik_store::Store::memory().unwrap();
        store.apply(std::slice::from_ref(&record)).unwrap();
        let dir = dir.join("snapshot");
        store.snapshot_to(&dir).unwrap();
        let mut base = ProductionIndex::from_records(Vec::new(), 1, 1);
        base.base = Some(crate::index::Base::open(1, dir).unwrap());
        [ProductionIndex::from_records(vec![record], 0, 1), base]
    }

    #[tokio::test]
    async fn a_missing_key_is_not_an_erasure() {
        let env = Env::real(tokio::runtime::Handle::current());
        let dir = tempfile::tempdir().unwrap();
        let privacy = privacy();
        let mut value = pb::Sealable::new_plain(Some("user:1".into()), b"private");
        privacy
            .sealer
            .seal_value(&mut value, &crate::privacy::fill(3), 1)
            .unwrap();
        let turn = pb::TurnRecord {
            writes: vec![pb::StateWrite {
                key: "k".into(),
                op: pb::StateOp::Set as i32,
                value: Some(value),
            }],
            ..Default::default()
        };
        let [mut log, mut base] = histories(dir.path(), turn);
        for index in [&mut log, &mut base] {
            check(&env, dir.path(), index, &privacy).await.unwrap();
            let error = check(&env, dir.path(), index, &ForkPrivacy::plain())
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::KeystoreIncomplete);
            assert!(!error.message.contains("user:1"));
        }
        privacy.sealer.erase("user:1", 2).unwrap();
        check(&env, dir.path(), &mut log, &privacy).await.unwrap();
        log.reveal(&privacy);
        assert!(log.erased_outputs[&1].contains("user:1"));
    }

    #[tokio::test]
    async fn a_live_blob_needs_its_bytes_even_when_only_the_snapshot_holds_it() {
        let env = Env::real(tokio::runtime::Handle::current());
        let dir = tempfile::tempdir().unwrap();
        let privacy = privacy();
        let keys = privacy
            .sealer
            .blob_keys("user:1", &crate::privacy::fill(5), 1)
            .unwrap();
        let store = BlobStore::open(env.clone(), dir.path(), StoreConfig::default())
            .await
            .unwrap();
        let mut writer = store
            .writer(Space::Main, Some(keys), 100, store.leases().take("test"))
            .await
            .unwrap();
        writer.write(b"data").await.unwrap();
        let meta = writer.finish().await.unwrap();
        let turn = pb::TurnRecord {
            blob_refs: vec![pb::BlobRefOp {
                kind: pb::blob_ref_op::Kind::Retain as i32,
                blob: Some(meta.to_pb()),
            }],
            ..Default::default()
        };
        let [mut log, mut base] = histories(dir.path(), turn);
        for index in [&mut log, &mut base] {
            check(&env, dir.path(), index, &privacy).await.unwrap();
        }
        let path = store.object_path(&Space::Main, &meta.id);
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let error = check(&env, dir.path(), &mut log, &privacy)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageCorrupt);
        std::fs::remove_file(path).unwrap();
        for index in [&mut log, &mut base] {
            let error = check(&env, dir.path(), index, &privacy).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::BlobMissing);
        }
        privacy.sealer.erase("user:1", 2).unwrap();
        check(&env, dir.path(), &mut log, &privacy).await.unwrap();
    }
}
