//! The node of shard 1 beside shard 0's, with a link that can lose the
//! member's copy of the secret store, or shard 0's leader.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use super::*;
use crate::test_support::env;
use kronik_core::env::BoxFuture;
use kronik_core::ids::ActorRef;
use std::sync::atomic::{AtomicU32, AtomicUsize};

#[derive(Default)]
struct Link {
    /// A node that starts without a cluster has the shards of one.
    shards: AtomicU32,
    shard_0: Mutex<std::sync::Weak<Node>>,
    copy_lost: AtomicBool,
    leader_lost: AtomicBool,
    asked: AtomicUsize,
}

impl ClusterLink for Link {
    fn shards(&self) -> u32 {
        self.shards.load(Ordering::Relaxed)
    }
    fn shard_of(&self, _actor: &ActorRef) -> u32 {
        0
    }
    fn barrier_epoch(&self) -> u64 {
        0
    }
    fn run(
        &self,
        _shard: u32,
        _jobs: Vec<crate::RemoteJob>,
    ) -> BoxFuture<'static, Result<Vec<crate::RemoteDone>, ApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn pace(&self, _key: String, _rate: kronik_effects::Rate) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
    fn privacy(
        &self,
        _shard: u32,
        _query: crate::PrivacyQuery,
    ) -> BoxFuture<'static, Result<crate::PrivacyAnswer, ApiError>> {
        Box::pin(async { Err(unavailable()) })
    }
    fn gateway(
        &self,
        _call: crate::GatewayCall,
    ) -> BoxFuture<'static, Result<crate::GatewayAnswer, ApiError>> {
        Box::pin(async { Err(unavailable()) })
    }
    fn secrets(&self) -> BoxFuture<'static, Result<Arc<SecretStore>, ApiError>> {
        let node = lock(&self.shard_0).upgrade().unwrap();
        let lost = self.copy_lost.load(Ordering::Relaxed);
        Box::pin(async move {
            match lost {
                true => Err(unavailable()),
                false => Ok(node.secrets().unwrap().clone()),
            }
        })
    }
    fn secret(&self, query: SecretQuery) -> BoxFuture<'static, Result<SecretAnswer, ApiError>> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let node = lock(&self.shard_0).upgrade().unwrap();
        let lost = self.leader_lost.load(Ordering::Relaxed);
        Box::pin(async move {
            match lost {
                true => Err(ApiError::new(ErrorCode::NotLeader, "no leader")),
                // Over the wire, as the cluster port takes it.
                false => {
                    let query = SecretQuery::decode(query.encode_to_vec().as_slice()).unwrap();
                    let answer = node.answer_secret(query).await.encode_to_vec();
                    Ok(SecretAnswer::decode(answer.as_slice()).unwrap())
                }
            }
        })
    }
}

struct Shards {
    _data: tempfile::TempDir,
    link: Arc<Link>,
    zero: Arc<Node>,
    one: Arc<Node>,
}

impl Shards {
    async fn start() -> Shards {
        Self::start_with(false).await
    }

    /// With `bao`, shard 0's node has the OpenBao fake as its backend `bao`,
    /// as `secrets::tests::bao_node` does; the backends are shard 0's alone.
    async fn start_with(bao: bool) -> Shards {
        let data = tempfile::tempdir().unwrap();
        let link = Arc::new(Link {
            shards: AtomicU32::new(1),
            ..Link::default()
        });
        let mut config = crate::NodeConfig {
            group_commit_window: Some(Duration::ZERO),
            cluster: Some(crate::Cluster {
                link: link.clone(),
                code: crate::shared_code(data.path(), 1).unwrap(),
                permits: Arc::new(tokio::sync::Semaphore::new(1)),
                snapshots: Arc::new(tokio::sync::Semaphore::new(1)),
                keystore: Arc::default(),
            }),
            ..Default::default()
        };
        // A set waits this long for the inventory: long, for a loaded machine.
        config.secret_settings.fetch_timeout = Duration::from_secs(30);
        let environment = match bao {
            true => {
                let allowed = vec!["secret/".into()];
                crate::secrets::tests::with_bao(data.path(), &mut config, allowed).0
            }
            false => env(),
        };
        let zero = crate::start_local(environment, data.path(), config.clone())
            .await
            .unwrap();
        *lock(&link.shard_0) = Arc::downgrade(&zero);
        config.shard = 1;
        config.storage = None;
        config.secret_settings.backends.clear();
        config.secret_settings.fetch_timeout = Duration::from_millis(300);
        let one = crate::start_shard(env(), &data.path().join("shards/1"), config, None)
            .await
            .unwrap();
        Shards {
            _data: data,
            link,
            zero,
            one,
        }
    }

    async fn set(&self, name: &str, value: &str) -> u64 {
        let authority = self.zero.local_operator_authority().unwrap();
        let audit = system_audit(&self.zero.env, "test");
        self.zero
            .secret_set(name, value.into(), &audit, false, authority)
            .await
            .unwrap()
            .unwrap()
            .version
    }

    /// Links `name` to the OpenBao fake of [`Shards::start_with`], and
    /// unlinks it: two configuration epochs.
    async fn link_and_unlink(&self, name: &str) {
        let audit = system_audit(&self.zero.env, "test");
        let authority = self.zero.local_operator_authority().unwrap();
        let reference = "secret/first#token";
        self.zero
            .secret_link(name, "bao", reference, &audit, false, authority.clone())
            .await
            .unwrap();
        self.zero
            .secret_unlink(name, &audit, false, authority)
            .await
            .unwrap();
    }

    async fn delete(&self, name: &str) {
        let authority = self.zero.local_operator_authority().unwrap();
        let audit = system_audit(&self.zero.env, "test");
        self.zero
            .secret_delete(name, &audit, false, authority)
            .await
            .unwrap();
    }

    /// Copies shard 0's configuration to shard 1, as its member does.
    async fn copy(&self) {
        let records = self.zero.store().db().config_records().unwrap();
        for (_, record) in records {
            self.one.copy_config(record).await.unwrap();
        }
        assert_eq!(self.one.epoch(), self.zero.epoch());
    }

    /// The secret's value on shard 1 at its epoch, from the copy of the store
    /// and then from shard 0's leader: they agree.
    async fn both(&self, name: &str, version: Option<u64>) -> Result<Option<Vec<u8>>, ErrorCode> {
        let mut answers = Vec::new();
        for lost in [false, true] {
            self.link.copy_lost.store(lost, Ordering::Relaxed);
            answers.push(self.resolve(name, version).await);
        }
        self.link.copy_lost.store(false, Ordering::Relaxed);
        assert_eq!(answers[0], answers[1], "{name} {version:?}");
        answers.remove(0)
    }

    async fn resolve(
        &self,
        name: &str,
        version: Option<u64>,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        let authority = self.one.local_operator_authority().unwrap();
        let config = self.one.config_now();
        self.one
            .resolve_secret(name, version, &config, authority)
            .await
            .map(|s| s.map(|s| s.value))
            .map_err(|e| e.code)
    }

    async fn both_scrub(&self, reference: &pb::SecretRef) -> Result<Vec<u8>, ErrorCode> {
        let mut answers = Vec::new();
        for lost in [false, true] {
            self.link.copy_lost.store(lost, Ordering::Relaxed);
            let found = self.one.scrub_secret(reference).await;
            answers.push(found.map(|v| v.to_vec()).map_err(|e| e.code));
        }
        self.link.copy_lost.store(false, Ordering::Relaxed);
        assert_eq!(answers[0], answers[1], "{reference:?}");
        answers.remove(0)
    }

    async fn reference(&self, name: &str, version: u64) -> pb::SecretRef {
        let rows = self.zero.secret_rows(Some(name)).await.unwrap();
        let row = rows.into_iter().find(|r| r.version == version).unwrap();
        pb::SecretRef {
            name: name.into(),
            version: version as u32,
            version_hash: row.version_hash,
            ..Default::default()
        }
    }
}

fn some(value: &str) -> Result<Option<Vec<u8>>, ErrorCode> {
    Ok(Some(value.into()))
}

/// #1069: shard 1 uses the version in force at its own epoch, whatever shard
/// 0 has since; a recorded version stays usable and scrubbable.
#[tokio::test]
async fn a_shard_uses_the_version_of_its_epoch() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    assert_eq!(s.both("token", None).await, Ok(None));

    assert_eq!(s.set("token", "first-value").await, 1);
    assert_eq!(s.zero.epoch(), 1, "a set is a configuration epoch");
    assert_eq!(s.both("token", None).await, Ok(None), "not copied yet");
    s.copy().await;
    let asked = s.link.asked.load(Ordering::Relaxed);
    assert_eq!(s.resolve("token", None).await, some("first-value"));
    assert_eq!(
        s.link.asked.load(Ordering::Relaxed),
        asked,
        "shard 0 was asked"
    );
    assert_eq!(s.both("token", None).await, some("first-value"));

    assert_eq!(s.set("token", "second-value").await, 2);
    assert_eq!(s.both("token", None).await, some("first-value"));
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("second-value"));
    assert_eq!(s.both("token", Some(1)).await, some("first-value"));

    let first = s.reference("token", 1).await;
    assert_eq!(s.both_scrub(&first).await, Ok(b"first-value".to_vec()));
    let wrong = pb::SecretRef {
        version_hash: vec![1; 16],
        ..first.clone()
    };
    assert_eq!(s.both_scrub(&wrong).await, Err(ErrorCode::StorageCorrupt));

    // A deleted value is not used or revealed again, only scrubbed.
    s.delete("token").await;
    assert_eq!(
        s.both("token", None).await,
        Err(ErrorCode::SecretVersionGone),
        "the version in force at shard 1's epoch"
    );
    s.copy().await;
    assert_eq!(s.both("token", None).await, Ok(None));
    assert_eq!(
        s.both("token", Some(2)).await,
        Err(ErrorCode::SecretVersionGone)
    );
    assert_eq!(s.both_scrub(&first).await, Ok(b"first-value".to_vec()));

    assert_eq!(s.set("token", "third-value").await, 4);
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("third-value"));
}

/// Without the copy and without shard 0's leader, a secret is unavailable
/// within the fetch timeout: never missing, never another value.
#[tokio::test]
async fn a_secret_out_of_reach_is_unavailable() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    s.copy().await;
    s.link.leader_lost.store(true, Ordering::Relaxed);
    assert_eq!(s.resolve("token", None).await, some("first-value"));
    s.link.copy_lost.store(true, Ordering::Relaxed);
    let unavailable = ErrorCode::SecretUnavailable;
    assert_eq!(s.resolve("token", None).await, Err(unavailable));
    assert_eq!(s.resolve("token", Some(1)).await, Err(unavailable));
    let first = s.reference("token", 1).await;
    let scrub = s.one.scrub_secret(&first).await;
    assert_eq!(scrub.unwrap_err().code, unavailable);
}

/// A version from before the node became a cluster of several shards is no
/// epoch: shard 1 asks shard 0's leader for it.
#[tokio::test]
async fn a_version_from_before_the_shards_is_shard_0s_to_give() {
    let s = Shards::start().await;
    assert_eq!(s.set("old", "old-value").await, 1);
    assert_eq!(s.zero.epoch(), 0);
    s.link.shards.store(2, Ordering::Relaxed);
    assert_eq!(s.both("old", None).await, some("old-value"));
    assert_eq!(s.both("old", Some(1)).await, some("old-value"));
    let old = s.reference("old", 1).await;
    assert_eq!(s.both_scrub(&old).await, Ok(b"old-value".to_vec()));
    s.set("old", "new-value").await;
    assert_eq!(s.both("old", None).await, some("old-value"));
    s.copy().await;
    assert_eq!(s.both("old", None).await, some("new-value"));
}

/// A reserved version a start finishes behind a newer one has no epoch
/// either, but was never in force: a shard still below the newer version's
/// epoch is given the version from before the shards, not the finish, and
/// not "no secret" for a finished deletion (#1468).
#[tokio::test]
async fn a_superseded_finish_is_not_the_version_from_before_the_shards() {
    for deleted in [false, true] {
        let s = Shards::start().await;
        assert_eq!(s.set("token", "first-value").await, 1);
        s.link.shards.store(2, Ordering::Relaxed);
        let file = s.zero.secrets().unwrap().clone();
        let audit = system_audit(&s.zero.env, "test");
        let scope = Scope::file("token", 0);
        let mut row = if deleted {
            s.zero
                .secret_record(&scope, 2, "1".into(), Vec::new(), true, audit)
        } else {
            let hash = file.version_hash("token", 2, b"stale-value").unwrap();
            s.zero
                .secret_record(&scope, 2, "2".into(), hash, false, audit)
        };
        s.zero
            .commit(Record::SecretVersion(row.clone()))
            .await
            .unwrap();
        assert_eq!(s.set("token", "second-value").await, 3);
        assert_eq!((s.zero.epoch(), s.one.epoch()), (1, 0));
        if deleted {
            // What a start publishes for a reserved deletion behind a newer
            // version. The file still holds version 1.
            row.phase = pb::secret_version::Phase::Active as i32;
            row.superseded = true;
            s.zero.commit(Record::SecretVersion(row)).await.unwrap();
        } else {
            file.set_at("token", 2, b"stale-value", [9; 24], 1, "test", "test")
                .unwrap();
            let authority = s.zero.local_operator_authority().unwrap();
            s.zero
                .initialize_secret_versions(false, authority)
                .await
                .unwrap();
        }
        let rows = s.zero.secret_rows(Some("token")).await.unwrap();
        let finished = rows.iter().find(|row| row.version == 2).unwrap();
        assert!(active(finished) && finished.epoch == 0 && finished.superseded);
        assert_eq!(finished.deleted, deleted);

        assert_eq!(
            s.both("token", None).await,
            some("first-value"),
            "{deleted}"
        );
        s.copy().await;
        assert_eq!(
            s.both("token", None).await,
            some("second-value"),
            "{deleted}"
        );
    }
}

/// A set that stopped before its version became active is finished at the
/// next start of shard 0's node, as an epoch too.
#[tokio::test]
async fn a_set_finished_at_start_is_an_epoch() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    // What a set leaves when it stops between its value and its record.
    let file = s.zero.secrets().unwrap().clone();
    let hash = file.version_hash("token", 2, b"second-value").unwrap();
    let audit = system_audit(&s.zero.env, "test");
    let row = s
        .zero
        .secret_record(&Scope::file("token", 0), 2, "2".into(), hash, false, audit);
    s.zero.commit(Record::SecretVersion(row)).await.unwrap();
    file.set_at("token", 2, b"second-value", [9; 24], 1, "test", "test")
        .unwrap();
    let authority = s.zero.local_operator_authority().unwrap();
    s.zero
        .initialize_secret_versions(false, authority)
        .await
        .unwrap();
    assert_eq!(s.zero.epoch(), 2);
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("second-value"));
}

/// A delete that committed but failed its directory sync is published by
/// shard 0's secret cycle, as an epoch, without a restart (#1469): once shard
/// 1 copies it, neither shard serves the value.
#[tokio::test]
#[cfg(debug_assertions)]
async fn a_delete_whose_directory_sync_fails_is_an_epoch() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("first-value"));
    let runtime = s.zero.secret_runtime.clone().unwrap();
    runtime.file.fail_next_directory_sync();
    let authority = s.zero.local_operator_authority().unwrap();
    let audit = system_audit(&s.zero.env, "test");
    let error = s
        .zero
        .secret_delete("token", &audit, false, authority)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretUnavailable);
    s.zero
        .env
        .timeout(Duration::from_secs(30), s.zero.secret_cycle_settled())
        .await
        .expect("the deletion was not published");
    assert_eq!(s.zero.epoch(), 2, "the deletion is an epoch");
    s.copy().await;
    assert_eq!(s.both("token", None).await, Ok(None));
}

/// A delete that committed but failed its directory sync is still published
/// as an epoch when a set of the name after it failed too (#1671): the FAILED
/// set is not a version in force. Once shard 1 copies the deletion, neither
/// shard serves the value.
#[tokio::test]
async fn a_delete_behind_a_failed_set_is_an_epoch() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    s.copy().await;
    let runtime = s.zero.secret_runtime.clone().unwrap();
    let held = runtime.name_lock("token").lock_owned().await;
    let authority = s.zero.local_operator_authority().unwrap();
    crate::secrets::tests::a_deletion_behind_a_failed_set(&s.zero, "token", true, false, authority)
        .await;
    drop(held);
    s.zero
        .env
        .timeout(Duration::from_secs(30), s.zero.secret_cycle_settled())
        .await
        .expect("the inventory was not certified");
    assert_eq!(s.zero.epoch(), 2, "the deletion is an epoch");
    s.copy().await;
    assert_eq!(s.both("token", None).await, Ok(None));
}

/// Behind a newer active version, the cycle finishes a delete that committed
/// but failed its directory sync as a start does (#1671): superseded and no
/// epoch, so a shard that copies the configuration keeps the newer version.
#[tokio::test]
async fn a_delete_behind_a_newer_set_is_no_epoch() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    let runtime = s.zero.secret_runtime.clone().unwrap();
    // The delete's record, before its write reaches the store. The delete
    // holds the name's lock, which the set needs, until it returns: its
    // write lands below instead, which leaves the same state.
    let audit = system_audit(&s.zero.env, "test");
    let row = s.zero.secret_record(
        &Scope::file("token", 0),
        2,
        "1".into(),
        Vec::new(),
        true,
        audit,
    );
    s.zero
        .commit(Record::SecretVersion(row.clone()))
        .await
        .unwrap();
    runtime.cache.register(row);
    assert_eq!(s.set("token", "second-value").await, 3);
    let held = runtime.name_lock("token").lock_owned().await;
    runtime.cache.invalidate_file_operational("token", 1);
    runtime.file.delete("token", 1, 1).unwrap();
    drop(held);
    s.zero
        .env
        .timeout(Duration::from_secs(30), s.zero.secret_cycle_settled())
        .await
        .expect("the inventory was not certified");
    let rows = s.zero.secret_rows(Some("token")).await.unwrap();
    let finished = rows.iter().find(|row| row.version == 2).unwrap();
    assert!(
        finished.deleted && active(finished) && finished.superseded && finished.epoch == 0,
        "{finished:?}"
    );
    assert_eq!(s.zero.epoch(), 2, "a superseded deletion is no epoch");
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("second-value"));
}

/// A delete that failed half-way and was made again is finished at the next
/// start behind the newer one: it is not in force, so it is no epoch, and the
/// other shards, which have the newer one, are not sent it.
#[tokio::test]
async fn an_older_version_finished_at_start_is_no_epoch() {
    let s = Shards::start().await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    // What the delete that failed leaves: the next one takes version 3.
    let audit = system_audit(&s.zero.env, "test");
    let row = s.zero.secret_record(
        &Scope::file("token", 0),
        2,
        "1".into(),
        Vec::new(),
        true,
        audit,
    );
    s.zero.commit(Record::SecretVersion(row)).await.unwrap();
    s.delete("token").await;
    assert_eq!(s.set("token", "second-value").await, 4);
    s.copy().await;
    let authority = s.zero.local_operator_authority().unwrap();
    s.zero
        .initialize_secret_versions(false, authority)
        .await
        .unwrap();
    let rows = s.zero.secret_rows(Some("token")).await.unwrap();
    assert!(rows.iter().any(|row| row.version == 2 && active(row)));
    assert_eq!(s.zero.epoch(), 3);
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("second-value"));
    s.set("token", "third-value").await;
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("third-value"));
}

/// A reserved version finished behind a newer one is epoch 0 and not in
/// force. A shard still at the older epoch, whose copy has no bytes, asks
/// the leader and must get that older version: not the epoch-0 value, and
/// not an empty answer for an epoch-0 deletion (#1298).
#[tokio::test]
async fn a_shard_at_the_older_epoch_is_not_given_a_superseded_version() {
    for deleted in [false, true] {
        let s = Shards::start().await;
        s.link.shards.store(2, Ordering::Relaxed);
        assert_eq!(s.set("token", "first-value").await, 1);
        assert_eq!(s.zero.epoch(), 1);
        s.copy().await;
        assert_eq!(s.one.epoch(), 1);

        let audit = system_audit(&s.zero.env, "test");
        let mut row = if deleted {
            s.zero.secret_record(
                &Scope::file("token", 0),
                2,
                "1".into(),
                Vec::new(),
                true,
                audit,
            )
        } else {
            let hash = s
                .zero
                .secrets()
                .unwrap()
                .version_hash("token", 2, b"stale-value")
                .unwrap();
            s.zero
                .secret_record(&Scope::file("token", 0), 2, "2".into(), hash, false, audit)
        };
        s.zero
            .commit(Record::SecretVersion(row.clone()))
            .await
            .unwrap();
        // The newer version is in force on shard 0. Shard 1 is still at
        // version 1, and must not be handed version 2.
        assert_eq!(s.set("token", "second-value").await, 3);
        assert_eq!(s.one.epoch(), 1);
        if deleted {
            // What a start publishes when the reserved deletion is behind a
            // newer version: ACTIVE, no epoch. The file still holds version
            // 1, which that epoch names.
            row.phase = pb::secret_version::Phase::Active as i32;
            row.superseded = true;
            s.zero.commit(Record::SecretVersion(row)).await.unwrap();
        } else {
            s.zero
                .secrets()
                .unwrap()
                .set_at("token", 2, b"stale-value", [9; 24], 1, "test", "test")
                .unwrap();
            let authority = s.zero.local_operator_authority().unwrap();
            s.zero
                .initialize_secret_versions(false, authority)
                .await
                .unwrap();
        }
        let rows = s.zero.secret_rows(Some("token")).await.unwrap();
        let finished = rows.iter().find(|row| row.version == 2).unwrap();
        assert!(
            active(finished) && finished.epoch == 0 && finished.superseded,
            "{deleted}"
        );
        assert_eq!(finished.deleted, deleted);
        assert!(rows.iter().any(|row| row.version == 3 && row.epoch > 1));

        let asked = s.link.asked.load(Ordering::Relaxed);
        assert_eq!(
            s.both("token", None).await,
            some("first-value"),
            "{deleted}"
        );
        assert!(
            s.link.asked.load(Ordering::Relaxed) > asked,
            "{deleted}: the leader was not asked"
        );
    }
}

/// A read on shard 0 after an unlink must not give the set a second,
/// epoch-0 identity that a shard behind the set can see (#1865).
#[tokio::test]
async fn a_read_after_an_unlink_keeps_the_epoch_of_the_set() {
    for pre_cluster in [false, true] {
        let s = Shards::start_with(true).await;
        let before = if pre_cluster {
            s.set("token", "old-value").await;
            some("old-value")
        } else {
            Ok(None)
        };
        s.link.shards.store(2, Ordering::Relaxed);
        let version = s.set("token", "new-value").await;
        let reference = s.reference("token", version).await;
        let history = s.zero.secret_history("token").await.unwrap();
        s.link_and_unlink("token").await;
        assert_eq!((s.zero.epoch(), s.one.epoch()), (3, 0));

        if pre_cluster {
            // Exercise the cold path too, not just reuse of a held value.
            s.zero
                .secret_cache()
                .unwrap()
                .invalidate_file_operational("token", version);
        }
        let config = s.zero.config_now();
        let authority = s.zero.local_operator_authority().unwrap();
        let given = s
            .zero
            .resolve_secret("token", None, &config, authority.clone())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s.both("token", None).await, before);
        assert_eq!(given.value, b"new-value");
        assert_eq!(given.meta.version, version);
        assert_eq!(given.meta.version_hash, reference.version_hash);
        assert_eq!(s.zero.secret_list().await.unwrap().0, vec![given.meta]);
        // A re-run names the same version under the unlink's configuration.
        let again = s
            .zero
            .resolve_secret("token", Some(version), &config, authority)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.value, b"new-value");
        assert_eq!(s.both_scrub(&reference).await, Ok(b"new-value".to_vec()));
        let rows = s.zero.secret_history("token").await.unwrap();
        assert_eq!(
            rows.into_iter()
                .filter(|row| row.backend == "file")
                .collect::<Vec<_>>(),
            history
        );
        s.copy().await;
        assert_eq!(s.both("token", None).await, some("new-value"));
    }
}

/// Neither kind of refresh may publish the built-in version again (#1865).
#[tokio::test]
async fn a_refresh_after_an_unlink_keeps_the_epoch_of_the_set() {
    for background in [false, true] {
        let s = Shards::start_with(true).await;
        s.link.shards.store(2, Ordering::Relaxed);
        let version = s.set("token", "new-value").await;
        s.link_and_unlink("token").await;
        if background {
            s.zero.secret_cache().unwrap().clear_coverage();
            s.zero.wake_rebuild();
            s.zero
                .env
                .timeout(Duration::from_secs(30), s.zero.secret_cycle_settled())
                .await
                .expect("the inventory was not certified");
        } else {
            let authority = s.zero.local_operator_authority().unwrap();
            let audit = system_audit(&s.zero.env, "test");
            let refreshed = s
                .zero
                .secret_refresh("token", &audit, false, authority)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(refreshed.version, version);
        }
        let cache = s.zero.secret_cache().unwrap();
        let scope = Scope::config("token", &s.zero.config_now());
        let held = cache.cached_in(&scope, None, true).unwrap().unwrap();
        assert_eq!(held.meta.version, version);
        assert_eq!(held.value, b"new-value");
        let rows = s.zero.secret_history("token").await.unwrap();
        let files: Vec<_> = rows
            .iter()
            .filter(|row| row.backend == "file" && active(row))
            .map(|row| (row.version, row.epoch))
            .collect();
        assert_eq!(files, [(version, 1)], "background: {background}");
        assert_eq!(s.both("token", None).await, Ok(None));
        s.copy().await;
        assert_eq!(s.both("token", None).await, some("new-value"));
    }
}

/// An earlier build could already have recorded an epoch-0 alias of a
/// sharded set. It is not a version from before the shards (#1865).
#[tokio::test]
async fn an_existing_unlink_alias_is_not_a_pre_cluster_version() {
    let s = Shards::start_with(true).await;
    s.set("token", "old-value").await;
    s.link.shards.store(2, Ordering::Relaxed);
    let set = s.set("token", "new-value").await;
    s.link_and_unlink("token").await;

    let scope = Scope::config("token", &s.zero.config_now());
    let version = s.zero.next_secret_version("token").await.unwrap();
    let hash = s
        .zero
        .secrets()
        .unwrap()
        .version_hash("token", version, b"new-value")
        .unwrap();
    let row = s.zero.secret_record(
        &scope,
        version,
        set.to_string(),
        hash,
        false,
        system_audit(&s.zero.env, "test"),
    );
    let authority = s.zero.local_operator_authority().unwrap();
    let admitted = s.zero.admit_secret(row, authority).await.unwrap();
    s.zero.finish_secret(admitted, true).await.unwrap();

    assert_eq!(s.both("token", None).await, some("old-value"));
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("new-value"));
    assert_eq!(s.both("token", Some(version)).await, some("new-value"));
}

/// After an unlink, a shard at the unlink's epoch is given the built-in
/// version from before the link, the newest whose epoch is not above its
/// own, until it copies a later set or delete of the name: not that later
/// version, and not "no secret" for a later deletion, which removed the value
/// before its epoch (#1672). Shard 0 gives that version again by number.
#[tokio::test]
async fn a_shard_at_the_unlink_epoch_is_not_given_a_later_version() {
    for deleted in [false, true] {
        let s = Shards::start_with(true).await;
        s.link.shards.store(2, Ordering::Relaxed);
        assert_eq!(s.set("token", "first-value").await, 1);
        s.link_and_unlink("token").await;
        s.copy().await;
        assert_eq!(s.one.epoch(), 3, "the set, the link and the unlink");
        assert_eq!(s.both("token", None).await, some("first-value"));
        let authority = s.one.local_operator_authority().unwrap();
        let given = s
            .one
            .resolve_secret("token", None, &s.one.config_now(), authority)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(given.meta.version, 1, "the version in force at epoch 3");

        if deleted {
            s.delete("token").await;
        } else {
            s.set("token", "second-value").await;
        }
        assert_eq!((s.zero.epoch(), s.one.epoch()), (4, 3));
        let expected = match deleted {
            // The version in force at shard 1's epoch, whose value the
            // deletion removed, as in `a_shard_uses_the_version_of_its_epoch`.
            true => Err(ErrorCode::SecretVersionGone),
            false => some("first-value"),
        };
        assert_eq!(s.both("token", None).await, expected, "{deleted}");
        assert_eq!(s.both("token", Some(1)).await, expected, "{deleted}");

        s.copy().await;
        let expected = match deleted {
            true => Ok(None),
            false => some("second-value"),
        };
        assert_eq!(s.both("token", None).await, expected, "{deleted}");
    }
}

/// After a second link and unlink, the version in force is the set made
/// under the first unlink, read with that unlink's record (#1672).
#[tokio::test]
async fn a_shard_after_a_second_unlink_is_given_the_version_from_before_it() {
    let s = Shards::start_with(true).await;
    s.link.shards.store(2, Ordering::Relaxed);
    s.set("token", "first-value").await;
    s.link_and_unlink("token").await;
    let second = s.set("token", "second-value").await;
    s.link_and_unlink("token").await;
    s.copy().await;
    assert_eq!(s.one.epoch(), 6);
    assert_eq!(s.both("token", None).await, some("second-value"));

    s.set("token", "third-value").await;
    assert_eq!(s.both("token", None).await, some("second-value"));
    assert_eq!(s.both("token", Some(second)).await, some("second-value"));
    s.copy().await;
    assert_eq!(s.both("token", None).await, some("third-value"));
}

/// A record that is sealed but not yet in the log is before a `PrivacyMode`
/// or an `Erasure` that this shard copies (ADR 0181, point 4).
#[tokio::test]
async fn a_copied_privacy_record_waits_for_the_records_being_sealed() {
    let s = Shards::start().await;
    let mode = pb::PrivacyMode {
        epoch: 1,
        mode: pb::PrivacyState::On as i32,
        ..Default::default()
    };
    let erasure = pb::Erasure {
        epoch: 2,
        subject: "user:1".into(),
        ..Default::default()
    };
    for record in [Record::PrivacyMode(mode), Record::Erasure(erasure)] {
        let before = s.one.epoch();
        let sealing = s.one.erase_lock.clone().read_owned().await;
        let one = s.one.clone();
        let copy = tokio::spawn(async move { one.copy_config(record).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!copy.is_finished() && s.one.epoch() == before);
        drop(sealing);
        assert!(copy.await.unwrap().unwrap().is_some());
        assert_eq!(s.one.epoch(), before + 1);
    }
}

/// #2048: the question of `/secret` and its answer as v0.6.5 encoded them.
#[test]
fn reads_the_v0_6_5_secret_messages() {
    use crate::test_support::released;
    released(
        "secret-query",
        SecretQuery {
            name: "stripe".into(),
            version: 3,
            epoch: 8,
            scrub: Some(pb::SecretRef {
                name: "stripe".into(),
                template: "Bearer {}".into(),
                version: 2,
                version_hash: vec![0xab; 16],
                ..Default::default()
            }),
        },
    );
    released(
        "secret-answer",
        SecretAnswer {
            error_code: "SECRET_NOT_FOUND".into(),
            error_message: "gone".into(),
            found: true,
            version: 4,
            version_hash: vec![0xcd; 16],
            created_wall_ms: 1_700_000_000_000,
            value: b"s3cret-value".to_vec(),
        },
    );
}
