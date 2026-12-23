#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use super::*;
use kronik_core::env::{BoxFuture, Clock, HttpRequest, HttpResponse, Net, NetError};
use kronik_privacy::secret_backend::config::Definition;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use tokio::sync::Semaphore;

use crate::test_support::{env, revocable};

fn audit() -> pb::Audit {
    pb::Audit {
        token_id: "operator".into(),
        reason: "rotate credential".into(),
        wall_time_ms: 19,
    }
}
async fn node() -> (tempfile::TempDir, Arc<Node>) {
    let data = tempfile::tempdir().unwrap();
    let node = crate::start_local(
        env(),
        data.path(),
        crate::NodeConfig {
            group_commit_window: Some(Duration::ZERO),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (data, node)
}
/// A node whose secret mutations wait for the inventory as long as a loaded
/// machine needs. A mutation answers 503 "already committed" when the
/// inventory is not published again within `fetch_timeout` (two seconds by
/// default) of the mutation, which a run of many mutations on a loaded
/// machine can exceed; a test of the ledger itself should not depend on it.
async fn patient_node() -> (tempfile::TempDir, Arc<Node>) {
    let data = tempfile::tempdir().unwrap();
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.fetch_timeout = Duration::from_secs(30);
    let node = crate::start_local(env(), data.path(), config)
        .await
        .unwrap();
    (data, node)
}
fn row(version: u64, generation: u64) -> pb::SecretVersion {
    pb::SecretVersion {
        name: "token".into(),
        version,
        version_hash: vec![version as u8; 16],
        backend: "file".into(),
        source_version: version.to_string(),
        deleted: false,
        audit: Some(audit()),
        r#ref: "token".into(),
        binding: "file".into(),
        link_generation: generation,
        canonical_ref: "token".into(),
        phase: Phase::Active as i32,
        hash_revision: revision(version),
        epoch: 0,
        superseded: false,
    }
}
fn link(name: &str, generation: u64, reference: &str) -> pb::SecretLink {
    pb::SecretLink {
        name: name.into(),
        backend: "bao".into(),
        r#ref: reference.into(),
        binding: "trusted".into(),
        generation,
        canonical_ref: reference.into(),
        epoch: generation,
        audit: Some(audit()),
    }
}
fn external_row(version: u64, generation: u64, reference: &str) -> pb::SecretVersion {
    let link = link("token", generation, reference);
    pb::SecretVersion {
        backend: link.backend,
        r#ref: link.r#ref,
        canonical_ref: link.canonical_ref,
        binding: link.binding,
        source_version: "1".into(),
        ..row(version, generation)
    }
}
struct TestClock(AtomicU64);
impl TestClock {
    fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}
impl Clock for TestClock {
    fn wall_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst) * 1000
    }
    fn monotonic(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
    fn sleep(&self, _: Duration) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }
}
fn cache() -> (Arc<SecretCache>, Arc<TestClock>) {
    let clock = Arc::new(TestClock(AtomicU64::new(1000)));
    let mut environment = env();
    environment.clock = clock.clone();
    let data = SecretCacheData::new();
    let mut cache = SecretCache::new(
        environment,
        Settings::default(),
        &Backends::default(),
        Arc::new(Mutex::new(())),
        &data,
    );
    cache.authorities.insert(
        "bao".into(),
        Authority {
            binding: "trusted".into(),
            allowed_refs: vec!["secret/".into()],
        },
    );
    let cache = Arc::new(cache);
    lock(&cache.state).bound_cache = Arc::downgrade(&cache);
    (cache, clock)
}
fn hold(cache: &SecretCache, row: &pb::SecretVersion, operational: bool) {
    cache.register(row.clone());
    let stamp = cache.read_stamp(&Scope::row(row)).unwrap();
    cache
        .insert(
            row,
            Arc::new(Zeroizing::new(b"sensitive-value".to_vec())),
            operational,
            Some(&stamp),
        )
        .unwrap();
    if operational {
        lock(&cache.state)
            .current
            .insert(Scope::row(row), (row.name.clone(), row.version));
    }
}

#[tokio::test]
async fn per_name_concurrent_sets_use_one_durable_allocator() {
    let (_data, node) = patient_node().await;
    let mut tasks = Vec::new();
    for index in 0..12 {
        let node = node.clone();
        tasks.push(tokio::spawn(async move {
            node.secret_set(
                "token",
                format!("credential-{index}").into_bytes(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
            .unwrap()
            .unwrap()
        }));
    }
    let mut versions = BTreeSet::new();
    for task in tasks {
        versions.insert(task.await.unwrap().version);
    }
    assert_eq!(versions, (1..=12).collect());
    let history = node.secret_history("token").await.unwrap();
    assert_eq!(history.len(), 12);
    assert!(history.iter().all(active));
    assert_eq!(node.store().db().secret_highwater("token").unwrap(), 12);
    let current = node
        .resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.meta.version, 12);
}

/// The coverage watermark is written after a successful refresh, survives a
/// restart of the same store, and is invalidated by a restored (replaced)
/// store or a corrupt artifact — which fall back to the full scan and never
/// block startup.
#[tokio::test]
async fn coverage_watermark_persists_survives_restart_and_voids_on_restore() {
    let (data, node) = node().await;
    node.secret_set(
        "token",
        b"watermarked-value".to_vec(),
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    let manifest = data.path().join("secret-coverage.json");
    let written: coverage::CoverageWatermark =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(written.branch, node.branch());
    assert_eq!(written.certified_through_lsn, node.applied_lsn());
    assert!(written.store_generation.len() == 32);
    assert!(
        node.secret_values()
            .unwrap()
            .iter()
            .any(|(name, value)| name == "token" && value.as_slice() == b"watermarked-value"),
        "the delta-seeded read still certifies"
    );

    // A corrupt artifact is discarded (warned) and the next refresh falls
    // back to the full scan, rewriting a fresh watermark: never a startup
    // blocker and never a partial trust.
    std::fs::write(&manifest, b"{ not json").unwrap();
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    let rewritten: coverage::CoverageWatermark =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(rewritten, written);

    // A restored (replaced) store carries another generation: the stale
    // watermark is voided and the refresh recertifies from a full scan.
    let foreign = rewritten.clone();
    let mut generation = foreign.store_generation.clone().into_bytes();
    generation[0] = generation[0].wrapping_add(1);
    let voided = coverage::CoverageWatermark {
        store_generation: String::from_utf8(generation).unwrap(),
        ..foreign
    };
    std::fs::write(&manifest, serde_json::to_vec(&voided).unwrap()).unwrap();
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    let recertified: coverage::CoverageWatermark =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(recertified, written);
}

#[tokio::test]
async fn pending_recovery_verifies_matching_file_bytes_and_fails_missing_writes() {
    let (_data, node) = node().await;
    let runtime = node.runtime().unwrap();
    let value = b"written-before-crash";
    let hash = runtime.file.version_hash("token", 1, value).unwrap();
    let pending = node.secret_record(
        &Scope::file("token", 0),
        1,
        "1".into(),
        hash,
        false,
        audit(),
    );
    node.secret_publish(pending.clone()).await.unwrap();
    runtime
        .file
        .set_at(
            "token",
            1,
            value,
            [1; 24],
            19,
            "operator",
            "rotate credential",
        )
        .unwrap();
    let missing = node.secret_record(
        &Scope::file("token", 0),
        2,
        "2".into(),
        vec![3; 16],
        false,
        audit(),
    );
    node.secret_publish(missing.clone()).await.unwrap();
    node.initialize_secret_versions(false, revocable::lease())
        .await
        .unwrap();
    let history = node.secret_history("token").await.unwrap();
    assert_eq!(history[0].phase, Phase::Active as i32);
    assert_eq!(history[0].audit, pending.audit);
    assert_eq!(history[1].phase, Phase::Failed as i32);
    assert_eq!(history[1].audit, missing.audit);
    assert_eq!(node.next_secret_version("token").await.unwrap(), 3);
    assert_eq!(
        node.resolve_secret("token", None, &node.config_now(), revocable::lease())
            .await
            .unwrap()
            .unwrap()
            .value,
        value
    );
}

#[tokio::test]
async fn legacy_import_preserves_hash_bytes_and_fences_even_a_lost_name() {
    use std::os::unix::fs::PermissionsExt;
    let data = tempfile::tempdir().unwrap();
    let keys = data.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    let master_path = keys.join("master.key");
    std::fs::write(&master_path, "07".repeat(32)).unwrap();
    std::fs::set_permissions(&master_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let master = kronik_privacy::MasterKey::from_bytes([7; 32]).unwrap();
    let ownership = kronik_privacy::key_source::lock_data(data.path()).unwrap();
    let file = SecretStore::open_owned(&ownership, &master, SecretCacheData::new()).unwrap();
    let old = file
        .set_at(
            "token",
            17,
            b"legacy-credential",
            [17; 24],
            3,
            "old",
            "old intent",
        )
        .unwrap();
    drop(file);
    drop(ownership);
    let node = crate::start_local(
        env(),
        data.path(),
        crate::NodeConfig {
            group_commit_window: Some(Duration::ZERO),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let imported = node
        .secret_identity(node.branch(), "token", 17)
        .await
        .unwrap();
    assert_eq!(imported.version_hash, old.version_hash);
    assert_eq!(imported.source_version, "17");
    assert_eq!(imported.hash_revision, 1);
    assert_eq!(
        node.store().db().secret_format_floor().unwrap(),
        Some(LEGACY_SECRET_VERSION_MAX)
    );
    assert_eq!(
        node.next_secret_version("entirely-lost-name")
            .await
            .unwrap(),
        LEGACY_SECRET_VERSION_MAX + 1
    );
}

#[tokio::test]
async fn existing_empty_legacy_store_is_not_mistaken_for_a_genuine_fresh_format() {
    use std::os::unix::fs::PermissionsExt;
    let data = tempfile::tempdir().unwrap();
    let keys = data.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("master.key"), "09".repeat(32)).unwrap();
    std::fs::set_permissions(
        keys.join("master.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let master = kronik_privacy::MasterKey::from_bytes([9; 32]).unwrap();
    let ownership = kronik_privacy::key_source::lock_data(data.path()).unwrap();
    let file = SecretStore::open_owned(&ownership, &master, SecretCacheData::new()).unwrap();
    file.set_at("lost", 31, b"old-unlogged-value", [4; 24], 4, "old", "old")
        .unwrap();
    drop(file);
    drop(ownership);
    rusqlite::Connection::open(keys.join("secrets.db"))
        .unwrap()
        .execute("DELETE FROM secrets", [])
        .unwrap();
    let node = crate::start_local(
        env(),
        data.path(),
        crate::NodeConfig {
            group_commit_window: Some(Duration::ZERO),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        node.next_secret_version("lost").await.unwrap(),
        LEGACY_SECRET_VERSION_MAX + 1
    );
}

/// A secret store as releases before v0.4 left it, with one version of
/// `token`, under `dir`. The next start imports it under the legacy fence.
fn legacy_store(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let keys = dir.join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(keys.join("master.key"), "07".repeat(32)).unwrap();
    std::fs::set_permissions(
        keys.join("master.key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let master = kronik_privacy::MasterKey::from_bytes([7; 32]).unwrap();
    let ownership = kronik_privacy::key_source::lock_data(dir).unwrap();
    let file = SecretStore::open_owned(&ownership, &master, SecretCacheData::new()).unwrap();
    file.set_at("token", 17, b"legacy-credential", [17; 24], 3, "old", "old")
        .unwrap();
}

/// In a store imported from a legacy one, with a reveal grant, the legacy
/// log's records are the evidence of which versions reached an actor. A log
/// that no longer starts at LSN 1 has lost some of them, unless a
/// certification read them before: then its watermark vouches for them
/// (#968). Without the watermark the node cannot certify.
#[test]
fn a_legacy_store_with_a_reveal_grant_certifies_a_compacted_log_its_watermark_covers() {
    let data = tempfile::tempdir().unwrap();
    legacy_store(data.path());
    let config = || crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        segment_max_bytes: Some(1_024),
        ..Default::default()
    };
    let starts = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let node = crate::start_local(env(), data.path(), config())
            .await
            .unwrap();
        node.grant(
            "test",
            "secret-reveal:token",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            revocable::lease(),
        )
        .await
        .unwrap();
        super::certification_tests::append_noise(&node, 200).await;
        super::certification_tests::certify(&node).await;
        node.reader().starts().await.unwrap()
    });
    assert!(starts.len() > 3, "{starts:?}");
    let log = data.path().join("branches/main/log");
    for start in &starts[..2] {
        std::fs::remove_file(log.join(kronik_log::segment_name(*start))).unwrap();
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let node = crate::start_local(env(), data.path(), config())
            .await
            .unwrap();
        assert_eq!(node.reader().starts().await.unwrap()[0], starts[2]);
        super::certification_tests::certify(&node).await;
    });
    std::fs::remove_file(data.path().join(super::certification_tests::MANIFEST)).unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let node = crate::start_local(env(), data.path(), config())
            .await
            .unwrap();
        let scans = node
            .runtime()
            .unwrap()
            .stats
            .scans
            .load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            (1..=3).contains(&scans),
            "{scans} scans: the start reads the retained log once for the certification \
             that failed, not once for each retry (#1119), and reads that wait for the \
             coverage wake the secret cycle for at most two passes of its own"
        );
        let refused = node
            .refresh_secret_inventory(node.local_operator_authority().unwrap())
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::SecretUnavailable);
    });
}

/// A snapshot from before v0.4 has no ledger. In a store imported from a
/// legacy one, the retained log vouches for it and the inventory certifies
/// (#965, ADR 0164). In any other store it does not (the installation
/// identity's test of #962).
#[test]
fn a_snapshot_without_a_ledger_certifies_in_a_store_imported_from_a_legacy_one() {
    let data = tempfile::tempdir().unwrap();
    legacy_store(data.path());
    let config = || crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    let lsn = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let node = crate::start_local(env(), data.path(), config())
            .await
            .unwrap();
        assert_eq!(
            node.store().db().secret_format_floor().unwrap(),
            Some(LEGACY_SECRET_VERSION_MAX)
        );
        let authority = node.local_operator_authority().unwrap();
        node.snapshot("test", authority).await.unwrap().lsn
    });
    let snapshot = crate::snapshots::snapshots_dir(data.path(), "main")
        .join(format!("{lsn:020}"))
        .join("state.db");
    rusqlite::Connection::open(snapshot)
        .unwrap()
        .execute_batch("DROP TABLE secret_versions")
        .unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let node = crate::start_local(env(), data.path(), config())
            .await
            .unwrap();
        node.env
            .timeout(Duration::from_secs(30), node.secret_cycle_settled())
            .await
            .expect("the inventory was not certified");
        assert!(node.secret_values().is_ok());
    });
}

#[tokio::test]
async fn mutation_is_owned_after_the_waiting_request_is_cancelled() {
    let (_data, node) = node().await;
    let guard = node
        .runtime()
        .unwrap()
        .name_lock("token")
        .lock_owned()
        .await;
    let request_node = node.clone();
    let request = tokio::spawn(async move {
        request_node
            .secret_set(
                "token",
                b"owned-after-disconnect".to_vec(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
    });
    node.env.clock.sleep(Duration::from_millis(10)).await;
    request.abort();
    drop(guard);
    node.env
        .timeout(Duration::from_secs(2), async {
            loop {
                if node
                    .secret_history("token")
                    .await
                    .unwrap()
                    .iter()
                    .any(active)
                {
                    break;
                }
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    assert_eq!(
        node.resolve_secret("token", None, &node.config_now(), revocable::lease())
            .await
            .unwrap()
            .unwrap()
            .value,
        b"owned-after-disconnect"
    );
}

#[tokio::test]
async fn dry_run_consumes_no_version_and_fills_no_value_cache() {
    let (_data, node) = node().await;
    let before = node.applied_lsn();
    assert!(
        node.secret_set(
            "token",
            b"not-published".to_vec(),
            &audit(),
            true,
            revocable::lease()
        )
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(node.applied_lsn(), before);
    assert!(node.secret_history("token").await.unwrap().is_empty());
    assert!(lock(&node.runtime().unwrap().cache.state).values.is_empty());
    assert_eq!(node.next_secret_version("token").await.unwrap(), 1);
}

#[test]
fn new_value_is_scrubbed_before_reserved_and_remains_redacted_after_restart() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (data, identity, physical) = runtime.block_on(async {
        let (data, node) = node().await;
        let original = node.local_operator_authority().unwrap();
        let mut audit = audit();
        audit.reason = "replace new-needle now".into();
        let set = node
            .secret_set("token", b"new-needle".to_vec(), &audit, false, original)
            .await
            .unwrap()
            .unwrap();
        let reader = node.capture_system_export_reader().await.unwrap();
        let page = reader.page(0, 64, 64 * 1024).await.unwrap();
        let phases = page
            .records
            .iter()
            .filter_map(|(_, committed)| match &committed.record {
                Record::SecretVersion(row) if row.name == "token" && row.version == set.version => {
                    Some(row)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            phases.iter().map(|row| row.phase).collect::<Vec<_>>(),
            [Phase::Reserved as i32, Phase::Active as i32]
        );
        let identity = (*phases[1]).clone();
        let physical = identity.source_version.parse().unwrap();
        for row in phases {
            let stored = row.audit.as_ref().unwrap();
            assert_eq!(stored.token_id, audit.token_id);
            assert_eq!(stored.wall_time_ms, audit.wall_time_ms);
            assert!(!stored.reason.contains("new-needle"));
        }
        let history = node.secret_history("token").await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0], identity);
        (data, identity, physical)
    });
    drop(runtime);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let node = crate::start_local(
            env(),
            data.path(),
            crate::NodeConfig {
                group_commit_window: Some(Duration::ZERO),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(node.secret_history("token").await.unwrap(), [identity]);
        assert_eq!(
            node.secrets()
                .unwrap()
                .version("token", physical)
                .unwrap()
                .unwrap()
                .value,
            b"new-needle"
        );
        assert_eq!(
            node.resolve_secret(
                "token",
                None,
                &node.config_now(),
                node.local_operator_authority().unwrap()
            )
            .await
            .unwrap()
            .unwrap()
            .value,
            b"new-needle"
        );
    });
}

/// #980, ADR 0177: a node whose secret store has no row for a recorded
/// version, as after a restore from an older snapshot, cannot certify its
/// inventory. `secret restore` with the exact value puts the row back, and
/// the reads that scrub come back without a restart. It checks only a
/// version the node lacks, and every outcome leaves an audit event.
/// A data directory whose secret store has lost the row of the second of
/// two versions of `token`, deleted afterwards when `delete` is set, and a
/// node started on it. Returns the lost version.
fn lost_version(delete: bool) -> (tempfile::TempDir, tokio::runtime::Runtime, Arc<Node>, u64) {
    let start = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let runtime = start();
    let (data, version, physical) = runtime.block_on(async {
        let (data, node) = patient_node().await;
        for value in ["first-value", "second-value"] {
            node.secret_set(
                "token",
                value.as_bytes().to_vec(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
            .unwrap();
        }
        let second = node.secret_history("token").await.unwrap().pop().unwrap();
        if delete {
            node.secret_delete("token", &audit(), false, revocable::lease())
                .await
                .unwrap();
        }
        let physical: i64 = second.source_version.parse().unwrap();
        (data, second.version, physical)
    });
    drop(runtime);
    let store = rusqlite::Connection::open(data.path().join("keys/secrets.db")).unwrap();
    store
        .execute(
            "DELETE FROM secrets WHERE name = 'token' AND version = ?1",
            [physical],
        )
        .unwrap();
    // As in a snapshot taken before the deletion.
    store
        .execute("DELETE FROM secret_deletion_floors", [])
        .unwrap();
    let runtime = start();
    let node = runtime.block_on(async {
        let mut config = crate::NodeConfig {
            group_commit_window: Some(Duration::ZERO),
            ..Default::default()
        };
        config.secret_settings.fetch_timeout = Duration::from_secs(30);
        crate::start_local(env(), data.path(), config)
            .await
            .unwrap()
    });
    (data, runtime, node, version)
}

#[test]
fn a_restore_puts_back_a_lost_version_and_the_inventory_completes() {
    let (_data, runtime, node, version) = lost_version(false);
    runtime.block_on(async {
        let restore = async |version: u64, value: &str| {
            node.secret_restore(
                "token",
                version,
                value.as_bytes().to_vec(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
        };
        assert_eq!(
            node.secret_values().unwrap_err().code,
            ErrorCode::SecretUnavailable
        );
        // A version the node holds is not checked, whatever the value.
        let held = restore(version - 1, "first-value").await.unwrap_err();
        assert_eq!(held.code, ErrorCode::BadRequest);
        assert!(held.message.contains("holds"), "{}", held.message);
        assert_eq!(
            restore(version + 1, "x").await.unwrap_err().code,
            ErrorCode::SecretNotFound
        );
        // A dry run checks that the version qualifies, not the value.
        let (planned, complete) = node
            .secret_restore(
                "token",
                version,
                b"not-the-value".to_vec(),
                &audit(),
                true,
                revocable::lease(),
            )
            .await
            .unwrap();
        assert_eq!((planned.version, complete), (version, false));
        let wrong = restore(version, "not-the-value").await.unwrap_err();
        assert!(
            wrong.message.contains("does not match"),
            "{}",
            wrong.message
        );
        assert!(node.secret_values().is_err());

        let (restored, complete) = restore(version, "second-value").await.unwrap();
        assert!(complete);
        assert_eq!(restored.version, version);
        assert!(
            node.secret_values()
                .unwrap()
                .iter()
                .any(|(name, value)| name == "token" && value.as_slice() == b"second-value")
        );
        let current = node
            .resolve_secret("token", None, &node.config_now(), revocable::lease())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.value, b"second-value");
        assert_eq!(
            restore(version, "second-value").await.unwrap_err().code,
            ErrorCode::BadRequest
        );

        let reader = node.capture_system_export_reader().await.unwrap();
        let page = reader.page(0, 256, 256 * 1024).await.unwrap();
        let events = page
            .records
            .iter()
            .filter_map(|(_, committed)| match &committed.record {
                Record::AuditEvent(event) if event.action.starts_with("secret.restore") => {
                    Some(event)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            events
                .iter()
                .map(|event| event.action.as_str())
                .collect::<Vec<_>>(),
            ["secret.restore.failed", "secret.restore"]
        );
        for event in &events {
            let recorded = event.audit.as_ref().unwrap();
            assert_eq!(event.target, "token");
            assert_eq!(event.details["version"], version.to_string());
            assert_eq!(recorded.token_id, "operator");
        }
        assert_eq!(events[0].details["code"], "BAD_REQUEST");
        // The refusal could not scrub; the record after the rebuild could.
        assert_eq!(
            events[0].audit.as_ref().unwrap().reason,
            crate::scrub::WITHHELD
        );
        assert_eq!(events[1].audit.as_ref().unwrap().reason, audit().reason);
    });
}

/// ADR 0177: a lost version that a recorded deletion covers comes back
/// deleted, a scrub needle only, and the store takes the deletion as well.
#[test]
fn a_restored_version_under_a_recorded_deletion_stays_deleted() {
    let (_data, runtime, node, version) = lost_version(true);
    runtime.block_on(async {
        assert!(node.secret_values().is_err());
        let (_, complete) = node
            .secret_restore(
                "token",
                version,
                b"second-value".to_vec(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
            .unwrap();
        assert!(complete);
        assert!(
            node.secret_values()
                .unwrap()
                .iter()
                .any(|(name, value)| name == "token" && value.as_slice() == b"second-value")
        );
        let store = node.secrets().unwrap();
        assert!(store.current("token").unwrap().is_none());
        assert!(store.stored_deletion_floor("token").unwrap().is_some());
        assert!(
            node.resolve_secret("token", None, &node.config_now(), revocable::lease())
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[tokio::test]
async fn negative_cache_has_exact_scope_and_five_second_lifetime() {
    let (cache, clock) = cache();
    let first = Scope::link(&link("token", 1, "secret/first#token"));
    let second = Scope::link(&link("token", 2, "secret/second#token"));
    cache.failure(&first, BackendError::NotFound);
    assert_eq!(cache.negative(&first), Some(BackendError::NotFound));
    assert_eq!(cache.negative(&second), None);
    clock.advance(4);
    assert_eq!(cache.negative(&first), Some(BackendError::NotFound));
    clock.advance(1);
    assert_eq!(cache.negative(&first), None);
}

#[tokio::test]
async fn stale_is_allowed_only_for_unavailable_and_denial_revokes_without_losing_scrub_bytes() {
    let (cache, clock) = cache();
    let record = external_row(1, 1, "secret/first#token");
    hold(&cache, &record, true);
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    clock.advance(301);
    assert!(cache.cached("token", None, &config).is_err());
    cache.failure(&Scope::row(&record), BackendError::Unavailable);
    assert!(cache.cached("token", None, &config).unwrap().is_some());
    cache.failure(&Scope::row(&record), BackendError::Denied);
    assert!(cache.cached("token", None, &config).is_err());
    assert!(lock(&cache.state).values.contains_key(&("token".into(), 1)));
    clock.advance(6);
    cache.clear_negative(&Scope::row(&record));
    assert!(cache.cached("token", Some(1), &config).is_err());
}

#[tokio::test]
async fn max_stale_is_an_absolute_age_bound_not_extended_by_failures() {
    let (cache, clock) = cache();
    let record = row(1, 0);
    hold(&cache, &record, true);
    clock.advance(86_399);
    cache.failure(&Scope::row(&record), BackendError::Unavailable);
    assert!(
        cache
            .cached("token", Some(1), &Config::default())
            .unwrap()
            .is_some()
    );
    clock.advance(2);
    cache.failure(&Scope::row(&record), BackendError::Unavailable);
    assert!(cache.cached("token", Some(1), &Config::default()).is_err());
}

#[tokio::test]
async fn historical_generation_never_redirects_to_current_or_scrub_only_values() {
    let (cache, _) = cache();
    let old = external_row(1, 1, "secret/first#token");
    let new = external_row(2, 2, "secret/second#token");
    hold(&cache, &old, false);
    hold(&cache, &new, true);
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 2, "secret/second#token")));
    assert_eq!(
        cache.cached("token", Some(1), &config).unwrap_err().code,
        ErrorCode::SecretVersionGone
    );
    assert_eq!(
        cache
            .cached("token", None, &config)
            .unwrap()
            .unwrap()
            .meta
            .version,
        2
    );
    let mut old_config = Config::default();
    old_config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    assert!(cache.cached("token", Some(1), &old_config).is_err());
    assert!(
        cache
            .cached("token", None, &Config::default())
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn catalogue_observations_do_not_choose_the_operational_current_version() {
    let (cache, _) = cache();
    let current = external_row(1, 1, "secret/first#token");
    hold(&cache, &current, true);
    let older_catalogue = external_row(2, 1, "secret/first#token");
    hold(&cache, &older_catalogue, false);
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    assert_eq!(
        cache
            .cached("token", None, &config)
            .unwrap()
            .unwrap()
            .meta
            .version,
        1
    );
}

/// A value fetched by its version id (what the crash re-run of a turn that
/// used an older version does) may serve that version, but it is not the
/// current value: after a restart nothing is current, and only an
/// observation of the provider's current version makes a version current.
/// Found against a real OpenBao (scripts/e2e-secrets.py): the re-run's fetch
/// of version 2 became the current value, and a turn after it used version 2
/// although `secret refresh` had recorded version 3 before the restart.
#[tokio::test]
async fn a_value_fetched_by_its_version_does_not_become_the_current_value() {
    let (cache, _) = cache();
    let old = external_row(1, 1, "secret/first#token");
    cache.register(old.clone());
    cache.register(external_row(2, 1, "secret/first#token"));
    let stamp = cache.read_stamp(&Scope::row(&old)).unwrap();
    cache
        .insert(
            &old,
            Arc::new(Zeroizing::new(b"old-value".to_vec())),
            true,
            Some(&stamp),
        )
        .unwrap();
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    assert_eq!(
        cache
            .cached("token", Some(1), &config)
            .unwrap()
            .unwrap()
            .value,
        b"old-value"
    );
    assert!(
        cache.cached("token", None, &config).unwrap().is_none(),
        "a value fetched by its version became the current one"
    );
}

/// A fork reads a held value without touching production's view of it
/// (review of integration, item 7): a value older than `refresh` is not
/// marked stale, so neither `kronik_secret_stale` nor the log changes, while
/// an effect's read of the same value marks it. Nothing held, a revoked
/// value or a built-in name give nothing.
#[tokio::test]
async fn a_fork_reads_a_held_value_without_marking_it_stale() {
    let (cache, clock) = cache();
    let current = external_row(1, 1, "secret/first#token");
    hold(&cache, &current, true);
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    // Older than `refresh` (5 minutes), younger than `max_stale`.
    clock.advance(10 * 60);
    let value = cache.fork_value("token", &config).unwrap();
    assert_eq!(value.meta.version, 1);
    assert_eq!(value.value, b"sensitive-value");
    assert!(
        lock(&cache.state).stale.is_empty(),
        "a fork marked a production value stale"
    );
    // The same read by an effect (with the backend unavailable) marks it.
    cache.failure(&Scope::row(&current), BackendError::Unavailable);
    assert!(cache.cached("token", None, &config).unwrap().is_some());
    assert!(lock(&cache.state).stale.contains("token"));
    // A definitive failure revokes it for forks too.
    cache.failure(&Scope::row(&current), BackendError::Denied);
    assert!(cache.fork_value("token", &config).is_none());
    // Unlinked: a fork never computes a built-in name from this cache.
    assert!(cache.fork_value("token", &Config::default()).is_none());
}

#[tokio::test]
async fn complete_inventory_is_revision_and_epoch_bound_and_resource_failure_is_not_complete() {
    let (_data, node) = node().await;
    let original = node.local_operator_authority().unwrap();
    node.secret_set(
        "token",
        b"first-real-value".to_vec(),
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    let runtime = node.runtime().unwrap();
    let (_, publication) = node.native_secret_snapshot_with_publication().unwrap();
    assert!(runtime.cache.values(node.epoch() + 1).is_err());
    node.secret_set(
        "token",
        b"second-real-value".to_vec(),
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    assert!(publication.check_current().is_err());
    assert!(
        node.secret_values()
            .unwrap()
            .iter()
            .any(|(_, bytes)| bytes.as_slice() == b"second-real-value")
    );
    let record = runtime
        .cache
        .row(&Scope::file("token", 0), Some(2))
        .unwrap();
    let too_large = Arc::new(Zeroizing::new(vec![1; MAX_INVENTORY_BYTES + 1]));
    assert_eq!(
        runtime
            .cache
            .insert(&record, too_large, false, None)
            .unwrap_err()
            .code,
        ErrorCode::SecretUnavailable
    );
    assert!(node.secret_values().is_err());
    assert_eq!(
        node.resolve_secret("token", Some(2), &node.config_now(), original)
            .await
            .unwrap()
            .unwrap()
            .value,
        b"second-real-value"
    );
}

#[tokio::test]
async fn a_failed_inline_refresh_does_not_end_the_wait_for_the_inventory() {
    let (_data, node) = patient_node().await;
    let runtime = node.runtime().unwrap();
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    // A mutation has retired the certificate, and nothing can rebuild it
    // until the test says so: a full refresh, the cycle's or the waiter's
    // own, fails at once while the runtime is not initialized.
    runtime.initialized.store(false, Ordering::Release);
    runtime.cache.clear_coverage();
    assert!(!runtime.cache.complete(node.epoch()));
    // The waiter is stepped by hand, so that what it does between two events
    // is the only thing that decides what a step finds.
    let mut waiter = Box::pin(node.wait_secret_inventory(revocable::lease()));
    let step = std::future::poll_fn(|cx| std::task::Poll::Ready(waiter.as_mut().poll(cx))).await;
    assert!(step.is_pending(), "{step:?}");
    // The cycle, woken by the waiter, makes a pass for its revision and
    // fails: it publishes the failed outcome.
    node.env
        .timeout(Duration::from_secs(60), async {
            while runtime.certified.get().1 {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    // The waiter finds that outcome, runs its one inline attempt, and that
    // fails as well. It has a long time left and must go on waiting: it
    // answered 503 here, for a mutation that is committed.
    let step = std::future::poll_fn(|cx| std::task::Poll::Ready(waiter.as_mut().poll(cx))).await;
    assert!(
        step.is_pending(),
        "the wait ended with {step:?} with its time left"
    );
    runtime.initialized.store(true, Ordering::Release);
    node.wake_rebuild();
    node.env
        .timeout(Duration::from_secs(60), &mut waiter)
        .await
        .unwrap()
        .unwrap();
    assert!(runtime.cache.complete(node.epoch()));
}

/// The waiters for an outcome of the cycle wake in the order in which they
/// began to wait, and an outcome published before one of them is first polled
/// is not missed, also one equal to the last (ADR 0004, #1104).
#[test]
fn the_waiters_for_a_pass_wake_in_the_order_they_came() {
    struct Woken(usize, Arc<Mutex<Vec<usize>>>);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            lock(&self.1).push(self.0);
        }
    }
    let outcome = PassOutcome::default();
    assert_eq!(outcome.get(), (0, false));
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut waiters: Vec<_> = (0..16)
        .map(|id| {
            let waker = std::task::Waker::from(Arc::new(Woken(id, order.clone())));
            let mut waiter = Box::pin(outcome.next());
            let polled = waiter
                .as_mut()
                .poll(&mut std::task::Context::from_waker(&waker));
            assert!(polled.is_pending());
            (waiter, waker)
        })
        .collect();
    let mut unpolled = Box::pin(outcome.next());
    for _ in 0..2 {
        outcome.publish(7, true);
        assert_eq!(outcome.get(), (7, true));
        assert_eq!(*lock(&order), (0..16).collect::<Vec<_>>());
        for (waiter, waker) in &mut waiters {
            let mut cx = std::task::Context::from_waker(waker);
            assert!(waiter.as_mut().poll(&mut cx).is_ready());
            waiter.set(outcome.next());
            assert!(waiter.as_mut().poll(&mut cx).is_pending());
        }
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(unpolled.as_mut().poll(&mut cx).is_ready());
        unpolled.set(outcome.next());
        lock(&order).clear();
    }
    outcome.publish(8, false);
    assert_eq!(outcome.get(), (8, false));
}

#[tokio::test]
async fn the_cycle_is_settled_between_passes_with_a_certified_inventory_and_not_otherwise() {
    let (_data, node) = node().await;
    let runtime = node.runtime().unwrap();
    let within = |bound| node.env.timeout(bound, node.secret_cycle_settled());
    within(Duration::from_secs(60)).await.unwrap();
    runtime.cycle.begin();
    assert!(within(Duration::from_millis(100)).await.is_err());
    runtime.cycle.end();
    within(Duration::from_secs(60)).await.unwrap();
    runtime.cache.clear_coverage();
    assert!(within(Duration::from_millis(100)).await.is_err());
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    within(Duration::from_secs(60)).await.unwrap();
}

/// Puts the cycle inside a pass and keeps it there: the certificate is
/// retired and the cycle woken, and its full rebuild waits for the inventory
/// lock that the guard holds. A wake is then a stored permit that nothing
/// consumes, which [`wake_is_stored`] reads. Drops the permits stored so far.
async fn park_the_cycle_in_a_pass<'a>(
    node: &Node,
    runtime: &'a SecretRuntime,
) -> tokio::sync::MutexGuard<'a, ()> {
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    let held = runtime.inventory.lock().await;
    runtime.cache.clear_coverage();
    node.wake_rebuild();
    node.env
        .timeout(Duration::from_secs(60), async {
            while runtime.cycle.0.load(Ordering::Relaxed) & (CycleState::ONE_FINISHED - 1) == 0 {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    while wake_is_stored(node, runtime).await {}
    held
}

/// Whether a wake of the cycle is stored (and takes it).
async fn wake_is_stored(node: &Node, runtime: &SecretRuntime) -> bool {
    node.env
        .timeout(Duration::ZERO, runtime.cache.revision_changed.notified())
        .await
        .is_ok()
}

#[tokio::test]
async fn a_configuration_change_that_restores_the_certificate_does_not_wake_the_cycle() {
    let (_data, node) = node().await;
    let runtime = node.runtime().unwrap();
    let held = park_the_cycle_in_a_pass(&node, runtime).await;
    // The change recertifies from the cached catalogue and succeeds. The
    // cycle's full rebuild would only build that certificate again.
    node.grant(
        "test",
        "http:example.com",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    assert!(
        runtime.cache.complete(node.epoch()),
        "the change did not restore the certificate"
    );
    assert!(
        !wake_is_stored(&node, runtime).await,
        "the change woke the cycle although it had restored the certificate"
    );
    drop(held);
}

#[tokio::test]
async fn a_configuration_change_that_cannot_restore_the_certificate_wakes_the_cycle() {
    let (_data, node) = node().await;
    let runtime = node.runtime().unwrap();
    let held = park_the_cycle_in_a_pass(&node, runtime).await;
    // No catalogue to reuse: the cycle's full rebuild is the way back.
    lock(&runtime.cache.state).native_catalogue_capture = None;
    node.grant(
        "test",
        "http:example.com",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    assert!(!runtime.cache.complete(node.epoch()));
    assert!(
        wake_is_stored(&node, runtime).await,
        "the change left the certificate retired and did not wake the cycle"
    );
    drop(held);
}

/// An erasure, here on a node with privacy mode on, is a configuration
/// change like the grant above. Its batch used to fail the secret cache's
/// prepare, and the applier logged a warning and scheduled a full rebuild
/// at every erasure (#1061).
#[tokio::test]
async fn an_erasure_that_restores_the_certificate_does_not_wake_the_cycle() {
    let (_data, node) = node().await;
    let runtime = node.runtime().unwrap();
    node.set_privacy_mode(pb::PrivacyState::On, audit(), false, revocable::lease())
        .await
        .unwrap();
    let held = park_the_cycle_in_a_pass(&node, runtime).await;
    node.erase_subject("user:1", audit(), false, revocable::lease())
        .await
        .unwrap();
    assert!(
        runtime.cache.complete(node.epoch()),
        "the erasure did not restore the certificate"
    );
    assert!(
        !wake_is_stored(&node, runtime).await,
        "the erasure woke the cycle although it had restored the certificate"
    );
    drop(held);
}

#[tokio::test]
async fn a_certificate_displaced_at_the_same_epoch_retires_the_publications_taken_from_it() {
    let (_data, node) = node().await;
    let original = node.local_operator_authority().unwrap();
    // The cycle that starts with the node makes a first pass and publishes
    // its outcome; wait for it, so that nothing else moves the certificate
    // under the test.
    let runtime = node.runtime().unwrap();
    node.env
        .timeout(Duration::from_secs(5), async {
            loop {
                let next = runtime.certified.next();
                if runtime.certified.get().1 {
                    break;
                }
                next.await;
            }
        })
        .await
        .unwrap();
    // A holder (an exporter preparing a batch) takes a publication from the
    // current certificate.
    let (_, held) = node.native_secret_snapshot_with_publication().unwrap();
    held.check_current().unwrap();
    // Another publisher reaches the install point at the same epoch, as the
    // cached-only recertification after a config commit and the tail of a
    // full refresh do when they overlap, and installs a new certificate.
    assert!(node.recertify_cached_secret_inventory().await.unwrap());
    assert!(
        original
            .admit(&mut || held.with_current_publication(unavailable, || Ok(())))
            .is_err()
    );
    // ... and it must say so before its holder tries to deliver with it:
    // holders prepare again when the check fails, so a publication that
    // passes its check and is refused at admission is never replaced.
    assert!(
        held.check_current().is_err(),
        "a displaced certificate's publication still passes its check"
    );
    let (_, fresh) = node.native_secret_snapshot_with_publication().unwrap();
    fresh.check_current().unwrap();
    original
        .admit(&mut || fresh.with_current_publication(unavailable, || Ok(())))
        .unwrap();
}

#[tokio::test]
async fn deletion_keeps_only_scrub_authority_and_missing_retained_values_fail_inventory() {
    let (_data, node) = patient_node().await;
    node.secret_set(
        "token",
        b"retained-secret-before-delete".to_vec(),
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    assert_eq!(
        node.secret_delete("token", &audit(), false, revocable::lease())
            .await
            .unwrap(),
        1
    );
    assert!(
        node.resolve_secret("token", None, &node.config_now(), revocable::lease())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        node.resolve_secret("token", Some(1), &node.config_now(), revocable::lease())
            .await
            .is_err()
    );
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    assert!(
        node.secret_values()
            .unwrap()
            .iter()
            .any(|(_, bytes)| bytes.as_slice() == b"retained-secret-before-delete")
    );
    // Evicting the warm cache no longer makes the inventory incomplete: the
    // retained FILE bytes are re-read from disk, so the scrub authority
    // survives an eviction.
    {
        let mut state = lock(&node.runtime().unwrap().cache.state);
        state.values.clear();
        state.bytes = 0;
    }
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    assert!(
        node.secret_values()
            .unwrap()
            .iter()
            .any(|(_, bytes)| bytes.as_slice() == b"retained-secret-before-delete")
    );
    // Values that can no longer be read from disk are different: a retained
    // row whose bytes are unloadable fails the recertification, and the
    // inventory stays incomplete (fail closed) until the store is repaired.
    rusqlite::Connection::open(_data.path().join("keys/secrets.db"))
        .unwrap()
        .execute(
            "UPDATE secrets SET ciphertext = x'00', version_hash = x'00'",
            [],
        )
        .unwrap();
    {
        let mut state = lock(&node.runtime().unwrap().cache.state);
        state.values.clear();
        state.bytes = 0;
    }
    // Under the staging swap the refresh publishes only the delta (no new
    // records: an empty delta is a trivial publish), so the corrupted rows
    // surface where the contract lives — the certified read path. The probe
    // fails the read fail-closed until the store is repaired.
    assert!(node.secret_values().is_err());
}

#[tokio::test]
async fn hmac_asserts_every_identity_field_and_ignores_only_caller_audit() {
    let (_data, node) = node().await;
    let original = node.local_operator_authority().unwrap();
    node.secret_set(
        "token",
        b"host-hmac-key".to_vec(),
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    let identity = node
        .secret_identity(node.branch(), "token", 1)
        .await
        .unwrap();
    assert_eq!(identity.version_hash.len(), 16);
    let expected: [u8; 32] = kronik_effects::crypto::hmac_sha256(b"host-hmac-key", b"message")
        .try_into()
        .unwrap();
    assert_eq!(
        node.secret_hmac(node.branch(), &identity, b"message", original.clone())
            .await
            .unwrap(),
        expected
    );
    let mut changed_audit = identity.clone();
    changed_audit.audit = None;
    assert_eq!(
        node.secret_hmac(node.branch(), &changed_audit, b"message", original.clone())
            .await
            .unwrap(),
        expected
    );
    for mutate in 0..10 {
        let mut wrong = identity.clone();
        match mutate {
            0 => wrong.version_hash[0] ^= 1,
            1 => wrong.backend = "bao".into(),
            2 => wrong.binding = "different".into(),
            3 => wrong.r#ref = "different".into(),
            4 => wrong.canonical_ref = "different".into(),
            5 => wrong.source_version = "different".into(),
            6 => wrong.link_generation += 1,
            7 => wrong.hash_revision += 1,
            8 => wrong.phase = Phase::Reserved as i32,
            _ => wrong.deleted = true,
        }
        assert_eq!(
            node.secret_hmac(node.branch(), &wrong, b"message", original.clone())
                .await
                .unwrap_err()
                .code,
            ErrorCode::SecretVersionGone
        );
    }
    assert!(
        node.secret_hmac("another-branch", &identity, b"message", original)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn configured_hmac_does_not_promote_scrub_only_file_inventory() {
    let (_data, node) = node().await;
    let original = node.local_operator_authority().unwrap();
    node.secret_set(
        "pinned",
        b"immutable MAC key".to_vec(),
        &audit(),
        false,
        original.clone(),
    )
    .await
    .unwrap();
    let identity = node
        .secret_identity(node.branch(), "pinned", 1)
        .await
        .unwrap();
    let runtime = node.runtime().unwrap();
    lock(&runtime.cache.state)
        .values
        .get_mut(&(identity.name.clone(), identity.version))
        .unwrap()
        .operational = false;
    let (snapshot, publication) = node.native_secret_snapshot_with_publication().unwrap();
    let expected: [u8; 32] = kronik_effects::crypto::hmac_sha256(b"immutable MAC key", b"message")
        .try_into()
        .unwrap();
    assert_eq!(
        node.secret_hmac(node.branch(), &identity, b"message", original.clone())
            .await
            .unwrap(),
        expected
    );
    assert!(
        runtime
            .cache
            .cached("pinned", Some(identity.version), &node.config_now())
            .is_err()
    );
    publication.check_current().unwrap();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    original
        .admit(&mut || {
            publication.with_current_publication(unavailable, || {
                sender.try_send(expected).map_err(|_| unavailable())?;
                Ok(())
            })
        })
        .unwrap();
    assert_eq!(receiver.recv().await.unwrap(), expected);
    assert_eq!(
        node.native_secret_snapshot().unwrap().fingerprint,
        snapshot.fingerprint
    );
    node.secret_delete("pinned", &audit(), false, original.clone())
        .await
        .unwrap();
    assert!(publication.check_current().is_err());
    assert_eq!(
        node.secret_hmac(node.branch(), &identity, b"message", original)
            .await
            .unwrap_err()
            .code,
        ErrorCode::SecretVersionGone
    );
}

// This is the actual B1 OpenBao auth/secret parser over Env::Net, not a second
// test backend: failures exercise the resolver's typed provider boundary.
pub(super) struct Bao {
    calls: AtomicUsize,
    current: AtomicU64,
    status: AtomicU64,
    catalogue_status: AtomicU64,
    started: Arc<Semaphore>,
    block: Mutex<Option<Arc<Semaphore>>>,
    require_begin: AtomicBool,
    node: Mutex<Option<std::sync::Weak<Node>>>,
    urls: Mutex<Vec<String>>,
}
impl Default for Bao {
    fn default() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            current: AtomicU64::new(1),
            status: AtomicU64::new(200),
            catalogue_status: AtomicU64::new(200),
            started: Arc::new(Semaphore::new(0)),
            block: Mutex::new(None),
            require_begin: AtomicBool::new(false),
            node: Mutex::new(None),
            urls: Mutex::new(Vec::new()),
        }
    }
}
impl Net for Bao {
    /// The simulated provider boundary is the same one `http` answers; the
    /// lease is admitted before the request future is built, as a real Net must.
    fn http_authorized(
        &self,
        request: HttpRequest,
        original: AuthLease,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        if let Err(error) = original.admit(&mut || Ok(())) {
            return Box::pin(async move { Err(NetError::Connect(error.to_string())) });
        }
        self.http(request)
    }
    fn http(&self, request: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        lock(&self.urls).push(request.url.clone());
        if self.require_begin.load(Ordering::SeqCst) {
            let node = lock(&self.node).as_ref().unwrap().upgrade().unwrap();
            assert!(
                !node.store().db().open_turns().unwrap().is_empty(),
                "provider I/O preceded durable TurnBegin"
            );
        }
        let current = self.current.load(Ordering::SeqCst);
        let metadata = request.url.contains("/metadata/");
        let lookup = request.url.ends_with("/lookup-self");
        let status = if metadata {
            self.catalogue_status.load(Ordering::SeqCst)
        } else {
            self.status.load(Ordering::SeqCst)
        } as u16;
        let version = request
            .url
            .split_once("?version=")
            .map(|(_, version)| version.parse::<u64>().unwrap())
            .unwrap_or(current);
        let key = if request.url.contains("/second") {
            "second"
        } else {
            "first"
        };
        let body = if lookup {
            serde_json::json!({"data":{"ttl":0,"renewable":false}})
        } else if metadata {
            let versions: serde_json::Map<String, serde_json::Value> = (1..=current)
                .map(|id| {
                    (
                        id.to_string(),
                        serde_json::json!({"destroyed":false,"deletion_time":""}),
                    )
                })
                .collect();
            serde_json::json!({"data":{"current_version":current,"oldest_version":1,"versions":versions}})
        } else {
            serde_json::json!({"data":{"data":{"token":format!("{key}-credential-{version}")},"metadata":{"version":version,"destroyed":false,"deletion_time":""}}})
        };
        let block = if !metadata && !lookup {
            lock(&self.block).clone()
        } else {
            None
        };
        if !metadata && !lookup {
            self.started.add_permits(1);
        }
        Box::pin(async move {
            if let Some(block) = block {
                block.acquire_owned().await.unwrap().forget();
            }
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
            })
        })
    }
}
async fn bao_node() -> (tempfile::TempDir, Arc<Node>, Arc<Bao>) {
    bao_node_with_fetch_timeout(Settings::default().fetch_timeout).await
}

/// A node with the OpenBao fake as its backend `bao`, settled: its cycle has
/// made the pass that certifies the empty startup inventory.
///
/// Keep `refresh` at its default in a test that counts provider requests.
/// The cycle fetches every linked name from the provider on each of its
/// passes, whatever the age of the cached value: about every `refresh`, and
/// after each change that retires the certificate. A short `refresh` puts
/// requests of the node's own among the test's, at moments that depend on the
/// clock, and a rebuild that takes longer than `refresh` is not installed.
/// A test that blocks the provider needs a `fetch_timeout` that a loaded
/// machine cannot exceed while the request waits.
async fn bao_node_with_fetch_timeout(
    fetch_timeout: Duration,
) -> (tempfile::TempDir, Arc<Node>, Arc<Bao>) {
    bao_node_allowing(fetch_timeout, vec!["secret/".into()]).await
}

async fn bao_node_allowing(
    fetch_timeout: Duration,
    allowed_refs: Vec<String>,
) -> (tempfile::TempDir, Arc<Node>, Arc<Bao>) {
    let data = tempfile::tempdir().unwrap();
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.fetch_timeout = fetch_timeout;
    let (environment, bao) = with_bao(data.path(), &mut config, allowed_refs);
    let node = crate::start_local(environment, data.path(), config)
        .await
        .unwrap();
    *lock(&bao.node) = Some(Arc::downgrade(&node));
    // Finish the independent empty startup inventory before observing
    // management I/O. The condition ends the wait; the bound only turns a
    // cycle that never settles into a failure.
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    (data, node, bao)
}

/// The OpenBao fake as `config`'s backend `bao`, its token file in `data`,
/// and an environment whose network it is.
pub(super) fn with_bao(
    data: &std::path::Path,
    config: &mut crate::NodeConfig,
    allowed_refs: Vec<String>,
) -> (Env, Arc<Bao>) {
    use std::os::unix::fs::PermissionsExt;
    let token = data.join("bao.token");
    std::fs::write(&token, "test-provider-token").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let bao = Arc::new(Bao::default());
    let mut environment = env();
    environment.net = bao.clone();
    config.secret_settings.backends.insert(
        "bao".into(),
        Definition::Openbao {
            address: "http://127.0.0.1:8200".into(),
            allowed_refs,
            auth: "token".into(),
            token_file: Some(token),
            role_id_file: None,
            secret_id_file: None,
            cert_file: None,
            key_file: None,
            ca_file: None,
            auth_mount: None,
            role: None,
        },
    );
    (environment, bao)
}

/// Link and resolve of a ref outside `allowed_refs` must not ask the provider.
/// An empty allowlist denies every ref. A ref under the prefix still links.
///
/// Resolve of a link this node does not trust is `SECRET_VERSION_GONE`: the
/// effect gate records that as unavailable. `SECRET_REF_NOT_ALLOWED` is the
/// link gate, and it is what fails if `Source::allows` always returns true.
async fn assert_ref_not_fetched(node: &Node, bao: &Bao, name: &str, reference: &str) {
    let calls = bao.calls.load(Ordering::SeqCst);
    for dry_run in [false, true] {
        let error = node
            .secret_link(
                name,
                "bao",
                reference,
                &audit(),
                dry_run,
                revocable::lease(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretRefNotAllowed, "{reference}");
        assert_eq!(bao.calls.load(Ordering::SeqCst), calls, "{reference}");
    }
    let binding = node
        .secret_backends()
        .into_iter()
        .find(|status| status.id == "bao")
        .unwrap()
        .binding;
    let mut config = Config::default();
    config.apply(&Record::SecretLink(pb::SecretLink {
        name: name.into(),
        backend: "bao".into(),
        r#ref: reference.into(),
        binding,
        generation: 1,
        canonical_ref: reference.into(),
        epoch: 1,
        audit: Some(audit()),
    }));
    let error = node
        .resolve_secret(name, None, &config, revocable::lease())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretVersionGone, "{reference}");
    assert_eq!(bao.calls.load(Ordering::SeqCst), calls, "{reference}");
    assert!(node.config_now().secret_link(name).is_none());
}

#[tokio::test]
async fn a_ref_outside_allowed_refs_is_refused_without_a_fetch() {
    let (_data, node, bao) = bao_node_allowing(
        Settings::default().fetch_timeout,
        vec!["secret/payments/".into()],
    )
    .await;
    assert_eq!(bao.calls.load(Ordering::SeqCst), 0);
    assert_ref_not_fetched(&node, &bao, "other", "secret/other#k").await;

    let calls = bao.calls.load(Ordering::SeqCst);
    let (linked, lsn) = node
        .secret_link(
            "token",
            "bao",
            "secret/payments/first#token",
            &audit(),
            false,
            revocable::lease(),
        )
        .await
        .unwrap();
    assert_eq!(linked.r#ref, "secret/payments/first#token");
    assert!(lsn.is_some());
    assert!(bao.calls.load(Ordering::SeqCst) > calls);
    assert_eq!(
        node.resolve_secret("token", None, &node.config_now(), revocable::lease())
            .await
            .unwrap()
            .unwrap()
            .value,
        b"first-credential-1"
    );

    let (_empty, empty, empty_bao) =
        bao_node_allowing(Settings::default().fetch_timeout, Vec::new()).await;
    assert_eq!(empty_bao.calls.load(Ordering::SeqCst), 0);
    assert_ref_not_fetched(&empty, &empty_bao, "other", "secret/other#k").await;
    assert_ref_not_fetched(&empty, &empty_bao, "pay", "secret/payments/first#token").await;
}

/// A prefix without a trailing `/` covers its fields and children, not a
/// sibling whose name only continues the prefix's string (#1568).
#[tokio::test]
async fn a_ref_that_continues_a_prefix_is_refused_without_a_fetch() {
    let (_data, node, bao) = bao_node_allowing(
        Settings::default().fetch_timeout,
        vec!["secret/payments".into()],
    )
    .await;
    assert_ref_not_fetched(&node, &bao, "evil", "secret/payments-evil#token").await;
    assert_ref_not_fetched(&node, &bao, "two", "secret/payments2#token").await;
    for (name, reference) in [
        ("field", "secret/payments#token"),
        ("child", "secret/payments/child#token"),
    ] {
        let calls = bao.calls.load(Ordering::SeqCst);
        let (linked, _) = node
            .secret_link(name, "bao", reference, &audit(), false, revocable::lease())
            .await
            .unwrap();
        assert_eq!(linked.r#ref, reference);
        assert!(bao.calls.load(Ordering::SeqCst) > calls, "{reference}");
    }
}

/// The cache serves a recorded link only under the same boundary, so a link
/// recorded past it fails closed (#1568).
#[tokio::test]
async fn the_cache_trusts_a_link_only_under_a_prefix_boundary() {
    let mut cache = SecretCache::new(
        env(),
        Settings::default(),
        &Backends::default(),
        Arc::new(Mutex::new(())),
        &SecretCacheData::new(),
    );
    cache.authorities.insert(
        "bao".into(),
        Authority {
            binding: "trusted".into(),
            allowed_refs: vec!["secret/payments".into()],
        },
    );
    let trusted = |reference: &str| {
        cache.trusted(&Scope {
            name: "token".into(),
            backend: "bao".into(),
            binding: "trusted".into(),
            reference: reference.into(),
            canonical: reference.into(),
            generation: 1,
        })
    };
    assert!(trusted("secret/payments#token"));
    assert!(trusted("secret/payments/child#token"));
    assert!(!trusted("secret/payments-evil#token"));
    assert!(!trusted("secret/payments2#token"));
}

#[tokio::test]
async fn metadata_list_has_no_provider_or_ledger_effect_and_preserves_unobserved_bindings() {
    let (_data, node, bao) = bao_node().await;
    let builtin = node
        .secret_set(
            "builtin",
            b"local-credential".to_vec(),
            &audit(),
            false,
            revocable::lease(),
        )
        .await
        .unwrap()
        .unwrap();
    let (binding, _) = node
        .secret_link(
            "token",
            "bao",
            "secret/first#token",
            &audit(),
            false,
            revocable::lease(),
        )
        .await
        .unwrap();
    // Observe the linked value while the provider is reachable: the first
    // cold resolve publishes the durable ledger row (the link itself has no
    // provider or ledger effect) and the refresh certifies it. The outage
    // below must not change what was certified here.
    node.resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap();
    refresh_until_complete(&node).await;
    bao.status.store(503, Ordering::SeqCst);
    let before = node.applied_lsn();
    let history = node.secret_history("token").await.unwrap();
    let calls = bao.calls.load(Ordering::SeqCst);
    let (values, links) = node.secret_list().await.unwrap();
    // Staging-swap ruling: a committed secret that published under CAS and
    // passes the probe is listed at once. The old assertion (builtin only)
    // encoded the retired clear-then-rebuild window itself — a certified
    // secret staying hidden was the gap's symptom, not a product promise.
    // The link was certified while the provider was up; the later outage
    // does not un-certify it, and the list must not touch the provider.
    let token = node
        .resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap()
        .meta;
    assert_eq!(values, vec![builtin, token]);
    assert_eq!(links, vec![binding.clone()]);
    assert_eq!(bao.calls.load(Ordering::SeqCst), calls);
    assert_eq!(node.applied_lsn(), before);
    assert_eq!(node.secret_history("token").await.unwrap(), history);

    bao.status.store(200, Ordering::SeqCst);
    let first = node
        .secret_refresh("token", &audit(), false, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    bao.current.store(2, Ordering::SeqCst);
    let calls = bao.calls.load(Ordering::SeqCst);
    let before = node.applied_lsn();
    let (values, links) = node.secret_list().await.unwrap();
    assert_eq!(
        values.into_iter().find(|meta| meta.name == "token"),
        Some(first.clone())
    );
    assert_eq!(links, vec![binding]);
    assert_eq!(bao.calls.load(Ordering::SeqCst), calls);
    assert_eq!(node.applied_lsn(), before);
    let second = node
        .secret_refresh("token", &audit(), false, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert!(second.version > first.version);
    let old = node
        .resolve_secret(
            "token",
            Some(first.version),
            &node.config_now(),
            revocable::lease(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.meta, first);
    assert_eq!(old.value, b"first-credential-1");
}

#[tokio::test]
async fn actual_provider_initialization_is_offline_and_cold_io_follows_begin_while_warm_has_no_io()
{
    let (_data, node, bao) = bao_node().await;
    assert_eq!(bao.calls.load(Ordering::SeqCst), 0);
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.commit(Record::TurnBegin(super::certification_tests::begin(&node)))
        .await
        .unwrap();
    bao.require_begin.store(true, Ordering::SeqCst);
    let config = node.config_now();
    let cold = node
        .resolve_secret("token", None, &config, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cold.value, b"first-credential-1");
    let calls = bao.calls.load(Ordering::SeqCst);
    let warm = node
        .resolve_secret("token", None, &config, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(warm.meta, cold.meta);
    assert_eq!(bao.calls.load(Ordering::SeqCst), calls);
    assert!(
        node.secret_history("token")
            .await
            .unwrap()
            .iter()
            .all(active)
    );
}

#[tokio::test]
async fn relinking_does_not_redirect_admitted_old_generations_with_the_same_provider_version_id() {
    let (_data, node, _bao) = bao_node().await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let old_config = node.config_now();
    node.secret_link(
        "token",
        "bao",
        "secret/second#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let new_config = node.config_now();
    let old = node
        .resolve_secret("token", None, &old_config, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    let new = node
        .resolve_secret("token", None, &new_config, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.value, b"first-credential-1");
    assert_eq!(new.value, b"second-credential-1");
    assert_ne!(old.meta.version, new.meta.version);
    assert!(
        node.resolve_secret(
            "token",
            Some(old.meta.version),
            &new_config,
            revocable::lease()
        )
        .await
        .is_err()
    );
    assert_eq!(
        node.resolve_secret(
            "token",
            Some(old.meta.version),
            &old_config,
            revocable::lease()
        )
        .await
        .unwrap()
        .unwrap()
        .value,
        old.value
    );
    let history = node.secret_history("token").await.unwrap();
    assert_eq!(
        history
            .iter()
            .map(|row| row.source_version.as_str())
            .collect::<Vec<_>>(),
        vec!["1", "1"]
    );
    assert_ne!(history[0].link_generation, history[1].link_generation);
}

#[tokio::test]
async fn provider_listing_denial_is_incomplete_and_old_required_versions_cannot_be_omitted() {
    let (_data, node, bao) = bao_node().await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.grant(
        "test",
        "secret-reveal:token",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap();
    bao.catalogue_status.store(403, Ordering::SeqCst);
    // Drive the recertification once: the denied listing must fail the mode
    // (an incomplete catalogue is never published) and record the link's
    // negative fact, so cached reads fail closed until the provider heals.
    assert!(
        node.refresh_secret_inventory(revocable::lease())
            .await
            .is_err()
    );
    assert!(node.secret_values().is_err());
    assert!(
        node.secret_cache()
            .unwrap()
            .cached("token", None, &node.config_now())
            .is_err()
    );
    bao.catalogue_status.store(200, Ordering::SeqCst);
    bao.current.store(2, Ordering::SeqCst);
    refresh_until_complete(&node).await;
    // The background cycle keeps observing while the provider heals, and an
    // observation's applied row is deliberately not covered until the next
    // publish (the documented fail-closed window). A whole-catalogue read
    // therefore waits out the window, bounded, like the API fixtures do.
    let values = values_until_complete(&node).await;
    assert!(
        values
            .iter()
            .any(|(_, value)| value.as_slice() == b"first-credential-1")
    );
    assert!(
        values
            .iter()
            .any(|(_, value)| value.as_slice() == b"first-credential-2")
    );
    // Loss of the required old value is not cured by a current-only catalogue.
    lock(&node.runtime().unwrap().cache.state).values.clear();
    bao.current.store(1, Ordering::SeqCst);
    bao.status.store(404, Ordering::SeqCst);
    assert!(node.secret_values().is_err());
}

/// A rebuild builds the next certificate while the one in use serves (#990).
/// It retired that one when it began, so every read that scrubs its output
/// answered SECRET_UNAVAILABLE for as long as it ran, also on a healthy node.
/// What changes the inventory still retires the certificate at once.
#[tokio::test]
async fn a_rebuild_in_flight_keeps_the_certificate_in_use() {
    let (_data, node, _bao) = bao_node().await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.grant(
        "test",
        "secret-reveal:token",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    refresh_until_complete(&node).await;
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    let runtime = node.runtime().unwrap();
    let names = |values: SecretInventory| {
        values
            .iter()
            .map(|(name, value)| (name.clone(), value.to_vec()))
            .collect::<Vec<_>>()
    };
    let before = names(node.secret_values().unwrap());
    // The rebuild lists the catalogue of `token` under the name's lock:
    // holding the lock keeps the rebuild in the middle of its pass.
    let name = runtime.name_lock("token").lock_owned().await;
    let builds = runtime.stats.builds.load(Ordering::Relaxed);
    let rebuilding = node.clone();
    let rebuild = tokio::spawn(async move {
        rebuilding
            .refresh_secret_inventory(revocable::lease())
            .await
    });
    node.env
        .timeout(Duration::from_secs(60), async {
            while runtime.stats.builds.load(Ordering::Relaxed) == builds {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    node.env.clock.sleep(Duration::from_millis(50)).await;
    assert!(!rebuild.is_finished());
    assert_eq!(names(node.secret_values().unwrap()), before);
    // A secret written meanwhile retires the certificate the rebuild began
    // under, and that rebuild does not install against the change.
    let setting = node.clone();
    let set = tokio::spawn(async move {
        setting
            .secret_set(
                "other",
                b"other-value".to_vec(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
    });
    node.env
        .timeout(Duration::from_secs(60), async {
            while node.secret_values().is_ok() {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    drop(name);
    let _ = rebuild.await.unwrap();
    let _ = set.await.unwrap();
    refresh_until_complete(&node).await;
    let values = values_until_complete(&node).await;
    assert!(
        values
            .iter()
            .any(|(_, value)| value.as_slice() == b"other-value")
    );
    assert!(
        values
            .iter()
            .any(|(_, value)| value.as_slice() == b"first-credential-1")
    );
}

#[tokio::test]
async fn immutable_file_source_version_can_differ_from_the_global_alias_after_unlink() {
    let (_data, node, _bao) = bao_node().await;
    let original = node
        .secret_set(
            "token",
            b"file-before-link".to_vec(),
            &audit(),
            false,
            revocable::lease(),
        )
        .await
        .unwrap()
        .unwrap();
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap();
    node.secret_unlink("token", &audit(), false, revocable::lease())
        .await
        .unwrap();
    let alias = node
        .resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alias.value, b"file-before-link");
    assert!(alias.meta.version > original.version);
    let identity = node
        .secret_identity(node.branch(), "token", alias.meta.version)
        .await
        .unwrap();
    assert_eq!(identity.source_version, original.version.to_string());
    assert!(identity.link_generation > 0);
    assert_eq!(
        identity.version_hash,
        node.runtime()
            .unwrap()
            .file
            .version_hash("token", alias.meta.version, &alias.value)
            .unwrap()
    );
}

#[tokio::test]
async fn revocation_during_dependency_wait_prevents_reservation_and_file_mutation() {
    let (_data, node) = node().await;
    let authority = revocable::Revocable::new();
    let guard = node
        .runtime()
        .unwrap()
        .name_lock("token")
        .lock_owned()
        .await;
    let request_node = node.clone();
    let request_authority = authority.lease();
    let request = tokio::spawn(async move {
        request_node
            .secret_set(
                "token",
                b"never-authorized-at-enqueue".to_vec(),
                &audit(),
                false,
                request_authority,
            )
            .await
    });
    node.env.clock.sleep(Duration::from_millis(10)).await;
    authority.revoke();
    drop(guard);
    assert_eq!(
        request.await.unwrap().unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    assert!(node.secret_history("token").await.unwrap().is_empty());
    assert!(
        node.runtime()
            .unwrap()
            .file
            .current("token")
            .unwrap()
            .is_none()
    );
    assert_eq!(node.next_secret_version("token").await.unwrap(), 1);
}

#[tokio::test]
async fn admitted_exact_reservation_finishes_after_revocation_without_changing_original_identity() {
    let (_data, node) = node().await;
    let authority = revocable::Revocable::new();
    let runtime = node.runtime().unwrap();
    let value = b"already-admitted-file-write";
    let hash = runtime.file.version_hash("token", 1, value).unwrap();
    let reserved = node.secret_record(
        &Scope::file("token", 0),
        1,
        "1".into(),
        hash,
        false,
        audit(),
    );
    let admitted = node
        .admit_secret(reserved.clone(), authority.lease())
        .await
        .unwrap();
    authority.revoke();
    runtime
        .file
        .set_at(
            "token",
            1,
            value,
            [8; 24],
            19,
            "operator",
            "rotate credential",
        )
        .unwrap();
    let completed = node.finish_secret(admitted, true).await.unwrap();
    let mut expected = reserved;
    expected.phase = Phase::Active as i32;
    assert_eq!(completed, expected);
    assert_eq!(
        node.secret_identity(node.branch(), "token", 1)
            .await
            .unwrap(),
        expected
    );
}

#[tokio::test]
async fn negative_immutable_identity_does_not_poison_a_different_retained_version() {
    let (cache, _) = cache();
    let first = external_row(1, 1, "secret/first#token");
    let mut second = external_row(2, 1, "secret/first#token");
    second.source_version = "2".into();
    hold(&cache, &first, true);
    hold(&cache, &second, true);
    cache.failure_version(&Scope::row(&first), Some("1"), BackendError::VersionGone);
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    assert!(cache.cached("token", Some(1), &config).is_err());
    assert_eq!(
        cache
            .cached("token", Some(2), &config)
            .unwrap()
            .unwrap()
            .meta
            .version,
        2
    );
}

#[tokio::test]
async fn a_version_denial_does_not_revoke_another_version_of_the_scope() {
    let (cache, _) = cache();
    let first = external_row(1, 1, "secret/first#token");
    let mut second = external_row(2, 1, "secret/first#token");
    second.source_version = "2".into();
    let mut config = Config::default();
    config.apply(&Record::SecretLink(link("token", 1, "secret/first#token")));
    for error in [BackendError::Denied, BackendError::Invalid] {
        hold(&cache, &first, true);
        hold(&cache, &second, true);
        cache.failure_version(&Scope::row(&first), Some("1"), error);
        assert!(cache.cached("token", Some(1), &config).is_err());
        assert_eq!(
            cache
                .cached("token", Some(2), &config)
                .unwrap()
                .unwrap()
                .meta
                .version,
            2
        );
        assert_eq!(cache.fork_value("token", &config).unwrap().meta.version, 2);
    }
    cache.failure(&Scope::row(&first), BackendError::Denied);
    assert!(cache.cached("token", Some(1), &config).is_err());
    assert!(cache.cached("token", Some(2), &config).is_err());
    assert!(cache.fork_value("token", &config).is_none());
}

#[tokio::test]
async fn failed_orphan_file_rows_are_scrub_only_and_never_operational_current() {
    let (_data, node) = node().await;
    node.secret_set(
        "token",
        b"acknowledged-current".to_vec(),
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let file = &node.runtime().unwrap().file;
    file.set_at(
        "token",
        2,
        b"unacknowledged-retained-value",
        [2; 24],
        19,
        "operator",
        "interrupted old writer",
    )
    .unwrap();
    // The next write skips past the orphan's physical slot instead of
    // failing on the collision with it.
    let next = node
        .secret_set(
            "token",
            b"acknowledged-successor".to_vec(),
            &audit(),
            false,
            revocable::lease(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.version, 2);
    let identity = node
        .secret_identity(node.branch(), "token", 2)
        .await
        .unwrap();
    assert_eq!(identity.source_version, "3");
    assert_eq!(
        node.secret_history("token").await.unwrap()[1].phase,
        Phase::Active as i32
    );
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    // The orphan's bytes stay scrub-only: the certified inventory keeps
    // them as needles (bytes that physically exist must stay scrubbable),
    // while operationally the acknowledged successor is current and no
    // logical version ever maps to the skipped physical slot.
    assert!(node.secret_values().unwrap().iter().any(
        |(name, value)| name == "token" && value.as_slice() == b"unacknowledged-retained-value"
    ));
    let current = node
        .resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.meta.version, 2);
    assert_eq!(current.value, b"acknowledged-successor");
    assert!(
        node.secret_history("token")
            .await
            .unwrap()
            .iter()
            .all(|row| row.source_version != "2")
    );
    assert_eq!(
        file.retained_version_for_scrub("token", 2)
            .unwrap()
            .unwrap()
            .value,
        b"unacknowledged-retained-value"
    );
}

#[tokio::test]
async fn cancelled_fetch_retains_singleflight_until_old_generation_publication_finishes() {
    // The blocked fetch must outlast everything the test does while it waits.
    let (_data, node, bao) = bao_node_with_fetch_timeout(Duration::from_secs(30)).await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    // Let the cycle finish the passes the link asked for, so that no request
    // of the node's own reaches the provider from here on until the test
    // changes something: the request below is the only one, and the permit
    // the test takes is its.
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    // A linked value is served from the cache while it is operationally
    // fresh, and a resolve that finds nothing recorded for the name is cold
    // anyway. Make the value, if the cycle already observed one, stale, so that
    // the resolve below goes to the provider: its fetch, its singleflight and
    // the aborted-request retention are then real.
    for ((name, _), held) in lock(&node.runtime().unwrap().cache.state).values.iter_mut() {
        if name == "token" {
            held.operational = false;
        }
    }
    while let Ok(permit) = bao.started.try_acquire() {
        permit.forget();
    }
    let blocked = Arc::new(Semaphore::new(0));
    *lock(&bao.block) = Some(blocked.clone());
    let old_config = node.config_now();
    let request_node = node.clone();
    let request = tokio::spawn(async move {
        request_node
            .resolve_secret("token", None, &old_config, revocable::lease())
            .await
    });
    bao.started.acquire().await.unwrap().forget();
    request.abort();
    let relink_node = node.clone();
    let relink = tokio::spawn(async move {
        relink_node
            .secret_link(
                "token",
                "bao",
                "secret/second#token",
                &audit(),
                false,
                revocable::lease(),
            )
            .await
    });
    node.env.clock.sleep(Duration::from_millis(10)).await;
    // The retention property under test: the relink is parked behind the
    // blocked fetch's name lock, so no generation-2 record can exist yet.
    assert!(
        node.secret_history("token")
            .await
            .unwrap()
            .iter()
            .all(|row| row.link_generation == 1)
    );
    *lock(&bao.block) = None;
    blocked.add_permits(1);
    relink.await.unwrap().unwrap();
    // The fetch the cancelled request left behind published under the
    // generation it began in: one version of the first link, with the first
    // reference. What the cycle observes of the second link, and when, is its
    // own business, so rows of generation 2 may exist, and must be the
    // second link's.
    let history = node.secret_history("token").await.unwrap();
    let first: Vec<_> = history
        .iter()
        .filter(|row| row.link_generation == 1)
        .collect();
    assert_eq!(first.len(), 1, "{history:?}");
    assert_eq!(first[0].r#ref, "secret/first#token");
    assert!(
        history
            .iter()
            .filter(|row| row.link_generation == 2)
            .all(|row| row.r#ref == "secret/second#token"),
        "{history:?}"
    );
    // The relink waited for that publication: it is in the log before the
    // relink's record.
    let (mut published, mut relinked) = (None, None);
    node.reader()
        .read_while(1, node.applied_lsn(), |committed| {
            match &committed.record {
                Record::SecretVersion(row)
                    if row.name == "token" && row.link_generation == 1 && active(row) =>
                {
                    published.get_or_insert(committed.lsn);
                }
                Record::SecretLink(link) if link.name == "token" && link.generation == 2 => {
                    assert_eq!(link.audit.as_ref().unwrap().reason, crate::scrub::WITHHELD);
                    relinked.get_or_insert(committed.lsn);
                }
                _ => {}
            }
            Ok(true)
        })
        .await
        .unwrap();
    let (published, relinked) = (
        published.expect("a version of the first link was published"),
        relinked.expect("the relink was committed"),
    );
    assert!(published < relinked, "{published} {relinked}");
    // The old generation's value is not served under the new configuration.
    let config = node.config_now();
    if let Ok(Some(value)) = node.secret_cache().unwrap().cached("token", None, &config) {
        assert_eq!(value.value, b"second-credential-1");
    }
    let current = node
        .resolve_secret("token", None, &config, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.value, b"second-credential-1");
    assert_ne!(current.meta.version, first[0].version);
}

#[tokio::test]
async fn explicit_refresh_deduplicates_source_identity_and_has_one_owned_intent_with_stable_failure()
 {
    let (_data, node, bao) = bao_node().await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let observed = node
        .resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap();
    let refreshed = node
        .secret_refresh("token", &audit(), false, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.version, observed.meta.version);
    assert_eq!(node.secret_history("token").await.unwrap().len(), 1);
    bao.status.store(503, Ordering::SeqCst);
    assert_eq!(
        node.secret_refresh("token", &audit(), false, revocable::lease())
            .await
            .unwrap_err()
            .code,
        ErrorCode::SecretUnavailable
    );
    let mut events = Vec::new();
    node.reader()
        .read_while(1, node.applied_lsn(), |committed| {
            if let Record::AuditEvent(event) = committed.record {
                events.push(event);
            }
            Ok(true)
        })
        .await
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action == "secret.refresh")
            .count(),
        2
    );
    let failed: Vec<_> = events
        .iter()
        .filter(|event| event.action == "secret.refresh.failed")
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0].details.get("code").map(String::as_str),
        Some("SECRET_UNAVAILABLE")
    );
    assert_eq!(failed[0].audit.as_ref().unwrap().token_id, "operator");
}

/// Refreshes `token` under a revocable authority, with the provider blocked at
/// `bao.started`: runs `while_blocked` once the request waits there, revokes
/// the authority, and returns what `while_blocked` returned after asserting
/// that the refresh failed unauthenticated.
async fn refresh_revoked_at_the_provider<T>(
    node: &Arc<Node>,
    bao: &Bao,
    while_blocked: impl FnOnce() -> T,
) -> T {
    while let Ok(permit) = bao.started.try_acquire() {
        permit.forget();
    }
    let blocked = Arc::new(Semaphore::new(0));
    *lock(&bao.block) = Some(blocked.clone());
    let authority = revocable::Revocable::new();
    let request_node = node.clone();
    let request_authority = authority.lease();
    let request = tokio::spawn(async move {
        request_node
            .secret_refresh("token", &audit(), false, request_authority)
            .await
    });
    bao.started.acquire().await.unwrap().forget();
    let captured = while_blocked();
    authority.revoke();
    *lock(&bao.block) = None;
    blocked.add_permits(1);
    assert_eq!(
        request.await.unwrap().unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    captured
}

#[tokio::test]
async fn refresh_intent_does_not_authorize_a_later_unknown_version_after_revocation() {
    let (_data, node, bao) = bao_node().await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    // The link's inventory observation is complete before the request starts, so
    // any later history/version/current change can only come from the refresh.
    let history = node.secret_history("token").await.unwrap();
    let next_version = node.next_secret_version("token").await.unwrap();
    let current = lock(&node.runtime().unwrap().cache.state).current.clone();
    refresh_revoked_at_the_provider(&node, &bao, || ()).await;
    assert_eq!(node.secret_history("token").await.unwrap(), history);
    assert_eq!(
        node.next_secret_version("token").await.unwrap(),
        next_version
    );
    assert_eq!(lock(&node.runtime().unwrap().cache.state).current, current);
}

#[tokio::test]
async fn unchanged_refresh_does_not_renew_cached_authority_after_request_revocation() {
    let (_data, node, bao) = bao_node().await;
    node.secret_link(
        "token",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let first = node
        .resolve_secret("token", None, &node.config_now(), revocable::lease())
        .await
        .unwrap()
        .unwrap();
    // The blocked refresh holds the name lock, so no background refresh can run
    // from here on: the captured renewal stamp is stable across the revocation.
    let checked = refresh_revoked_at_the_provider(&node, &bao, || {
        lock(&node.runtime().unwrap().cache.state)
            .values
            .get(&("token".into(), first.meta.version))
            .unwrap()
            .checked
    })
    .await;
    let state = lock(&node.runtime().unwrap().cache.state);
    assert_eq!(
        state
            .values
            .get(&("token".into(), first.meta.version))
            .unwrap()
            .checked,
        checked
    );
    assert_eq!(state.registry.len(), 1);
}

struct AwsPages {
    pages: AtomicUsize,
    cycle: bool,
}
impl Net for AwsPages {
    /// The simulated IMDS and AWS boundary is the same one `http` answers; the
    /// lease is admitted before the request future is built, as a real Net must.
    fn http_authorized(
        &self,
        request: HttpRequest,
        original: AuthLease,
    ) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        if let Err(error) = original.admit(&mut || Ok(())) {
            return Box::pin(async move { Err(NetError::Connect(error.to_string())) });
        }
        self.http(request)
    }
    fn http(&self, request: HttpRequest) -> BoxFuture<'static, Result<HttpResponse, NetError>> {
        let body = if request.url.ends_with("/latest/api/token") {
            b"test-imds-token".to_vec()
        } else if request
            .url
            .ends_with("/latest/meta-data/iam/security-credentials/")
        {
            b"test-role".to_vec()
        } else if request
            .url
            .ends_with("/latest/meta-data/iam/security-credentials/test-role")
        {
            serde_json::to_vec(
                &serde_json::json!({"Code":"Success","AccessKeyId":"test-access",
                "SecretAccessKey":"test-secret","Token":"test-session"}),
            )
            .unwrap()
        } else {
            assert!(
                request
                    .headers
                    .iter()
                    .any(|(name, _)| name == "authorization")
            );
            let catalogue = request.headers.iter().any(|(name, value)| {
                name == "x-amz-target" && value.ends_with("ListSecretVersionIds")
            });
            let arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:token-ABCDEF";
            let body = if catalogue {
                let page = self.pages.fetch_add(1, Ordering::SeqCst);
                let token = if self.cycle {
                    // A provider whose pages lead back to one already
                    // given: no token, then "a", "b" and "a" again. Each
                    // listing meets it at its third page, whatever listed
                    // before it.
                    let sent: serde_json::Value =
                        serde_json::from_slice(&request.body).unwrap_or_default();
                    match sent["NextToken"].as_str() {
                        Some("a") => "b".into(),
                        _ => "a".into(),
                    }
                } else {
                    format!("page-{page}")
                };
                serde_json::json!({"ARN":arn,"Name":"token","Versions":[],"NextToken":token})
            } else {
                serde_json::json!({"ARN":arn,"Name":"token","VersionId":"1".repeat(32),"SecretString":"aws-retained-value"})
            };
            serde_json::to_vec(&body).unwrap()
        };
        Box::pin(async move {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: bytes::Bytes::from(body),
            })
        })
    }
}
/// Waits until the background cycle can list no catalogue before its failure
/// backoff (seconds), so the page counter in the AWS tests measures only the
/// explicit refresh below: a pass has failed against the registry as it is
/// now, and none is in progress. A failed pass is not enough. When the
/// registry changed while it ran (the link's first observation, the grant),
/// the change woke the cycle, which runs a second pass at once; its listing
/// raced the explicit refresh for the inventory lock and, when it won, put
/// its pages in the count (one run in six).
async fn settle_failing_catalogue_attempt(node: &Arc<Node>) {
    let runtime = node.runtime().unwrap();
    node.env
        .timeout(Duration::from_secs(10), async {
            loop {
                let next = runtime.certified.next();
                let (revision, ok) = runtime.certified.get();
                if !ok && revision == lock(&runtime.cache.state).revision && runtime.cycle.settled()
                {
                    break;
                }
                // A pass publishes before it ends: look again shortly.
                let _ = node.env.timeout(Duration::from_millis(5), next).await;
            }
        })
        .await
        .unwrap();
}
/// The background refresh can retire coverage between an explicit refresh's
/// capture and its final check. Retry the explicit call until it certifies a
/// complete inventory; the caller still proves the resulting contents.
async fn values_until_complete(node: &Arc<Node>) -> SecretInventory {
    node.env
        .timeout(Duration::from_secs(5), async {
            loop {
                match node.secret_values() {
                    Ok(values) => return values,
                    Err(_) => node.env.clock.sleep(Duration::from_millis(1)).await,
                }
            }
        })
        .await
        .unwrap()
}

async fn refresh_until_complete(node: &Arc<Node>) {
    node.env
        .timeout(Duration::from_secs(5), async {
            while node
                .refresh_secret_inventory(revocable::lease())
                .await
                .is_err()
            {
                node.env.clock.sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
}
async fn aws_catalogue_node(cycle: bool) -> (tempfile::TempDir, Arc<Node>, Arc<AwsPages>) {
    let data = tempfile::tempdir().unwrap();
    let pages = Arc::new(AwsPages {
        pages: AtomicUsize::new(0),
        cycle,
    });
    let mut environment = env();
    environment.net = pages.clone();
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.backends.insert(
        "aws-test".into(),
        Definition::Aws {
            region: "us-east-1".into(),
            allowed_refs: vec!["token".into()],
            endpoint: Some("http://127.0.0.1:8201".into()),
            auth: "imds".into(),
            imds_endpoint: Some("http://127.0.0.1:8202".into()),
            ca_file: None,
        },
    );
    let node = crate::start_local(environment, data.path(), config)
        .await
        .unwrap();
    node.secret_link(
        "token",
        "aws-test",
        "token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    node.grant(
        "test",
        "secret-reveal:token",
        None,
        None,
        kronik_effects::InForks::Recorded,
        audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    settle_failing_catalogue_attempt(&node).await;
    (data, node, pages)
}

#[tokio::test]
async fn actual_aws_multi_page_cycle_never_publishes_complete_inventory() {
    let (_data, node, pages) = aws_catalogue_node(true).await;
    let before = pages.pages.load(Ordering::SeqCst);
    assert!(
        node.refresh_secret_inventory(revocable::lease())
            .await
            .is_err()
    );
    let fetched = pages.pages.load(Ordering::SeqCst) - before;
    assert_eq!(fetched, 3, "the refresh listed {fetched} pages");
    assert!(node.secret_values().is_err());
}

#[tokio::test]
async fn actual_aws_unending_catalogue_stops_at_the_page_budget_without_claiming_completeness() {
    let (_data, node, pages) = aws_catalogue_node(false).await;
    let before = pages.pages.load(Ordering::SeqCst);
    assert!(
        node.refresh_secret_inventory(revocable::lease())
            .await
            .is_err()
    );
    assert_eq!(
        pages.pages.load(Ordering::SeqCst) - before,
        MAX_CATALOGUE_PAGES
    );
    assert!(node.secret_values().is_err());
}

#[tokio::test]
async fn a_secret_mutation_that_begins_in_a_rebuild_window_waits_and_records_the_reason() {
    let (_data, node) = node().await;
    let runtime = node.runtime().unwrap();
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    let window = node.hold_secret_rebuild_window().await.unwrap();
    let mut set = {
        let node = node.clone();
        tokio::spawn(async move {
            node.secret_set(
                "token",
                b"first-credential".to_vec(),
                &audit(),
                false,
                revocable::lease(),
            )
            .await
        })
    };
    // It waits for the inventory before it writes anything. One that did not
    // would have written its rows by now, with the placeholder as their
    // reason, and be waiting for them to be published.
    assert!(
        node.env
            .timeout(Duration::from_millis(300), &mut set)
            .await
            .is_err()
    );
    assert!(
        node.secret_history("token").await.unwrap().is_empty(),
        "the mutation wrote before the inventory was back"
    );
    // A read is not given the wait. The waiting mutation holds no lock: the
    // rebuild it waits for takes the per-name locks.
    assert!(node.secret_values().is_err());
    drop(
        runtime
            .name_lock("token")
            .try_lock_owned()
            .expect("the waiting mutation holds the name lock"),
    );
    drop(window);
    set.await.unwrap().unwrap();
    let rows = node.secret_history("token").await.unwrap();
    assert!(!rows.is_empty());
    for row in &rows {
        assert_eq!(
            row.audit.as_ref().unwrap().reason,
            audit().reason,
            "{row:?}"
        );
    }
}

/// Sets `token` while a secret rebuild window is held and returns how long the
/// mutation waited. With `failing`, the cycle's last pass is recorded as
/// failed first.
async fn set_in_a_held_rebuild_window(failing: bool) -> Duration {
    let data = tempfile::tempdir().unwrap();
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.fetch_timeout = Duration::from_millis(100);
    let node = crate::start_local(env(), data.path(), config)
        .await
        .unwrap();
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    let window = node.hold_secret_rebuild_window().await.unwrap();
    if failing {
        node.runtime().unwrap().certified.publish(u64::MAX, false);
    }
    let started = node.env.clock.monotonic();
    let outcome = node
        .secret_set(
            "token",
            b"first-credential".to_vec(),
            &audit(),
            false,
            revocable::lease(),
        )
        .await;
    let waited = node.env.clock.monotonic().saturating_sub(started);
    assert_eq!(outcome.unwrap_err().code, ErrorCode::SecretUnavailable);
    drop(window);
    let rows = node.secret_history("token").await.unwrap();
    assert!(!rows.is_empty());
    for row in &rows {
        assert_eq!(
            row.audit.as_ref().unwrap().reason,
            crate::scrub::WITHHELD,
            "{row:?}"
        );
    }
    waited
}

#[tokio::test]
async fn a_secret_mutation_whose_wait_for_the_inventory_runs_out_records_the_placeholder() {
    // The window does not close. The mutation waits for one fetch window and
    // the margin of a rebuild in flight, as an audit event does, and then
    // records the placeholder, never the reason in the clear. The wait for
    // the inventory to be published after it fails as well: the mutation is
    // committed, and says so.
    let waited = set_in_a_held_rebuild_window(false).await;
    assert!(waited >= Duration::from_millis(5100), "{waited:?}");
}

#[tokio::test]
async fn a_secret_mutation_does_not_wait_for_a_rebuild_that_is_failing() {
    // The cycle's last pass failed, as every pass does while a backend is
    // down (I10): the inventory will not come back by waiting, and a wait
    // would add its bound to every mutation for as long as the outage lasts.
    let waited = set_in_a_held_rebuild_window(true).await;
    // The mutation was recorded with the placeholder at once. Its wait for
    // the publication of the inventory ended at its fetch timeout.
    assert!(waited < Duration::from_secs(2), "{waited:?}");
}

/// The node's publication of its current certificate, once the cycle has
/// settled.
async fn settled_publication(node: &Node) -> SecretSnapshotPublication {
    node.env
        .timeout(Duration::from_secs(60), node.secret_cycle_settled())
        .await
        .unwrap();
    node.native_secret_snapshot_with_publication().unwrap().1
}

/// Runs `scenario` on a thread of its own and fails when it does not finish:
/// a retry without bound, or a lock that blocks, would hang the suite.
fn finishes_within<T: Send + 'static>(
    seconds: u64,
    scenario: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(scenario());
    });
    result
        .recv_timeout(Duration::from_secs(seconds))
        .expect("the scenario did not finish: it waits on the cache mutex without bound")
}

#[tokio::test]
async fn a_publication_waits_out_a_holder_of_the_cache_mutex_that_lets_go_in_time() {
    let (_data, node) = node().await;
    let publication = settled_publication(&node).await;
    let (attempts, took) = finishes_within(30, move || {
        // This thread holds the mutex and lets go while the fifth attempt
        // fails: well inside the bound.
        let mut held = Some(lock(&publication.cache.state));
        let mut attempts = 0;
        let took = publication
            .lock_cache(|attempt| {
                attempts += 1;
                if attempt == 4 {
                    drop(held.take());
                }
            })
            .is_some();
        (attempts, took)
    });
    assert!(
        took,
        "the publication gave up on a holder that let go in time"
    );
    assert_eq!(attempts, 5);
}

#[tokio::test]
async fn a_publication_gives_up_on_a_holder_of_the_cache_mutex_that_does_not_let_go() {
    let (_data, node) = node().await;
    let publication = settled_publication(&node).await;
    let (attempts, took) = finishes_within(30, move || {
        let _held = lock(&publication.cache.state);
        let mut attempts = 0;
        let took = publication
            .lock_cache(|attempt| {
                assert!(
                    attempt < PUBLICATION_LOCK_ATTEMPTS,
                    "retried past the bound"
                );
                attempts += 1;
            })
            .is_some();
        (attempts, took)
    });
    assert!(!took, "the publication took a mutex that was held");
    assert_eq!(attempts, PUBLICATION_LOCK_ATTEMPTS);
}

#[tokio::test]
async fn a_publication_is_denied_in_bounded_time_while_another_thread_holds_the_cache_mutex() {
    let (_data, node) = node().await;
    let publication = settled_publication(&node).await;
    let held = lock(&publication.cache.state);
    let other = publication.clone();
    let outcome = finishes_within(30, move || {
        let mut published = false;
        let result = other.with_current_publication(
            || ApiError::new(ErrorCode::SecretUnavailable, "denied"),
            || {
                published = true;
                Ok(())
            },
        );
        (result.map_err(|error| error.code), published)
    });
    assert_eq!(outcome, (Err(ErrorCode::SecretUnavailable), false));
    drop(held);
    let published = publication.with_current_publication(
        || ApiError::new(ErrorCode::SecretUnavailable, "denied"),
        || Ok(7),
    );
    assert_eq!(published.unwrap(), 7);
}

#[tokio::test]
async fn a_publication_of_a_retired_certificate_is_denied_and_publishes_nothing() {
    let (_data, node) = node().await;
    let publication = settled_publication(&node).await;
    node.runtime().unwrap().cache.clear_coverage();
    let mut published = false;
    let result = publication.with_current_publication(
        || ApiError::new(ErrorCode::SecretUnavailable, "denied"),
        || {
            published = true;
            Ok(())
        },
    );
    assert_eq!(result.unwrap_err().code, ErrorCode::SecretUnavailable);
    assert!(!published);
}

#[tokio::test]
async fn a_poisoned_cache_mutex_is_taken_without_a_retry() {
    let (_data, node) = node().await;
    let publication = settled_publication(&node).await;
    let cache = publication.cache.clone();
    let poisoned = std::thread::spawn(move || {
        let _guard = cache.state.lock().unwrap();
        panic!("poison the cache mutex");
    })
    .join();
    assert!(poisoned.is_err());
    assert!(publication.cache.state.is_poisoned());
    assert!(
        publication
            .lock_cache(|_| panic!("a poisoned mutex was retried"))
            .is_some()
    );
}

/// Every share the jitter can draw puts the next secret pass between 70% and
/// 90% of `refresh` after the capture of the certificate it replaces, a
/// hundredth of `refresh` apart, so the pass begins at least a tenth of
/// `refresh` before that certificate expires.
#[test]
fn the_next_secret_pass_is_drawn_from_70_to_90_percent_of_refresh() {
    let captured = Duration::from_secs(1_000);
    let refresh = Duration::from_secs(300);
    let after: BTreeSet<Duration> = (0..21)
        .chain([u64::MAX, 1 << 63])
        .map(|random| next_pass_at(captured, refresh, random) - captured)
        .collect();
    assert_eq!(after.len(), 21, "{after:?}");
    assert_eq!(after.first(), Some(&Duration::from_secs(210)));
    assert_eq!(after.last(), Some(&Duration::from_secs(270)));
}

/// A clock for a whole node that moves only when the test advances it; a
/// sleep ends when the clock passes its deadline, as with kronik-testhost's
/// `ManualClock`, which this crate cannot use (it depends on this one).
/// `woken` counts the sleeps a step ended whose futures have not finished,
/// so a test can wait until every task the step woke has run on.
struct SteppedClock {
    state: Mutex<SteppedState>,
    woken: Arc<AtomicUsize>,
}

struct SteppedState {
    now: Duration,
    sleepers: Vec<(Duration, tokio::sync::oneshot::Sender<()>, Arc<AtomicBool>)>,
}

/// Held by a sleep's future: once it is done or dropped, a sleep the clock
/// ended is no longer waiting for its task.
struct SleepEnd {
    woken: Arc<AtomicBool>,
    pending: Arc<AtomicUsize>,
}

impl Drop for SleepEnd {
    fn drop(&mut self) {
        if self.woken.swap(false, Ordering::SeqCst) {
            self.pending.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl SteppedClock {
    fn new() -> Arc<SteppedClock> {
        Arc::new(SteppedClock {
            state: Mutex::new(SteppedState {
                now: Duration::from_secs(1),
                sleepers: Vec::new(),
            }),
            woken: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn advance(&self, step: Duration) {
        let due = {
            let mut state = lock(&self.state);
            state.now += step;
            let now = state.now;
            let (due, pending) = std::mem::take(&mut state.sleepers)
                .into_iter()
                .partition::<Vec<_>, _>(|(at, _, _)| *at <= now);
            state.sleepers = pending;
            due
        };
        for (_, wake, woken) in due {
            woken.store(true, Ordering::SeqCst);
            self.woken.fetch_add(1, Ordering::SeqCst);
            if wake.send(()).is_err() && woken.swap(false, Ordering::SeqCst) {
                self.woken.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

impl Clock for SteppedClock {
    fn wall_ms(&self) -> u64 {
        1_767_225_600_000 + lock(&self.state).now.as_millis() as u64
    }
    fn monotonic(&self) -> Duration {
        lock(&self.state).now
    }
    fn sleep(&self, d: Duration) -> BoxFuture<'static, ()> {
        if d.is_zero() {
            return Box::pin(std::future::ready(()));
        }
        let (wake, ended) = tokio::sync::oneshot::channel();
        let woken = Arc::new(AtomicBool::new(false));
        {
            let mut state = lock(&self.state);
            state.sleepers.retain(|(_, wake, _)| !wake.is_closed());
            let at = state.now + d;
            state.sleepers.push((at, wake, woken.clone()));
        }
        let end = SleepEnd {
            woken,
            pending: self.woken.clone(),
        };
        Box::pin(async move {
            let _end = end;
            let _ = ended.await;
        })
    }
}

/// Lets the node run until it is idle at the clock's time: every sleep the
/// last step ended has returned to its task, which on this single-threaded
/// runtime then ran on to its next await (the secret cycle begins a pass
/// before it awaits anything), and the secret cycle is between passes.
async fn idle(node: &Node, clock: &SteppedClock) {
    let runtime = node.secret_runtime.as_ref().unwrap();
    let limit = std::time::Instant::now() + Duration::from_secs(60);
    let mut yields = 0;
    while clock.woken.load(Ordering::SeqCst) != 0 || !runtime.cycle.settled() {
        assert!(
            std::time::Instant::now() < limit,
            "the node did not become idle at {:?}",
            clock.monotonic()
        );
        // Woken tasks run when this one yields; only I/O needs real time.
        if yields < 16 {
            yields += 1;
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

/// A certificate of the secret inventory is current for `[secrets] refresh`
/// after its catalogue was captured (`SecretSnapshotPublication::until`), and
/// only the cycle's own schedule renews one that is otherwise complete, so
/// the next pass has to begin before the certificate expires. On a clock that
/// only the test moves, a live publication is available at every half second
/// of sixteen refresh windows, and the cycle runs one pass per 70% to 90% of
/// `refresh`. The cycle used to begin its next pass 90% to 110% of `refresh`
/// after the last one ended, so about half of its passes began after the
/// certificate had expired, and live publications answered
/// SECRET_UNAVAILABLE until they did.
#[tokio::test]
async fn a_live_secret_certificate_is_replaced_before_it_expires() {
    let clock = SteppedClock::new();
    let mut environment = env();
    environment.clock = clock.clone();
    let refresh = Duration::from_secs(100);
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.refresh = refresh;
    let data = tempfile::tempdir().unwrap();
    let node = crate::start_local(environment, data.path(), config)
        .await
        .unwrap();
    let runtime = node.secret_runtime.clone().unwrap();
    let finished = || runtime.cycle.0.load(Ordering::Relaxed) >> 32;
    let original = node.local_operator_authority().unwrap();
    tokio::time::timeout(
        Duration::from_secs(60),
        node.secret_set("token", b"secret-value".to_vec(), &audit(), false, original),
    )
    .await
    .unwrap()
    .unwrap();
    idle(&node, &clock).await;
    node.native_secret_snapshot_with_publication().unwrap();
    let before = finished();
    let step = Duration::from_millis(500);
    let windows = 16;
    for _ in 0..(refresh * windows).as_millis() / step.as_millis() {
        clock.advance(step);
        idle(&node, &clock).await;
        if let Err(error) = node.native_secret_snapshot_with_publication() {
            let captured = lock(&runtime.cache.state)
                .coverage
                .as_ref()
                .map(|coverage| coverage.captured_at);
            panic!(
                "no live secret publication at {:?}: {} (the certificate's catalogue was \
                 captured at {captured:?}, so it was current until {:?}; {} passes had finished)",
                clock.monotonic(),
                error.code,
                captured.map(|at| at + refresh),
                finished(),
            );
        }
    }
    let passes = finished() - before;
    assert!(
        (17..=23).contains(&passes),
        "{passes} passes in {windows} refresh windows"
    );
}

/// A rebuild does not retire the certificate in use when it begins (#990),
/// so a certificate that no rebuild replaces expires: `[secrets] refresh`
/// after its catalogue was captured, as its publications do.
#[tokio::test]
async fn a_certificate_that_no_rebuild_replaces_expires_refresh_after_its_capture() {
    let clock = SteppedClock::new();
    let mut environment = env();
    environment.clock = clock.clone();
    let refresh = Duration::from_secs(100);
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.refresh = refresh;
    let data = tempfile::tempdir().unwrap();
    let node = crate::start_local(environment, data.path(), config)
        .await
        .unwrap();
    let runtime = node.secret_runtime.clone().unwrap();
    idle(&node, &clock).await;
    let captured = lock(&runtime.cache.state)
        .coverage
        .as_ref()
        .unwrap()
        .captured_at;
    // No rebuild installs another certificate while this is held.
    let rebuilds = runtime.inventory.lock().await;
    clock.advance(captured + refresh - clock.monotonic());
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(node.secret_values().is_ok());
    assert!(runtime.cache.complete(node.epoch()));
    clock.advance(Duration::from_millis(1));
    assert!(node.secret_values().is_err());
    assert!(!runtime.cache.complete(node.epoch()));
    drop(rebuilds);
    idle(&node, &clock).await;
    assert!(node.secret_values().is_ok());
}

/// A configuration change in the middle of a pass refuses that pass's
/// certificate, built for the epoch before, and puts the certificate back
/// from the cached catalogue, which keeps the capture of the pass before and
/// expires `refresh` after it. The cycle took the refused pass for a failed
/// one and began the next a failure's backoff later (twice `fetch_timeout`),
/// after the certificate had expired, so live publications answered
/// SECRET_UNAVAILABLE until a reader woke it (#2126). The pass is held in
/// the middle, after it has read the epoch, where it looks for retained
/// snapshots; it begins by 90% of `refresh` after the capture.
#[tokio::test]
async fn a_pass_that_a_configuration_change_refuses_is_replaced_before_the_certificate_expires() {
    use kronik_core::env::test_fs::{FsCall, Then, hooked};

    let clock = SteppedClock::new();
    let data = tempfile::tempdir().unwrap();
    let snapshots = crate::snapshots::snapshots_dir(data.path(), "main");
    let gate: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>> = Arc::default();
    let parked = Arc::new(AtomicBool::new(false));
    let mut environment = env();
    environment.clock = clock.clone();
    environment.fs = hooked(environment.fs.clone(), {
        let (gate, parked) = (gate.clone(), parked.clone());
        move |call| {
            if !matches!(call, FsCall::Exists(path) if *path == snapshots) {
                return Then::Forward;
            }
            let Some(release) = lock(&gate).take() else {
                return Then::Forward;
            };
            parked.store(true, Ordering::SeqCst);
            Then::Wait(Box::pin(async move {
                release.await.map_err(std::io::Error::other)
            }))
        }
    });
    let refresh = Duration::from_secs(10);
    let mut config = crate::NodeConfig {
        group_commit_window: Some(Duration::ZERO),
        ..Default::default()
    };
    config.secret_settings.refresh = refresh;
    let node = crate::start_local(environment, data.path(), config)
        .await
        .unwrap();
    let runtime = node.secret_runtime.clone().unwrap();
    idle(&node, &clock).await;
    let captured = lock(&runtime.cache.state)
        .coverage
        .as_ref()
        .unwrap()
        .captured_at;
    let (release, wait) = tokio::sync::oneshot::channel();
    *lock(&gate) = Some(wait);
    clock.advance(captured + refresh * 9 / 10 - clock.monotonic());
    let limit = std::time::Instant::now() + Duration::from_secs(60);
    while !parked.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < limit, "no pass began");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    tokio::time::timeout(
        Duration::from_secs(60),
        node.grant(
            "test",
            "http:example.com",
            None,
            None,
            kronik_effects::InForks::Recorded,
            audit(),
            false,
            revocable::lease(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(runtime.cache.complete(node.epoch()));
    release.send(()).unwrap();
    idle(&node, &clock).await;
    let step = Duration::from_millis(500);
    while clock.monotonic() < captured + refresh * 2 {
        clock.advance(step);
        idle(&node, &clock).await;
        if let Err(error) = node.native_secret_snapshot_with_publication() {
            panic!(
                "no live secret publication at {:?}, {:?} after the capture: {}",
                clock.monotonic(),
                clock.monotonic() - captured,
                error.code
            );
        }
    }
}

async fn two_builtin_secrets() -> (tempfile::TempDir, Arc<Node>) {
    let (data, node) = patient_node().await;
    for (name, value) in [
        ("alpha", b"alpha-secret-value".as_slice()),
        ("beta", b"beta-secret-value".as_slice()),
    ] {
        node.secret_set(name, value.to_vec(), &audit(), false, revocable::lease())
            .await
            .unwrap();
    }
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    // A pass that began during that refresh retires the certificate when it
    // ends. Wait until the cycle is quiet before the next mutation.
    node.env
        .timeout(Duration::from_secs(30), node.secret_cycle_settled())
        .await
        .expect("the inventory was not certified");
    (data, node)
}

#[tokio::test]
async fn certified_reads_share_one_snapshot_until_the_publication_changes() {
    let (_data, node) = two_builtin_secrets().await;
    let (snapshot, held) = node.native_secret_snapshot_with_publication().unwrap();
    assert!(Arc::ptr_eq(
        &snapshot,
        &node.native_secret_snapshot().unwrap()
    ));
    assert!(Arc::ptr_eq(
        &snapshot.values,
        &node.secret_values().unwrap()
    ));
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    let next = node.native_secret_snapshot().unwrap();
    assert!(!Arc::ptr_eq(&snapshot, &next));
    assert_eq!(snapshot.fingerprint, next.fingerprint);
    assert!(held.check_current().is_err());
}

#[tokio::test]
async fn a_warm_publication_rejects_one_damaged_deleted_row() {
    let (data, node) = two_builtin_secrets().await;
    node.secret_delete("beta", &audit(), false, revocable::lease())
        .await
        .unwrap();
    let held = settled_publication(&node).await;
    assert_eq!(
        node.secret_scrubber().unwrap().text("beta-secret-value"),
        "[secret:beta]"
    );
    let db = rusqlite::Connection::open(data.path().join("keys/secrets.db")).unwrap();
    assert_eq!(
        db.execute(
            "UPDATE secrets SET ciphertext = x'00' WHERE name = 'beta' AND deleted_wall_ms IS NOT NULL",
            [],
        )
        .unwrap(),
        1
    );
    assert!(matches!(
        node.native_secret_snapshot_with_publication(),
        Err(error) if error.code == ErrorCode::SecretUnavailable
    ));
    assert!(held.check_current().is_err());
    assert_eq!(
        node.secret_values().unwrap_err().code,
        ErrorCode::SecretUnavailable
    );
}

#[tokio::test]
async fn a_warm_snapshot_rejects_a_replaced_store() {
    let (data, node) = two_builtin_secrets().await;
    let held = settled_publication(&node).await;
    let path = data.path().join("keys/secrets.db");
    let copy = data.path().join("keys/replacement.db");
    std::fs::copy(&path, &copy).unwrap();
    std::fs::rename(copy, path).unwrap();
    assert_eq!(
        node.secret_values().unwrap_err().code,
        ErrorCode::SecretUnavailable
    );
    assert!(held.check_current().is_err());
}

async fn scrubs(node: &Node, name: &str, value: &[u8]) -> bool {
    // The refresh above can overlap a cycle pass. That pass rebuilds when it
    // ends and retires the certificate this refresh just installed.
    node.env
        .timeout(Duration::from_secs(30), node.secret_cycle_settled())
        .await
        .expect("the inventory was not certified");
    node.secret_values()
        .unwrap()
        .iter()
        .any(|(got, bytes)| got == name && bytes.as_slice() == value)
}

/// Issue #1299: a deletion-floor refusal runs after `begin_mutation`. The
/// certificate comes back without another write of that name and without a restart.
#[tokio::test]
async fn an_aborted_builtin_write_does_not_leave_the_inventory_uncertified() {
    let (_data, node) = two_builtin_secrets().await;
    let runtime = node.secret_runtime.clone().unwrap();
    let physical = runtime.file.current_meta("alpha").unwrap().unwrap().version;
    node.secret_delete("alpha", &audit(), false, revocable::lease())
        .await
        .unwrap();
    let error = runtime
        .file
        .set_at(
            "alpha",
            physical,
            b"again",
            [7; 24],
            20,
            "operator",
            "retry under the floor",
        )
        .unwrap_err();
    assert!(matches!(error, kronik_privacy::PrivacyError::SecretDeleted));
    let stuck = lock(&runtime.cache.state)
        .names
        .get("alpha")
        .and_then(|slot| slot.file_mutation.as_ref())
        .is_some_and(|pending| !pending.sql_committed && pending.current_unknown);
    assert!(!stuck, "an aborted write left current_unknown set");
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    assert!(scrubs(&node, "beta", b"beta-secret-value").await);
}

/// Issues #1299 and #1469: `secret delete` commits, then a failed directory
/// sync returns before the deletion is published. The secret cycle publishes
/// it before its next certification: the ledger and the store agree on the
/// name without a restart, and the other secrets still scrub.
#[tokio::test]
#[cfg(debug_assertions)]
async fn a_committed_delete_whose_directory_sync_fails_is_reconciled() {
    let (_data, node) = two_builtin_secrets().await;
    let runtime = node.secret_runtime.clone().unwrap();
    runtime.file.fail_next_directory_sync();
    let error = node
        .secret_delete("alpha", &audit(), false, revocable::lease())
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretUnavailable);
    assert!(
        runtime
            .file
            .stored_deletion_floor("alpha")
            .unwrap()
            .is_some(),
        "the delete committed before the sync failed"
    );
    assert!(scrubs(&node, "beta", b"beta-secret-value").await);
    let unknown = lock(&runtime.cache.state)
        .names
        .get("alpha")
        .and_then(|slot| slot.file_mutation.as_ref())
        .is_some_and(|pending| pending.current_unknown);
    assert!(!unknown);
    let newest = node
        .secret_rows(Some("alpha"))
        .await
        .unwrap()
        .into_iter()
        .max_by_key(|row| row.version)
        .unwrap();
    assert!(newest.deleted && active(&newest), "{newest:?}");
    let (listed, _) = node.secret_list().await.unwrap();
    assert!(listed.iter().all(|meta| meta.name != "alpha"), "{listed:?}");
    // Not SECRET_VERSION_GONE for the version the ledger had in force.
    let revealed = node
        .resolve_secret("alpha", None, &node.config_now(), revocable::lease())
        .await
        .map(|secret| secret.is_some())
        .map_err(|error| error.code);
    assert_eq!(revealed, Ok(false), "a deleted secret is not found");
}

/// Issue #1469: until the deletion is published, the certification does not
/// settle the committed delete, so the ledger's previous version is never
/// certified as readable while the store has deleted it.
#[tokio::test]
async fn an_unpublished_committed_delete_is_not_certified() {
    let (_data, node) = two_builtin_secrets().await;
    let runtime = node.secret_runtime.clone().unwrap();
    // The cycle would publish it: hold it out with the name's lock, and
    // leave what `secret delete` leaves when its directory sync fails.
    let held = runtime.name_lock("alpha").lock_owned().await;
    let through = runtime.file.physical_highwater("alpha").unwrap();
    let version = node.next_secret_version("alpha").await.unwrap();
    let row = node.secret_record(
        &Scope::file("alpha", 0),
        version,
        through.to_string(),
        Vec::new(),
        true,
        audit(),
    );
    node.commit(Record::SecretVersion(row.clone()))
        .await
        .unwrap();
    runtime.cache.register(row);
    runtime.cache.invalidate_file_operational("alpha", through);
    runtime.file.delete("alpha", through, 1).unwrap();
    let refused = node
        .refresh_secret_inventory(revocable::lease())
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::SecretUnavailable);
    drop(held);
    assert!(scrubs(&node, "beta", b"beta-secret-value").await);
    let rows = node.secret_rows(Some("alpha")).await.unwrap();
    assert!(
        rows.iter().any(|row| row.deleted && active(row)),
        "{rows:?}"
    );
}

/// What `secret delete` leaves when its directory sync fails (#1469), and
/// then what a `secret set` of the name leaves when its write fails too
/// (#1671): the deletion RESERVED with the store's floor over it, and a newer
/// version FAILED. With `committed`, the set's value is in the store and its
/// write is the name's unsettled one; without, the store refused the write
/// after it began, and the name has none. With `reserved`, the set's version
/// stays RESERVED, as when its FAILED record is not written either. The
/// caller holds the name's lock, so that the secret cycle cannot publish the
/// deletion before the set is there. Returns the deletion's version.
pub(super) async fn a_deletion_behind_a_failed_set(
    node: &Node,
    name: &str,
    committed: bool,
    reserved: bool,
    auth: AuthLease,
) -> u64 {
    let runtime = node.secret_runtime.clone().unwrap();
    let audit = system_audit(&node.env, "test");
    let scope = Scope::file(name, 0);
    let through = runtime.file.physical_highwater(name).unwrap();
    let deletion = node.next_secret_version(name).await.unwrap();
    let row = node.secret_record(
        &scope,
        deletion,
        through.to_string(),
        Vec::new(),
        true,
        audit.clone(),
    );
    node.commit(Record::SecretVersion(row.clone()))
        .await
        .unwrap();
    runtime.cache.register(row);
    runtime.cache.invalidate_file_operational(name, through);
    runtime.file.delete(name, through, 1).unwrap();
    let version = node.next_secret_version(name).await.unwrap();
    // Above the floor, as `secret set` picks it. Under the floor, the store
    // refuses the write after it began, as it does a write that fails.
    let physical = match committed {
        true => version.max(through + 1),
        false => through,
    };
    let hash = runtime
        .file
        .version_hash(name, version, b"next-value")
        .unwrap();
    let row = node.secret_record(&scope, version, physical.to_string(), hash, false, audit);
    let admitted = node.admit_secret(row, auth).await.unwrap();
    let written = runtime.file.set_at(
        name,
        physical,
        b"next-value",
        [7; 24],
        1,
        "operator",
        "test",
    );
    assert_eq!(written.is_ok(), committed, "{written:?}");
    if !reserved {
        node.finish_secret(admitted, false).await.unwrap();
    }
    deletion
}

/// Issue #1671: a delete that committed and failed its directory sync, and
/// then a set of the name that failed too. The set, FAILED or still RESERVED,
/// is not a version in force: until the deletion is published the inventory
/// is not certified, whether or not the set's write is the name's unsettled
/// one, and the secret cycle publishes the deletion without a restart.
#[tokio::test]
async fn a_committed_delete_behind_a_failed_set_is_published() {
    for (committed, reserved) in [(true, false), (false, false), (true, true)] {
        let case = format!("committed: {committed}, reserved: {reserved}");
        let (_data, node) = two_builtin_secrets().await;
        let runtime = node.secret_runtime.clone().unwrap();
        let held = runtime.name_lock("alpha").lock_owned().await;
        let deletion =
            a_deletion_behind_a_failed_set(&node, "alpha", committed, reserved, revocable::lease())
                .await;
        let refused = node
            .refresh_secret_inventory(revocable::lease())
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::SecretUnavailable, "{case}");
        drop(held);
        assert!(scrubs(&node, "beta", b"beta-secret-value").await, "{case}");
        let rows = node.secret_rows(Some("alpha")).await.unwrap();
        let published = rows.iter().find(|row| row.version == deletion).unwrap();
        assert!(
            published.deleted && active(published) && !published.superseded,
            "{case}: {published:?}"
        );
        let (listed, _) = node.secret_list().await.unwrap();
        assert!(
            listed.iter().all(|meta| meta.name != "alpha"),
            "{case}: {listed:?}"
        );
        let revealed = node
            .resolve_secret("alpha", None, &node.config_now(), revocable::lease())
            .await
            .map(|secret| secret.is_some())
            .map_err(|error| error.code);
        assert_eq!(revealed, Ok(false), "{case}: not SECRET_VERSION_GONE");
    }
}

/// Issue #1671: a committed delete that a newer active version passed, here
/// the external version of a link, is finished as a start finishes it:
/// active, superseded and no epoch. The inventory is certified again without
/// a restart. Before the deletion reached the store, it was neither published
/// nor in the way of a certificate.
#[tokio::test]
async fn a_committed_delete_behind_a_linked_version_is_finished_superseded() {
    let (_data, node, _bao) = bao_node().await;
    node.secret_set(
        "alpha",
        b"alpha-secret-value".to_vec(),
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let runtime = node.secret_runtime.clone().unwrap();
    // The delete's record, before its write reaches the store. The delete
    // holds the name's lock, which the link needs, until it returns: its
    // write lands below instead, which leaves the same state.
    let through = runtime.file.physical_highwater("alpha").unwrap();
    let deletion = node.next_secret_version("alpha").await.unwrap();
    let row = node.secret_record(
        &Scope::file("alpha", 0),
        deletion,
        through.to_string(),
        Vec::new(),
        true,
        audit(),
    );
    node.commit(Record::SecretVersion(row.clone()))
        .await
        .unwrap();
    runtime.cache.register(row);
    node.refresh_secret_inventory(revocable::lease())
        .await
        .unwrap();
    node.secret_link(
        "alpha",
        "bao",
        "secret/first#token",
        &audit(),
        false,
        revocable::lease(),
    )
    .await
    .unwrap();
    let linked = node
        .secret_refresh("alpha", &audit(), false, revocable::lease())
        .await
        .unwrap()
        .unwrap();
    assert!(linked.version > deletion);
    let rows = node.secret_rows(Some("alpha")).await.unwrap();
    assert!(
        rows.iter()
            .any(|row| row.version == deletion && row.phase == Phase::Reserved as i32),
        "{rows:?}"
    );
    let held = runtime.name_lock("alpha").lock_owned().await;
    runtime.cache.invalidate_file_operational("alpha", through);
    runtime.file.delete("alpha", through, 1).unwrap();
    let refused = node
        .refresh_secret_inventory(revocable::lease())
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::SecretUnavailable);
    drop(held);
    assert!(scrubs(&node, "alpha", b"first-credential-1").await);
    let rows = node.secret_rows(Some("alpha")).await.unwrap();
    let finished = rows.iter().find(|row| row.version == deletion).unwrap();
    assert!(
        finished.deleted && active(finished) && finished.superseded && finished.epoch == 0,
        "{finished:?}"
    );
    let unknown = lock(&runtime.cache.state)
        .names
        .get("alpha")
        .and_then(|slot| slot.file_mutation.as_ref())
        .is_some_and(|pending| pending.current_unknown);
    assert!(!unknown, "the deletion's write is still unsettled");
}
