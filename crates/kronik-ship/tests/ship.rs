//! Shipping and restore (docs/design/m6-storage.md §4, §6) against a local
//! directory bucket, and against S3 when `KRONIK_TEST_S3_URL` is set
//! (scripts/s3.sh runs an S3 server in docker for it).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/erased_head.rs"]
mod erased_head;

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Proc, destination, restore_main, restore_two_phases, rt, s3_url, start, tempdir};
use kronik_core::env::{BoxFuture, Env, Spawner};
use kronik_sched::snapshots::{self, Manifest};
use kronik_ship::{KeystoreMode, RESTORE_MARKER, Remote, ShipError, ShipState};
use tokio::runtime::Runtime;

/// Ships a node's data, destroys it, restores into an empty directory and
/// checks the restored node has the same state and runs turns.
fn ship_and_restore(remote: &Remote) {
    let src = tempdir("ship-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    p.deploy("notes");
    for i in 0..30 {
        p.send(&format!("counter/c{}", i % 4), "increment", "");
        p.send(&format!("notes/n{}", i % 3), "add", &format!("note {i}"));
    }
    p.send("notes/a.b", "add", "first actor");
    p.send("notes/aéb", "add", "second actor");
    let m = p.snapshot();
    let first = p.ship(remote, src.path());
    assert!(first.objects > 3, "{first:?}");
    // Records after the snapshot travel in the active segment.
    for i in 0..10 {
        p.send(&format!("counter/c{}", i % 4), "increment", "");
    }
    let second = p.ship(remote, src.path());
    assert!(second.objects >= 1, "{second:?}");
    assert_eq!(p.ship(remote, src.path()).objects, 0);
    let applied = p.node.applied_lsn();
    let hash = p.node.store().state_hash().unwrap();
    // The master key is never shipped: the operator keeps it apart.
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);
    drop(src);

    let dst = destination("ship-dst-", &key);
    let r = restore_main(remote, dst.path()).unwrap();
    assert_eq!(r.snapshot_lsn, m.lsn);
    assert_eq!(r.state_hash, m.state_hash);
    assert!(r.components >= 2, "{r:?}");
    let err = restore_main(remote, dst.path()).unwrap_err();
    assert!(err.to_string().contains("--force"), "{err}");

    let q = start(dst.path(), None);
    assert_eq!(q.node.applied_lsn(), applied);
    assert_eq!(q.node.store().state_hash().unwrap(), hash);
    // c0 had 8 + 3 increments; the restored node continues from there.
    assert_eq!(q.send("counter/c0", "increment", ""), "12");
    let first = q.send("notes/a.b", "list", "");
    let second = q.send("notes/aéb", "list", "");
    assert!(first.contains("first actor") && !first.contains("second actor"));
    assert!(second.contains("second actor") && !second.contains("first actor"));
}

#[test]
fn ship_destroy_and_restore_from_a_directory_bucket() {
    let bucket = tempdir("ship-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    ship_and_restore(&remote);
}

#[test]
fn a_failed_component_put_and_a_stop_after_the_segment_leave_a_working_backup() {
    let src = tempdir("ship-deploy-");
    let bucket = tempdir("ship-deploy-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.snapshot();
    p.ship(&remote, src.path());
    let before = ShipState::load(src.path()).unwrap();
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let restored_increment = || {
        let dst = destination("ship-deploy-dst-", &key);
        restore_main(&remote, dst.path()).unwrap();
        let q = start(dst.path(), None);
        q.send("counter/a", "increment", "")
    };

    p.deploy("counter-step2");
    let name = format!("{}.wasm", blake3::hash(&common::guest("counter-step2")));
    let object = bucket.path().join(format!("code/{name}.zst"));
    std::fs::create_dir(&object).unwrap();
    let env = Env::real(p.rt.handle().clone());
    let round = |stop| {
        p.rt.block_on(kronik_ship::ship_once_with_fault(
            &env,
            &remote,
            src.path(),
            "main",
            &mut ShipState::load(src.path()).unwrap(),
            &|step| {
                if stop && step == "segment" {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            },
        ))
    };
    assert!(matches!(round(false), Err(ShipError::Store(_))));
    assert_eq!(ShipState::load(src.path()).unwrap(), before);
    assert_eq!(restored_increment(), "1");

    std::fs::remove_dir(&object).unwrap();
    assert!(matches!(
        round(true),
        Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted
    ));
    let stopped = ShipState::load(src.path()).unwrap();
    assert!(stopped.code.contains(&name));
    assert_eq!(stopped.active, before.active);
    assert_eq!(restored_increment(), "2");
    p.ship(&remote, src.path());
    assert_eq!(p.ship(&remote, src.path()).objects, 0);
}

#[test]
fn a_deploy_after_the_code_listing_ships_before_its_segment() {
    let src = tempdir("ship-race-");
    let bucket = tempdir("ship-race-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.snapshot();
    let result = p.rt.block_on(kronik_ship::ship_once_with_fault(
        &Env::real(p.rt.handle().clone()),
        &remote,
        src.path(),
        "main",
        &mut ShipState::default(),
        &|step| {
            match step {
                "segment-read" => tokio::task::block_in_place(|| p.deploy("counter-step2")),
                "segment" => return Err(std::io::ErrorKind::Interrupted.into()),
                _ => {}
            }
            Ok(())
        },
    ));
    assert!(matches!(
        result,
        Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted
    ));
    let name = format!("{}.wasm", blake3::hash(&common::guest("counter-step2")));
    assert!(ShipState::load(src.path()).unwrap().code.contains(&name));
    assert!(bucket.path().join(format!("code/{name}.zst")).is_file());
    p.ship(&remote, src.path());
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let dst = destination("ship-race-dst-", &key);
    assert_eq!(restore_main(&remote, dst.path()).unwrap().components, 2);
}

#[test]
fn a_snapshot_waits_for_code_whose_deployment_left_the_log() {
    let src = tempdir("ship-snapshot-code-");
    let bucket = tempdir("ship-snapshot-code-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), Some(Duration::ZERO));
    p.deploy("counter");
    let deployed = p.node.applied_lsn();
    for _ in 0..40 {
        p.send("counter/a", "increment", "");
    }
    let snapshot = p.snapshot();
    p.age_and_compact();
    let first = p.node.log_first(p.node.storage_config().unwrap()).unwrap();
    assert!(first > deployed);

    let name = format!("{}.wasm", blake3::hash(&common::guest("counter")));
    let path = src.path().join("code").join(&name);
    let saved = src.path().join("saved");
    std::fs::rename(&path, &saved).unwrap();
    let failed = p.rt.block_on(kronik_ship::ship_once(
        &Env::real(p.rt.handle().clone()),
        &remote,
        src.path(),
        "main",
        &mut ShipState::default(),
    ));
    assert!(matches!(failed, Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound));
    assert!(!bucket.path().join("main/snapshots").exists());

    std::fs::rename(saved, path).unwrap();
    p.ship(&remote, src.path());
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let dst = destination("ship-snapshot-code-dst-", &key);
    let restored = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(restored.snapshot_lsn, snapshot.lsn);
    assert!(dst.path().join("code").join(name).is_file());
}

#[test]
fn a_failed_code_listing_or_missing_component_stops_the_round() {
    let src = tempdir("ship-list-code-");
    let bucket = tempdir("ship-list-code-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    let code = src.path().join("code");
    let saved = src.path().join("saved");
    std::fs::rename(&code, &saved).unwrap();
    let check = |kind| {
        let failed = p.rt.block_on(kronik_ship::ship_once(
            &Env::real(p.rt.handle().clone()),
            &remote,
            src.path(),
            "main",
            &mut ShipState::default(),
        ));
        assert!(matches!(failed, Err(ShipError::Io(e)) if e.kind() == kind));
        assert!(bucket_starts(&p.rt, &remote).is_empty());
    };
    std::fs::write(&code, b"not a directory").unwrap();
    check(std::io::ErrorKind::NotADirectory);
    std::fs::remove_file(&code).unwrap();
    std::fs::create_dir(&code).unwrap();
    let path = code.join(format!("{}.wasm", blake3::hash(&common::guest("counter"))));
    std::fs::create_dir(&path).unwrap();
    check(std::io::ErrorKind::IsADirectory);
    std::fs::remove_dir(path).unwrap();
    check(std::io::ErrorKind::NotFound);
    std::fs::remove_dir(&code).unwrap();
    std::fs::rename(saved, code).unwrap();
    p.ship(&remote, src.path());
    assert_eq!(bucket_starts(&p.rt, &remote), [1]);
}

/// The start LSNs of the bucket's segments, ascending.
fn bucket_starts(rt: &Runtime, remote: &Remote) -> Vec<u64> {
    let (names, _) = rt.block_on(remote.list("main/segments")).unwrap();
    let mut starts: Vec<u64> = names
        .iter()
        .filter_map(|n| n.strip_suffix(".seg.zst")?.parse().ok())
        .collect();
    starts.sort_unstable();
    starts
}

/// Older shippers could upload a snapshot taken after the round read the
/// log. Restore must take the newest snapshot the staged log
/// reaches and name the ones it skipped without fetching their manifests
/// (m6-storage §6 step 2).
fn restore_covered_snapshot(remote: &Remote) {
    let src = tempdir("ship-covered-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    let mut count = 0;
    for _ in 0..3 {
        count = p.send("counter/a", "increment", "").parse().unwrap();
    }
    let old = p.snapshot();
    p.ship(remote, src.path());

    // Roll the log into a segment after the snapshot's marker: that segment
    // holds every record the snapshot does not.
    let log = src.path().join("branches/main/log");
    let mut sent = 0;
    while kronik_log::segment_starts(&log)
        .unwrap()
        .last()
        .copied()
        .unwrap_or(0)
        <= old.lsn
    {
        count = p.send("counter/a", "increment", "").parse().unwrap();
        sent += 1;
        assert!(sent < 1000, "the log never rolled past lsn {}", old.lsn);
    }
    let new = p.snapshot();
    p.ship(remote, src.path());
    let starts = bucket_starts(&p.rt, remote);
    let next = starts
        .iter()
        .position(|s| *s > old.lsn)
        .expect("no segment after the old snapshot");
    let through = starts[next] - 1;
    assert!(
        new.lsn > through,
        "the new snapshot at {} is covered by the log through {through}",
        new.lsn
    );
    // Both snapshots are covered. Restore installs the newest one.
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let complete = destination("ship-complete-dst-", &key);
    let report = restore_main(remote, complete.path()).unwrap();
    assert_eq!(report.snapshot_lsn, new.lsn, "{report:?}");
    assert_eq!(report.state_hash, new.state_hash);
    assert!(report.snapshots_skipped.is_empty(), "{report:?}");

    // Simulate the lost round: the segments holding the records after the
    // old snapshot are not in the bucket, the rest of it and both snapshots
    // are.
    for s in &starts[next..] {
        p.rt.block_on(remote.delete_object(&format!(
            "main/segments/{}.zst",
            kronik_log::segment_name(*s)
        )))
        .unwrap();
    }
    // Reading the newer manifest would now fail the restore. Its directory
    // alone must suffice to report the skipped LSN (#1816).
    p.rt.block_on(remote.put(
        &format!("main/snapshots/{:020}/manifest.json", new.lsn),
        b"{".to_vec(),
    ))
    .unwrap();
    let partial = new.lsn + 1;
    p.rt.block_on(remote.put(
        &format!("main/snapshots/{partial:020}/state.db.zst"),
        Vec::new(),
    ))
    .unwrap();
    drop(p);

    let dst = destination("ship-covered-dst-", &key);
    let report = restore_main(remote, dst.path()).unwrap();
    assert_eq!(report.snapshot_lsn, old.lsn, "{report:?}");
    assert_eq!(report.state_hash, old.state_hash);
    assert_eq!(report.log_last_lsn, through, "{report:?}");
    assert_eq!(report.snapshots_skipped, [new.lsn, partial], "{report:?}");
    assert_eq!(report.log_first_lsn, starts[0], "{report:?}");

    // The installation is one the daemon starts, and it applied exactly the
    // log the bucket held (the turn that rolled the segment is in the log the
    // bucket lost).
    let q = start(dst.path(), None);
    assert_eq!(q.node.applied_lsn(), through);
    assert_eq!(q.send("counter/a", "increment", ""), count.to_string());
}

#[test]
fn restore_keeps_the_snapshot_the_bucket_log_reaches() {
    let bucket = tempdir("ship-covered-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    restore_covered_snapshot(&remote);
}

#[test]
fn restore_keeps_the_snapshot_the_bucket_log_reaches_on_s3() {
    let Some(url) = s3_url() else {
        return;
    };
    let url = format!(
        "{}/covered-{}",
        url.trim_end_matches('/'),
        std::process::id()
    );
    let endpoint = std::env::var("KRONIK_TEST_S3_ENDPOINT").ok();
    let remote = Remote::open(&url, endpoint.as_deref()).unwrap();
    restore_covered_snapshot(&remote);
}

/// A switch after the newest covered snapshot needs the earlier snapshot
/// from which the restored node can rebuild the shadow (m13-rebase §6).
#[test]
fn restore_keeps_the_snapshot_needed_by_a_later_rebase() {
    let bucket = tempdir("ship-rebase-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-rebase-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    let original = p.node.deployed("counter").unwrap();
    let old = p.snapshot();
    let base_lsn = p.node.applied_lsn();
    p.deploy("counter-step2");
    let new = p.snapshot();
    assert!(old.lsn <= base_lsn && base_lsn < new.lsn);
    p.rt.block_on(async {
        let owner = || p.node.local_operator_authority().unwrap();
        let id = "r-restore";
        p.node.rebase_prepare(id, base_lsn, owner()).await.unwrap();
        let pause = p
            .node
            .rebase_pause(Duration::from_secs(5), owner())
            .await
            .unwrap();
        let through = p.node.applied_lsn();
        let switch = kronik_proto::log::v1::RebaseSwitch {
            base_lsn,
            rolled_back_epoch: p.node.epoch(),
            verified_through_lsn: through,
            ..Default::default()
        };
        p.node
            .rebase_switch(
                pause,
                id,
                switch,
                vec![original],
                through,
                common::audit(),
                owner(),
            )
            .await
            .unwrap();
    });
    p.ship(&remote, src.path());
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-rebase-dst-", &key);
    let report = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(report.snapshot_lsn, new.lsn);
    assert!(report.snapshots_skipped.is_empty());
    let installed = kronik_sched::snapshots::list(dst.path(), "main");
    assert!(installed.iter().any(|(_, m)| m == &old));
    let q = start(dst.path(), None);
    assert_eq!(q.send("counter/a", "increment", ""), "1");
}

/// A covered manifest the bucket cannot serve intact — a corrupt
/// byte, a failed GET — fails the restore instead of silently installing the
/// previous snapshot: the restored `snapshot_lsn` would regress exactly when
/// the bucket is degraded, the moment an operator most needs to know. Only a
/// manifest that is gone (retention deletes it first) is skipped, which the
/// next test covers.
#[test]
fn restore_fails_when_a_listed_manifest_cannot_be_read() {
    let bucket = tempdir("ship-corrupt-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-corrupt-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    for _ in 0..3 {
        p.send("counter/a", "increment", "");
    }
    let old = p.snapshot();
    p.ship(&remote, src.path());
    p.send("counter/a", "increment", "");
    let new = p.snapshot();
    p.ship(&remote, src.path());
    p.rt.block_on(remote.put(
        &format!("main/snapshots/{:020}/manifest.json", new.lsn),
        b"{".to_vec(),
    ))
    .unwrap();
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-corrupt-dst-", &key);
    let e = restore_main(&remote, dst.path()).unwrap_err();
    assert!(
        e.to_string()
            .contains(&format!("the manifest of snapshot {:020}", new.lsn)),
        "{e}"
    );
    assert!(new.lsn > old.lsn);
    assert!(!dst.path().join("branches").exists());
}

/// A manifest the listing names but the store no longer holds is skipped as
/// absent, as today: retention deletes a snapshot's manifest first, so a
/// half-deleted snapshot must not stop a restore from the older one, and the
/// complete log replays the newer records anyway.
#[test]
fn restore_proceeds_when_the_newest_manifest_is_gone() {
    let bucket = tempdir("ship-gone-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-gone-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    for _ in 0..3 {
        p.send("counter/a", "increment", "");
    }
    let old = p.snapshot();
    p.ship(&remote, src.path());
    let count: u64 = p.send("counter/a", "increment", "").parse().unwrap();
    let new = p.snapshot();
    p.ship(&remote, src.path());
    // Retention's order: the manifest goes first, the files follow.
    p.rt.block_on(remote.delete_object(&format!("main/snapshots/{:020}/manifest.json", new.lsn)))
        .unwrap();
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-gone-dst-", &key);
    let report = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(report.snapshot_lsn, old.lsn, "{report:?}");
    assert!(report.snapshots_skipped.is_empty(), "{report:?}");

    // The log is complete, so the daemon starts and replays past the
    // snapshot the restore could not use.
    let q = start(dst.path(), None);
    assert_eq!(
        q.send("counter/a", "increment", ""),
        (count + 1).to_string()
    );
}

/// Without an older snapshot the log reaches, restore writes nothing: a
/// bucket missing the segments after its only snapshot has lost records,
/// and installing that snapshot produces a directory `kronik serve`
/// refuses.
#[test]
fn restore_refuses_a_bucket_whose_log_reaches_no_snapshot() {
    let bucket = tempdir("ship-uncovered-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-uncovered-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    let only = p.snapshot();
    p.ship(&remote, src.path());
    for s in bucket_starts(&p.rt, &remote) {
        p.rt.block_on(remote.delete_object(&format!(
            "main/segments/{}.zst",
            kronik_log::segment_name(s)
        )))
        .unwrap();
    }
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-uncovered-dst-", &key);
    let err = restore_main(&remote, dst.path()).unwrap_err();
    assert!(matches!(err, ShipError::LogShort(_)), "{err:?}");
    let text = err.to_string();
    assert!(text.contains("lsn 0"), "{text}");
    assert!(text.contains(&only.lsn.to_string()), "{text}");
    assert!(
        !dst.path().join("branches/main/state.db").exists(),
        "{text}"
    );
}

/// The applied LSN and the state hash of a node.
fn state(p: &Proc) -> (u64, String) {
    (p.node.applied_lsn(), p.node.store().state_hash().unwrap())
}

/// `n` turns of `counter/a`; 12 or 13 fill a segment.
fn turns(p: &Proc, n: usize) {
    for _ in 0..n {
        p.send("counter/a", "increment", "");
    }
}

/// The bucket's object for the segment that starts at `start`.
fn segment_object(bucket: &Path, start: u64) -> std::path::PathBuf {
    let name = kronik_log::segment_name(start);
    bucket.join(format!("main/segments/{name}.zst"))
}

/// The bucket lacks a closed segment after the snapshot, which the first
/// start would refuse. The restore refuses it before it replaces anything: a
/// forced one leaves a directory that starts and serves its own state. With
/// the segment back, the same restore installs the source's (#1989).
#[test]
fn a_forced_restore_of_a_log_with_a_hole_leaves_the_directory_as_it_was() {
    let bucket = tempdir("ship-hole-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-hole-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    let snapshot = p.snapshot().lsn;
    turns(&p, 40);
    p.ship(&remote, src.path());
    let source = state(&p);
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-hole-dst-", &key);
    restore_main(&remote, dst.path()).unwrap();
    let q = start(dst.path(), None);
    assert_eq!(q.send("counter/a", "increment", ""), "41");
    let own = state(&q);
    drop(q);

    let segments = bucket_segments(bucket.path());
    let (missing, next) = (segments[1], segments[2]);
    assert!(snapshot < missing && segments.len() > 3, "{segments:?}");
    let object = segment_object(bucket.path(), missing);
    let content = std::fs::read(&object).unwrap();
    std::fs::remove_file(&object).unwrap();
    let files = || {
        let state_db = dst.path().join("branches/main/state.db");
        (live_trees(dst.path()), std::fs::read(state_db).unwrap())
    };
    let forced = || {
        restore_two_phases(
            &rt(),
            &remote,
            dst.path(),
            true,
            &Default::default(),
            KeystoreMode::Require,
        )
    };
    let before = files();
    let err = forced().expect_err("the hole was installed");
    let lsns = format!("starts at lsn {next}, expected {missing}");
    assert!(err.to_string().contains(&lsns), "{err}");
    assert!(files() == before, "the refusal changed the directory");
    assert!(!dst.path().join(".restore").exists());
    let q = start(dst.path(), None);
    assert_eq!(state(&q), own);
    assert_eq!(q.send("counter/a", "increment", ""), "42");
    drop(q);

    std::fs::write(object, content).unwrap();
    let report = forced().unwrap();
    assert_eq!(report.snapshot_lsn, snapshot);
    assert_eq!(report.log_last_lsn, source.0);
    let q = start(dst.path(), None);
    assert_eq!(state(&q), source);
    assert_eq!(q.send("counter/a", "increment", ""), "41");
}

/// The first start reads the log from the snapshot on, so it accepts a hole
/// or an overlap before that. But the daemon's secret inventory reads all of
/// the log, and without it every read fails, so the restore refuses both. It
/// accepts a log whose first segments are gone, as retention leaves it
/// (#1989).
#[test]
fn a_restore_refuses_a_break_before_its_snapshot_but_not_a_compacted_log() {
    let bucket = tempdir("ship-break-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-break-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    turns(&p, 40);
    let snapshot = p.snapshot().lsn;
    p.ship(&remote, src.path());
    let source = state(&p);
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let segments = bucket_segments(bucket.path());
    let (first, second, third) = (segments[0], segments[1], segments[2]);
    assert!(third <= snapshot, "{segments:?}");
    let check_restore = |remote: &Remote, data: &Path, expected_first| {
        let report = restore_main(remote, data).unwrap();
        assert_eq!(report.log_first_lsn, expected_first);
        assert_eq!(report.snapshot_lsn, snapshot);
        assert_eq!(report.log_last_lsn, source.0);
        let recovered = start(data, None);
        assert_eq!(log_first(&recovered), expected_first);
        assert_eq!(state(&recovered), source);
    };
    check_restore(&remote, destination("ship-drill-", &key).path(), first);

    let dst = destination("ship-break-dst-", &key);
    let refused = |found: u64, expected: u64| {
        let err = restore_main(&remote, dst.path()).expect_err("the break was installed");
        assert!(matches!(err, ShipError::LogShort(_)), "{err:?}");
        let lsns = format!("starts at lsn {found}, expected {expected}");
        assert!(err.to_string().contains(&lsns), "{err}");
        assert!(!dst.path().join("branches").exists(), "{err}");
    };

    let packed = std::fs::read(segment_object(bucket.path(), second)).unwrap();
    let segment = zstd::decode_all(packed.as_slice()).unwrap();
    let inside = second + 1;
    let mut overlap = kronik_log::segment_header("main", inside);
    kronik_log::scan_segment_image(&segment, "main", second, inside, u64::MAX, false, |c| {
        kronik_log::encode_entry(c.lsn, &c.record, &mut overlap);
        Ok::<_, kronik_log::LogError>(())
    })
    .unwrap();
    let packed = zstd::encode_all(overlap.as_slice(), 3).unwrap();
    std::fs::write(segment_object(bucket.path(), inside), packed).unwrap();
    refused(inside, third);

    let copy = tempdir("ship-salvage-");
    kronik_store::snapshot::copy_tree(bucket.path(), copy.path()).unwrap();
    let keep = *segments.iter().rfind(|&&s| s <= snapshot + 1).unwrap();
    for s in bucket_segments(copy.path()) {
        if s < keep {
            std::fs::remove_file(segment_object(copy.path(), s)).unwrap();
        }
    }
    let trimmed = Remote::open(&format!("file://{}", copy.path().display()), None).unwrap();
    check_restore(&trimmed, destination("ship-trimmed-", &key).path(), keep);

    std::fs::remove_file(segment_object(bucket.path(), inside)).unwrap();

    std::fs::remove_file(segment_object(bucket.path(), second)).unwrap();
    refused(third, second);

    std::fs::remove_file(segment_object(bucket.path(), first)).unwrap();
    check_restore(&remote, dst.path(), third);
}

/// A restore interrupted before the staged files are fsynced, or before the
/// new `state.db` is renamed into place, leaves the previous file (not a
/// short replacement). The restore marker is durable before that rename.
/// Nothing of the staging directory is left behind, and the restore can run
/// again with `--force`.
#[test]
fn an_interrupted_restore_leaves_a_consistent_directory() {
    let bucket = tempdir("ship-int-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-int-src-");
    let p = start(src.path(), None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    p.snapshot();
    p.ship(&remote, src.path());
    let hash = p.node.store().state_hash().unwrap();
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-int-dst-", &key);
    let rt = rt();
    let run_from = |remote: &Remote, force: bool, at: Option<&'static str>| {
        rt.block_on(kronik_ship::restore(
            remote,
            dst.path(),
            "main",
            force,
            &Env::real(rt.handle().clone()),
            &Default::default(),
            KeystoreMode::Require,
            false,
            &|step| match at {
                Some(s) if s == step => Err(std::io::Error::other(format!("injected at {step}"))),
                _ => Ok(()),
            },
        ))
    };
    let run = |force: bool, at: Option<&'static str>| run_from(&remote, force, at);
    let report = run(false, None).unwrap();
    let state = dst.path().join("branches/main/state.db");
    let marker = dst.path().join("branches/main").join(RESTORE_MARKER);
    let through = |when: &str| -> u64 {
        let body = std::fs::read(&marker).unwrap_or_else(|e| panic!("{when}: no marker: {e}"));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        v["through_lsn"].as_u64().unwrap()
    };
    let want = through("restore");
    assert!(want >= report.snapshot_lsn, "{want}");
    let good = vec![0xABu8; 64];
    let gone = tempdir("ship-int-gone-");
    let unreachable =
        Remote::open(&format!("file://{}/gone", gone.path().display()), None).unwrap();
    for step in [
        "sync",
        "state",
        "log",
        "log-aside",
        "sql",
        "sql-aside",
        "snapshot",
        "snapshot-aside",
        "code",
        "keys",
        "secrets.db",
        "commit",
        "committed",
    ] {
        // As `kronik serve` leaves it after recording the restore.
        std::fs::remove_file(&marker).unwrap();
        std::fs::write(&state, &good).unwrap();
        let trees = live_trees(dst.path());
        let err = run(true, Some(step)).unwrap_err();
        assert!(err.to_string().contains("injected"), "{step}: {err}");
        // Until the staged log has taken its name, the directory is the one
        // that served; after it, it is not (#1532).
        if matches!(step, "sync" | "state" | "log" | "log-aside") {
            assert!(matches!(err, ShipError::Io(_)), "{step}: {err:?}");
        } else {
            assert!(matches!(err, ShipError::Replaced(_)), "{step}: {err:?}");
        }
        // A tree moved aside and not replaced is put back (#1372), and a
        // retry that cannot reach the bucket does not lose it.
        if step.ends_with("-aside") {
            assert_eq!(live_trees(dst.path()), trees, "{step}");
            assert!(run_from(&unreachable, true, None).is_err(), "{step}");
            assert_eq!(live_trees(dst.path()), trees, "{step}");
        }
        // Before the rename, the previous file is still the one readers open.
        // "committed" is after the install, so the restored file is in place.
        if step == "committed" {
            assert_ne!(std::fs::read(&state).unwrap(), good, "{step}");
        } else {
            assert_eq!(std::fs::read(&state).unwrap(), good, "{step}");
        }
        if matches!(step, "commit" | "committed") {
            assert_eq!(through(step), want, "{step}");
        }
        assert!(!dst.path().join(".restore").exists(), "{step}: stage left");
        // The previous state.db is still there, so the retry needs --force.
        run(true, None).unwrap();
        assert!(state.exists(), "{step}");
        through(step);
    }
    // A tree that cannot be put back stays in the stage, the only copy, and
    // the error says so; so does the next restore while it still cannot
    // (#1532). Once it can, that restore puts the tree back first.
    let trees = live_trees(dst.path());
    let blocked = dst.path().join(".restore/previous/..%2Fblocked");
    let block = |step: &str| -> std::io::Result<()> {
        if step == "sql-aside" {
            std::fs::create_dir_all(&blocked)?;
            return Err(std::io::Error::other("injected at sql-aside"));
        }
        Ok(())
    };
    let err = rt
        .block_on(kronik_ship::restore(
            &remote,
            dst.path(),
            "main",
            true,
            &Env::real(rt.handle().clone()),
            &Default::default(),
            KeystoreMode::Require,
            false,
            &block,
        ))
        .unwrap_err();
    assert!(matches!(err, ShipError::KeptAside(_)), "{err:?}");
    assert!(err.to_string().contains(".restore/previous"), "{err}");
    let err = run(true, None).unwrap_err();
    assert!(matches!(err, ShipError::KeptAside(_)), "{err:?}");
    std::fs::remove_dir(&blocked).unwrap();
    run(true, None).unwrap();
    assert_eq!(live_trees(dst.path()), trees);
    // A kill between moving the log aside and replacing it leaves the only
    // copy in the stage: the next restore puts it back before it deletes the
    // stage.
    let trees = live_trees(dst.path());
    let aside = dst.path().join(".restore/previous");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::rename(
        dst.path().join("branches/main/log"),
        aside.join("branches%2Fmain%2Flog"),
    )
    .unwrap();
    assert!(run(true, Some("sync")).is_err());
    assert_eq!(live_trees(dst.path()), trees);
    assert!(!dst.path().join(".restore").exists());
    let q = start(dst.path(), None);
    assert_eq!(q.node.store().state_hash().unwrap(), hash);
    assert_eq!(q.send("counter/a", "increment", ""), "2");
}

/// Every file of the restored log, actor databases and snapshots, by path.
fn live_trees(data: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    for tree in ["branches/main/log", "branches/main/sql", "snapshots/main"] {
        walk(&data.join(tree), &mut out);
    }
    out.sort();
    assert!(!out.is_empty());
    out
}

#[test]
fn ship_destroy_and_restore_from_s3() {
    let Some(url) = s3_url() else {
        return;
    };
    let endpoint = std::env::var("KRONIK_TEST_S3_ENDPOINT").ok();
    let remote = Remote::open(&url, endpoint.as_deref()).unwrap();
    ship_and_restore(&remote);
}

fn interrupt_compacted_log(remote: &Remote) {
    let src = tempdir("ship-gap-");
    let p = start(src.path(), Some(Duration::ZERO));
    p.deploy("counter");
    let old = p.snapshot();
    turns(&p, 30);
    p.ship(remote, src.path());
    let before = state(&p);
    let starts = bucket_starts(&p.rt, remote);
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let check_restore = |snapshot, expected: &(u64, String)| {
        let dst = destination("ship-gap-dst-", &key);
        let report = restore_main(remote, dst.path()).unwrap();
        assert_eq!(report.snapshot_lsn, snapshot);
        assert_eq!(report.log_last_lsn, expected.0);
        assert_eq!(&state(&start(dst.path(), None)), expected);
    };
    check_restore(old.lsn, &before);

    turns(&p, 60);
    let new = p.snapshot();
    p.age_and_compact();
    assert!(log_first(&p) > before.0 + 1);
    let after = state(&p);
    let interrupt = |stop| {
        let result = p.rt.block_on(kronik_ship::ship_once_with_fault(
            &Env::real(p.rt.handle().clone()),
            remote,
            src.path(),
            "main",
            &mut ShipState::load(src.path()).unwrap(),
            &|step| {
                if step == stop {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            },
        ));
        assert!(
            matches!(result, Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted)
        );
    };
    interrupt("segment");
    check_restore(old.lsn, &before);

    assert!(starts.len() >= 3);
    for start in starts {
        let name = format!("main/segments/{}.zst", kronik_log::segment_name(start));
        let saved = p.rt.block_on(remote.get(&name)).unwrap();
        p.rt.block_on(remote.delete_object(&name)).unwrap();
        let dst = destination("ship-gap-hole-", &key);
        assert!(matches!(
            restore_main(remote, dst.path()),
            Err(ShipError::LogShort(_))
        ));
        p.rt.block_on(remote.put(&name, saved)).unwrap();
    }

    interrupt("snapshot");
    check_restore(old.lsn, &before);
    interrupt("segment-delete");
    check_restore(new.lsn, &after);
    p.ship(remote, src.path());
    let local = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert_eq!(bucket_starts(&p.rt, remote), local);
    let (files, _) = p.rt.block_on(remote.list("main")).unwrap();
    assert!(!files.iter().any(|f| f == "segment-window.json"));
    assert_eq!(
        p.ship(remote, src.path()),
        kronik_ship::ShipReport::default()
    );
    check_restore(new.lsn, &after);
}

#[test]
fn interrupted_catchup_after_compaction_keeps_a_working_backup() {
    let bucket = tempdir("ship-gap-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    interrupt_compacted_log(&remote);
}

#[test]
fn interrupted_catchup_after_compaction_keeps_a_working_backup_on_s3() {
    let Some(url) = s3_url() else {
        return;
    };
    let url = format!("{}/gap-{}", url.trim_end_matches('/'), std::process::id());
    let endpoint = std::env::var("KRONIK_TEST_S3_ENDPOINT").ok();
    let remote = Remote::open(&url, endpoint.as_deref()).unwrap();
    interrupt_compacted_log(&remote);
}

#[test]
fn a_failed_manifest_put_and_each_interrupted_prefix_delete_leave_a_restorable_bucket() {
    let src = tempdir("ship-prefix-");
    let bucket = tempdir("ship-prefix-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), Some(Duration::ZERO));
    p.deploy("counter");
    let old = p.snapshot();
    turns(&p, 60);
    p.ship(&remote, src.path());
    let before = bucket_segments(bucket.path());
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();

    let new = p.snapshot();
    p.age_and_compact();
    let first = log_first(&p);
    let expired = before.partition_point(|&s| s < first);
    assert!(expired >= 2 && before[1] > old.lsn + 1, "{before:?}");
    let expected = state(&p);
    let check_restore = |snapshot| {
        let dst = destination("ship-prefix-dst-", &key);
        let report = restore_main(&remote, dst.path()).unwrap();
        assert_eq!(report.snapshot_lsn, snapshot);
        assert_eq!(report.log_last_lsn, expected.0);
        assert_eq!(state(&start(dst.path(), None)), expected);
    };
    let env = Env::real(p.rt.handle().clone());
    let round = || {
        p.rt.block_on(kronik_ship::ship_once_with_fault(
            &env,
            &remote,
            src.path(),
            "main",
            &mut ShipState::load(src.path()).unwrap(),
            &|step| match step {
                "segment-delete" => Err(std::io::Error::other("interrupted")),
                _ => Ok(()),
            },
        ))
    };

    let replacement = bucket
        .path()
        .join(format!("main/snapshots/{:020}", new.lsn));
    let manifest = replacement.join("manifest.json");
    std::fs::create_dir_all(&manifest).unwrap();
    let failed = round();
    assert!(matches!(failed, Err(ShipError::Store(_))), "{failed:?}");
    assert!(replacement.join("state.db.zst").is_file());
    std::fs::remove_dir(&manifest).unwrap();
    let starts = bucket_segments(bucket.path());
    assert!(starts.starts_with(&before));
    check_restore(old.lsn);

    let local = src.path().join(format!("snapshots/main/{:020}", new.lsn));
    let aside = src.path().join("aside");
    std::fs::rename(&local, &aside).unwrap();
    assert!(round().is_err());
    assert_eq!(bucket_segments(bucket.path()), starts);
    check_restore(old.lsn);
    std::fs::rename(&aside, &local).unwrap();

    for removed in 1..=expired {
        let stopped = round().unwrap_err();
        assert!(matches!(stopped, ShipError::Io(e) if e.to_string() == "interrupted"));
        assert_eq!(bucket_segments(bucket.path()), &starts[removed..]);
        check_restore(new.lsn);
    }
    p.ship(&remote, src.path());
    let local = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert_eq!(bucket_segments(bucket.path()), local);
    assert_eq!(p.ship(&remote, src.path()).deleted, 0);
    check_restore(new.lsn);
}

#[test]
fn a_damaged_actor_database_keeps_the_previous_backup_and_its_log() {
    let src = tempdir("ship-damaged-");
    let bucket = tempdir("ship-damaged-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), Some(Duration::ZERO));
    p.deploy("notes");
    p.deploy("counter");
    p.send("notes/a", "add", "first");
    let old = p.snapshot();
    turns(&p, 40);
    p.send("notes/a", "add", "later");
    p.ship(&remote, src.path());
    let before = bucket_segments(bucket.path());
    let new = p.snapshot();
    p.age_and_compact();
    let latest = p.snapshot();
    assert!(log_first(&p) > old.lsn + 1);
    assert!(p.node.snapshots().unwrap().iter().all(|m| m.lsn != old.lsn));

    let file = new
        .files
        .iter()
        .find(|f| f.path.starts_with("sql/"))
        .unwrap();
    let local = src.path().join(format!("snapshots/main/{:020}", new.lsn));
    let path = local.join(&file.path);
    let original = std::fs::read(&path).unwrap();
    let mut corrupt = original.clone();
    corrupt[0] ^= 1;
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let check_restore = |lsn| {
        let dst = destination("ship-damaged-dst-", &key);
        assert_eq!(restore_main(&remote, dst.path()).unwrap().snapshot_lsn, lsn);
        assert_eq!(state(&start(dst.path(), None)), state(&p));
    };
    for damaged in [&original[..original.len() - 1], &corrupt[..]] {
        std::fs::write(&path, damaged).unwrap();
        let mut shipped = ShipState::load(src.path()).unwrap();
        let result = p.rt.block_on(kronik_ship::ship_once(
            &Env::real(p.rt.handle().clone()),
            &remote,
            src.path(),
            "main",
            &mut shipped,
        ));
        assert!(
            matches!(&result, Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData),
            "{result:?}"
        );
        assert_eq!(shipped.snapshots, [old.lsn].into());
        assert_eq!(
            ShipState::load(src.path()).unwrap().snapshots,
            shipped.snapshots
        );
        let manifest = format!("main/snapshots/{:020}/manifest.json", new.lsn);
        assert!(!bucket.path().join(manifest).exists());
        assert!(bucket_segments(bucket.path()).starts_with(&before));
        check_restore(old.lsn);
    }

    std::fs::write(path, original).unwrap();
    p.ship(&remote, src.path());
    assert_eq!(bucket_first(bucket.path()), log_first(&p));
    assert!(snapshot_objects(&p.rt, &remote, old.lsn).is_empty());
    check_restore(latest.lsn);
}

fn replace_erased_head(remote: &Remote, legacy: bool) {
    let src = tempdir("ship-erased-");
    let data = src.path();
    let p = start(data, None);
    p.deploy("notes");
    p.send("notes/n", "add", "keep");
    let mut note = common::message("add", "");
    note.body = Some(kronik_proto::log::v1::Sealable::new_plain(
        Some("user:1".into()),
        b"of user:1".to_vec(),
    ));
    let owner = || p.node.local_operator_authority().unwrap();
    let turn =
        p.rt.block_on(p.node.send(
            kronik_core::ids::ActorRef::parse("notes/n").unwrap(),
            note,
            common::audit(),
            false,
            owner(),
        ))
        .unwrap()
        .unwrap();
    assert!(turn.committed());
    let notes = kronik_store::sql::actor_file(Path::new("sql"), "notes/n");
    let before = p.snapshot();
    let root = snapshots::snapshots_dir(data, "main");
    let older = data.join("older.db");
    std::fs::copy(
        root.join(format!("{:020}", before.lsn)).join(&notes),
        &older,
    )
    .unwrap();
    p.rt.block_on(
        p.node
            .erase_subject("user:1", common::audit(), false, owner()),
    )
    .unwrap();
    p.rt.block_on(p.node.store().applied.wait(p.node.committed_head()));
    let applied = p.node.applied_lsn();
    let (clean, _) = snapshots::list(data, "main").pop().unwrap();
    let head = erased_head::install(&clean, &older, applied);
    let mut stale = p.node.snapshots().unwrap().pop().unwrap();
    let mut obsolete = stale
        .files
        .iter()
        .find(|f| Path::new(&f.path) == notes)
        .unwrap()
        .clone();
    obsolete.path = "sql/ab/obsolete.db".into();
    std::fs::create_dir_all(head.join("sql/ab")).unwrap();
    std::fs::copy(&older, head.join(&obsolete.path)).unwrap();
    stale.files.push(obsolete);
    std::fs::write(
        head.join("manifest.json"),
        serde_json::to_vec_pretty(&stale).unwrap(),
    )
    .unwrap();

    let base = format!("main/snapshots/{applied:020}");
    let rows = || {
        let object = format!("{base}/{}.zst", notes.display());
        let bytes = p.rt.block_on(remote.get(&object)).unwrap();
        let db = data.join("remote.db");
        std::fs::write(&db, zstd::decode_all(&bytes[..]).unwrap()).unwrap();
        erased_head::user_rows_at(&db)
    };
    let shipped = |m| ShipState::load(data).unwrap().snapshot_shipped(m);
    p.ship(remote, data);
    assert!(shipped(&stale));
    assert_eq!(rows(), 1);
    if legacy {
        let mut state = serde_json::to_value(ShipState::load(data).unwrap()).unwrap();
        state
            .as_object_mut()
            .unwrap()
            .remove("snapshot_manifests_v1");
        std::fs::write(data.join("ship.json"), serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(!shipped(&stale));
    }
    let repaired = p.snapshot();
    assert_eq!(repaired.lsn, applied);
    assert!(!shipped(&repaired));
    assert_eq!(erased_head::user_rows_at(&head.join(&notes)), 0);

    let key = std::fs::read(data.join("keys/master.key")).unwrap();
    for stop in ["snapshot-manifest-delete", "snapshot-published"] {
        let err =
            p.rt.block_on(kronik_ship::ship_once_with_fault(
                &Env::real(p.rt.handle().clone()),
                remote,
                data,
                "main",
                &mut ShipState::load(data).unwrap(),
                &|step| {
                    if step == stop {
                        return Err(std::io::Error::other("interrupted"));
                    }
                    Ok(())
                },
            ))
            .unwrap_err();
        assert!(matches!(err, ShipError::Io(e) if e.to_string() == "interrupted"));
        assert!(!shipped(&repaired));
        assert!(
            snapshot_objects(&p.rt, remote, applied).contains(&"sql/ab/obsolete.db.zst".into())
        );
        let dst = destination("ship-erased-dst-", &key);
        assert_eq!(
            restore_main(remote, dst.path()).unwrap().snapshot_lsn,
            applied
        );
        let restored = start(dst.path(), None).send("notes/n", "list", "");
        assert!(
            restored.contains("keep") && !restored.contains("of user:1"),
            "{restored}"
        );
    }
    p.ship(remote, data);
    assert!(shipped(&repaired));
    assert!(!shipped(&stale));
    assert_eq!(rows(), 0);
    let objects = snapshot_objects(&p.rt, remote, applied);
    assert_eq!(objects.len(), repaired.files.len() + 1, "{objects:?}");
    assert!(!objects.contains(&"sql/ab/obsolete.db.zst".into()));
    assert_eq!(p.ship(remote, data), kronik_ship::ShipReport::default());
}

#[test]
fn a_same_lsn_repair_replaces_the_remote_actor_database() {
    let bucket = tempdir("ship-erased-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    replace_erased_head(&remote, false);
}

#[test]
fn a_same_lsn_repair_migrates_legacy_shipping_state_on_s3() {
    let Some(url) = s3_url() else {
        return;
    };
    let url = format!(
        "{}/replace-{}",
        url.trim_end_matches('/'),
        std::process::id()
    );
    let endpoint = std::env::var("KRONIK_TEST_S3_ENDPOINT").ok();
    let remote = Remote::open(&url, endpoint.as_deref()).unwrap();
    replace_erased_head(&remote, true);
}

#[test]
fn a_manifest_changed_after_listing_is_not_published() {
    let src = tempdir("ship-manifest-");
    let bucket = tempdir("ship-manifest-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    let mut snapshot = p.snapshot();
    let path = src
        .path()
        .join(format!("snapshots/main/{:020}/manifest.json", snapshot.lsn));
    snapshot.files[0].size += 1;
    let result = p.rt.block_on(kronik_ship::ship_once_with_fault(
        &Env::real(p.rt.handle().clone()),
        &remote,
        src.path(),
        "main",
        &mut ShipState::default(),
        &|step| {
            if step == "segment" {
                std::fs::write(&path, serde_json::to_vec(&snapshot)?)?;
            }
            Ok(())
        },
    ));
    assert!(matches!(result, Err(ShipError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData));
    assert!(ShipState::load(src.path()).unwrap().snapshots.is_empty());
    let files = snapshot_objects(&p.rt, &remote, snapshot.lsn);
    assert!(!files.iter().any(|name| name == "manifest.json"));
}

#[test]
fn retention_deletes_remote_segments_and_snapshots() {
    let src = tempdir("ship-ret-");
    let bucket = tempdir("ship-ret-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), Some(Duration::ZERO));
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    p.ship(&remote, src.path());
    let remote_segments = || {
        std::fs::read_dir(bucket.path().join("main/segments"))
            .unwrap()
            .count()
    };
    let shipped = remote_segments();
    assert!(shipped > 3, "{shipped}");
    // Snapshots compact the log (history zero) and prune to two kept.
    for _ in 0..3 {
        p.send("counter/k0", "increment", "");
        p.snapshot();
    }
    let report = p.ship(&remote, src.path());
    assert!(report.deleted > 0, "{report:?}");
    let local = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert_eq!(remote_segments(), local.len());
    let remote_snapshots: Vec<_> = std::fs::read_dir(bucket.path().join("main/snapshots"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().join("manifest.json").exists())
        .collect();
    assert_eq!(remote_snapshots.len(), p.node.snapshots().unwrap().len());
}

// -------------------------------------------------------------------------
// Restore onto a log that retention compacted past an idle SQL actor. An
// actor database's applied LSN is where its last change was; a snapshot
// takes the actor databases as they are when it is taken, before the
// retention pass that follows it raises them (and before it deletes the log
// below the snapshot). So the newest snapshot in a bucket, whose log starts
// where retention left it, can hold an actor database that says "6" while the
// log starts at "30". The restore copies the snapshot as it is; the first
// start must still work.
//
// With a `history` longer than the time between snapshots, a node that has
// the raise in its retention pass carries the raised value from the pass
// before into its newest snapshot, and nothing is left to repair. These tests
// stand for the cases that remain: a bucket written by a release without the
// raise (every idle SQL actor on a compacted log), and a short `history`,
// which they take to the limit (zero).

/// Builds a node whose retention compacted the log past the only SQL change
/// of `notes/n`, which is idle since. With `ship_early` the node ships before
/// the compaction too (the remote then drops what retention drops); otherwise
/// shipping starts only after it, and the bucket's log starts mid-way. Returns
/// the LSN of the note, the log's first LSN, the node's applied LSN and state
/// hash at the end, and the master key (which never goes to the bucket). The
/// node is stopped.
fn compacted_node_shipped(
    src: &Path,
    remote: &Remote,
    ship_early: bool,
) -> (u64, u64, u64, String, Vec<u8>) {
    let p = start(src, Some(Duration::ZERO));
    for g in ["counter", "notes"] {
        p.deploy(g);
    }
    p.send("notes/n", "add", "hello");
    let note = p
        .node
        .store()
        .db()
        .actor("notes", "n")
        .unwrap()
        .unwrap()
        .last_lsn;
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
        if i % 20 == 19 {
            // Logical time moves, so that retention finds segments older
            // than a history of zero.
            std::thread::sleep(Duration::from_millis(5));
        }
        if ship_early && i == 40 {
            p.ship(remote, src);
        }
    }
    if ship_early {
        // A node ships every few seconds: what was the active segment has
        // long been uploaded as a closed one when retention gets to it.
        p.ship(remote, src);
    }
    // Once the snapshot is the window's base, a retention pass compacts the
    // log.
    p.snapshot();
    p.age_and_compact();
    let storage = p.node.storage_config().unwrap().clone();
    let first = p.node.log_first(&storage).unwrap();
    assert!(first > note + 1, "first {first}, the note's lsn {note}");
    p.ship(remote, src);
    let applied = p.node.applied_lsn();
    let hash = p.node.store().state_hash().unwrap();
    let key = std::fs::read(src.join("keys/master.key")).unwrap();
    drop(p);
    (note, first, applied, hash, key)
}

/// The start LSNs of the segments in the bucket, in order.
fn bucket_segments(bucket: &Path) -> Vec<u64> {
    let mut starts: Vec<u64> = std::fs::read_dir(bucket.join("main/segments"))
        .unwrap()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".seg.zst")?
                .parse::<u64>()
                .ok()
        })
        .collect();
    starts.sort_unstable();
    starts
}

/// The first LSN of the bucket's log.
fn bucket_first(bucket: &Path) -> u64 {
    bucket_segments(bucket)[0]
}

fn restore_compacted_log_with_an_idle_sql_actor(ship_early: bool) {
    let bucket = tempdir("ship-idle-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-idle-src-");
    let (note, first, applied, hash, key) = compacted_node_shipped(src.path(), &remote, ship_early);
    drop(src);
    // The bucket's log starts mid-way, after the actor's last change.
    assert_eq!(bucket_first(bucket.path()), first);

    let dst = destination("ship-idle-dst-", &key);
    let report = restore_main(&remote, dst.path()).unwrap();
    assert!(report.snapshot_lsn + 1 >= first, "{report:?}");

    // The scenario is the one it claims to be: the restored actor database
    // still says where its change was, below the log the bucket kept.
    let branch = dst.path().join("branches/main");
    let markers = kronik_store::snapshot::read_markers(&branch, false, Some(first))
        .unwrap()
        .unwrap();
    assert_eq!(markers.lowest, note, "{markers:?}");
    assert!(markers.lowest + 1 < first, "{markers:?}, first {first}");
    // `kronik upgrade check` asks the start's question before the start does.
    let plan = kronik_sched::snapshots::plan_state(dst.path(), "main", true).unwrap();
    assert_eq!(
        plan.install.as_ref().map(|(_, m)| m.lsn),
        Some(report.snapshot_lsn)
    );

    // The first start repairs it from the snapshot the restore registered.
    let q = start(dst.path(), None);
    assert_eq!(q.node.applied_lsn(), applied);
    assert_eq!(q.node.store().state_hash().unwrap(), hash);
    let list = q.send("notes/n", "list", "");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    q.send("notes/n", "add", "after the restore");
    let list = q.send("notes/n", "list", "");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    assert_eq!(list.matches("after the restore").count(), 1, "{list}");
    assert!(q.node.store().replay_from().unwrap() + 1 >= first);
    drop(q);
    assert!(
        kronik_sched::snapshots::plan_state(dst.path(), "main", false)
            .unwrap()
            .install
            .is_none()
    );
}

#[test]
fn restore_onto_a_log_compacted_before_shipping_started_keeps_an_idle_sql_actor() {
    restore_compacted_log_with_an_idle_sql_actor(false);
}

#[test]
fn restore_onto_a_log_the_remote_compacted_along_keeps_an_idle_sql_actor() {
    restore_compacted_log_with_an_idle_sql_actor(true);
}

/// Issue #1630: a forced restore of an older backup into the directory of the
/// node that went on to take a later snapshot leaves no snapshot it did not
/// download. The start installs the restored snapshot, not the later one
/// over it, and a restored log that grows past the later snapshot's LSN keeps
/// its own turns.
#[test]
fn a_forced_restore_leaves_no_later_snapshot_the_restored_log_does_not_reach() {
    let bucket = tempdir("ship-later-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-later-src-");
    let (_, first, applied, hash, _) = compacted_node_shipped(src.path(), &remote, false);
    // The node goes on without shipping and takes a snapshot past the backup.
    let p = start(src.path(), Some(Duration::ZERO));
    for i in 0..10 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    let later = p.snapshot();
    drop(p);
    assert!(later.lsn > applied, "{} {applied}", later.lsn);
    let later_dir = src.path().join(format!("snapshots/main/{:020}", later.lsn));
    assert!(later_dir.join("manifest.json").exists());

    let rt = rt();
    let report = rt
        .block_on(kronik_ship::restore(
            &remote,
            src.path(),
            "main",
            true,
            &Env::real(rt.handle().clone()),
            &Default::default(),
            KeystoreMode::Require,
            false,
            &|_| Ok(()),
        ))
        .unwrap();
    drop(rt);
    assert_eq!(report.log_last_lsn, applied);
    assert!(!later_dir.exists(), "the later snapshot was left");
    let left: Vec<u64> = kronik_sched::snapshots::list(src.path(), "main")
        .iter()
        .map(|(_, m)| m.lsn)
        .collect();
    assert_eq!(left, [report.snapshot_lsn]);

    // The start installs the restored snapshot (the idle actor is behind the
    // restored log's first LSN) and replays the restored log.
    let q = start(src.path(), None);
    assert_eq!(q.node.applied_lsn(), applied);
    assert_eq!(q.node.store().state_hash().unwrap(), hash);
    assert!(q.node.store().replay_from().unwrap() + 1 >= first);
    while q.node.applied_lsn() <= later.lsn {
        q.send("counter/k0", "increment", "");
    }
    q.send("notes/n", "add", "after the restore");
    let after = (q.node.applied_lsn(), q.node.store().state_hash().unwrap());
    drop(q);
    assert!(
        kronik_sched::snapshots::plan_state(src.path(), "main", false)
            .unwrap()
            .install
            .is_none()
    );
    let q = start(src.path(), None);
    assert_eq!(
        (q.node.applied_lsn(), q.node.store().state_hash().unwrap()),
        after
    );
    let list = q.send("notes/n", "list", "");
    assert_eq!(list.matches("hello").count(), 1, "{list}");
    assert_eq!(list.matches("after the restore").count(), 1, "{list}");
}

// -------------------------------------------------------------------------
// A round uploads the active segment while it grows and records it in
// `ShipState.active`; only a segment uploaded as a closed one is in
// `ShipState.segments`, which is what the remote retention step deletes from.
// A node that could not ship for longer than `history` can have retention
// delete the active segment of its last round before any later round
// uploaded it as a closed one: its partial object must not stay in the bucket.

/// Builds that node: one round while a segment is active, then no round until
/// the snapshot's retention pass has deleted that segment locally. Returns the
/// start of the stale segment and the log's first LSN. The node stays up.
fn active_segment_deleted_before_it_was_closed(
    p: &Proc,
    src: &Path,
    remote: &Remote,
    bucket: &Path,
) -> (u64, u64) {
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
        if i % 20 == 19 {
            // Logical time moves, so that retention finds segments older
            // than a history of zero.
            std::thread::sleep(Duration::from_millis(5));
        }
        if i == 40 {
            p.ship(remote, src);
        }
    }
    let (stale, _) = ShipState::load(src).unwrap().active.unwrap();
    assert!(bucket_segments(bucket).contains(&stale));
    // The bucket is out of reach for longer than `history`: once the
    // snapshot is the window's base, a retention pass deletes the segment
    // locally.
    p.snapshot();
    p.age_and_compact();
    let first = p
        .node
        .log_first(&p.node.storage_config().unwrap().clone())
        .unwrap();
    assert!(stale < first, "stale {stale}, the log starts at {first}");
    assert!(
        !kronik_log::segment_starts(&src.join("branches/main/log"))
            .unwrap()
            .contains(&stale)
    );
    (stale, first)
}

#[test]
fn an_active_segment_retention_deleted_before_it_was_closed_leaves_the_bucket() {
    let bucket = tempdir("ship-stale-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-stale-src-");
    let p = start(src.path(), Some(Duration::ZERO));
    let (stale, first) =
        active_segment_deleted_before_it_was_closed(&p, src.path(), &remote, bucket.path());

    let report = p.ship(&remote, src.path());
    assert!(report.deleted > 0, "{report:?}");
    let local = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert_eq!(bucket_segments(bucket.path()), local);
    assert_eq!(bucket_first(bucket.path()), first);
    let state = ShipState::load(src.path()).unwrap();
    assert!(!state.segments.contains(&stale), "{state:?}");
    assert!(state.active.is_some_and(|(s, _)| s >= first), "{state:?}");
    let again = p.ship(&remote, src.path());
    assert_eq!((again.objects, again.deleted), (0, 0), "{again:?}");
}

/// The partial object may be gone already (a bucket lifecycle rule, a person):
/// that is the state wanted, not a reason to stop shipping for good.
#[test]
fn a_stale_active_segment_that_is_gone_from_the_bucket_does_not_stop_shipping() {
    let bucket = tempdir("ship-stale-gone-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let src = tempdir("ship-stale-gone-src-");
    let p = start(src.path(), Some(Duration::ZERO));
    let (stale, first) =
        active_segment_deleted_before_it_was_closed(&p, src.path(), &remote, bucket.path());
    std::fs::remove_file(bucket.path().join(format!(
        "main/segments/{}.zst",
        kronik_log::segment_name(stale)
    )))
    .unwrap();

    p.ship(&remote, src.path());
    let local = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert_eq!(bucket_segments(bucket.path()), local);
    let state = ShipState::load(src.path()).unwrap();
    assert!(state.active.is_some_and(|(s, _)| s >= first), "{state:?}");
    // The snapshot that retention made travelled in the same round.
    assert_eq!(
        state.snapshots.len(),
        p.node.snapshots().unwrap().len(),
        "{state:?}"
    );
}

/// A bucket lifecycle rule can expire a shipped segment the shipping state
/// still tracks. Deleting one that is gone already is the state wanted, not
/// a reason to stop shipping for good.
#[test]
fn a_retention_pruned_segment_that_is_gone_from_the_bucket_does_not_stop_shipping() {
    let src = tempdir("ship-seg-gone-");
    let bucket = tempdir("ship-seg-gone-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), Some(Duration::ZERO));
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    p.ship(&remote, src.path());
    // The bucket's oldest shipped object expired under the round's feet.
    let expired = bucket_first(bucket.path());
    std::fs::remove_file(bucket.path().join(format!(
        "main/segments/{}.zst",
        kronik_log::segment_name(expired)
    )))
    .unwrap();
    // Retention drops it locally, so the next round prunes it remotely.
    for _ in 0..3 {
        p.send("counter/k0", "increment", "");
        p.snapshot();
    }
    let report = p.ship(&remote, src.path());
    assert!(report.deleted > 0, "{report:?}");
    let local = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert_eq!(bucket_segments(bucket.path()), local);
    let state = ShipState::load(src.path()).unwrap();
    assert!(!state.segments.contains(&expired), "{state:?}");
    // Nothing is left to do: the round after a NotFound is no wedge.
    let again = p.ship(&remote, src.path());
    assert_eq!((again.objects, again.deleted), (0, 0), "{again:?}");
}

/// All objects in one snapshot, including files below `sql/<2 hex>/`.
fn snapshot_objects(rt: &Runtime, remote: &Remote, lsn: u64) -> Vec<String> {
    let mut objects = Vec::new();
    rt.block_on(
        remote.list_each(&format!("main/snapshots/{lsn:020}"), |name| {
            objects.push(name.to_owned());
            Ok(())
        }),
    )
    .unwrap();
    objects
}

/// Ship a snapshot with an actor database and let retention prune it
/// locally. The next shipping round must remove it from the bucket.
fn expire_sql_snapshot(p: &Proc, src: &Path, remote: &Remote) -> u64 {
    p.deploy("notes");
    p.send("notes/a", "add", "first");
    let old = p.snapshot().lsn;
    p.ship(remote, src);
    assert!(ShipState::load(src).unwrap().snapshots.contains(&old));
    // Retention keeps the newest two snapshots.
    for _ in 0..3 {
        p.send("notes/a", "add", "later");
        p.snapshot();
    }
    assert!(p.node.snapshots().unwrap().iter().all(|m| m.lsn != old));
    old
}

fn prune_sql_snapshot(remote: &Remote) {
    let src = tempdir("ship-prune-");
    let p = start(src.path(), Some(Duration::ZERO));
    let old = expire_sql_snapshot(&p, src.path(), remote);
    let files = snapshot_objects(&p.rt, remote, old);
    let actor = files
        .iter()
        .find(|f| f.starts_with("sql/") && f.ends_with(".db.zst"))
        .expect("the shipped snapshot has an actor database");

    p.ship(remote, src.path());
    let state = ShipState::load(src.path()).unwrap();
    assert!(!state.snapshots.contains(&old));
    let left = snapshot_objects(&p.rt, remote, old);
    assert!(left.is_empty(), "{left:?}");
    let kept = p.node.snapshots().unwrap();
    assert!(!kept.is_empty());
    for m in &kept {
        assert!(state.snapshots.contains(&m.lsn));
        assert!(snapshot_objects(&p.rt, remote, m.lsn).contains(actor));
    }
    assert_eq!(p.ship(remote, src.path()).deleted, 0);

    // Even if a lifecycle rule removes a manifest, a snapshot the node
    // still keeps is outside the sweep of earlier rounds' leftovers.
    let lsn = kept[0].lsn;
    p.rt.block_on(remote.delete_object(&format!("main/snapshots/{lsn:020}/manifest.json")))
        .unwrap();
    assert_eq!(p.ship(remote, src.path()).deleted, 0);
    assert!(snapshot_objects(&p.rt, remote, lsn).contains(actor));
}

#[test]
fn pruning_a_snapshot_removes_its_actor_databases() {
    let bucket = tempdir("ship-prune-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    prune_sql_snapshot(&remote);
}

#[test]
fn pruning_a_snapshot_removes_its_actor_databases_from_s3() {
    let Some(url) = s3_url() else {
        return;
    };
    let url = format!("{}/prune-{}", url.trim_end_matches('/'), std::process::id());
    let endpoint = std::env::var("KRONIK_TEST_S3_ENDPOINT").ok();
    let remote = Remote::open(&url, endpoint.as_deref()).unwrap();
    prune_sql_snapshot(&remote);
}

/// A failed local listing is not a retention decision (#1870). Neither
/// tracked snapshots nor the leftovers of earlier rounds may be removed.
#[test]
fn an_incomplete_local_listing_preserves_the_bucket() {
    let src = tempdir("ship-list-");
    let bucket = tempdir("ship-list-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    let snapshot = p.snapshot();
    p.ship(&remote, src.path());
    let files = snapshot_objects(&p.rt, &remote, snapshot.lsn);
    let orphan = "main/snapshots/00000000000000000000/state.db.zst";
    p.rt.block_on(remote.put(orphan, vec![1])).unwrap();
    let check = || {
        let mut state = ShipState::load(src.path()).unwrap();
        let round = p.rt.block_on(kronik_ship::ship_once(
            &Env::real(p.rt.handle().clone()),
            &remote,
            src.path(),
            "main",
            &mut state,
        ));
        assert!(matches!(round, Err(ShipError::Io(_))), "{round:?}");
        assert!(state.snapshots.contains(&snapshot.lsn));
        assert!(
            ShipState::load(src.path())
                .unwrap()
                .snapshots
                .contains(&snapshot.lsn)
        );
        assert_eq!(snapshot_objects(&p.rt, &remote, snapshot.lsn), files);
        assert!(bucket.path().join(orphan).exists());
    };

    let root = src.path().join("snapshots/main");
    let aside = src.path().join("aside");
    std::fs::rename(&root, &aside).unwrap();
    std::fs::write(&root, b"not a directory").unwrap();
    check();
    std::fs::remove_file(&root).unwrap();
    check();
    std::fs::rename(&aside, &root).unwrap();

    let manifest = root.join(format!("{:020}/manifest.json", snapshot.lsn));
    std::fs::rename(&manifest, &aside).unwrap();
    std::fs::create_dir(&manifest).unwrap();
    check();
    std::fs::remove_dir(&manifest).unwrap();
    check();
    std::fs::write(&manifest, b"{").unwrap();
    check();
    let mut wrong = snapshot.clone();
    wrong.lsn += 1;
    std::fs::write(&manifest, serde_json::to_vec(&wrong).unwrap()).unwrap();
    check();
    std::fs::rename(&aside, &manifest).unwrap();

    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    let dst = destination("ship-list-dst-", &key);
    let restored = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(restored.snapshot_lsn, snapshot.lsn);
    assert_eq!(restored.state_hash, snapshot.state_hash);
    assert_eq!(p.ship(&remote, src.path()).deleted, 1);
    assert!(!bucket.path().join(orphan).exists());
}

/// An older round forgot the snapshot after deleting only the top level.
/// A lost ship.json can also leave a complete, untracked snapshot (#1728).
#[test]
fn a_round_sweeps_only_untracked_snapshots_without_a_manifest() {
    let src = tempdir("ship-sweep-");
    let bucket = tempdir("ship-sweep-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    let put = |name: &str| p.rt.block_on(remote.put(name, vec![1])).unwrap();
    let orphan = "main/snapshots/00000000000000000001/sql/ab/notes~a.db.zst";
    let protected = [
        "main/snapshots/00000000000000000002/manifest.json",
        "main/snapshots/00000000000000000002/sql/ab/notes~a.db.zst",
        "main/snapshots/1/state.db.zst",
        "main/snapshots/other/state.db.zst",
        "other/snapshots/00000000000000000001/state.db.zst",
    ];
    put(orphan);
    for name in protected {
        put(name);
    }
    let report = p.ship(&remote, src.path());
    let left = snapshot_objects(&p.rt, &remote, 1);
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(report.deleted, 1);
    for name in protected {
        assert_eq!(p.rt.block_on(remote.get(name)).unwrap(), [1]);
    }
    assert_eq!(p.ship(&remote, src.path()).deleted, 0);
}

/// A round that stopped after a pruned snapshot's manifest delete, before
/// its state was saved, leaves the snapshot in the shipping state; the next
/// round deletes the manifest again and must not wedge on the object being
/// gone already.
#[test]
fn a_round_stopped_after_a_snapshot_manifest_delete_does_not_wedge_the_next() {
    let src = tempdir("ship-man-");
    let bucket = tempdir("ship-man-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), Some(Duration::ZERO));
    let shipped = expire_sql_snapshot(&p, src.path(), &remote);
    let mut st = ShipState::load(src.path()).unwrap();
    let faulted = p.rt.block_on(kronik_ship::ship_once_with_fault(
        &Env::real(p.rt.handle().clone()),
        &remote,
        src.path(),
        "main",
        &mut st,
        &|step| match step {
            "snapshot-manifest-delete" => Err(std::io::Error::other("injected")),
            _ => Ok(()),
        },
    ));
    assert!(faulted.is_err(), "{faulted:?}");
    assert!(
        !bucket
            .path()
            .join(format!("main/snapshots/{shipped:020}/manifest.json"))
            .exists()
    );
    let state = ShipState::load(src.path()).unwrap();
    assert!(state.snapshots.contains(&shipped));
    assert!(!snapshot_objects(&p.rt, &remote, shipped).is_empty());
    let report = p.ship(&remote, src.path());
    assert!(report.deleted > 0, "{report:?}");
    let state = ShipState::load(src.path()).unwrap();
    assert!(!state.snapshots.contains(&shipped), "{state:?}");
    assert!(snapshot_objects(&p.rt, &remote, shipped).is_empty());
    let remote_snapshots: Vec<_> = std::fs::read_dir(bucket.path().join("main/snapshots"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().join("manifest.json").exists())
        .collect();
    assert_eq!(remote_snapshots.len(), p.node.snapshots().unwrap().len());
    let again = p.ship(&remote, src.path());
    assert_eq!((again.objects, again.deleted), (0, 0), "{again:?}");
}

/// A `file://` put returns only once its object and directory are synced
/// (#1373), so an object a power loss can still drop belongs to a put that
/// did not return success. Such a closed segment (here a directory holds its
/// name) is not recorded in `ship.json`, the next round uploads it, and a
/// restore replays its records.
#[test]
fn a_closed_segment_whose_put_did_not_succeed_is_uploaded_on_the_next_round() {
    let src = tempdir("ship-lost-");
    let bucket = tempdir("ship-lost-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    p.send("counter/k0", "increment", "");
    // Restore starts here, so it needs every segment after it.
    let m = p.snapshot();
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    let starts = kronik_log::segment_starts(&src.path().join("branches/main/log")).unwrap();
    assert!(starts.len() > 3, "{starts:?}");
    let lost = starts[starts.len() - 2];
    assert!(lost > m.lsn, "{lost} {}", m.lsn);
    let object = bucket.path().join(format!(
        "main/segments/{}.zst",
        kronik_log::segment_name(lost)
    ));
    std::fs::create_dir_all(object.join("in-the-way")).unwrap();
    let mut st = ShipState::load(src.path()).unwrap();
    let failed = p.rt.block_on(kronik_ship::ship_once(
        &Env::real(p.rt.handle().clone()),
        &remote,
        src.path(),
        "main",
        &mut st,
    ));
    assert!(failed.is_err(), "{failed:?}");
    let state = ShipState::load(src.path()).unwrap();
    assert!(state.segments.contains(&starts[0]), "{state:?}");
    assert!(!state.segments.contains(&lost), "{state:?}");

    std::fs::remove_dir_all(&object).unwrap();
    p.ship(&remote, src.path());
    assert!(
        ShipState::load(src.path())
            .unwrap()
            .segments
            .contains(&lost)
    );
    let local = std::fs::read(
        src.path()
            .join("branches/main/log")
            .join(kronik_log::segment_name(lost)),
    )
    .unwrap();
    let shipped = zstd::decode_all(std::fs::File::open(&object).unwrap()).unwrap();
    assert!(
        shipped == local,
        "the bucket's copy of segment {lost} differs"
    );
    let applied = p.node.applied_lsn();
    let hash = p.node.store().state_hash().unwrap();
    let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
    drop(p);

    let dst = destination("ship-lost-dst-", &key);
    let r = restore_main(&remote, dst.path()).unwrap();
    assert_eq!(r.snapshot_lsn, m.lsn);
    let q = start(dst.path(), None);
    assert_eq!(q.node.applied_lsn(), applied);
    assert_eq!(q.node.store().state_hash().unwrap(), hash);
}

/// Bytes after the last record of a closed segment are damage, not a record
/// being written: the round fails before it puts that segment (#1531).
#[test]
fn a_closed_segment_with_a_tail_is_not_uploaded() {
    let src = tempdir("ship-tail-");
    let bucket = tempdir("ship-tail-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let p = start(src.path(), None);
    p.deploy("counter");
    for i in 0..40 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    let log = src.path().join("branches/main/log");
    let starts = kronik_log::segment_starts(&log).unwrap();
    assert!(starts.len() > 1, "{starts:?}");
    let torn = starts[0];
    let path = log.join(kronik_log::segment_name(torn));
    let mut image = std::fs::read(&path).unwrap();
    image.push(0);
    std::fs::write(&path, image).unwrap();

    let mut st = ShipState::load(src.path()).unwrap();
    let failed = p.rt.block_on(kronik_ship::ship_once(
        &Env::real(p.rt.handle().clone()),
        &remote,
        src.path(),
        "main",
        &mut st,
    ));
    let error = failed.unwrap_err().to_string();
    assert!(
        error.contains(&format!("closed segment {torn} is invalid at offset")),
        "{error}"
    );
    let object = bucket.path().join(format!(
        "main/segments/{}.zst",
        kronik_log::segment_name(torn)
    ));
    assert!(!object.exists(), "{} was uploaded", object.display());
    assert!(
        !ShipState::load(src.path())
            .unwrap()
            .segments
            .contains(&torn)
    );
}

// -------------------------------------------------------------------------
// The retention hold (ADR 0084, amended): retention keeps what the bucket
// lacks.

/// Starts the shipper as `kronik serve` does, a round every 20 ms.
fn start_shipper(p: &Proc, remote: &Remote, src: &Path) -> tokio::task::JoinHandle<()> {
    kronik_ship::hold_log(&p.node, src, "main");
    p.rt.spawn(kronik_ship::ship_loop(
        Env::real(p.rt.handle().clone()),
        remote.clone(),
        src.to_path_buf(),
        "main".into(),
        Duration::from_millis(20),
        p.node.key_source().unwrap().clone(),
        p.node.sealer().keystore().unwrap().clone(),
        Arc::downgrade(&p.node),
    ))
}

/// Waits until `done`, for at most 20 s.
fn wait(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A node with no history window and a log of closed segments that a
/// snapshot covers, and the first LSNs of its segments.
fn node_to_ship(src: &Path) -> (Proc, Vec<u64>) {
    let p = start(src, Some(Duration::ZERO));
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    p.snapshot();
    let starts = kronik_log::segment_starts(&src.join("branches/main/log")).unwrap();
    assert!(starts.len() > 4, "{starts:?}");
    (p, starts)
}

fn log_first(p: &Proc) -> u64 {
    p.node
        .log_first(&p.node.storage_config().unwrap().clone())
        .unwrap()
}

fn now_ms(p: &Proc) -> u64 {
    p.node.env().clock.wall_ms()
}

/// Records the thread of each `ship-segment` and `ship-compress` job. Those
/// are the jobs that read a segment, decode it and compress what a round
/// uploads (#1188).
struct RecordingSpawner {
    inner: Arc<dyn Spawner>,
    jobs: Arc<Mutex<Vec<(&'static str, std::thread::ThreadId)>>>,
}

impl Spawner for RecordingSpawner {
    fn spawn(&self, name: &'static str, fut: BoxFuture<'static, ()>) {
        self.inner.spawn(name, fut);
    }

    fn spawn_blocking(&self, name: &'static str, f: Box<dyn FnOnce() + Send + 'static>) {
        let jobs = self.jobs.clone();
        let watch = name == "ship-segment" || name == "ship-compress";
        self.inner.spawn_blocking(
            name,
            Box::new(move || {
                if watch {
                    jobs.lock()
                        .unwrap()
                        .push((name, std::thread::current().id()));
                }
                f();
            }),
        );
    }
}

fn recording_env(
    rt: &Runtime,
    jobs: Arc<Mutex<Vec<(&'static str, std::thread::ThreadId)>>>,
) -> Env {
    let real = Env::real(rt.handle().clone());
    Env {
        clock: real.clock.clone(),
        spawner: Arc::new(RecordingSpawner {
            inner: real.spawner.clone(),
            jobs,
        }),
        entropy: real.entropy.clone(),
        fs: real.fs.clone(),
        net: real.net.clone(),
        procs: real.procs.clone(),
    }
}

/// Opens of segment files in one round: the `segment-read` step fires on
/// the thread polling the round, immediately before the read.
fn segments_opened(
    rt: &Runtime,
    env: &Env,
    remote: &Remote,
    data: &Path,
    on_read: &(dyn Fn() + Sync),
) -> (kronik_ship::ShipReport, usize) {
    let opened = AtomicUsize::new(0);
    let mut state = ShipState::load(data).unwrap();
    let report = rt
        .block_on(kronik_ship::ship_once_with_fault(
            env,
            remote,
            data,
            "main",
            &mut state,
            &|step| {
                if step == "segment-read" {
                    opened.fetch_add(1, Ordering::SeqCst);
                    on_read();
                }
                Ok(())
            },
        ))
        .unwrap();
    (report, opened.load(Ordering::SeqCst))
}

/// An idle round opens no closed segment `ship.json` lists and no active
/// segment whose length is unchanged. The read, the record scan and zstd
/// run on the blocking pool, not on the thread polling the round. A reseal
/// mark makes that one segment be read again (#1188).
#[test]
fn an_idle_round_does_not_read_a_shipped_segment() {
    let src = tempdir("ship-idle-");
    let bucket = tempdir("ship-idle-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let (p, starts) = node_to_ship(src.path());
    assert!(starts.len() > 4, "{starts:?}");

    let jobs = Arc::new(Mutex::new(Vec::new()));
    let env = recording_env(&p.rt, jobs.clone());
    let poller = Arc::new(Mutex::new(Vec::new()));
    let seen = poller.clone();
    let (first, opened) = segments_opened(&p.rt, &env, &remote, src.path(), &move || {
        seen.lock().unwrap().push(std::thread::current().id());
    });
    assert!(first.objects > 0, "{first:?}");
    assert_eq!(
        opened,
        starts.len(),
        "every segment of a first round is read"
    );
    let jobs = jobs.lock().unwrap();
    let pollers: HashSet<_> = poller.lock().unwrap().iter().copied().collect();
    assert!(!pollers.is_empty());
    let segment_jobs = jobs
        .iter()
        .filter(|(name, _)| *name == "ship-segment")
        .count();
    let compress_jobs = jobs
        .iter()
        .filter(|(name, _)| *name == "ship-compress")
        .count();
    assert_eq!(
        segment_jobs, opened,
        "each opened segment is read off the poller"
    );
    assert!(compress_jobs > 0, "snapshot and code compression ran");
    for (name, thread) in jobs.iter() {
        assert!(
            !pollers.contains(thread),
            "{name} ran on the thread polling the round"
        );
    }
    drop(jobs);

    let env = Env::real(p.rt.handle().clone());
    let (idle, opened) = segments_opened(&p.rt, &env, &remote, src.path(), &|| {});
    assert_eq!(opened, 0, "a shipped log is not opened again");
    assert_eq!((idle.objects, idle.deleted), (0, 0), "{idle:?}");

    let closed = starts[0];
    let segment = src
        .path()
        .join("branches/main/log")
        .join(kronik_log::segment_name(closed));
    let bytes = std::fs::read(&segment).unwrap();
    kronik_sched::mark_reupload(src.path(), closed, &bytes).unwrap();
    let (marked, opened) = segments_opened(&p.rt, &env, &remote, src.path(), &|| {});
    assert_eq!(opened, 1, "only the marked segment is opened");
    assert!(marked.objects >= 1, "{marked:?}");
    assert!(
        !kronik_sched::reupload_ready(src.path(), closed, &bytes),
        "the mark is cleared after the upload"
    );

    p.send("counter/k0", "increment", "");
    let (grown, opened) = segments_opened(&p.rt, &env, &remote, src.path(), &|| {});
    assert!(opened >= 1, "a segment that grew is read");
    assert!(grown.objects >= 1, "{grown:?}");
}

/// Retention can delete a segment after the round has listed it and before
/// the read. The round skips that file and still uploads the others (#1188).
#[test]
fn a_segment_deleted_during_a_round_does_not_fail_it() {
    let src = tempdir("ship-gone-seg-");
    let bucket = tempdir("ship-gone-seg-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let (p, starts) = node_to_ship(src.path());
    let victim = starts[0];
    let path = src
        .path()
        .join("branches/main/log")
        .join(kronik_log::segment_name(victim));
    let deleted = AtomicBool::new(false);
    let env = Env::real(p.rt.handle().clone());
    let (report, opened) = segments_opened(&p.rt, &env, &remote, src.path(), &|| {
        if !deleted.swap(true, Ordering::SeqCst) {
            std::fs::remove_file(&path).unwrap();
        }
    });
    assert!(report.objects > 0, "{report:?}");
    assert_eq!(opened, starts.len(), "{opened} of {}", starts.len());
    let state = ShipState::load(src.path()).unwrap();
    assert!(!state.segments.contains(&victim), "{state:?}");
    for start in &starts[1..starts.len() - 1] {
        assert!(
            state.segments.contains(start),
            "{start} missing from {state:?}"
        );
    }
    assert!(
        state
            .active
            .is_some_and(|(start, _)| start == *starts.last().unwrap())
    );
    let object = bucket.path().join(format!(
        "main/segments/{}.zst",
        kronik_log::segment_name(victim)
    ));
    assert!(!object.exists(), "the deleted segment was uploaded");
    let kept = bucket.path().join(format!(
        "main/segments/{}.zst",
        kronik_log::segment_name(starts[1])
    ));
    assert!(kept.exists(), "a segment that stayed on disk was uploaded");
}

/// The issue's case (#1118): a node whose bucket is out of reach for longer
/// than `[retention] history` keeps its segments until the bucket has them.
#[test]
fn retention_keeps_segments_until_the_bucket_has_them() {
    let src = tempdir("ship-hold-");
    let bucket = tempdir("ship-hold-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    // Nothing can be written under `main/`.
    std::fs::write(bucket.path().join("main"), b"").unwrap();
    let (p, starts) = node_to_ship(src.path());
    let shipper = start_shipper(&p, &remote, src.path());
    p.age_and_compact();
    p.snapshot();
    p.age_and_compact();
    assert_eq!(log_first(&p), 1, "retention deleted what the bucket lacks");
    assert_eq!(p.node.ship_hold().floor(), Some(0));
    let behind = p.node.ship_hold().age_ms(now_ms(&p)).unwrap();
    wait("the hold to age", || {
        p.node.ship_hold().age_ms(now_ms(&p)).unwrap() > behind + 100
    });
    let late = p.node.ship_hold().age_ms(now_ms(&p)).unwrap();

    // The bucket is back: it gets every segment, the oldest ones too.
    std::fs::remove_file(bucket.path().join("main")).unwrap();
    wait("a complete round", || {
        p.node.ship_hold().floor() >= starts.last().map(|s| s - 1)
    });
    let shipped = bucket_segments(bucket.path());
    assert!(
        starts.iter().all(|s| shipped.contains(s)),
        "{starts:?} {shipped:?}"
    );
    // Without a whole round the age only grows.
    wait("the hold to be refreshed", || {
        p.node.ship_hold().age_ms(now_ms(&p)).unwrap() < late
    });
    p.age_and_compact();
    assert!(log_first(&p) > 1);
    shipper.abort();
}

/// The hold follows what is durable, not whole rounds: a round that stops
/// after the segments (at a snapshot the bucket refuses) releases them. Its
/// age goes on, because the bucket is behind.
#[test]
fn a_round_that_fails_after_the_segments_releases_them() {
    let src = tempdir("ship-hold-part-");
    let bucket = tempdir("ship-hold-part-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    std::fs::create_dir(bucket.path().join("main")).unwrap();
    std::fs::write(bucket.path().join("main/snapshots"), b"").unwrap();
    let (p, starts) = node_to_ship(src.path());
    let shipper = start_shipper(&p, &remote, src.path());
    let last = starts.last().map(|s| s - 1);
    wait("the segments", || p.node.ship_hold().floor() >= last);
    wait("the hold to age", || {
        p.node.ship_hold().age_ms(now_ms(&p)).unwrap() > 200
    });
    assert!(ShipState::load(src.path()).unwrap().snapshots.is_empty());
    p.age_and_compact();
    assert!(log_first(&p) > 1);
    shipper.abort();
}

/// The hold is there before the shipper's first round, from `ship.json`: a
/// node that starts with its bucket out of reach keeps what it had not
/// shipped, and one whose `ship.json` cannot be read keeps everything.
#[test]
fn the_hold_is_restored_from_the_shipping_state() {
    let src = tempdir("ship-hold-restore-");
    let bucket = tempdir("ship-hold-restore-bucket-");
    let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
    let (p, starts) = node_to_ship(src.path());
    let hold = p.node.ship_hold();
    assert_eq!(
        hold.floor(),
        None,
        "a node that does not ship holds nothing"
    );
    kronik_ship::hold_log(&p.node, src.path(), "main");
    assert_eq!(hold.floor(), Some(0));

    p.ship(&remote, src.path());
    kronik_ship::hold_log(&p.node, src.path(), "main");
    let active = kronik_log::segment_starts(&src.path().join("branches/main/log"))
        .unwrap()
        .pop()
        .unwrap();
    assert!(active >= *starts.last().unwrap());
    assert_eq!(hold.floor(), Some(active - 1));

    // A segment the bucket lacks holds itself and every later one.
    let mut state = ShipState::load(src.path()).unwrap();
    assert!(state.segments.remove(&starts[2]));
    std::fs::write(
        src.path().join("ship.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    kronik_ship::hold_log(&p.node, src.path(), "main");
    assert_eq!(hold.floor(), Some(starts[2] - 1));

    std::fs::write(src.path().join("ship.json"), b"{").unwrap();
    kronik_ship::hold_log(&p.node, src.path(), "main");
    assert_eq!(hold.floor(), Some(0));
    assert!(hold.age_ms(now_ms(&p)).unwrap() < 10_000);
}
