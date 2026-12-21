//! A leader ships only committed records (#2258). On a cluster of several
//! shards the member reports that only shard 0 is shipped (#1185).

// Test harness code: unwraps are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/leader.rs"]
mod leader;
#[path = "../../kronik-ship/tests/common/mod.rs"]
mod shipping;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use kronik_core::env::Env;
use kronik_core::ids::ActorRef;
use kronik_sched::{NodeConfig, snapshots::StorageConfig, start_local};
use kronik_ship::{Remote, ShipState};
use shipping::{Proc, audit, destination, message, restore_main, rt, start, tempdir};

fn wait(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn shipping_follows_majority_commit_even_without_another_append() {
    for roll in [false, true] {
        let src = tempdir("ship-leader-");
        let bucket = tempdir("ship-leader-bucket-");
        let remote = Remote::open(&format!("file://{}", bucket.path().display()), None).unwrap();
        let (leader, replication) = leader::Leader::new();
        let rt = rt();
        let env = Env::real(rt.handle().clone());
        let node = rt
            .block_on(start_local(
                env.clone(),
                src.path(),
                NodeConfig {
                    storage: Some(StorageConfig::new(src.path().to_path_buf())),
                    replication: Some(replication),
                    segment_max_bytes: Some(65536),
                    ..NodeConfig::default()
                },
            ))
            .unwrap();
        let p = Proc { rt, node };
        p.deploy("counter");
        p.snapshot();
        assert_eq!(p.send("counter/a", "increment", ""), "1");
        let before = p.node.committed_head();
        let log = src.path().join("branches/main/log");
        let segment = |s| log.join(kronik_log::segment_name(s));
        let first = *kronik_log::segment_starts(&log).unwrap().last().unwrap();
        let committed_len = segment(first).metadata().unwrap().len();
        let append = |actor: &'static str, body: String| {
            let node = p.node.clone();
            p.rt.spawn(async move {
                node.send(
                    ActorRef::parse(actor).unwrap(),
                    message("increment", &body),
                    audit(),
                    false,
                    node.local_operator_authority().unwrap(),
                )
                .await
                .unwrap()
                .unwrap()
            })
        };
        leader.hold.store(true, Ordering::SeqCst);
        let body = if roll {
            "x".repeat(65536)
        } else {
            String::new()
        };
        let pending = append("counter/a", body);
        let persisted = || leader.persisted.load(Ordering::SeqCst);
        wait("a local append", || persisted() > before);
        let last = persisted();
        let second = roll.then(|| {
            let other = append("counter/b", String::new());
            wait("a local roll", || persisted() > last);
            other
        });
        let after = persisted();
        assert_eq!(p.node.committed_head(), before);
        let starts = kronik_log::segment_starts(&log).unwrap();
        assert_eq!(starts.len(), if roll { 2 } else { 1 });
        let active = *starts.last().unwrap();
        let local_len = segment(active).metadata().unwrap().len();
        kronik_ship::hold_log(&p.node, src.path(), "main");
        let shipper = p.rt.spawn(kronik_ship::ship_loop(
            env,
            remote.clone(),
            src.path().to_path_buf(),
            "main".into(),
            Duration::from_millis(20),
            p.node.key_source().unwrap().clone(),
            p.node.sealer().keystore().unwrap().clone(),
            Arc::downgrade(&p.node),
        ));
        let state = || ShipState::load(src.path()).unwrap();
        wait("the first backup", || state().keystore_backup_ms.is_some());
        assert_eq!(state().active, Some((first, committed_len)));
        assert!(state().segments.is_empty());
        let key = std::fs::read(src.path().join("keys/master.key")).unwrap();
        let restored = |lsn| {
            let dst = destination("ship-leader-restore-", &key);
            let report = restore_main(&remote, dst.path()).unwrap();
            assert_eq!(report.log_last_lsn, lsn);
            let q = start(dst.path(), None);
            assert_eq!(q.node.applied_lsn(), lsn);
            q.send("counter/a", "increment", "")
        };
        assert_eq!(restored(before), "2");
        leader.hold.store(false, Ordering::SeqCst);
        leader.commits.send(Ok(after)).unwrap();
        for turn in [Some(pending), second].into_iter().flatten() {
            assert!(p.rt.block_on(turn).unwrap().committed());
        }
        wait("the committed prefix to grow", || {
            state().active == Some((active, local_len))
        });
        shipper.abort();
        assert_eq!(segment(active).metadata().unwrap().len(), local_len);
        assert_eq!(state().segments.contains(&first), roll);
        assert_eq!(restored(after), "3");
    }
}

const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";

#[test]
fn a_member_that_ships_several_shards_says_that_only_shard_0_is_shipped() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-ship-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = root.path();
    for sub in ["data", "keys"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("keys/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let config = dir.join("kronik.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
             admin_listen = \"127.0.0.1:0\"\n\n[keys]\nmaster_key_file = {:?}\n\n\
             [ship]\nenabled = true\nurl = \"file://{}\"\n",
            dir.join("data"),
            dir.join("api.sock"),
            common::free_port(),
            dir.join("keys/master.key"),
            dir.join("bucket").display(),
        ),
    )
    .unwrap();
    let address = format!("127.0.0.1:{}", common::free_port());
    let init = common::command()
        .args(["cluster", "init", "--config"])
        .arg(&config)
        .args(["--advertise", &address, "--listen", &address])
        .args(["--shards", "2", "--reason", "a cluster to ship"])
        .output()
        .unwrap();
    let init = common::Out::from(init);
    assert_eq!(init.code, 0, "cluster init: {init:?}");

    let mut serve = common::command();
    serve
        .args(["serve", "--config"])
        .arg(&config)
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null());
    let daemon = common::Daemon::spawn(dir, serve);
    let log = daemon.log();
    assert!(
        log.contains("shipping covers only shard 0 of the cluster's 2 shards"),
        "{log}"
    );
}
