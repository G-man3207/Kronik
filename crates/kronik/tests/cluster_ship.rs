//! A leader ships only committed records (#2258). After loss of every
//! member, the bucket and the independent master recover both shards (#2000).

// Test harness code: unwraps are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "../../kronik-sched/tests/common/leader.rs"]
mod leader;
#[path = "../../kronik-ship/tests/common/mod.rs"]
mod shipping;
#[path = "support/two_shards.rs"]
#[allow(dead_code, reason = "the first member needs a shipping configuration")]
mod two_shards;

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::Engine as _;
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, TurnId, shard_of};
use kronik_sched::{NodeConfig, snapshots::StorageConfig, start_local};
use kronik_ship::{Remote, ShipState};
use serde_json::{Value, json};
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

fn init(dir: &Path, key: &Path, settings: &str) {
    fs::create_dir_all(dir.join("data")).unwrap();
    let config = dir.join("kronik.toml");
    fs::write(
        &config,
        format!(
            "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
             admin_listen = \"127.0.0.1:0\"\n\n[keys]\nmaster_key_file = {key:?}\n\n{settings}",
            dir.join("data"),
            dir.join("api.sock"),
            common::free_port(),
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
}

fn serve(dir: &Path) -> common::Daemon {
    let mut serve = common::command();
    serve
        .args(["serve", "--config"])
        .arg(dir.join("kronik.toml"))
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null());
    common::Daemon::spawn(dir, serve)
}

fn status(config: &Path) -> Value {
    let out = common::Out::from(
        common::command()
            .args(["cluster", "status", "--json", "--config"])
            .arg(config)
            .output()
            .unwrap(),
    );
    assert_eq!(out.code, 0, "cluster status: {out:?}");
    out.json()
}

fn wait_for_publication(source: &common::Daemon) -> Value {
    let config = source.dir.join("kronik.toml");
    let live = status(&config);
    let heads = [0, 1].map(|i| live["shards"][i]["local"]["commit_index"].as_u64().unwrap());
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let inventory = status(&config);
        let backup = &inventory["backup"];
        let shards = &backup["shards"];
        if backup["inventory_complete"] == true
            && heads.iter().enumerate().all(|(i, head)| {
                shards[i]["shipped_lsn"]
                    .as_u64()
                    .is_some_and(|lsn| lsn >= *head)
            })
        {
            break inventory;
        }
        assert!(
            Instant::now() < deadline,
            "{heads:?}: {inventory}\n{}",
            source.log()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn the_first_backup_keeps_pinned_actors_even_when_saving_the_book_fails() {
    let root = tempfile::Builder::new()
        .prefix("kronik-ship-pins-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let old = root.path().join("old");
    let data = old.join("data");
    let actor = (0..)
        .map(|n| ActorRef::new("counter", format!("k{n}")).unwrap())
        .find(|actor| shard_of(actor, 2) == 1)
        .unwrap();
    let single = start(&data, None);
    single.deploy("counter");
    assert_eq!(single.send(&actor.to_string(), "increment", ""), "1");
    drop(single);

    let key = root.path().join("master.key");
    fs::rename(data.join("keys/master.key"), &key).unwrap();
    let bucket = root.path().join("bucket");
    let url = format!("file://{}", bucket.display());
    let ship = format!("[ship]\nenabled = true\nurl = {url:?}\n");
    init(&old, &key, &ship);
    let book = data.join("cluster/members");
    let initial = fs::read(&book).unwrap();
    let pins = kronik_cluster::member::pinned_in(&initial).unwrap();
    assert!(pins.is_empty());
    fs::create_dir(book.with_extension("tmp")).unwrap();
    let mut first = serve(&old);
    first.wait_until("both shards have the deployment", |d| {
        d.api("GET", "/v1/cluster/status", Value::Null)["configuration_epoch"].is_u64()
    });
    let published = wait_for_publication(&first);
    let term = published["backup"]["shards"][0]["term"].as_u64().unwrap();
    first.kill9();
    assert_eq!(fs::read(&book).unwrap(), initial);
    let manifest = fs::read(bucket.join("cluster.json")).unwrap();
    let manifest: kronik_ship::cluster::Manifest = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest.pinned, [actor.to_string()]);

    let new = root.path().join("new");
    let out = common::Out::from(
        common::command()
            .args(["restore", "--from", &url, "--master-key-file"])
            .arg(&key)
            .arg("--data-dir")
            .arg(new.join("data"))
            .output()
            .unwrap(),
    );
    assert_eq!(out.code, 0, "{out:?}");
    init(&new, &key, "");
    let restored = serve(&new);
    let turn = restored.api(
        "POST",
        &format!("/v1/actors/{actor}/messages"),
        json!({"name": "increment", "reason": "check placement"}),
    );
    assert_eq!(turn["reply"]["text"], "2", "{turn}");
    let id = TurnId::parse(turn["turn_id"].as_str().unwrap()).unwrap();
    assert_eq!(id.shard, 0);
    drop(restored);

    fs::remove_dir(book.with_extension("tmp")).unwrap();
    let next = serve(&old);
    let latest = wait_for_publication(&next);
    assert!(latest["backup"]["shards"][0]["term"].as_u64().unwrap() > term);
}

#[test]
fn a_two_shard_backup_survives_member_loss_but_not_a_missing_shard() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-ship-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let root = root.path();
    let key = root.join("master.key");
    fs::write(&key, format!("{KEY_HEX}\n")).unwrap();
    let bucket = root.join("bucket");
    let shipping = |dir: &Path| {
        format!(
            "[retention]\nsnapshot_interval = \"1s\"\n\n[ship]\nenabled = true\nurl = \"file://{}\"\n",
            dir.display()
        )
    };
    let old = root.join("old");
    let config = old.join("kronik.toml");
    init(&old, &key, "");
    let mut source = serve(&old);
    source.api(
        "POST",
        "/v1/privacy/mode",
        json!({"mode": "on", "reason": "protect blobs"}),
    );
    let media = base64::engine::general_purpose::STANDARD.encode(shipping::guest("media"));
    source.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": media, "reason": "a private blob"}),
    );
    let media = (0..)
        .map(|i| ActorRef::new("media", format!("m{i}")).unwrap())
        .find(|actor| shard_of(actor, 2) == 1)
        .unwrap();
    source.api(
        "POST",
        &format!("/v1/actors/{media}/messages"),
        json!({"name": "put?size=300001", "subject": "user:live", "reason": "keep"}),
    );
    let held = source.api("GET", &format!("/v1/actors/{media}/blobs"), Value::Null);
    let hash = held["blobs"][0]["hash"].as_str().unwrap();
    assert!(hash.starts_with("b3s:"), "{held}");
    let wasm = base64::engine::general_purpose::STANDARD.encode(shipping::guest("counter"));
    source.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "two counters"}),
    );
    source.api(
        "POST",
        "/v1/actors/counter/forget/messages",
        json!({"name": "note", "text": "forget this", "subject": "user:gone", "reason": "erase"}),
    );
    source.api(
        "POST",
        "/v1/privacy/erase",
        json!({"subject": "user:gone", "reason": "erase"}),
    );
    source.kill9();
    let settings = fs::read_to_string(&config).unwrap() + &shipping(&bucket);
    fs::write(&config, settings).unwrap();
    let mut source = serve(&old);
    let [a, b] = [0, 1].map(|shard| {
        (0..)
            .map(|n| ActorRef::new("counter", format!("k{n}")).unwrap())
            .find(|actor| shard_of(actor, 2) == shard)
            .unwrap()
    });
    let send = |actor: &ActorRef, name: &str, text: &str| {
        let reply = source.api(
            "POST",
            &format!("/v1/actors/{actor}/messages"),
            json!({"name": name, "text": text, "reason": "traffic"}),
        );
        assert_eq!(reply["outcome"]["kind"], "committed", "{reply}");
        reply
    };
    assert_eq!(send(&a, "increment", "")["reply"]["text"], "1");
    let copy = |from: &Path, to: &Path| {
        assert!(
            std::process::Command::new("cp")
                .arg("-R")
                .arg(from)
                .arg(to)
                .status()
                .unwrap()
                .success()
        );
    };
    let early = wait_for_publication(&source);
    let receiver = root.join("receiver");
    copy(&bucket.join("shards/1"), &receiver);
    assert_eq!(send(&a, "forward", &b.key)["reply"]["text"], "2");
    source.wait_until("shard 1 acknowledges the forward", |d| {
        common::log_records(&d.dir)
            .iter()
            .any(|r| matches!(r, kronik_proto::Record::OutboxDelivered(_)))
    });
    let call = send(&b, "call", &format!("{a} increment"));
    assert_eq!(call["reply"]["text"], "reply 3");
    let histories = |d: &common::Daemon| {
        [(&a, "3", 3), (&b, "1", 2)].map(|(actor, count, turns)| {
            let path = format!("/v1/actors/{actor}");
            let state = d.api("GET", &path, Value::Null);
            assert_eq!(state["state"][0]["text"], count, "{actor}: {state}");
            let page = d.api("GET", &format!("{path}/history"), Value::Null);
            assert_eq!(page["turns"].as_array().unwrap().len(), turns, "{page}");
            page
        })
    };
    let before = histories(&source);
    let inventory = wait_for_publication(&source);
    let shards = &inventory["backup"]["shards"];
    assert_eq!(shards.as_array().unwrap().len(), 2);
    let shipped = [0, 1].map(|i| {
        assert_eq!(shards[i]["shard"], i);
        assert!(shards[i]["age_ms"].is_u64(), "{inventory}");
        assert!(shards[i]["error"].is_null(), "{inventory}");
        shards[i]["shipped_lsn"].as_u64().unwrap()
    });

    let incomplete = root.join("incomplete");
    copy(&bucket, &incomplete);
    fs::remove_dir_all(incomplete.join("shards/1")).unwrap();
    let check = old.join("incomplete.toml");
    fs::write(
        &check,
        format!(
            "[server]\ndata_dir = {:?}\n\n{}",
            source.data(),
            shipping(&incomplete)
        ),
    )
    .unwrap();
    let missing = status(&check);
    let backup = &missing["backup"];
    assert_eq!(backup["inventory_complete"], false, "{missing}");
    assert_eq!(backup["shards"][0]["shipped_lsn"], shipped[0]);
    assert_eq!(backup["shards"][1]["shard"], 1);
    assert!(backup["shards"][1]["error"].is_string(), "{missing}");
    source.kill9();
    fs::remove_dir_all(&old).unwrap();
    assert!(common::files_containing(&bucket, KEY_HEX.as_bytes()).is_empty());

    let new = root.join("new");
    let data = new.join("data");
    fs::create_dir_all(&data).unwrap();
    let restore = |from: &Path, data: &Path, dry: bool| {
        let mut command = common::command();
        command
            .args(["restore", "--json", "--from"])
            .arg(format!("file://{}", from.display()))
            .arg("--master-key-file")
            .arg(&key)
            .arg("--data-dir")
            .arg(data);
        if dry {
            command.arg("--dry-run");
        }
        common::Out::from(command.output().unwrap())
    };
    for dry in [true, false] {
        let out = restore(&incomplete, &data, dry);
        assert_eq!(out.code, 1, "{out:?}");
        assert!(
            out.json()["error"]["message"]
                .as_str()
                .unwrap()
                .contains("shard"),
            "{out:?}"
        );
        assert!(!data.join("branches/main/state.db").exists());
        assert!(!data.join("cluster-recovery.json").exists());
    }
    fs::rename(receiver, incomplete.join("shards/1")).unwrap();
    let earlier = &early["backup"]["shards"][1];
    let term = earlier["term"].as_u64().unwrap();
    assert_eq!(shards[1]["term"], term);
    assert!(shipped[1] > earlier["shipped_lsn"].as_u64().unwrap());
    let segment = format!(
        "shards/1/{term}/main/segments/{}.zst",
        kronik_log::segment_name(1)
    );
    fs::copy(bucket.join(&segment), incomplete.join(&segment)).unwrap();
    let lagged = root.join("lagged");
    let lagged_data = lagged.join("data");
    for dry in [true, false] {
        let out = restore(&incomplete, &lagged_data, dry);
        assert_eq!(out.code, 0, "{out:?}");
        let report = out.json();
        let cut = &report["cluster"]["shards"];
        assert!(cut[0]["trimmed"].as_u64().unwrap() > 0, "{report}");
        assert_eq!(cut[1]["shipped_lsn"], earlier["shipped_lsn"]);
        assert_eq!(cut[1]["restored_lsn"], earlier["shipped_lsn"]);
        assert_eq!(cut[1]["trimmed"], 0);
        assert_eq!(report["cluster"]["uncertain_roots"], 1, "{report}");
        if dry {
            assert!(!lagged_data.exists());
        }
    }
    init(&lagged, &key, "");
    let mut redelivered = serve(&lagged);
    redelivered.wait_until("the pending forward is delivered once", |d| {
        matches!(d.try_api("GET", &format!("/v1/actors/{b}"), Value::Null), Some((200, state)) if state["state"][0]["text"] == "1")
    });
    assert_eq!(
        redelivered.api("GET", &format!("/v1/actors/{a}"), Value::Null)["state"][0]["text"],
        "2"
    );
    redelivered.kill9();
    for dry in [true, false] {
        let out = restore(&bucket, &data, dry);
        assert_eq!(out.code, 0, "{out:?}");
        let report = out.json();
        assert_eq!(report["dry_run"], dry);
        let cluster = &report["cluster"];
        assert_eq!(cluster["cluster_id"], inventory["cluster_id"]);
        assert_eq!(cluster["shards"].as_array().unwrap().len(), 2);
        for (i, lsn) in shipped.iter().enumerate() {
            let shard = &cluster["shards"][i];
            assert_eq!(shard["shard"], i);
            assert_eq!(shard["shipped_lsn"], *lsn);
            assert!(shard["age_ms"].is_u64(), "{report}");
            assert_eq!(shard["restored_lsn"], *lsn);
            assert_eq!(shard["trimmed"], 0);
        }
        if dry {
            assert!(!data.join("branches/main/state.db").exists());
            assert!(!data.join("cluster-recovery.json").exists());
        }
    }
    for dir in [&data, &data.join("shards/1")] {
        assert!(
            !kronik_sched::snapshots::list(dir, "main").is_empty(),
            "{dir:?}"
        );
    }
    init(&new, &key, "");
    let first = serve(&new);
    let remote_history = format!("/v1/actors/{b}/history");
    first.wait_until("the recovered shard 1 serves", |d| {
        matches!(
            d.try_api("GET", &remote_history, Value::Null),
            Some((200, _))
        )
    });
    let fresh = status(&new.join("kronik.toml"));
    assert_ne!(fresh["cluster_id"], inventory["cluster_id"]);
    assert_eq!(histories(&first), before);
    let privacy = first.api("GET", "/v1/privacy", Value::Null);
    assert_eq!(privacy["mode"], "on");
    assert_eq!(privacy["keystore"]["erased"], 1, "{privacy}");
    let blob = common::Out::from(
        common::command()
            .arg("--socket")
            .arg(first.dir.join("api.sock"))
            .args(["--json", "blobs", "inspect", hash, "--verify"])
            .output()
            .unwrap(),
    );
    assert_eq!(blob.code, 0, "{blob:?}");
    let verified = blob.json();
    assert_eq!(verified["verified"], true, "{verified}");
    assert_eq!(verified["subject"], "user:live");
    let turn = format!("/v1/turns/{}", call["turn_id"].as_str().unwrap());
    let restored = first.api("GET", &turn, Value::Null);
    assert_eq!(
        restored["output"]["reply"]["body"]["value"]["text"],
        "reply 3"
    );
    let second = two_shards::second_member(root, &first);
    let joined = status(&second.dir.join("kronik.toml"));
    assert_eq!(joined["cluster_id"], fresh["cluster_id"]);
    assert_ne!(joined["local_member_id"], fresh["local_member_id"]);
    first.wait_until("the new leader serves shard 1's recovered history", |d| {
        matches!(d.try_api("GET", &remote_history, Value::Null), Some((200, page)) if page == before[1])
    });
}
