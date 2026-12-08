//! `[ship]` on a cluster of several shards uploads shard 0 only, and the
//! member says so when it starts to ship (#1185). One member of the real
//! binary, its own cluster of two shards.

// Test harness code: unwraps are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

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
