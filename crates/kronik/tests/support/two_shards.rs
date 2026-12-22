//! Two shards on two members of the real binary. The first member leads
//! both until the second joins and takes over shard 1.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::common;

const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";

/// A member's directory under `root`, with its configuration. `data` and
/// `keys` are private (0700) whatever the umask, as `kronik init` makes them.
fn member_dir(root: &Path, name: &str) -> PathBuf {
    use std::os::unix::fs::DirBuilderExt as _;
    let dir = root.join(name);
    std::fs::create_dir(&dir).unwrap();
    for sub in ["data", "keys"] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join(sub))
            .unwrap();
    }
    let config = format!(
        "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
         admin_listen = \"127.0.0.1:0\"\n\n[keys]\nmaster_key_file = {:?}\n\n\
         [foreign]\nrun_dir = {:?}\n",
        dir.join("data"),
        dir.join("api.sock"),
        common::free_port(),
        dir.join("keys/master.key"),
        dir.join("run"),
    );
    std::fs::write(dir.join("kronik.toml"), config).unwrap();
    dir
}

/// `kronik cluster <args[0]> --config <dir>/kronik.toml <args[1..]>`.
fn cluster(dir: &Path, args: &[&str]) -> common::Out {
    let out = common::command()
        .args(["cluster", args[0], "--config"])
        .arg(dir.join("kronik.toml"))
        .args(&args[1..])
        .output()
        .unwrap();
    common::Out::from(out)
}

/// The first member, `one` under `root`: a new cluster of two shards,
/// serving. It leads both.
pub fn first_member(root: &Path) -> common::Daemon {
    let one = member_dir(root, "one");
    std::fs::write(one.join("keys/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let address = format!("127.0.0.1:{}", common::free_port());
    let init = cluster(
        &one,
        &[
            "init",
            "--advertise",
            &address,
            "--listen",
            &address,
            "--shards",
            "2",
            "--reason",
            "a cluster with two shards",
        ],
    );
    assert_eq!(init.code, 0, "cluster init: {init:?}");
    let mut serve = common::command();
    serve
        .args(["serve", "--config"])
        .arg(one.join("kronik.toml"))
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null());
    common::Daemon::spawn(&one, serve)
}

/// The second member, `two` under `root`, joined to `first`'s cluster, once
/// it leads shard 1 and `first` still leads shard 0.
pub fn second_member(root: &Path, first: &common::Daemon) -> common::Daemon {
    let one = &first.dir;
    let two = member_dir(root, "two");
    let token = cluster(one, &["token"]);
    assert_eq!(token.code, 0, "cluster token: {token:?}");
    let address = format!("127.0.0.1:{}", common::free_port());
    let join = cluster(
        &two,
        &[
            "join",
            "--advertise",
            &address,
            "--listen",
            &address,
            "--reason",
            "a second member",
            token.stdout.trim(),
        ],
    );
    assert_eq!(join.code, 0, "cluster join: {join:?}");
    // A follower of shard 0 does not answer `/v1/health` with 200, so it is
    // started without waiting for that.
    let log = std::fs::File::create(two.join("serve.log")).unwrap();
    let second = common::command()
        .args(["serve", "--config"])
        .arg(two.join("kronik.toml"))
        .env("KRONIK_LOG", "info")
        .stdout(std::process::Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let second = common::Daemon {
        dir: two,
        child: Some(second),
        http: String::new(),
    };
    // Shard 1's preferred leader is the second member; shard 0 stays.
    first.wait_until("the second member leads shard 1", |_| {
        let Ok(status) = serde_json::from_str::<Value>(&cluster(one, &["status"]).stdout) else {
            return false;
        };
        let leader = |shard: u64| {
            status["shards"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|g| g["shard_id"] == shard)
                .and_then(|g| g["leader_member_id"].as_u64())
        };
        let me = status["local_member_id"].as_u64();
        leader(0) == me && leader(1).is_some_and(|l| Some(l) != me)
    });
    second
}
