//! `kronik secret restore` on a cluster (ADR 0177, #1109): three members of
//! the real binary on this machine, whose stores all lack a version that the
//! log records.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";
const ROTATED: &str = "rotated-before-the-loss-51be";

/// A member: its files below `dir`, and its daemon while it runs.
struct Member {
    dir: PathBuf,
    address: String,
    daemon: Option<Child>,
}

impl Member {
    fn new(root: &Path, name: &str) -> Member {
        let dir = root.join(name);
        for sub in ["data", "keys"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(
            dir.join("kronik.toml"),
            format!(
                "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
                 admin_listen = \"127.0.0.1:0\"\n\n[keys]\nmaster_key_file = {:?}\n",
                dir.join("data"),
                dir.join("api.sock"),
                common::free_port(),
                dir.join("keys/master.key"),
            ),
        )
        .unwrap();
        Member {
            dir,
            address: format!("127.0.0.1:{}", common::free_port()),
            daemon: None,
        }
    }

    /// `kronik cluster ARGS` with this member's configuration.
    fn cluster(&self, args: &[&str]) -> Command {
        let mut command = common::command();
        command.arg("cluster").arg(args[0]).arg("--config");
        command.arg(self.dir.join("kronik.toml")).args(&args[1..]);
        command
    }

    /// Runs `cluster init` or `cluster join`.
    fn enter(&self, command: &str, arguments: &[&str]) {
        let mut args = vec![command, "--advertise", &self.address];
        args.extend(["--listen", &self.address, "--reason", "a test member"]);
        args.extend(arguments);
        let out = common::Out::from(self.cluster(&args).output().unwrap());
        assert_eq!(out.code, 0, "cluster {command}: {out:?}");
    }

    /// Starts the daemon, also again when it stopped, as its unit does: a
    /// member that loses shard 0 does.
    fn run(&mut self) {
        if let Some(child) = &mut self.daemon
            && child.try_wait().unwrap().is_none()
        {
            return;
        }
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("serve.log"))
            .unwrap();
        let child = common::command()
            .args(["serve", "--config"])
            .arg(self.dir.join("kronik.toml"))
            .env("KRONIK_LOG", "info")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.daemon = Some(child);
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// How many versions of the secret the member's store has.
    fn versions(&self) -> rusqlite::Result<i64> {
        let store = rusqlite::Connection::open_with_flags(
            self.store(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let count = "SELECT count(*) FROM secrets WHERE name = 'api-key'";
        store.query_row(count, [], |r| r.get(0))
    }

    fn store(&self) -> PathBuf {
        self.dir.join("data/keys/secrets.db")
    }

    fn api(&self, method: &str, path: &str, body: &Value) -> Option<(u16, Value)> {
        common::try_api(&self.dir.join("api.sock"), method, path, body, None)
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        self.kill();
    }
}

struct Cluster {
    members: Vec<Member>,
}

impl Cluster {
    /// Polls `check` until it gives a value, for up to 120 s, while the
    /// members that were started run.
    fn until<T>(&mut self, what: &str, check: impl Fn(&Cluster) -> Result<T, String>) -> T {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            for member in self.members.iter_mut().filter(|m| m.daemon.is_some()) {
                member.run();
            }
            match check(self) {
                Ok(value) => return value,
                Err(last) if Instant::now() > deadline => {
                    for member in &self.members {
                        let log = std::fs::read_to_string(member.dir.join("serve.log"));
                        eprintln!("{}:\n{}", member.dir.display(), log.unwrap_or_default());
                    }
                    panic!("{what}: not within 120 s: {last}");
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    /// The running member whose API answers: shard 0's leader.
    fn leader(&self) -> Result<usize, String> {
        let health = |m: &Member| {
            m.daemon.is_some()
                && m.api("GET", "/v1/health", &Value::Null)
                    .is_some_and(|a| a.0 == 200)
        };
        self.members
            .iter()
            .position(health)
            .ok_or("no member serves the API".into())
    }

    /// What the leader answers a request that it takes.
    fn api(&mut self, method: &str, path: &str, body: Value) -> Value {
        self.until(path, |c| {
            match c.members[c.leader()?].api(method, path, &body) {
                Some((200, answer)) => Ok(answer),
                answer => Err(format!("{method} {path}: {answer:?}")),
            }
        })
    }

    /// Whether every member's store has both versions of the secret.
    fn two_versions(&self) -> Result<(), String> {
        let versions: Vec<_> = self.members.iter().map(Member::versions).collect();
        (versions == [Ok(2), Ok(2), Ok(2)])
            .then_some(())
            .ok_or(format!("{versions:?}"))
    }

    /// The counter's `hmac` reply: proof that the secret decrypts.
    fn hmac(&mut self) -> Value {
        let body = json!({"name": "hmac", "text": "api-key\nsome data", "reason": "test"});
        let answer = self.api("POST", "/v1/actors/counter/h/messages", body);
        let mac = answer["reply"]["text"].clone();
        assert!(mac.is_string(), "no hmac reply: {answer}");
        mac
    }
}

/// Every member's store lacks the newest version's row, so the leader cannot
/// certify its scrub inventory. `secret restore` puts the value back, both
/// followers copy the leader's store at its `secret.restore` event, and so
/// the next leader serves the reads that scrub and uses the value.
#[test]
fn a_restored_secret_version_reaches_every_member() {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-secrets-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut c = Cluster {
        members: ["one", "two", "three"]
            .map(|name| Member::new(root.path(), name))
            .into(),
    };
    std::fs::write(
        c.members[0].dir.join("keys/master.key"),
        format!("{KEY_HEX}\n"),
    )
    .unwrap();
    c.members[0].enter("init", &["--shards", "1"]);
    c.members[0].run();
    c.until("member 1 serves", Cluster::leader);
    for joiner in 1..3 {
        let out = common::Out::from(c.members[0].cluster(&["token"]).output().unwrap());
        assert_eq!(out.code, 0, "cluster token: {out:?}");
        c.members[joiner].enter("join", &[out.stdout.trim()]);
        c.members[joiner].run();
        c.until("the joiner votes", |c| {
            let out = common::Out::from(c.members[0].cluster(&["status"]).output().unwrap());
            let status: Value =
                serde_json::from_str(&out.stdout).map_err(|_| format!("{out:?}"))?;
            let active = |m: &&Value| m["persisted_phase"] == "ACTIVE";
            let voters = status["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(active);
            (voters.count() == joiner + 1)
                .then_some(())
                .ok_or(status.to_string())
        });
    }

    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    let deploy = json!({"wasm_base64": wasm, "reason": "test"});
    c.api("POST", "/v1/deployments", deploy);
    let grant = json!({"kind": "counter", "capability": "secret:api-key", "reason": "test"});
    c.api("POST", "/v1/grants", grant);
    let mut version = Value::Null;
    for value in ["the-first-value-07d2", ROTATED] {
        let set = c.api(
            "PUT",
            "/v1/secrets/api-key",
            json!({"text": value, "reason": "test"}),
        );
        version = set["secret"]["version"].clone();
    }
    let mac = c.hmac();
    c.until("every member has the secret", Cluster::two_versions);

    // Every member loses the newest version's row.
    for member in &mut c.members {
        member.kill();
    }
    let newest = "DELETE FROM secrets WHERE name = 'api-key' AND version =
                  (SELECT max(version) FROM secrets WHERE name = 'api-key')";
    for member in &mut c.members {
        let store = rusqlite::Connection::open(member.store()).unwrap();
        assert_eq!(store.execute(newest, []).unwrap(), 1);
        drop(store);
        member.run();
    }
    let history = "/v1/secrets/api-key/history";
    c.until("the leader misses the value", |c| {
        let answer = c.members[c.leader()?].api("GET", history, &Value::Null);
        match &answer {
            Some((503, e)) if e["error"]["code"] == "SECRET_UNAVAILABLE" => Ok(()),
            Some((200, _)) => panic!("a store without the value is certified: {answer:?}"),
            _ => Err(format!("{answer:?}")),
        }
    });

    let leader = c.until("a leader", Cluster::leader);
    let mut restore = common::command()
        .args(["--json", "secret", "restore", "api-key", "--version"])
        .arg(version.to_string())
        .args(["--reason", "lost on every member", "--socket"])
        .arg(c.members[leader].dir.join("api.sock"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = restore.stdin.take().unwrap();
    stdin.write_all(ROTATED.as_bytes()).unwrap();
    drop(stdin);
    let out = common::Out::from(restore.wait_with_output().unwrap());
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(out.json()["inventory_complete"], true, "{out:?}");

    c.until("both followers copied the store", Cluster::two_versions);
    c.members[leader].kill();
    let next = c.until("another leader", Cluster::leader);
    assert_ne!(next, leader);
    c.api("GET", history, Value::Null);
    assert_eq!(c.hmac(), mac, "the restored value is not the one set");
}
