//! A fleet enrollment when another member takes shard 0 (#1995, ADR 0105):
//! three members of the real binary with the same `[fleet]` section, and
//! `scripts/fleet-controller.py` as their controller. The client key and the
//! bearer of an enrollment stay on the member that enrolled.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test harness code"
)]

mod common;
#[path = "support/members.rs"]
mod members;

use std::io::Write as _;
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use base64::Engine as _;
use members::{Member, three_members, until};
use serde_json::{Value, json};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const CONTROLLER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/fleet-controller.py"
);
const REASON: &str = "a fleet test";

fn write_private(path: &Path, text: &str) {
    let staged = path.with_extension("staged");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&staged)
        .unwrap();
    file.write_all(text.as_bytes()).unwrap();
    std::fs::rename(staged, path).unwrap();
}

struct Controller {
    dir: PathBuf,
    port: u16,
    process: Option<Child>,
    requests: String,
}

impl Controller {
    fn new(root: &Path) -> Controller {
        let dir = root.join("controller");
        std::fs::create_dir(&dir).unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        write_private(&dir.join("ca.pem"), &ca.self_signed(&ca_key).unwrap().pem());
        write_private(&dir.join("ca.key"), &ca_key.serialize_pem());
        let key = rcgen::KeyPair::generate().unwrap();
        let server = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&key, &rcgen::Issuer::new(ca, ca_key))
            .unwrap();
        write_private(&dir.join("server.pem"), &server.pem());
        write_private(&dir.join("server.key"), &key.serialize_pem());
        write_private(&dir.join("requests"), "");
        Controller {
            dir,
            port: common::free_port(),
            process: None,
            requests: String::new(),
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn section(&self) -> String {
        format!(
            "\n[fleet]\nurl = {:?}\nca_file = {:?}\ninstallation = \"acme-prod\"\n\
             cluster = \"payments\"\nscopes = [\"read\", \"operate\"]\n",
            self.url(),
            self.dir.join("ca.pem"),
        )
    }

    /// Admits one enrollment with the one-time credential `token` and `plan`.
    fn admit(&mut self, token: &str, plan: &Value) {
        self.stop();
        write_private(&self.dir.join("token"), token);
        write_private(&self.dir.join("plan"), &plan.to_string());
        let mut command = Command::new("python3");
        command.args(["-B", CONTROLLER, "--port", &self.port.to_string()]);
        for (flag, file) in [
            ("--cert", "server.pem"),
            ("--key", "server.key"),
            ("--client-ca", "ca.pem"),
            ("--issuer-key", "ca.key"),
            ("--token-file", "token"),
            ("--plan", "plan"),
            ("--state", "state"),
            ("--observations", "observations"),
            ("--requests", "requests"),
        ] {
            command.arg(flag).arg(self.dir.join(file));
        }
        let log = std::fs::File::create(self.dir.join("log")).unwrap();
        self.process = Some(command.stdin(Stdio::null()).stderr(log).spawn().unwrap());
        for _ in 0..400 {
            if TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let log = std::fs::read_to_string(self.dir.join("log"));
        panic!("the controller does not listen: {log:?}");
    }

    fn stop(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }

    /// Sends one request through the open stream of `enrollment`.
    fn send(&mut self, id: &str, enrollment: &str, method: &str, path: &str, body: &Value) {
        let request = json!({
            "id": id,
            "request_id": enrollment,
            "method": method,
            "path": path,
            "body": body,
        });
        self.requests += &format!("{request}\n");
        write_private(&self.dir.join("requests"), &self.requests);
    }

    fn increment(&mut self, id: &str, enrollment: &str, key: &str) {
        let path = format!("/v1/actors/counter/{key}/messages");
        self.send(id, enrollment, "POST", &path, &increment());
    }

    fn observed(&self, event: &str, fields: &[(&str, &str)]) -> Vec<Value> {
        std::fs::read_to_string(self.dir.join("observations"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|seen| seen["event"] == event && fields.iter().all(|(k, v)| seen[*k] == *v))
            .collect()
    }

    fn wait(&self, members: &mut [Member], event: &str, fields: &[(&str, &str)], count: usize) {
        until(members, &format!("{event} {fields:?}"), |_| {
            let seen = self.observed(event, fields);
            if seen.len() >= count {
                Ok(())
            } else {
                Err(std::fs::read_to_string(self.dir.join("observations")).unwrap_or_default())
            }
        });
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.stop();
    }
}

#[test]
fn fleet_summarizes_enrollment_but_json_keeps_the_complete_record() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let mut controller = Controller::new(dir);
    let command = common::Daemon::command(
        env!("CARGO_BIN_EXE_kronik"),
        dir,
        Some(&controller.section()),
    );
    let daemon = common::Daemon::spawn(dir, command);
    let fleet = |args: &[&str]| {
        let out = common::command()
            .arg("--socket")
            .arg(daemon.socket())
            .arg("fleet")
            .args(args)
            .output()
            .unwrap();
        let out = common::Out::from(out);
        assert_eq!(out.code, 0, "{out:?}");
        out
    };
    let url = controller.url();
    let preview = fleet(&["--json", "enroll", &url, "--reason", REASON, "--dry-run"]).json();
    controller.admit("one-time", &preview["plan"]);
    let enrolled = fleet(&["enroll", &url, "--token", "one-time", "--reason", REASON]);
    let status = fleet(&["status"]);
    assert_eq!(enrolled.stdout, status.stdout);
    assert_eq!(
        status.stdout,
        format!(
            "Fleet enrollment: active (epoch 1)\n  Controller    {url}\n  Scopes        read, operate\nLocal admission: allowed\n"
        )
    );
    let json = fleet(&["--json", "status"]).json();
    assert_eq!(json, daemon.api("GET", "/v1/fleet", Value::Null));
    for key in ["csr_der", "client_cert_der"] {
        assert!(json["state"][key][0].is_number(), "{key}");
    }

    let preview = fleet(&["revoke", "--reason", REASON, "--dry-run"]);
    assert_eq!(
        preview.stdout,
        format!("Dry run: revoke; nothing changed\n{}", status.stdout)
    );
    let revoked = fleet(&["revoke", "--reason", REASON]);
    assert!(
        revoked
            .stdout
            .starts_with("Fleet enrollment: revoked (epoch 1)\n")
    );
    assert!(revoked.stdout.ends_with("Local admission: blocked\n"));
}

fn increment() -> Value {
    json!({"name": "increment", "reason": REASON})
}

fn signal(member: &Member, name: &str) {
    let pid = member.daemon.as_ref().unwrap().id().to_string();
    let sent = Command::new("kill").args([name, &pid]).status().unwrap();
    assert!(sent.success(), "kill {name} {pid}");
}

fn api(member: &Member, method: &str, path: &str, body: &Value) -> Option<(u16, Value)> {
    common::try_api(&member.dir.join("api.sock"), method, path, body, None)
}

fn read(member: &Member, path: &str) -> Result<Value, String> {
    match api(member, "GET", path, &Value::Null) {
        Some((200, answer)) => Ok(answer),
        other => Err(format!("GET {path}: {other:?}")),
    }
}

/// The committed turns of counter/`key`, as shard 0's leader answers.
fn turns(members: &mut [Member], leader: usize, key: &str) -> u64 {
    until(members, "the actor's turns", |members| {
        let actor = read(&members[leader], &format!("/v1/actors/counter/{key}"))?;
        Ok(actor["actor"]["turns"].as_u64().unwrap())
    })
}

/// Commits a turn of counter/`key` through shard 0's leader, once the key's
/// shard has a leader too.
fn commits(members: &mut [Member], leader: usize, key: &str) {
    let path = format!("/v1/actors/counter/{key}/messages");
    until(members, "a turn commits", |members| {
        match api(&members[leader], "POST", &path, &increment()) {
            Some((200, _)) => Ok(()),
            other => Err(format!("{other:?}")),
        }
    });
}

fn fleet(member: &Member, args: &[&str]) -> Value {
    let out = common::command()
        .arg("--socket")
        .arg(member.dir.join("api.sock"))
        .args(["--json", "fleet"])
        .args(args)
        .output()
        .unwrap();
    let out = common::Out::from(out);
    assert_eq!(out.code, 0, "fleet {args:?}: {out:?}");
    out.json()
}

/// The member among `candidates` that serves the API as shard 0's leader.
fn leader_among(members: &mut [Member], candidates: &[usize]) -> usize {
    until(members, "a member serves shard 0", |members| {
        let mut last = String::new();
        for &i in candidates {
            match read(&members[i], "/v1/fleet") {
                Ok(_) => return Ok(i),
                Err(why) => last = why,
            }
        }
        Err(last)
    })
}

struct Enrolled {
    members: [Member; 3],
    controller: Controller,
    /// An actor of shard 0 and one of shard 1.
    keys: [String; 2],
    state: Value,
    _root: tempfile::TempDir,
}

/// Three members and two shards. Member 1 leads shard 0 and is enrolled,
/// member 2 leads shard 1, and the controller has used its stream.
fn enrolled() -> Enrolled {
    let root = tempfile::Builder::new()
        .prefix("kronik-cluster-fleet-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut controller = Controller::new(root.path());
    let mut members = three_members(root.path(), "2", &controller.section());
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    let deploy = json!({"wasm_base64": wasm, "reason": REASON});
    let (code, answer) = api(&members[0], "POST", "/v1/deployments", &deploy).unwrap();
    assert_eq!(code, 200, "{answer}");
    until(&mut members, "member 2 leads shard 1", |members| {
        let status = members[0].status()?;
        let shards = status["shards"].as_array().into_iter().flatten();
        shards
            .map(|shard| shard["leader_member_id"].as_u64())
            .eq([Some(1), Some(2)])
            .then_some(())
            .ok_or_else(|| status.to_string())
    });
    let mut keys = [String::new(), String::new()];
    until(&mut members, "an actor of each shard", |members| {
        for key in (0..64).map(|i| format!("k{i}")) {
            let path = format!("/v1/actors/counter/{key}/messages");
            let sent = api(&members[0], "POST", &path, &increment());
            let Some((200, sent)) = sent else {
                return Err(format!("{sent:?}"));
            };
            let on_1 = sent["turn_id"].as_str().unwrap().starts_with("main:1:");
            keys[usize::from(on_1)] = key;
            if keys.iter().all(|key| !key.is_empty()) {
                return Ok(());
            }
        }
        Err(format!("{keys:?}"))
    });
    let (url, dry_run) = (controller.url(), ["--reason", REASON, "--dry-run"]);
    let plan = fleet(&members[0], &[&["enroll", &url], &dry_run[..]].concat());
    controller.admit("one-time-1", &plan["plan"]);
    let mut enrolled = Enrolled {
        members,
        controller,
        keys,
        state: Value::Null,
        _root: root,
    };
    enrolled.enroll(0, "one-time-1");
    assert_eq!(enrolled.state["epoch"], 1, "{}", enrolled.state);
    assert_eq!(enrolled.state["plan"], plan["plan"]);
    enrolled.control("enrolled", 0);
    enrolled
}

impl Enrolled {
    fn id(&self) -> String {
        self.state["request_id"].as_str().unwrap().to_owned()
    }

    fn enroll(&mut self, leader: usize, token: &str) {
        let url = self.controller.url();
        let args = ["enroll", &url, "--token", token, "--reason", REASON];
        let status = fleet(&self.members[leader], &args);
        assert_eq!(status["admitting"], true, "{status}");
        assert_eq!(status["state"]["phase"], "active", "{status}");
        self.state = status["state"].clone();
        let id = self.id();
        let fields = [("request_id", id.as_str())];
        self.controller
            .wait(&mut self.members, "stream_open", &fields, 1);
    }

    /// Waits until `enrollment` has no open stream, and counts the closed.
    fn closed(&mut self, enrollment: &str) -> usize {
        until(&mut self.members, "its streams are closed", |_| {
            let fields = [("request_id", enrollment)];
            let [opened, closed] = ["stream_open", "stream_closed"]
                .map(|event| self.controller.observed(event, &fields).len());
            (opened == closed)
                .then_some(closed)
                .ok_or_else(|| format!("{opened} opened, {closed} closed"))
        })
    }

    fn turns(&mut self, leader: usize) -> [u64; 2] {
        [0, 1].map(|shard| turns(&mut self.members, leader, &self.keys[shard]))
    }

    /// The status of a request through the stream of the enrollment.
    fn answered(&mut self, id: &str) -> Value {
        let fields = [("id", id)];
        self.controller
            .wait(&mut self.members, "http_result", &fields, 1);
        self.controller.observed("http_result", &fields)[0]["status"].clone()
    }

    /// The enrollment's stream runs a turn on each shard, and its scopes
    /// do not reach `GET /v1/tokens`. Member `leader` leads shard 0.
    fn control(&mut self, label: &str, leader: usize) {
        let id = self.id();
        for key in &self.keys {
            commits(&mut self.members, leader, key);
        }
        let before = self.turns(leader);
        for (shard, key) in self.keys.clone().iter().enumerate() {
            let label = format!("{label}-{shard}");
            self.controller.increment(&label, &id, key);
            assert_eq!(self.answered(&label), 200, "{label}");
        }
        assert_eq!(self.turns(leader), before.map(|turns| turns + 1));
        let label = format!("{label}-tokens");
        self.controller
            .send(&label, &id, "GET", "/v1/tokens", &Value::Null);
        assert_eq!(self.answered(&label), 403, "{label}");
    }

    /// The member that took shard 0 over has the enrollment from the log and
    /// neither its key nor its bearer: it says so and admits nothing.
    fn fails_closed(&self, leader: usize) {
        let status = fleet(&self.members[leader], &["status"]);
        assert_eq!(status["state"], self.state);
        assert_eq!(status["admitting"], false, "{status}");
        assert_eq!(status["admission_error"], "UNAVAILABLE", "{status}");
        let hint = status["recovery_hint"].as_str().unwrap();
        assert!(hint.contains("fleet revoke") && hint.contains("enroll"));
        assert!(!self.members[leader].dir.join("data/keys/fleet").exists());
    }

    fn bearer(&self, member: usize) -> String {
        let path = self.members[member].dir.join("data/keys/fleet/bearer");
        std::fs::read_to_string(path).unwrap()
    }

    /// Whether shard 0's leader takes `bearer` as an ordinary API token.
    fn accepts(&self, leader: usize, bearer: &str) -> bool {
        let socket = self.members[leader].dir.join("api.sock");
        let (code, answer) =
            common::try_api(&socket, "GET", "/v1/actors", &Value::Null, Some(bearer)).unwrap();
        assert!([200, 401].contains(&code), "{code} {answer}");
        code == 200
    }
}

/// Waits until `member` follows `leader` on shard 0, by its own status.
fn follows(members: &mut [Member], member: usize, leader: usize) {
    until(members, "the member follows shard 0's leader", |members| {
        let status = members[member].status()?;
        let shard_0 = &status["metadata"];
        (shard_0["local"]["role"] == "FOLLOWER" && shard_0["leader_member_id"] == leader + 1)
            .then_some(())
            .ok_or_else(|| shard_0.to_string())
    });
}

/// Member 1 is stopped, not dead: its stream stays open while another member
/// takes shard 0. What the controller then sends through it does not commit
/// on shard 1, which member 2 leads. The enrollment is good again when
/// member 1 leads again.
#[test]
fn the_old_stream_admits_nothing_and_the_enrollment_waits_for_its_member() {
    let mut fleet = enrolled();
    let id = fleet.id();
    let before = fleet.turns(0);

    signal(&fleet.members[0], "-STOP");
    let next = leader_among(&mut fleet.members, &[1, 2]);
    let third = 3 - next;
    fleet.fails_closed(next);
    follows(&mut fleet.members, third, next);

    let [zero, one] = fleet.keys.clone();
    let late = [("id", "late")];
    fleet.controller.increment("late", &id, &one);
    fleet
        .controller
        .wait(&mut fleet.members, "http_request", &late, 1);
    signal(&fleet.members[0], "-CONT");
    follows(&mut fleet.members, 0, next);
    let closed = fleet.closed(&id);
    let seen = fleet.controller.observed("http_result", &late);
    assert!(seen.iter().all(|seen| seen["status"] != 200), "{seen:?}");
    assert_eq!(fleet.turns(next), before);
    fleet.fails_closed(next);

    fleet.members[third].kill();
    commits(&mut fleet.members, next, &zero);
    fleet.members[next].kill();
    fleet.members[third].run();
    leader_among(&mut fleet.members, &[0]);
    let returned = [("request_id", id.as_str())];
    fleet
        .controller
        .wait(&mut fleet.members, "stream_open", &returned, closed + 1);
    let status = self::fleet(&fleet.members[0], &["status"]);
    assert_eq!(status["state"], fleet.state);
    assert_eq!(status["admitting"], true, "{status}");
    fleet.control("returned", 0);
}

/// Member 1 does not come back. A revocation and a fresh enrollment on the
/// member that took shard 0 restore control, and end the old credential.
#[test]
fn a_fresh_enrollment_on_the_successor_restores_control() {
    let mut fleet = enrolled();
    let (old, old_bearer) = (fleet.state.clone(), fleet.bearer(0));

    fleet.members[0].kill();
    let next = leader_among(&mut fleet.members, &[1, 2]);
    fleet.fails_closed(next);
    let old_id = fleet.id();
    let closed = fleet.closed(&old_id);

    let revoked = self::fleet(&fleet.members[next], &["revoke", "--reason", REASON]);
    assert_eq!(revoked["state"]["phase"], "revoked", "{revoked}");
    assert!(!fleet.accepts(next, &old_bearer));
    fleet.controller.admit("one-time-2", &old["plan"]);
    fleet.enroll(next, "one-time-2");
    assert_eq!(fleet.state["epoch"], 2, "{}", fleet.state);
    assert_eq!(fleet.state["plan"], old["plan"]);
    assert_ne!(fleet.state["request_id"], old["request_id"]);
    assert_ne!(fleet.state["client_key_sha256"], old["client_key_sha256"]);
    fleet.control("recovered", next);
    let audit = read(&fleet.members[next], "/v1/audit?limit=1000").unwrap();
    let by = format!("token:fleet-2-{}", &fleet.id()[..32]);
    let sent = |line: &Value| line["action"] == "send" && line["token_id"] == by;
    assert!(audit["lines"].as_array().unwrap().iter().any(sent));

    fleet.members[0].run();
    follows(&mut fleet.members, 0, next);
    assert_eq!(fleet.closed(&old_id), closed);

    let bearer = fleet.bearer(next);
    assert!(fleet.accepts(next, &bearer));
    let revoked = self::fleet(&fleet.members[next], &["revoke", "--reason", REASON]);
    assert_eq!(revoked["state"]["phase"], "revoked", "{revoked}");
    let id = fleet.id();
    fleet.closed(&id);
    assert!(!fleet.accepts(next, &bearer));
}
