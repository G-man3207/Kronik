//! M7 acceptance with a real `kronik serve`, real runsc and the
//! `foreign-echo` image (docs/design/m7-foreign.md §14), the starts of a
//! sandbox with a linked secret (ADR 0091, M23), and M21's hostile actor,
//! bounded for CI, with the `foreign-probe` image. Needs root, runsc and
//! `scripts/build-foreign-examples.sh` (`--only foreign-probe` for the
//! probe); without them the tests say why and pass, unless
//! `KRONIK_FOREIGN_TESTS=require` (`scripts/ci.sh foreign`), which turns that
//! into a failure. The trusted actor also needs runc at `/usr/bin/runc`, and
//! the registry test docker and skopeo; under require their absence fails
//! instead of skipping.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "support/bao.rs"]
mod bao;
mod common;
#[path = "support/two_shards.rs"]
mod two_shards;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use kronik_proto::log::v1 as pb;
use serde_json::{Value, json};

use bao::{BAO_TOKEN, Bao, Mode};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const RUNSC: &str = "/usr/local/bin/runsc";
const SECRET: &str = "s3cr3t-echo-token-7f1c";

fn layout() -> PathBuf {
    Path::new(ROOT).join("examples/dist/foreign-echo.oci")
}

/// Why the tests cannot run here, if they cannot.
fn missing() -> Option<String> {
    if !kronik_foreign::sys::is_root() {
        return Some("needs root".into());
    }
    if !Path::new(RUNSC).exists() {
        return Some(format!("needs runsc at {RUNSC}"));
    }
    if !layout().join("index.json").exists() {
        return Some(format!(
            "needs {} (run scripts/build-foreign-examples.sh)",
            layout().display()
        ));
    }
    None
}

fn should_run() -> bool {
    match missing() {
        None => true,
        Some(why) if std::env::var("KRONIK_FOREIGN_TESTS").as_deref() == Ok("require") => {
            panic!("KRONIK_FOREIGN_TESTS=require, but the foreign tests cannot run: {why}")
        }
        Some(why) => {
            eprintln!("skipped: the foreign tests {why}");
            false
        }
    }
}

struct Daemon {
    dir: PathBuf,
    child: Option<Child>,
    /// The admin listener, which serves `/metrics`.
    admin: String,
}

impl Daemon {
    /// The daemon process's pid, for reading its cgroup.
    fn pid(&self) -> u32 {
        self.child.as_ref().expect("the daemon was started").id()
    }

    fn start(dir: &Path) -> Daemon {
        Daemon::start_with(dir, &[])
    }

    fn start_with(dir: &Path, extra: &[&str]) -> Daemon {
        Daemon::start_config(dir, extra, "")
    }

    /// [`Daemon::start_with`] with `tables` appended to the configuration.
    fn start_config(dir: &Path, extra: &[&str], tables: &str) -> Daemon {
        let config = dir.join("kronik.toml");
        std::fs::write(
            &config,
            format!(
                "[server]\ndata_dir = {:?}\n\n[foreign]\nrun_dir = {:?}\n\n{tables}",
                dir.join("data"),
                dir.join("run")
            ),
        )
        .unwrap();
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("serve.log"))
            .unwrap();
        let admin = format!("127.0.0.1:{}", common::free_port());
        let child = Command::new(env!("CARGO_BIN_EXE_kronik"))
            .arg("serve")
            .env("KRONIK_DISK_RESERVE", "0B")
            .arg("--config")
            .arg(&config)
            .args([
                "--http-listen",
                "127.0.0.1:0",
                "--admin-listen",
                &admin,
                "--api-socket",
            ])
            .arg(dir.join("api.sock"))
            .args(extra)
            .env("KRONIK_LOG", "info")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let d = Daemon {
            dir: dir.to_path_buf(),
            child: Some(child),
            admin,
        };
        for _ in 0..2400 {
            if d.try_api("GET", "/v1/health", Value::Null)
                .is_some_and(|(s, _)| s == 200)
            {
                return d;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("daemon did not start: {}", d.serve_log());
    }

    fn serve_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("serve.log")).unwrap_or_default()
    }

    fn kill9(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// SIGTERM: a graceful stop.
    fn term(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let _ = c.wait();
        }
    }

    fn try_api(&self, method: &str, path: &str, body: Value) -> Option<(u16, Value)> {
        common::try_api(&self.dir.join("api.sock"), method, path, &body, None)
    }

    fn api(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.try_api(method, path, body)
            .unwrap_or_else(|| panic!("API {method} {path} failed: {}", self.serve_log()))
    }

    fn ok(&self, method: &str, path: &str, body: Value) -> Value {
        let (s, v) = self.api(method, path, body);
        assert_eq!(s, 200, "{method} {path}: {v}");
        v
    }

    /// Send the counter guest's `fetch-ok` once.
    fn send_fetch(&self, spec: &str) -> (u16, Value) {
        self.api(
            "POST",
            "/v1/actors/counter/c1/messages",
            json!({"name": "fetch-ok", "text": spec, "reason": "foreign test"}),
        )
    }

    /// The counter guest's `fetch-ok`: one request, the reply is
    /// `<status> <body>` or `error <e>`.
    fn fetch(&self, spec: &str) -> String {
        self.fetch_lsn(spec).0
    }

    /// Like `fetch`, with the LSN of the turn.
    fn fetch_lsn(&self, spec: &str) -> (String, u64) {
        let (status, v) = self.send_fetch(spec);
        assert_eq!(status, 200, "{spec}: {v}");
        let lsn = v["turn_id"]
            .as_str()
            .and_then(|t| t.rsplit(':').next())
            .and_then(|n| n.parse().ok())
            .unwrap();
        (
            v["reply"]["text"].as_str().unwrap_or_default().to_owned(),
            lsn,
        )
    }

    fn foreign(&self, name: &str) -> Value {
        self.ok("GET", &format!("/v1/foreign/{name}"), Value::Null)["foreign"].clone()
    }

    /// What `/metrics` shows of `kronik_foreign_*`: each series with its value.
    fn foreign_metrics(&self) -> BTreeMap<String, f64> {
        self.metrics("kronik_foreign_")
    }

    /// Each series of `/metrics` whose name starts with `prefix`, with its
    /// value.
    fn metrics(&self, prefix: &str) -> BTreeMap<String, f64> {
        let mut stream = TcpStream::connect(&self.admin).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        answer
            .lines()
            .filter(|line| line.starts_with(prefix))
            .map(|line| {
                let (series, value) = line.rsplit_once(' ').unwrap();
                (series.to_owned(), value.parse().unwrap())
            })
            .collect()
    }

    fn wait_until(&self, what: &str, f: impl Fn(&Daemon) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if f(self) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("timed out waiting for {what}: {}", self.serve_log());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.term();
    }
}

/// Removes every sandbox, namespace and mount the test left behind.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let run = self.0.join("run");
        for (bin, root, quiet) in [
            (RUNSC, run.join("runsc"), "-quiet"),
            ("/usr/bin/runc", run.join("runc"), "-q"),
        ] {
            for id in containers(bin, &root, quiet) {
                let _ = Command::new(bin)
                    .arg("--root")
                    .arg(&root)
                    .args(["delete", "--force", &id])
                    .output();
            }
            let _ = Command::new("umount").arg(root.join("null-netns")).output();
        }
        if let Ok(entries) = std::fs::read_dir(run.join("netns")) {
            for e in entries.flatten() {
                let _ = kronik_foreign::sys::delete_netns(&e.path());
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn containers(bin: &str, root: &Path, quiet: &str) -> Vec<String> {
    Command::new(bin)
        .arg("--root")
        .arg(root)
        .args(["list", quiet])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    kronik_core::ids::hex(&sha2::Sha256::digest(b))
}

fn files_containing(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            out.extend(files_containing(&p, needle));
        } else if md.is_file()
            && std::fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
        {
            out.push(p);
        }
    }
    out
}

/// The cgroup `kronik-foreign` gives a sandbox of this daemon: the daemon's
/// own delegated cgroup if it has one (`Ctx::cgroup_parent`), else
/// `/kronik/<first 8 hex of blake3(runsc root)>`, then `container_id(name)`.
fn actor_cgroup(daemon: &Daemon, runsc_root: &Path, name: &str) -> std::path::PathBuf {
    let instance = blake3::hash(runsc_root.as_os_str().as_encoded_bytes()).to_hex();
    let own = std::fs::read_to_string(format!("/proc/{}/cgroup", daemon.pid()))
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("0::").map(str::to_owned))
        });
    let parent = own
        .and_then(|cgroup| cgroup.strip_suffix("/daemon").map(str::to_owned))
        .unwrap_or_else(|| format!("/kronik/{}", &instance.as_str()[..8]));
    Path::new("/sys/fs/cgroup")
        .join(parent.trim_start_matches('/'))
        .join(kronik_foreign::container_id(name))
}

/// #1741: shard 1 calls the sandbox on the other member. The effect limits
/// allow the body, but the answer with its headers exceeds the cluster port.
#[test]
fn a_foreign_answer_too_large_for_the_cluster_port_runs_once() {
    use kronik_core::ids::{ActorRef, shard_of};

    if !should_run() {
        return;
    }
    let root = tempfile::Builder::new()
        .prefix("kronik-foreign-shards-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let _cleanup = Cleanup(root.path().join("one"));
    let mut first = two_shards::first_member(root.path());
    let _second = two_shards::second_member(root.path(), &first);
    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    first.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "foreign test"}),
    );
    let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());
    first.api(
        "POST",
        "/v1/foreign",
        json!({"name": "echo", "image": image, "port": 8080, "reason": "foreign test"}),
    );
    first.api(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "foreign:echo", "reason": "foreign test"}),
    );
    first.api(
        "POST",
        "/v1/limits",
        json!({"kind": "counter", "effect_response_bytes": 65 << 20,
               "effect_bytes_per_turn": 66 << 20, "reason": "foreign test"}),
    );
    let actor = (0..64)
        .map(|i| ActorRef::new("counter", format!("k{i}")).unwrap())
        .find(|actor| shard_of(actor, 2) == 1)
        .unwrap();
    let path = format!("/v1/actors/counter/{}", actor.key);
    let fetch = |url: &str| {
        let v = first.api(
            "POST",
            &format!("{path}/messages"),
            json!({"name": "fetch-ok", "text": format!("GET foreign://echo/{url}"),
                   "reason": "foreign test"}),
        );
        assert!(v["turn_id"].as_str().unwrap().starts_with("main:1:"), "{v}");
        v["reply"]["text"].as_str().unwrap().to_owned()
    };
    let reply = fetch("data?large=1");
    assert_eq!(reply, "error FetchError::TooLarge");
    let history = first.api("GET", &format!("{path}/history"), Value::Null);
    let effects = &history["turns"][0]["effects"];
    assert_eq!(effects.as_array().unwrap().len(), 1, "{history}");
    assert_eq!(effects[0]["kind"], "foreign.http", "{history}");
    assert_eq!(effects[0]["status"], "too_large", "{history}");
    assert!(
        effects[0]["error"]
            .as_str()
            .unwrap()
            .contains("cluster port"),
        "{history}"
    );
    // Both calls increment the same counter. The small answer comes back
    // intact, and shows that the large one ran exactly once.
    assert_eq!(fetch("data"), r#"200 {"count":2}"#);
    first.term();
}

#[test]
fn foreign_fetch_example_needs_its_own_grant_and_keeps_the_response_inline() {
    if !should_run() {
        return;
    }
    let (dir, _cleanup, _daemon) = sandbox_echo("kronik-foreign-fetch-", &[], 512 << 20);
    let run = |line: &str| {
        let out: common::Out = common::command()
            .current_dir(ROOT)
            .arg("--socket")
            .arg(dir.join("api.sock"))
            .arg("--json")
            .args(line.strip_prefix("kronik ").unwrap().split_whitespace())
            .output()
            .unwrap()
            .into();
        assert_eq!(out.code, 0, "{line}: {out:?}");
        out.json()
    };
    let mut commands = include_str!("../../../docs/reference/wit.md")
        .split_once("### Calling a foreign actor\n")
        .unwrap()
        .1
        .split_once("```sh\n")
        .unwrap()
        .1
        .split_once("\n```")
        .unwrap()
        .0
        .lines();
    let send = commands.next_back().unwrap();
    let grant = commands.next_back().unwrap();
    for setup in commands {
        run(setup);
    }
    run("kronik grant media http:echo --reason test");
    assert_eq!(
        run(send)["reply"]["text"],
        "denied(CAPABILITY_NOT_GRANTED: foreign:echo)"
    );
    run("kronik revoke media http:echo --reason test");
    run(grant);
    assert_eq!(run(send)["reply"]["text"], "status 200 inline 2");
    run("kronik limits set media --effect-response-size 1B --reason test");
    assert_eq!(run(send)["reply"]["text"], "too-large");
}

#[test]
fn foreign_actors_end_to_end() {
    if !should_run() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m7-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let mut d = Daemon::start(&dir);
    let runsc_root = dir.join("run/runsc");
    let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());

    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "foreign test"}),
    );
    d.ok(
        "PUT",
        "/v1/secrets/echo-token",
        json!({"text": SECRET, "reason": "foreign test"}),
    );

    // microvm needs a usable /dev/kvm and the pinned tool bundle. Without KVM
    // the add is refused up front with the gVisor suggestion; with KVM but no
    // bundle (this test installs none) it is FOREIGN_UNAVAILABLE. Either way
    // nothing is declared.
    let (s, v) = d.api(
        "POST",
        "/v1/foreign",
        json!({"name": "vm", "image": image, "port": 8080, "isolation": "microvm", "reason": "t"}),
    );
    let code = v["error"]["code"].as_str();
    if std::path::Path::new("/dev/kvm").exists() {
        assert!(
            matches!(code, Some("KVM_UNAVAILABLE" | "FOREIGN_UNAVAILABLE")),
            "{v}"
        );
    } else {
        assert_eq!((s, code), (503, Some("KVM_UNAVAILABLE")), "{v}");
        assert!(
            v["error"]["hint"].as_str().unwrap().contains("gvisor"),
            "{v}"
        );
    }
    let (_, v) = d.api("GET", "/v1/foreign", Value::Null);
    assert!(
        v["foreign"].as_array().unwrap().is_empty(),
        "a refused microvm add declared an actor: {v}"
    );
    let (s, v) = d.api(
        "POST",
        "/v1/foreign",
        json!({"name": "x", "image": "ghcr.io/org/x:latest", "port": 8080, "reason": "t"}),
    );
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("IMAGE_INVALID")),
        "{v}"
    );

    let v = d.ok(
        "POST",
        "/v1/foreign",
        json!({"name": "echo", "image": image, "port": 8080, "cpu_millis": 1000,
               "memory_bytes": 268435456u64, "secrets": ["ECHO_TOKEN=echo-token"],
               "reason": "foreign test"}),
    );
    assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    assert_eq!(v["foreign"]["platform"], "systrap");
    assert!(v["foreign"]["image"].as_str().unwrap().contains("@sha256:"));
    let (s, v) = d.api(
        "POST",
        "/v1/foreign",
        json!({"name": "echo", "image": image, "port": 8080, "reason": "again"}),
    );
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("FOREIGN_EXISTS")),
        "{v}"
    );
    assert_eq!(
        containers(RUNSC, &runsc_root, "-quiet"),
        [kronik_foreign::container_id("echo")]
    );

    // Default deny (I6): no grant, no call.
    let r = d.fetch("GET foreign://echo/healthz");
    assert!(r.contains("CAPABILITY_NOT_GRANTED"), "{r}");
    d.ok(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "foreign:echo", "reason": "foreign test"}),
    );
    // A fork of the history so far: the calls below are replayed in it.
    let fork = d.ok(
        "POST",
        "/v1/forks",
        json!({"at": "now", "reason": "foreign test"}),
    )["fork"]["name"]
        .as_str()
        .unwrap()
        .to_owned();

    assert_eq!(d.fetch("GET foreign://echo/healthz"), "200 ok");
    let r = d.fetch("POST foreign://echo/echo?x=1\nH content-type text/plain\n\nhello sandbox");
    assert!(r.starts_with("200 "), "{r}");
    let echoed: Value = serde_json::from_str(&r[4..]).unwrap();
    assert_eq!(echoed["body"], "hello sandbox");
    assert_eq!(echoed["headers"]["host"], "echo");
    assert_eq!(
        echoed["headers"]["idempotency-key"].as_str().unwrap().len(),
        64
    );
    let r = d.fetch("GET foreign://echo/env?name=ECHO_TOKEN");
    let env: Value = serde_json::from_str(&r[4..]).unwrap();
    assert_eq!(env["set"], true, "{r}");
    assert_eq!(env["sha256"], sha256_hex(SECRET.as_bytes()));

    // Egress is blocked: TCP, UDP and DNS from inside the sandbox all fail,
    // and its namespace has only lo.
    let host_ip = String::from_utf8(Command::new("hostname").arg("-I").output().unwrap().stdout)
        .unwrap()
        .split_whitespace()
        .find(|a| a.contains('.'))
        .unwrap_or("10.0.0.1")
        .to_owned();
    let r = d.fetch(&format!("GET foreign://echo/egress?target={host_ip}:22"));
    let egress: Value = serde_json::from_str(&r[4..]).unwrap();
    let attempts = egress["attempts"].as_array().unwrap();
    assert!(attempts.len() >= 8, "{r}");
    assert_eq!(
        egress["succeeded"], 0,
        "egress from the sandbox succeeded: {r}"
    );
    assert!(attempts.iter().all(|a| a["ok"] == false), "{r}");
    eprintln!("egress attempts from the sandbox: {r}");
    let ns = dir.join("run/netns/echo");
    assert_eq!(kronik_foreign::sys::netns_interfaces(&ns).unwrap(), ["lo"]);

    let hist = d.ok(
        "GET",
        "/v1/actors/counter/c1/history?limit=100",
        Value::Null,
    );
    let effects: Vec<Value> = hist["turns"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|t| t["effects"].as_array().cloned().unwrap_or_default())
        .collect();
    let live: Vec<&Value> = effects
        .iter()
        .filter(|e| e["kind"] == "foreign.http" && e["status"] == "ok")
        .collect();
    assert_eq!(live.len(), 4, "{effects:?}");
    assert!(live.iter().all(|e| e["target"] == "foreign:echo"));
    assert!(
        effects
            .iter()
            .any(|e| e["kind"] == "foreign.http" && e["status"] == "denied")
    );

    // A crash restarts it with backoff.
    let r = d.fetch("POST foreign://echo/exit?code=3");
    assert!(r.starts_with("200"), "{r}");
    d.wait_until("echo restarted", |d| {
        let f = d.foreign("echo");
        f["status"]["restarts"].as_u64() >= Some(1) && f["status"]["state"] == "running"
    });
    let f = d.foreign("echo");
    assert_eq!(f["status"]["last_exit"]["code"], 3, "{f}");
    let gap = f["status"]["since_ms"].as_u64().unwrap()
        - f["status"]["last_exit"]["at_ms"].as_u64().unwrap();
    assert!(
        gap >= 450,
        "restarted {gap} ms after the exit, before the backoff"
    );
    assert_eq!(d.fetch("GET foreign://echo/healthz"), "200 ok");

    // The daemon dies with the sandbox running: the next start removes the
    // leftover and starts it fresh before serving.
    d.kill9();
    assert_eq!(
        containers(RUNSC, &runsc_root, "-quiet"),
        [kronik_foreign::container_id("echo")]
    );
    d = Daemon::start(&dir);
    assert_eq!(d.foreign("echo")["status"]["state"], "running");
    assert_eq!(d.foreign("echo")["status"]["starts"], 1);
    assert_eq!(
        containers(RUNSC, &runsc_root, "-quiet"),
        [kronik_foreign::container_id("echo")]
    );
    let (r, last_call) = d.fetch_lsn("GET foreign://echo/healthz");
    assert_eq!(r, "200 ok");

    // trusted: plain runc and the host kernel. Egress denial is the empty
    // netns, not the seccomp filter.
    let runc = Path::new("/usr/bin/runc");
    if !runc.exists() {
        assert!(
            std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
            "KRONIK_FOREIGN_TESTS=require, but needs runc at {}",
            runc.display()
        );
        eprintln!(
            "skipped: trusted isolation needs runc at {}",
            runc.display()
        );
    } else {
        let v = d.ok(
            "POST",
            "/v1/foreign",
            json!({"name": "echo-t", "image": image, "port": 8080, "isolation": "trusted",
                   "reason": "foreign test"}),
        );
        assert!(
            v["warnings"][0].as_str().unwrap().contains("plain runc"),
            "{v}"
        );
        assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
        // shortcut: runc's state.json keeps loaded syscall names as strings, if a release stops writing them assert a denied syscall from inside the sandbox
        let id = kronik_foreign::container_id("echo-t");
        let state_path = dir.join("run/runc").join(&id).join("state.json");
        let state: Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap_or_else(|e| {
                panic!(
                    "trusted sandbox has no runc state at {}: {e}",
                    state_path.display()
                )
            }))
            .unwrap();
        let seccomp = &state["config"]["seccomp"];
        assert!(
            !seccomp.is_null(),
            "trusted sandbox has no seccomp filter: {state}"
        );
        let listed = seccomp.to_string();
        for syscall in ["unshare", "mount", "bpf", "io_uring_setup"] {
            assert!(
                listed.contains(&format!("\"{syscall}\"")),
                "trusted filter missing {syscall}: {seccomp}"
            );
        }
        d.ok(
            "POST",
            "/v1/grants",
            json!({"kind": "counter", "capability": "foreign:echo-t", "reason": "t"}),
        );
        assert_eq!(d.fetch("GET foreign://echo-t/healthz"), "200 ok");
        let r = d.fetch("GET foreign://echo-t/egress");
        let egress: Value = serde_json::from_str(&r[4..]).unwrap();
        let attempts = egress["attempts"].as_array().unwrap();
        assert!(attempts.len() >= 8, "{r}");
        assert_eq!(
            egress["succeeded"], 0,
            "egress from the trusted sandbox succeeded: {r}"
        );
        assert!(attempts.iter().all(|a| a["ok"] == false), "{r}");
        d.ok(
            "DELETE",
            "/v1/foreign/echo-t",
            json!({"reason": "foreign test"}),
        );
    }

    // Remove stops the sandbox: no container, namespace or cgroup is left.
    let logs = d.ok("GET", "/v1/foreign/echo/logs?tail=50", Value::Null);
    assert!(
        logs["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap().contains("listening")),
        "{logs}"
    );
    // Only this daemon's sandbox: kronik-foreign names an actor's cgroup by
    // `container_id(name)` under the daemon's cgroup parent and removes both
    // when the actor goes. The parent is the daemon's own delegated cgroup when
    // it has one, and `/kronik/<first 8 hex of blake3(runsc root)>` otherwise
    // (ADR 0061); the other foreign tests run their own daemons under
    // /sys/fs/cgroup/kronik at the same time, which is why the instance hash is
    // part of the path.
    let cgroup = actor_cgroup(&d, &runsc_root, "echo");
    assert!(cgroup.exists(), "no cgroup for echo: {cgroup:?}");
    std::fs::create_dir(dir.join("data/foreign/actors/echo/bundle/config.json")).unwrap();
    d.ok(
        "DELETE",
        "/v1/foreign/echo",
        json!({"reason": "foreign test"}),
    );
    assert!(containers(RUNSC, &runsc_root, "-quiet").is_empty());
    assert!(!ns.exists());
    assert!(
        !cgroup.exists(),
        "the echo cgroup is still there: {cgroup:?}"
    );
    let (s, v) = d.api("GET", "/v1/foreign/echo", Value::Null);
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (404, Some("FOREIGN_NOT_FOUND"))
    );
    let r = d.fetch("GET foreign://echo/healthz");
    assert!(r.contains("FOREIGN_NOT_FOUND"), "{r}");

    // Replay matches the recorded calls and starts nothing (I7): echo is
    // removed, and the fork still answers every call exactly. The window
    // ends before the configuration changes below the fork point would
    // make turns differ (trusted's grant, the removal).
    let v = d.ok(
        "POST",
        &format!("/v1/forks/{fork}/replay"),
        json!({"mode": "isolated", "to_lsn": last_call, "reason": "foreign test"}),
    );
    let summary = &v["summary"];
    assert_eq!(summary["synthetic"], 0, "{v}");
    assert!(summary["exact"].as_u64() >= Some(5), "{v}");
    assert_eq!(summary["changed"], false, "{v}");
    let diff = d.ok("GET", &format!("/v1/forks/{fork}/diff"), Value::Null);
    let g = diff["grounding"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["kind"] == "foreign.http")
        .cloned()
        .unwrap_or_default();
    assert_eq!(g["host"], "echo", "{diff}");
    assert_eq!(g["synthetic"], 0);
    assert!(containers(RUNSC, &runsc_root, "-quiet").is_empty());

    // The injected secret never reached the log, state or any file.
    d.term();
    let leaks = files_containing(&dir.join("data"), SECRET.as_bytes());
    assert!(leaks.is_empty(), "the secret is in {leaks:?}");
    let serve_log = d.serve_log();
    assert!(!serve_log.contains(SECRET));
    let mut warnings = serve_log
        .lines()
        .filter(|line| line.contains("removing temporary config.json failed"));
    let warning = warnings.next().expect("failed removal was not logged");
    assert!(warning.contains("WARN") && warning.contains("echo"));
    assert!(warning.contains("teardown") && warning.contains("IsADirectory"));
    assert_eq!(warnings.next(), None, "an absent config is harmless");
}

/// #1932: the export and mutation matrices (`audit.rs`, `mutations.rs`)
/// drive foreign add and remove only to a refusal. Here both succeed, each
/// after a dry run: the log holds one `ForeignActor` record apiece with the
/// operator's reason, and the audit export has their lines at those LSNs,
/// in the same order.
#[test]
fn a_successful_add_and_remove_are_audited_in_the_log_and_the_export() {
    if !should_run() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m28-foreign-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let sink = dir.join("audit");
    let d = Daemon::start_config(
        &dir,
        &[],
        &format!(
            "[audit]\nsink = \"file://{}/\"\ninterval = \"100ms\"\nmax_hold = \"30d\"\n",
            sink.display()
        ),
    );
    let (caller, add_reason, remove_reason) = (
        "unix:uid=0",
        "audit test: add echo",
        "audit test: remove echo",
    );
    let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());
    let add = json!({"name": "echo", "image": image, "port": 8080, "reason": add_reason});
    let mut dry_add = add.clone();
    dry_add["dry_run"] = json!(true);
    d.ok("POST", "/v1/foreign", dry_add);
    let added = d.ok("POST", "/v1/foreign", add)["foreign"].clone();
    assert_eq!(added["status"]["state"], "running", "{added}");
    d.ok(
        "DELETE",
        "/v1/foreign/echo",
        json!({"reason": remove_reason, "dry_run": true}),
    );
    let removed = d.ok(
        "DELETE",
        "/v1/foreign/echo",
        json!({"reason": remove_reason}),
    )["removed"]
        .clone();
    let (add_lsn, remove_lsn) = (
        added["lsn"].as_u64().unwrap(),
        removed["lsn"].as_u64().unwrap(),
    );
    d.wait_until("the audit export of the remove", |d| {
        d.ok("GET", "/v1/export", Value::Null)["streams"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "audit" && s["cursor"].as_u64() >= Some(remove_lsn))
    });

    let records: Vec<pb::ForeignActor> = common::log_records(&dir)
        .into_iter()
        .filter_map(|r| match r {
            kronik_proto::Record::ForeignActor(f) => Some(f),
            _ => None,
        })
        .collect();
    let records: Vec<_> = records
        .iter()
        .map(|f| {
            let (reason, token) = f
                .audit
                .as_ref()
                .map_or(("", ""), |a| (a.reason.as_str(), a.token_id.as_str()));
            (f.op, f.name.as_str(), reason, token)
        })
        .collect();
    assert_eq!(
        records,
        [
            (pb::ForeignOp::Add as i32, "echo", add_reason, caller),
            (pb::ForeignOp::Remove as i32, "echo", remove_reason, caller),
        ]
    );

    let index: Value =
        serde_json::from_slice(&std::fs::read(layout().join("index.json")).unwrap()).unwrap();
    let digest = &index["manifests"][0]["digest"];
    let lines: Vec<kronik_otel::audit::Line> = kronik_otel::sink::files(&sink)
        .unwrap()
        .iter()
        .flat_map(|file| {
            std::fs::read_to_string(file)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
                .collect::<Vec<_>>()
        })
        .collect();
    let lines: Vec<_> = lines
        .iter()
        .filter(|l| l.kind == "foreign_actor")
        .map(|l| {
            (
                l.action.as_str(),
                l.lsn,
                l.reason.as_str(),
                l.token_id.as_str(),
                Value::Object(l.details.clone()),
            )
        })
        .collect();
    assert_eq!(
        lines,
        [
            (
                "foreign.add",
                Some(add_lsn),
                add_reason,
                caller,
                json!({"name": "echo", "image": digest, "port": 8080, "secrets": []}),
            ),
            (
                "foreign.remove",
                Some(remove_lsn),
                remove_reason,
                caller,
                json!({"name": "echo"}),
            ),
        ]
    );
}

#[test]
fn committed_foreign_changes_finish_after_the_client_disconnects() {
    if !should_run() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m7-disconnect-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let runtime = dir.join("runsc");
    std::fs::write(
        &runtime,
        format!(
            r#"#!/bin/sh
if [ -f "$0.$3" ]; then
    : > "$0.$3.waiting"
    while [ -f "$0.$3" ]; do sleep 0.02; done
fi
exec {RUNSC} "$@"
"#
        ),
    )
    .unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    let d = Daemon::start_config(&dir, &[], &format!("runsc_path = {runtime:?}\n"));
    add_sandbox_echo(&d, 512 << 20);
    d.ok("POST", "/v1/snapshots", json!({"reason": "before remove"}));
    assert_ne!(newest_checkpoint(&d, "echo"), 0, "{}", d.serve_log());
    let echo = dir.join("data/foreign/actors/echo");
    assert!(echo.join("bundle").is_dir());
    assert!(echo.join("checkpoints").is_dir());

    let request = |method: &str, path: &str, body: Value| {
        let mut s = UnixStream::connect(dir.join("api.sock")).unwrap();
        let body = body.to_string();
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nhost: kronik\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        s
    };
    let source = dir.join("layout");
    std::os::unix::fs::symlink(layout().canonicalize().unwrap(), &source).unwrap();
    let add = |name: &str| {
        request(
            "POST",
            "/v1/foreign",
            json!({"name": name, "image": format!("oci-layout:{}", source.display()),
                   "port": 8080, "reason": "start"}),
        )
    };
    let start = runtime.with_extension("port-forward");
    std::fs::write(&start, "").unwrap();
    let slow = add("slow");
    d.wait_until("slow's readiness check", |_| {
        dir.join("runsc.port-forward.waiting").exists()
    });
    let remove = request("DELETE", "/v1/foreign/echo", json!({"reason": "remove"}));
    d.wait_until("echo's removal record", |d| {
        d.api("GET", "/v1/foreign/echo", Value::Null).0 == 404
    });
    drop(remove);
    assert_eq!(sandbox_status(&dir, "echo"), "running");
    std::fs::remove_file(start).unwrap();
    d.wait_until("echo's bundle and checkpoints to go", |_| {
        !echo.join("bundle").exists() && !echo.join("checkpoints").exists()
    });
    assert!(echo.join("data").is_dir());
    assert_eq!(
        containers(RUNSC, &dir.join("run/runsc"), "-quiet"),
        [kronik_foreign::container_id("slow")]
    );
    drop(slow);

    let stop = runtime.with_extension("kill");
    std::fs::write(&stop, "").unwrap();
    let remove = request("DELETE", "/v1/foreign/slow", json!({"reason": "stop"}));
    d.wait_until("slow's stop", |_| dir.join("runsc.kill.waiting").exists());
    drop(remove);
    let next = add("next");
    d.wait_until("next's add record", |d| {
        d.api("GET", "/v1/foreign/next", Value::Null).0 == 200
    });
    drop(next);
    assert!(d.foreign("next")["status"].is_null());
    std::fs::remove_file(source).unwrap();
    std::fs::remove_file(stop).unwrap();
    d.wait_until("next to start from the imported image", |d| {
        d.foreign("next")["status"]["state"] == "running"
    });
    assert!(!dir.join("data/foreign/actors/slow/bundle").exists());
    assert_eq!(
        containers(RUNSC, &dir.join("run/runsc"), "-quiet"),
        [kronik_foreign::container_id("next")]
    );
}

/// The values behind `secret/payments#stripe`, by KV version.
const LINKED: [&str; 3] = [
    "linked-one-5f3a9c21e7b04d68",
    "linked-two-91d0c4a7236be5f0",
    "linked-three-2b6e08d94fa17c35",
];
/// The value of the same name in the built-in store, which no start may use:
/// the name is linked.
const BUILT_IN: &str = "built-in-d18a6f03c29e754b";

const ECHO_RUNNING: &str = "foreign actor running foreign=\"echo\"";
const ECHO_FAILED: &str = "foreign actor failed to start foreign=\"echo\" error=";

/// A daemon with a fake OpenBao, and the foreign actor `echo` in a sandbox
/// whose variable `STRIPE` is the linked name `stripe` (ADR 0091).
///
/// Its starts are followed in the daemon's log: `GET /v1/foreign` is a read
/// that scrubs, so it answers 503 while the backend is down.
struct LinkedEcho {
    // Dropped in this order: the daemon before its sandboxes and its files.
    d: Daemon,
    files: Cleanup,
    bao: Bao,
}

impl LinkedEcho {
    /// `echo` runs with version 1. The daemon's `refresh` is an hour: it uses
    /// a value that long without a request, so the backend sees only the
    /// requests that the test causes.
    fn start() -> LinkedEcho {
        let files = Cleanup(
            tempfile::Builder::new()
                .prefix("kronik-m23-")
                .tempdir_in("/var/tmp")
                .unwrap()
                .keep(),
        );
        let bao = Bao::start();
        assert_eq!(bao.put("payments", "stripe", LINKED[0]), 1);
        let d = LinkedEcho::daemon(&files.0, &bao, ["1h", "24h", "30s"]);
        let wasm = base64::engine::general_purpose::STANDARD
            .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
        for (method, path, mut body) in [
            ("POST", "/v1/deployments", json!({"wasm_base64": wasm})),
            ("PUT", "/v1/secrets/stripe", json!({"text": BUILT_IN})),
            (
                "PUT",
                "/v1/secrets/stripe/link",
                json!({"backend": "bao", "ref": "secret/payments#stripe"}),
            ),
            (
                "POST",
                "/v1/grants",
                json!({"kind": "counter", "capability": "foreign:echo"}),
            ),
        ] {
            body["reason"] = json!("m23 test");
            d.ok(method, path, body);
        }
        let echo = LinkedEcho { d, files, bao };
        echo.add();
        echo.runs_with(1);
        echo
    }

    fn daemon(dir: &Path, bao: &Bao, [refresh, max_stale, timeout]: [&str; 3]) -> Daemon {
        let token = dir.join("bao.token");
        std::fs::write(&token, BAO_TOKEN).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tables = format!(
            "[secrets]\nrefresh = {refresh:?}\nmax_stale = {max_stale:?}\n\
             fetch_timeout = {timeout:?}\n\n{}",
            bao.config(&token)
        );
        Daemon::start_config(dir, &[], &tables)
    }

    /// The daemon starts again with nothing cached. From now on it asks for a
    /// value again after 2 s, and uses one for 15 s of an outage.
    fn restart_daemon(&mut self) {
        self.d.term();
        self.d = LinkedEcho::daemon(&self.files.0, &self.bao, ["2s", "15s", "2s"]);
    }

    fn add(&self) {
        let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());
        let v = self.d.ok(
            "POST",
            "/v1/foreign",
            json!({"name": "echo", "image": image, "port": 8080, "memory_bytes": 268435456u64,
                   "secrets": ["STRIPE=stripe"], "reason": "m23 test"}),
        );
        assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    }

    /// Writes version `n` to the backend, which serves it from now on.
    fn rotate(&self, n: usize) {
        assert_eq!(self.bao.put("payments", "stripe", LINKED[n - 1]), n);
    }

    /// `kronik secret refresh`: the node observes the backend's current version.
    fn refresh(&self) {
        self.d.ok(
            "POST",
            "/v1/secrets/stripe/refresh",
            json!({"reason": "m23 test"}),
        );
    }

    /// Backend health is available even when /metrics cannot scrub its labels.
    fn bao_status(&self) -> Value {
        self.d.ok("GET", "/v1/secrets/backends", Value::Null)["backends"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["id"] == "bao")
            .unwrap()
            .clone()
    }

    /// A cached version can still start the sandbox after the inventory
    /// for scrubbing replies expires. When the API withholds the answer
    /// (#1358), read the named turn from the log without resending the message.
    fn fetch(&self, spec: &str) -> String {
        let (status, v) = self.d.send_fetch(spec);
        if status == 200 {
            return v["reply"]["text"].as_str().unwrap().to_owned();
        }
        assert_eq!(
            (status, v["error"]["code"].as_str()),
            (503, Some("SECRET_UNAVAILABLE")),
            "{spec}: {v}"
        );
        assert!(v.get("reply").is_none(), "{v}");
        assert!(
            matches!(
                self.bao_status()["last_error"].as_str(),
                Some("unavailable" | "not_found")
            ),
            "unexpected withheld answer for {spec}: {v}"
        );
        let lsn = v["error"]["message"]
            .as_str()
            .and_then(|m| m.strip_prefix("turn main:"))
            .and_then(|m| m.split_once(" has run"))
            .and_then(|(lsn, _)| lsn.parse().ok())
            .unwrap_or_else(|| panic!("expected a completed turn for {spec}: {v}"));
        self.recorded_fetch(lsn, spec)
    }

    fn recorded_fetch(&self, lsn: u64, spec: &str) -> String {
        let records = common::log_range(&self.files.0, lsn, lsn);
        let Some(turn) = records.first().and_then(|r| r.turn()) else {
            panic!("missing turn main:{lsn} for {spec}");
        };
        let Some(pb::input::Kind::Message(input)) =
            turn.input.as_ref().and_then(|i| i.kind.as_ref())
        else {
            panic!("turn main:{lsn} was not a message");
        };
        let msg = input.msg.as_ref().unwrap();
        assert_eq!(msg.name, "fetch-ok");
        assert_eq!(msg.body.as_ref().unwrap().plain(), Some(spec.as_bytes()));
        let outcome = turn.outcome.as_ref().unwrap();
        assert_eq!(
            outcome.kind(),
            pb::OutcomeKind::Committed,
            "main:{lsn} {spec}"
        );
        let Some(pb::outcome::Output::Reply(reply)) = &outcome.output else {
            panic!("turn main:{lsn} has no reply for {spec}");
        };
        let body = reply.body.as_ref().unwrap().plain().unwrap();
        std::str::from_utf8(body).unwrap().to_owned()
    }

    /// The program in the sandbox has version `n`.
    fn runs_with(&self, n: usize) {
        let r = self.fetch("GET foreign://echo/env?name=STRIPE");
        assert!(r.starts_with("200 "), "{r}: {}", self.d.serve_log());
        let env: Value = serde_json::from_str(&r[4..]).unwrap();
        assert_eq!(
            env["sha256"],
            sha256_hex(LINKED[n - 1].as_bytes()),
            "the sandbox does not have version {n}: {r}"
        );
    }

    /// The program exits, and the supervisor starts the sandbox again; until
    /// the log has one more `line` of that start.
    fn exit_until(&self, line: &str) {
        let before = self.logged(line);
        let r = self.fetch("POST foreign://echo/exit?code=3");
        assert!(r.starts_with("200 "), "{r}");
        self.wait_for(line, before);
    }

    /// Waits until the log has more than `before` lines with `line`.
    fn wait_for(&self, line: &str, before: usize) {
        self.d.wait_until(line, |_| self.logged(line) > before);
    }

    fn logged(&self, line: &str) -> usize {
        self.d.serve_log().matches(line).count()
    }

    fn sandboxes(&self) -> Vec<String> {
        containers(RUNSC, &self.files.0.join("run/runsc"), "-quiet")
    }

    /// The value of a `kronik_secret_*` series, 0 without it.
    fn metric(&self, series: &str) -> f64 {
        let metrics = self.d.metrics("kronik_secret_");
        metrics.get(series).copied().unwrap_or_default()
    }

    /// Stops the daemon: no value is in a file of its data or in its log.
    fn no_value_left_the_sandbox(mut self) {
        self.d.term();
        let log = self.d.serve_log();
        for value in LINKED.iter().chain([&BUILT_IN]) {
            let leaks = files_containing(&self.files.0.join("data"), value.as_bytes());
            assert!(leaks.is_empty(), "{value} is in {leaks:?}");
            assert!(!log.contains(value), "{value} is in the log");
        }
    }
}

/// ADR 0091: a foreign actor's start gets a linked name from the cache that
/// effects use. A rotation does not restart the sandbox that runs; its next
/// start, by the supervisor or by `foreign add`, has the new version.
#[test]
fn a_sandbox_starts_with_the_cached_version_of_a_linked_secret() {
    if !should_run() {
        return;
    }
    let echo = LinkedEcho::start();
    assert!(echo.metric(r#"kronik_secret_fetch_total{backend="bao",result="ok"}"#) > 0.0);

    // The rebuilds of the inventory that the link and the add started end.
    let mut seen = 0;
    while echo.bao.requests() != seen {
        seen = echo.bao.requests();
        std::thread::sleep(Duration::from_secs(1));
    }
    // A start within `refresh` asks the backend nothing: it has the cached
    // version, although the backend already serves another.
    echo.rotate(2);
    echo.exit_until(ECHO_RUNNING);
    echo.runs_with(1);
    assert_eq!(echo.bao.requests(), seen, "the start asked the backend");

    // The node observes the rotation: the same sandbox runs on.
    let run = || {
        let status = echo.d.foreign("echo")["status"].clone();
        let out = Command::new(RUNSC)
            .arg("--root")
            .arg(echo.files.0.join("run/runsc"))
            .args(["state", &kronik_foreign::container_id("echo")])
            .output()
            .unwrap();
        let state: Value = serde_json::from_slice(&out.stdout).unwrap();
        (
            status["starts"].as_u64().unwrap(),
            status["since_ms"].as_u64().unwrap(),
            state["pid"].as_u64().unwrap(),
        )
    };
    let before = run();
    echo.refresh();
    let versions = echo.d.ok("GET", "/v1/secrets/stripe/history", Value::Null);
    assert_eq!(
        versions["versions"].as_array().unwrap().last().unwrap()["source_version"],
        "2",
        "{versions}"
    );
    // Time for a restart that nothing should cause.
    std::thread::sleep(Duration::from_secs(2));
    echo.runs_with(1);
    assert_eq!(run(), before, "the rotation restarted the sandbox");

    echo.exit_until(ECHO_RUNNING);
    echo.runs_with(2);
    assert_eq!(run().0, before.0 + 1);
    echo.rotate(3);
    echo.refresh();
    echo.runs_with(2);
    echo.d
        .ok("DELETE", "/v1/foreign/echo", json!({"reason": "m23 test"}));
    echo.add();
    echo.runs_with(3);

    echo.no_value_left_the_sandbox();
}

/// ADR 0091: an outage of the backend leaves a start the cached value until
/// `max_stale`. Without one (older than that, nothing cached yet, or a current
/// version that the backend no longer has) the start fails, with no sandbox and no
/// other value, and the supervisor's next start has the then-current version.
#[test]
fn a_sandbox_does_not_start_without_an_authorized_value_of_its_linked_secret() {
    if !should_run() {
        return;
    }
    let unavailable = format!("{ECHO_FAILED}SECRET_UNAVAILABLE: secret stripe: ");
    let not_found = format!("{ECHO_FAILED}SECRET_NOT_FOUND: stripe");
    let mut echo = LinkedEcho::start();
    echo.restart_daemon();
    echo.runs_with(1);

    // Past `refresh`, before `max_stale`: the outage does not stop a start.
    echo.bao.set_mode(Mode::Unavailable);
    let down = Instant::now();
    std::thread::sleep(Duration::from_secs(3));
    echo.exit_until(ECHO_RUNNING);
    echo.runs_with(1);
    // The same transition sets kronik_secret_stale and logs a warning.
    // /metrics also needs the inventory to scrub its labels (ADR 0082).
    let log = echo.d.serve_log();
    assert!(
        log.lines()
            .any(|line| line.contains("secret used stale") && line.contains("name=stripe")),
        "no warning for the stale start: {log}"
    );

    // Past `max_stale` it does, and who calls the actor is told why.
    std::thread::sleep(Duration::from_secs(16).saturating_sub(down.elapsed()));
    echo.exit_until(&unavailable);
    assert!(echo.sandboxes().is_empty());
    let r = echo.fetch("GET foreign://echo/healthz");
    assert!(
        r.contains("FOREIGN_UNAVAILABLE: echo") && r.contains("SECRET_UNAVAILABLE: secret stripe"),
        "{r}"
    );
    let (status, v) = echo.d.api("GET", "/v1/foreign/echo", Value::Null);
    assert_eq!(
        (status, v["error"]["code"].as_str()),
        (503, Some("SECRET_UNAVAILABLE")),
        "{v}"
    );
    let starts = echo.logged(ECHO_RUNNING);
    echo.rotate(2);
    echo.bao.set_mode(Mode::Up);
    echo.wait_for(ECHO_RUNNING, starts);
    echo.runs_with(2);

    // A daemon that starts during an outage has the copies that it scrubs
    // with (ADR 0142), and they are no value for a start. The fifth one comes
    // after 7.5 s, when no failure that was cached at the first answers it.
    let (starts, failures) = (echo.logged(ECHO_RUNNING), echo.logged(&unavailable));
    echo.bao.set_mode(Mode::Unavailable);
    echo.restart_daemon();
    echo.wait_for(&unavailable, failures + 4);
    assert!(echo.sandboxes().is_empty());
    assert_eq!(echo.logged(ECHO_RUNNING), starts);
    echo.bao.set_mode(Mode::Up);
    echo.wait_for(ECHO_RUNNING, starts);
    echo.runs_with(2);

    // The end of a current version in the backend, unlike an outage, ends its
    // use when the node next asks for it, long before `max_stale`.
    echo.bao.destroy("payments", 2);
    echo.d.wait_until("version 2 is gone", |_| {
        let status = echo.bao_status();
        status["last_error"] == "not_found" && status["uncached"] == json!(["stripe"])
    });
    echo.exit_until(&not_found);
    assert!(echo.sandboxes().is_empty());
    let starts = echo.logged(ECHO_RUNNING);
    echo.rotate(3);
    echo.wait_for(ECHO_RUNNING, starts);
    echo.runs_with(3);

    echo.no_value_left_the_sandbox();
}

fn tool(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Removes the test's registry container (Docker is shared: only ours).
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

/// ADR 0003 §6: an operator sees what each started foreign actor costs. The
/// series are the sandbox's cgroup, and they go with the sandbox.
#[test]
fn metrics_show_the_cpu_memory_and_pids_of_each_started_sandbox() {
    if !should_run() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m7-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let mut d = Daemon::start(&dir);
    assert_eq!(d.foreign_metrics(), BTreeMap::new(), "no actor is declared");

    let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());
    let mut actors = vec![("echo", "gvisor")];
    if Path::new("/usr/bin/runc").exists() {
        actors.push(("echo-t", "trusted"));
    } else {
        assert!(
            std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
            "KRONIK_FOREIGN_TESTS=require, but needs runc at /usr/bin/runc"
        );
        eprintln!("skipped: trusted isolation needs runc at /usr/bin/runc");
    }
    for (name, isolation) in &actors {
        let v = d.ok(
            "POST",
            "/v1/foreign",
            json!({"name": name, "image": image, "port": 8080, "memory_bytes": 128 << 20,
                   "isolation": isolation, "reason": "foreign test"}),
        );
        assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    }
    let series = |metric: &str, (name, isolation): (&str, &str)| {
        format!("kronik_foreign_{metric}{{isolation=\"{isolation}\",name=\"{name}\"}}")
    };
    let started = d.foreign_metrics();
    let expected: BTreeSet<String> = actors
        .iter()
        .flat_map(|actor| ["cpu_seconds", "memory_bytes", "pids"].map(|m| series(m, *actor)))
        .collect();
    assert_eq!(started.keys().cloned().collect::<BTreeSet<_>>(), expected);
    for (name, isolation) in &actors {
        let value = |metric: &str| started[&series(metric, (*name, *isolation))];
        // A start takes milliseconds of CPU, within the minute this test runs.
        let cpu = value("cpu_seconds");
        assert!(cpu > 0.001 && cpu < 60.0, "{name}: {started:?}");
        // At least a page, at most the limit (`memory.max`).
        let memory = value("memory_bytes");
        assert!(
            (4096.0..=f64::from(128 << 20)).contains(&memory),
            "{name}: {started:?}"
        );
        // At most `pids.max`.
        let pids = value("pids");
        assert!((1.0..=1024.0).contains(&pids), "{name}: {started:?}");
    }
    // The numbers are the sandbox's own: those of its cgroup.
    let cgroup = actor_cgroup(&d, &dir.join("run/runsc"), "echo");
    let usage = std::fs::read_to_string(cgroup.join("cpu.stat")).unwrap();
    let usec: f64 = usage
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec "))
        .unwrap()
        .parse()
        .unwrap();
    let cpu = series("cpu_seconds", ("echo", "gvisor"));
    assert!(started[&cpu] <= usec / 1e6, "{started:?} {usage}");
    d.wait_until("a scrape with the CPU time of that read", |d| {
        d.foreign_metrics()[&cpu] >= usec / 1e6
    });

    // A restarted sandbox, in a new cgroup, has its series again.
    let before = d.foreign("echo")["status"]["starts"].clone();
    let id = kronik_foreign::container_id("echo");
    let killed = Command::new(RUNSC)
        .arg("--root")
        .arg(dir.join("run/runsc"))
        .args(["kill", &id, "KILL"])
        .status()
        .unwrap();
    assert!(killed.success());
    d.wait_until("the restart", |d| {
        let actor = d.foreign("echo");
        actor["status"]["starts"] != before && actor["status"]["state"] == "running"
    });
    assert!(
        d.foreign_metrics()
            .keys()
            .cloned()
            .eq(expected.iter().cloned())
    );

    // What is gone is no longer exported, not left at its last value.
    d.ok(
        "DELETE",
        "/v1/foreign/echo",
        json!({"reason": "foreign test"}),
    );
    let left = d.foreign_metrics();
    assert!(
        left.keys().all(|s| !s.contains("name=\"echo\"")),
        "{left:?}"
    );
    assert_eq!(left.len(), 3 * (actors.len() - 1), "{left:?}");
    d.term();
}

/// `foreign add` from a registry, pinned by digest (the brief's other
/// source), and from a layout by ref name.
#[test]
fn foreign_add_from_a_registry_and_by_ref_name() {
    const REGISTRY_IMAGE: &str =
        "registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373";

    if !should_run() {
        return;
    }
    if !tool("docker") || !tool("skopeo") {
        assert!(
            std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
            "KRONIK_FOREIGN_TESTS=require, but the registry test needs docker and skopeo"
        );
        eprintln!("skipped: the registry test needs docker and skopeo");
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m7-reg-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let name = format!("kronik-m7-registry-{}", std::process::id());
    let _ = Command::new("docker").args(["rm", "-f", &name]).output();
    run(Command::new("docker").args([
        "run",
        "-d",
        "--rm",
        "--name",
        &name,
        "-p",
        "127.0.0.1::5000",
        REGISTRY_IMAGE,
    ]));
    let _container = Container(name.clone());
    let port = run(Command::new("docker").args(["port", &name, "5000"]))
        .lines()
        .next()
        .and_then(|l| l.rsplit(':').next())
        .unwrap()
        .trim()
        .to_owned();
    let registry = format!("127.0.0.1:{port}");
    // Push the echo image; the registry may need a moment to listen.
    let src = format!("oci:{}:foreign-echo:dev", layout().display());
    let dest = format!("docker://{registry}/kronik/echo:test");
    let mut pushed = false;
    for _ in 0..50 {
        let out = Command::new("skopeo")
            .args(["copy", "--dest-tls-verify=false", &src, &dest])
            .output()
            .unwrap();
        if out.status.success() {
            pushed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(pushed, "skopeo could not push to {registry}");
    let raw = Command::new("skopeo")
        .args(["inspect", "--raw", "--tls-verify=false", &dest])
        .output()
        .unwrap()
        .stdout;
    let digest = format!("sha256:{}", sha256_hex(&raw));

    let d = Daemon::start_with(&dir, &["--test-insecure-registry", &registry]);
    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "registry test"}),
    );
    // A tag alone is not a pin.
    let (s, v) = d.api(
        "POST",
        "/v1/foreign",
        json!({"name": "echo", "image": format!("{registry}/kronik/echo:test"), "port": 8080,
               "reason": "registry test"}),
    );
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("IMAGE_INVALID")),
        "{v}"
    );
    let image = format!("{registry}/kronik/echo@{digest}");
    let v = d.ok(
        "POST",
        "/v1/foreign",
        json!({"name": "echo", "image": image, "port": 8080, "reason": "registry test"}),
    );
    assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    assert_eq!(v["foreign"]["image"], image);
    // A digest the registry does not have is refused before anything is written.
    let other = format!("{registry}/kronik/echo@sha256:{}", "0".repeat(64));
    let (s, v) = d.api(
        "POST",
        "/v1/foreign",
        json!({"name": "echo-x", "image": other, "port": 8080, "reason": "registry test"}),
    );
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("IMAGE_INVALID")),
        "{v}"
    );
    // A local layout by ref name; the record is pinned by digest.
    let named = format!(
        "oci-layout:{}:foreign-echo:dev",
        layout().canonicalize().unwrap().display()
    );
    let v = d.ok(
        "POST",
        "/v1/foreign",
        json!({"name": "echo-named", "image": named, "port": 8080, "reason": "registry test"}),
    );
    assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    assert!(
        v["foreign"]["image"].as_str().unwrap().contains("@sha256:"),
        "{v}"
    );
    for target in ["echo", "echo-named"] {
        d.ok(
            "POST",
            "/v1/grants",
            json!({"kind": "counter", "capability": format!("foreign:{target}"), "reason": "t"}),
        );
        assert_eq!(
            d.fetch(&format!("GET foreign://{target}/healthz")),
            "200 ok"
        );
    }
}

/// A file system of its own so other tests cannot change the room above
/// the reserve. Mount just the image store or the whole data directory.
struct ImageDisk {
    dir: Cleanup,
    images: PathBuf,
    mount: PathBuf,
}

impl Drop for ImageDisk {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.mount).status();
    }
}

impl ImageDisk {
    fn new(at: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("kronik-room-")
            .tempdir_in("/var/tmp")
            .unwrap()
            .keep();
        let dir = Cleanup(dir);
        let images = dir.0.join("data/foreign");
        let mount = dir.0.join(at);
        std::fs::create_dir_all(&mount).unwrap();
        run(Command::new("mount")
            .args(["-t", "tmpfs", "-o", "size=96m", "tmpfs"])
            .arg(&mount));
        Self { dir, images, mount }
    }

    fn store(&self) -> kronik_foreign::blobs::BlobStore {
        kronik_foreign::blobs::BlobStore::new(self.images.join("blobs"))
    }

    fn start(&self, reserve: u64) -> Daemon {
        Daemon::start_with(&self.dir.0, &["--disk-reserve", &format!("{reserve}B")])
    }

    fn free(&self) -> u64 {
        let s = rustix::fs::statvfs(&self.mount).unwrap();
        s.f_bavail * s.f_frsize
    }
}

struct TestImage {
    name: &'static str,
    request: Value,
    bundle: PathBuf,
    layer: kronik_foreign::blobs::Descriptor,
}

fn test_images(disk: &ImageDisk) -> [TestImage; 2] {
    use kronik_foreign::{blobs::BlobStore, fetch, oci};

    let dir = &disk.dir.0;
    // Two distinct, uncompressed layers: fetching each costs about as
    // much as unpacking it. Both run the real echo server.
    let source = BlobStore::new(dir.join("source"));
    let echo =
        fetch::import_layout_limited(&source, &layout(), None, None, &Default::default()).unwrap();
    let echo = oci::Image::open(&source, &echo.manifest_digest).unwrap();
    let root = dir.join("root");
    oci::unpack(&source, &echo, &root, &Default::default()).unwrap();
    let spec = oci::ImageSpec {
        entrypoint: vec!["/bin/foreign-echo".into()],
        cmd: vec!["--listen".into(), "0.0.0.0:8080".into()],
        user: "nobody".into(),
        ..Default::default()
    };
    ["first", "second"].map(|name| {
        let out = dir.join(name);
        std::fs::write(root.join("padding"), vec![name.as_bytes()[0]; 4 << 20]).unwrap();
        let layer = oci::LayerSource {
            dir: root.clone(),
            gzip: false,
        };
        let digest = oci::pack(&out, &[layer], &spec).unwrap();
        let image = format!("oci-layout:{}", out.display());
        let source = BlobStore::new(out.join("blobs"));
        TestImage {
            name,
            request: json!({"name": name, "image": image, "port": 8080, "reason": "reserve test"}),
            bundle: disk.images.join("actors").join(name).join("bundle"),
            layer: oci::Image::open(&source, &digest).unwrap().layers.remove(0),
        }
    })
}

/// A fork and another fork, then a fork and an add, with room for either
/// but not both on the same file system (#1901).
#[test]
fn sandbox_copies_share_the_room_above_the_disk_reserve() {
    if !should_run() {
        return;
    }
    let disk = ImageDisk::new("data");
    let [mut first, second] = test_images(&disk);
    let mut d = disk.start(0);
    first.request["fork_mode"] = json!("sandbox");
    d.ok("POST", "/v1/foreign", first.request);
    // The copy costs as much as fetching and unpacking the second image.
    let size = second.layer.size;
    std::fs::write(
        disk.images.join("actors/first/data/padding"),
        vec![1; 2 * size as usize],
    )
    .unwrap();
    d.ok("POST", "/v1/snapshots", json!({"reason": "reserve test"}));
    let at = newest_checkpoint(&d, "first");
    assert_ne!(at, 0, "{}", d.serve_log());
    for name in ["left", "right"] {
        d.ok(
            "POST",
            "/v1/forks",
            json!({"name": name, "at": at, "reason": "reserve test"}),
        );
    }
    d.term();

    let reserve = disk.free() - 5 * size / 2;
    let d = disk.start(reserve);
    let replay = |name: &str| {
        d.ok(
            "POST",
            &format!("/v1/forks/{name}/replay"),
            json!({"mode": "continuous", "reason": "reserve test"}),
        );
        let diff = d.ok("GET", &format!("/v1/forks/{name}/diff"), Value::Null);
        let actor = &diff["options"]["foreign"][0];
        if actor["mode"] == "sandbox" {
            return true;
        }
        assert_eq!(actor["mode"], "recorded", "{diff}");
        assert!(
            actor["why"].as_str().unwrap().contains("disk_reserve"),
            "{actor}"
        );
        false
    };
    let start = &std::sync::Barrier::new(2);
    let [left, right] = std::thread::scope(|scope| {
        ["left", "right"]
            .map(|name| {
                scope.spawn(move || {
                    start.wait();
                    replay(name)
                })
            })
            .map(|thread| thread.join().unwrap())
    });
    assert_ne!(left, right, "room for exactly one copy");
    assert!(disk.free() >= reserve);

    let (winner, other) = if left {
        ("left", "right")
    } else {
        ("right", "left")
    };
    d.ok(
        "DELETE",
        &format!("/v1/forks/{winner}"),
        json!({"reason": "reserve test"}),
    );
    let (copied, (status, body)) = std::thread::scope(|scope| {
        let copy = scope.spawn(|| {
            start.wait();
            replay(other)
        });
        start.wait();
        let added = d.api("POST", "/v1/foreign", second.request.clone());
        (copy.join().unwrap(), added)
    });
    if copied {
        assert_eq!(status, 503, "{body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("disk_reserve"),
            "{body}"
        );
        assert!(!disk.store().has(&second.layer));
    } else {
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["foreign"]["status"]["state"], "running", "{body}");
        disk.store().verify(&second.layer).unwrap();
    }
    assert!(disk.free() >= reserve);
}

/// The two POSTs have room for either new layer, not both. The admitted
/// actor's own unpack cannot fit in the remaining half a layer either.
#[test]
fn concurrent_adds_share_the_room_above_the_disk_reserve() {
    if !should_run() {
        return;
    }
    let disk = ImageDisk::new("data/foreign");
    let actors = test_images(&disk);
    let store = disk.store();
    let reserve = disk.free() - 3 * actors[0].layer.size / 2;
    let mut d = disk.start(reserve);
    let start = std::sync::Barrier::new(2);
    let responses = std::thread::scope(|scope| {
        actors
            .each_ref()
            .map(|actor| {
                scope.spawn(|| {
                    start.wait();
                    d.api("POST", "/v1/foreign", actor.request.clone())
                })
            })
            .map(|thread| thread.join().unwrap())
    });
    d.term();
    let mut added = 0;
    for (actor, (status, body)) in actors.iter().zip(&responses) {
        if *status == 200 {
            added += 1;
            store.verify(&actor.layer).unwrap();
        } else {
            assert_eq!(
                (*status, body["error"]["code"].as_str()),
                (503, Some("UNAVAILABLE")),
                "{body}"
            );
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("disk_reserve"),
                "{body}"
            );
            assert!(!store.has(&actor.layer));
        }
        assert!(!actor.bundle.exists());
    }
    assert_eq!(added, 1, "{responses:?}");
    assert!(disk.free() >= reserve);
}

/// Reconcile starts both actors together.
#[test]
fn concurrent_starts_share_the_room_above_the_disk_reserve() {
    if !should_run() {
        return;
    }
    let disk = ImageDisk::new("data/foreign");
    let actors = test_images(&disk);
    let store = disk.store();
    let mut d = disk.start(0);
    for actor in &actors {
        let v = d.ok("POST", "/v1/foreign", actor.request.clone());
        assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    }
    d.term();

    // Room for 1½ unpacks; then for a refetch and unpack but not the
    // other refetch; then for both refetches but only one unpack.
    let size = actors[0].layer.size;
    for (cached, room, error) in [
        (true, 3 * size / 2, "unpacks"),
        (false, 5 * size / 2, "new layers"),
        (false, 7 * size / 2, "unpacks"),
    ] {
        for TestImage { bundle, layer, .. } in &actors {
            if bundle.exists() {
                std::fs::remove_dir_all(bundle).unwrap();
            }
            if !cached && store.has(layer) {
                std::fs::remove_file(store.path(&layer.digest).unwrap()).unwrap();
            }
        }
        let reserve = disk.free() - room;
        let mut d = disk.start(reserve);
        let statuses = actors
            .each_ref()
            .map(|actor| d.foreign(actor.name)["status"].clone());
        d.term();
        let mut running = 0;
        for (TestImage { bundle, layer, .. }, status) in actors.iter().zip(&statuses) {
            if status["state"] == "running" {
                running += 1;
                assert!(bundle.join(".kronik-bundle").exists());
                store.verify(layer).unwrap();
            } else {
                let why = status["error"].as_str().unwrap_or_default();
                assert!(
                    why.contains("disk_reserve") && why.contains(error),
                    "{statuses:?}"
                );
                assert!(!bundle.exists());
                assert_eq!(store.has(layer), cached, "a refused start kept a new layer");
            }
        }
        assert_eq!(running, 1, "{statuses:?}");
        assert!(disk.free() >= reserve);
    }
}

/// runsc resolves a container id by prefix and refuses an id that is a
/// prefix of another (`pay` of `payments`), or acts on the longer one when
/// the shorter is gone. Actors whose names are prefixes of each other each
/// keep their own sandbox through calls, restarts, removal and the
/// cleanup at daemon start, also of sandboxes named before the ids were
/// fixed-length (`kronik-foreign-<name>`).
#[test]
fn actor_names_that_prefix_each_other_keep_their_own_sandboxes() {
    if !should_run() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-ids-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let mut d = Daemon::start(&dir);
    let runsc_root = dir.join("run/runsc");
    let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());
    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "ids test"}),
    );
    for name in ["pay", "payments"] {
        d.ok(
            "POST",
            "/v1/grants",
            json!({"kind": "counter", "capability": format!("foreign:{name}"), "reason": "ids test"}),
        );
    }
    let add = |d: &Daemon, name: &str| {
        let v = d.ok(
            "POST",
            "/v1/foreign",
            json!({"name": name, "image": image, "port": 8080, "reason": "ids test"}),
        );
        assert_eq!(v["foreign"]["status"]["state"], "running", "{v}");
    };
    let remove = |d: &Daemon, name: &str| {
        d.ok(
            "DELETE",
            &format!("/v1/foreign/{name}"),
            json!({"reason": "ids test"}),
        );
    };
    // `/data` counts calls in the actor's own data directory: each answer
    // names the sandbox that gave it.
    let count = |d: &Daemon, name: &str| -> u64 {
        let r = d.fetch(&format!("GET foreign://{name}/data"));
        assert!(r.starts_with("200 "), "{name}: {r}");
        serde_json::from_str::<Value>(&r[4..]).unwrap()["count"]
            .as_u64()
            .unwrap()
    };
    let restarts = |d: &Daemon, name: &str| d.foreign(name)["status"]["restarts"].as_u64();
    let ids = |names: &[&str]| {
        let mut v: Vec<String> = names
            .iter()
            .map(|n| kronik_foreign::container_id(n))
            .collect();
        v.sort();
        v
    };
    let listed = || {
        let mut v = containers(RUNSC, &runsc_root, "-quiet");
        v.sort();
        v
    };

    add(&d, "pay");
    add(&d, "payments");
    assert_eq!(listed(), ids(&["pay", "payments"]));
    assert_eq!((count(&d, "pay"), count(&d, "pay")), (1, 2));
    assert_eq!(count(&d, "payments"), 1);
    // pay exits and restarts after its backoff; payments is not touched.
    let r = d.fetch("POST foreign://pay/exit?code=3");
    assert!(r.starts_with("200"), "{r}");
    d.wait_until("pay restarted", |d| {
        let f = d.foreign("pay");
        f["status"]["restarts"].as_u64() >= Some(1) && f["status"]["state"] == "running"
    });
    assert_eq!(count(&d, "pay"), 3);
    assert_eq!(count(&d, "payments"), 2);
    assert_eq!(restarts(&d, "payments"), Some(0));
    remove(&d, "pay");
    assert_eq!(listed(), ids(&["payments"]));
    assert_eq!(count(&d, "payments"), 3);
    assert_eq!(restarts(&d, "payments"), Some(0));

    add(&d, "pay");
    assert_eq!(listed(), ids(&["pay", "payments"]));
    assert_eq!(count(&d, "pay"), 4);
    let r = d.fetch("POST foreign://payments/exit?code=3");
    assert!(r.starts_with("200"), "{r}");
    d.wait_until("payments restarted", |d| {
        let f = d.foreign("payments");
        f["status"]["restarts"].as_u64() >= Some(1) && f["status"]["state"] == "running"
    });
    assert_eq!(restarts(&d, "pay"), Some(0));
    remove(&d, "payments");
    assert_eq!(listed(), ids(&["pay"]));
    assert_eq!(count(&d, "pay"), 5);
    assert_eq!(restarts(&d, "pay"), Some(0));
    add(&d, "payments");

    // The daemon dies with both running. Next to their leftovers are
    // sandboxes named the old way, `kronik-foreign-<name>`, as an upgraded
    // node finds them: the next start removes all four and starts both
    // actors fresh.
    d.kill9();
    assert_eq!(listed(), ids(&["pay", "payments"]));
    for name in ["pay", "payments"] {
        let bundle = dir.join("old").join(name);
        std::fs::create_dir_all(&bundle).unwrap();
        // The daemon deletes config.json once a sandbox runs, so the old
        // sandbox gets a minimal spec on the same rootfs.
        let rootfs = dir
            .join("data/foreign/actors")
            .join(name)
            .join("bundle/rootfs");
        assert!(rootfs.is_dir(), "{}", rootfs.display());
        assert!(
            !rootfs.with_file_name("config.json").exists(),
            "config.json outlived the start"
        );
        let spec = json!({
            "ociVersion": "1.0.2",
            "process": {"args": ["/bin/foreign-echo"], "env": ["PATH=/bin"], "cwd": "/",
                        "user": {"uid": 0, "gid": 0}},
            "root": {"path": rootfs, "readonly": true},
            "hostname": name,
            "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"}],
            "linux": {"namespaces": [{"type": "pid"}, {"type": "ipc"}, {"type": "uts"},
                                     {"type": "mount"}]},
        });
        std::fs::write(bundle.join("config.json"), spec.to_string()).unwrap();
        // Not piped: the detached sandbox would hold a pipe open.
        let err = bundle.join("run.err");
        let status = Command::new(RUNSC)
            .arg("--root")
            .arg(&runsc_root)
            .args(["--network=none", "run", "--detach", "--bundle"])
            .arg(&bundle)
            .arg(format!("kronik-foreign-{name}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&err).unwrap())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "{}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
    }
    let mut all = ids(&["pay", "payments"]);
    all.extend([
        "kronik-foreign-pay".to_owned(),
        "kronik-foreign-payments".to_owned(),
    ]);
    all.sort();
    assert_eq!(listed(), all);
    d = Daemon::start(&dir);
    assert_eq!(listed(), ids(&["pay", "payments"]), "{}", d.serve_log());
    // The data directories outlive removal: pay's sixth call, payments'
    // fourth.
    assert_eq!(count(&d, "pay"), 6);
    assert_eq!(count(&d, "payments"), 4);
    for name in ["pay", "payments"] {
        assert_eq!(d.foreign(name)["status"]["starts"], 1);
    }
}

fn pg_layout() -> PathBuf {
    Path::new(ROOT).join("examples/dist/foreign-pg.oci")
}

/// M14 acceptance (docs/design/m14-foreign-forks.md §7): a continuous fork
/// with a `fork_mode = "sandbox"` Postgres starts a copy from the nearest
/// checkpoint, brings it to the fork point with main's calls, gets real
/// answers to changed queries from it (`forked`), cannot reach the network
/// from it, and deletes it with the fork.
#[test]
fn postgres_fork_answers_from_a_copy() {
    if !should_run() {
        return;
    }
    if !pg_layout().join("index.json").exists() {
        let why = format!(
            "needs {} (scripts/build-foreign-examples.sh, with docker)",
            pg_layout().display()
        );
        assert!(
            std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
            "KRONIK_FOREIGN_TESTS=require, but the Postgres test {why}"
        );
        eprintln!("skipped: the Postgres fork test {why}");
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m14-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let d = Daemon::start(&dir);
    let runsc_root = dir.join("run/runsc");
    let image = format!(
        "oci-layout:{}",
        pg_layout().canonicalize().unwrap().display()
    );
    let guest = |name: &str| {
        base64::engine::general_purpose::STANDARD
            .encode(std::fs::read(Path::new(ROOT).join("tests/guests").join(name)).unwrap())
    };
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": guest("counter.wasm"), "reason": "m14 test"}),
    );
    d.ok(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "foreign:pg", "reason": "m14 test"}),
    );
    let v = d.ok(
        "POST",
        "/v1/foreign",
        json!({"name": "pg", "image": image, "port": 8080, "fork_mode": "sandbox",
               "reason": "m14 test"}),
    );
    assert_eq!(v["foreign"]["fork_mode"], "sandbox", "{v}");
    // initdb in gVisor can outlast the add on a busy host.
    let deadline = Instant::now() + Duration::from_secs(180);
    while d.foreign("pg")["status"]["state"] != "running" {
        assert!(Instant::now() < deadline, "{}", d.foreign("pg"));
        std::thread::sleep(Duration::from_millis(200));
    }
    let sql = |q: &str| d.fetch(&format!("POST foreign://pg/sql\n\n{q}"));
    assert_eq!(sql("CREATE TABLE t (n int)"), "200 ");
    assert_eq!(sql("INSERT INTO t VALUES (1), (2)"), "200 ");

    // A snapshot checkpoints pg at its LSN.
    d.ok("POST", "/v1/snapshots", json!({"reason": "m14 test"}));
    let checkpoints = d.foreign("pg")["checkpoints"].clone();
    let ck = checkpoints[0]["lsn"].as_u64().unwrap();
    assert!(
        checkpoints[0]["bytes"].as_u64().unwrap() > 0,
        "{checkpoints}"
    );

    // A call after the checkpoint (the copy replays it), then the fork point.
    let (r, fork_at) = d.fetch_lsn("POST foreign://pg/sql\n\nINSERT INTO t VALUES (3)");
    assert_eq!(r, "200 ");
    assert!(fork_at > ck);
    // Production after the fork point; the fork's code (counter-body-v2)
    // appends " v2" to every body, which keeps these queries valid: an
    // alias (or an empty body for /egress).
    let count = "SELECT count(*) || ':' || current_query() FROM t";
    assert_eq!(sql("INSERT INTO t SELECT 4"), "200 ");
    assert_eq!(sql(count), format!("200 4:{count}\n"));
    let r = d.fetch("GET foreign://pg/egress");
    assert!(r.starts_with("200 unreachable"), "{r}");

    let fork = d.ok(
        "POST",
        "/v1/forks",
        json!({"at": fork_at, "reason": "m14 test"}),
    )["fork"]["name"]
        .as_str()
        .unwrap()
        .to_owned();
    d.ok(
        "POST",
        &format!("/v1/forks/{fork}/deployments"),
        json!({"wasm_base64": guest("counter-body-v2.wasm"), "reason": "m14 test"}),
    );
    let v = d.ok(
        "POST",
        &format!("/v1/forks/{fork}/replay"),
        json!({"mode": "continuous", "reason": "m14 test"}),
    );
    assert_eq!(
        (&v["summary"]["forked"], &v["summary"]["exact"]),
        (&json!(3), &json!(0)),
        "{v}\n{}",
        d.ok("GET", &format!("/v1/forks/{fork}/diff"), Value::Null)["options"]["foreign"]
    );
    let copies: Vec<String> = containers(RUNSC, &runsc_root, "-quiet")
        .into_iter()
        .filter(|c| c.starts_with("kronik-copy-"))
        .collect();
    assert_eq!(copies.len(), 1, "{copies:?}");
    let key = copies[0].strip_prefix("kronik-copy-").unwrap();
    let copy_dir = dir
        .join("data/branches")
        .join(&fork)
        .join("foreign/pg")
        .join(key);
    // The copy's runtime spec, with the injected secret values, is gone once
    // the copy runs, as production's is (review N14-1).
    assert!(
        !copy_dir.join("bundle/config.json").exists(),
        "the copy kept its config.json"
    );
    assert!(copy_dir.join("data/pg").is_dir());
    // The copy's sandbox runs in its own namespace, which has only `lo`
    // (the positive control for the egress check below).
    let state: Value = serde_json::from_str(&run(Command::new(RUNSC)
        .arg("--root")
        .arg(&runsc_root)
        .args(["state", &copies[0]])))
    .unwrap();
    let netns = dir.join("run/netns").join(format!("copy-{key}"));
    let ino = |p: &Path| std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(p).unwrap());
    assert_eq!(
        ino(&PathBuf::from(format!("/proc/{}/ns/net", state["pid"]))),
        ino(&netns),
        "{state}"
    );
    let links = run(Command::new("nsenter")
        .arg(format!("--net={}", netns.display()))
        .args(["ip", "-o", "link", "show"]));
    assert_eq!(
        links
            .lines()
            .map(|l| l.split(':').nth(1).unwrap().trim())
            .collect::<Vec<_>>(),
        ["lo"],
        "{links}"
    );
    let diff = d.ok("GET", &format!("/v1/forks/{fork}/diff"), Value::Null);
    assert_eq!(
        diff["options"]["foreign"],
        json!([{"name": "pg", "mode": "sandbox", "checkpoint_lsn": ck, "replayed_calls": 1}]),
        "{diff}"
    );
    let rows: Vec<(String, u64)> = diff["grounding"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["host"] == "pg" && g["exact"] == 0)
        .map(|g| {
            (
                g["route"].as_str().unwrap().to_owned(),
                g["forked"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [("/egress".to_owned(), 1), ("/sql".to_owned(), 2)],
        "{diff}"
    );

    // A second replay replaces the copy (review H11): the new one answers.
    d.ok(
        "POST",
        &format!("/v1/forks/{fork}/replay"),
        json!({"mode": "continuous", "reason": "m14 test"}),
    );
    let again: Vec<String> = containers(RUNSC, &runsc_root, "-quiet")
        .into_iter()
        .filter(|c| c.starts_with("kronik-copy-"))
        .collect();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_ne!(again, copies);
    assert!(!copy_dir.exists());

    // The copy's state followed the fork: the checkpoint's two rows, the
    // replayed third, the fork's fourth. Its answers are real and forked.
    let send = |text: &str| {
        d.ok(
            "POST",
            &format!("/v1/forks/{fork}/actors/counter/c1/messages"),
            json!({"name": "fetch-ok", "text": text, "reason": "m14 test"}),
        )
    };
    let v = send("POST foreign://pg/sql\n\nINSERT INTO t SELECT 5");
    assert_eq!(v["reply"]["text"], "200 ", "{v}");
    assert_eq!(v["effects"][0]["grounding"], "forked", "{v}");
    let v = send(&format!("POST foreign://pg/sql\n\n{count}"));
    assert_eq!(v["reply"]["text"], format!("200 5:{count} v2\n"), "{v}");
    let v = send("GET foreign://pg/egress");
    let r = v["reply"]["text"].as_str().unwrap();
    assert!(r.starts_with("200 unreachable"), "{v}");
    assert_eq!(v["effects"][0]["grounding"], "forked", "{v}");
    // Production did not see the fork's rows.
    assert_eq!(sql(count), format!("200 4:{count}\n"));

    // Deleting the fork deletes the copy, its namespace and its disk.
    d.ok(
        "DELETE",
        &format!("/v1/forks/{fork}"),
        json!({"reason": "m14 test"}),
    );
    assert!(
        !containers(RUNSC, &runsc_root, "-quiet")
            .iter()
            .any(|c| c.starts_with("kronik-copy-")),
        "{}",
        d.serve_log()
    );
    assert!(!dir.join("data/branches").join(&fork).exists());
    let netns: Vec<String> = std::fs::read_dir(dir.join("run/netns"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!netns.iter().any(|n| n.starts_with("copy-")), "{netns:?}");
    assert_eq!(
        containers(RUNSC, &runsc_root, "-quiet"),
        [kronik_foreign::container_id("pg")]
    );
}

/// A `fork_mode = "sandbox"` echo with a `memory` limit on a fresh daemon
/// started with `extra`.
fn sandbox_echo(prefix: &str, extra: &[&str], memory: u64) -> (PathBuf, Cleanup, Daemon) {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let cleanup = Cleanup(dir.clone());
    let d = Daemon::start_with(&dir, extra);
    add_sandbox_echo(&d, memory);
    (dir, cleanup, d)
}

fn add_sandbox_echo(d: &Daemon, memory: u64) {
    let image = format!("oci-layout:{}", layout().canonicalize().unwrap().display());
    d.ok(
        "POST",
        "/v1/foreign",
        json!({"name": "echo", "image": image, "port": 8080, "fork_mode": "sandbox",
               "memory_bytes": memory, "reason": "m14 test"}),
    );
    d.wait_until("echo running", |d| {
        d.foreign("echo")["status"]["state"] == "running"
    });
}

/// `runsc state`'s status of the production sandbox of `name`.
fn sandbox_status(dir: &Path, name: &str) -> String {
    let out = Command::new(RUNSC)
        .arg("--root")
        .arg(dir.join("run/runsc"))
        .args(["state", &kronik_foreign::container_id(name)])
        .output()
        .unwrap();
    serde_json::from_slice::<Value>(&out.stdout)
        .ok()
        .and_then(|v| v["status"].as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[test]
fn a_paused_sandbox_recovers_when_runsc_returns_after_a_checkpoint() {
    if !should_run() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-m14-recovery-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let runtime = dir.join("runsc");
    std::fs::write(
        &runtime,
        format!(
            r#"#!/bin/sh
set -e
if [ "$3" = pause ]; then
    {RUNSC} "$@"
    rm "$0"
else
    exec {RUNSC} "$@"
fi
"#
        ),
    )
    .unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    let d = Daemon::start_config(&dir, &[], &format!("runsc_path = {runtime:?}\n"));
    add_sandbox_echo(&d, 512 << 20);
    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "m14 test"}),
    );
    d.ok(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "foreign:echo", "reason": "m14 test"}),
    );
    assert_eq!(d.fetch("GET foreign://echo/healthz"), "200 ok");
    d.ok("POST", "/v1/snapshots", json!({"reason": "m14 test"}));
    d.wait_until("a failed removal while runsc is missing", |d| {
        d.serve_log().contains("removing the paused sandbox failed")
    });
    let status = &d.foreign("echo")["status"];
    assert_eq!(status["state"], "stopping", "{status}");
    assert_eq!(status["restarts"], 0);
    assert!(status["last_exit"].is_null() && status["next_start_ms"].is_null());
    let error = status["error"].as_str().unwrap();
    assert!(error.contains("runsc resume failed") && error.contains("runsc kill failed"));
    let log = d.serve_log();
    for message in ["did not resume", "foreign checkpoint failed"] {
        let line = log.lines().find(|l| l.contains(message)).expect(message);
        assert!(line.contains(error), "{line}");
        assert!(
            !line.contains("killed") && !line.contains("restart"),
            "{line}"
        );
    }
    assert_eq!(sandbox_status(&dir, "echo"), "paused");
    assert_eq!(newest_checkpoint(&d, "echo"), 0);
    let reply = d.fetch("GET foreign://echo/healthz");
    assert!(reply.contains("FOREIGN_UNAVAILABLE"), "{reply}");

    std::os::unix::fs::symlink(RUNSC, runtime).unwrap();
    d.wait_until("echo running again", |d| {
        d.foreign("echo")["status"]["state"] == "running"
    });
    let status = &d.foreign("echo")["status"];
    assert_eq!(status["starts"], 2, "{status}");
    assert_eq!(status["restarts"], 1);
    assert!(status["error"].is_null());
    assert_eq!(
        containers(RUNSC, &dir.join("run/runsc"), "-quiet"),
        [kronik_foreign::container_id("echo")]
    );
    assert_eq!(d.fetch("GET foreign://echo/healthz"), "200 ok");
    d.ok("POST", "/v1/snapshots", json!({"reason": "m14 test"}));
    assert_ne!(newest_checkpoint(&d, "echo"), 0, "{}", d.serve_log());
}

/// Review M14-H1: a client that leaves `POST /v1/snapshots` while a sandbox
/// actor is paused for its checkpoint does not leave it paused: the
/// checkpoint runs on its own task, resumes the sandbox and is kept.
#[test]
fn a_dropped_snapshot_request_leaves_no_sandbox_paused() {
    if !should_run() {
        return;
    }
    let (dir, _cleanup, d) = sandbox_echo("kronik-m14-h1-", &[], 512 << 20);
    // The pause covers the copy of the data: ballast makes it long enough to
    // see between two `runsc state` calls on a busy machine.
    std::fs::write(
        dir.join("data/foreign/actors/echo/data/ballast"),
        vec![1u8; 256 << 20],
    )
    .unwrap();
    let body = json!({"reason": "m14 test"}).to_string();
    // The newest checkpoint's LSN: retention keeps a fixed number of them,
    // so their count stops growing (review M14).
    let checkpoints = |d: &Daemon| newest_checkpoint(d, "echo");
    for attempt in 1..=5 {
        let before = checkpoints(&d);
        let mut s = UnixStream::connect(dir.join("api.sock")).unwrap();
        write!(
            s,
            "POST /v1/snapshots HTTP/1.1\r\nhost: kronik\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut paused = false;
        while Instant::now() < deadline && checkpoints(&d) == before {
            if sandbox_status(&dir, "echo") == "paused" {
                paused = true;
                break;
            }
        }
        drop(s);
        if !paused {
            eprintln!("attempt {attempt}: the pause was not seen");
            d.wait_until("the checkpoint", |d| checkpoints(d) > before);
            continue;
        }
        d.wait_until("the sandbox to resume", |_| {
            sandbox_status(&dir, "echo") == "running"
        });
        d.wait_until("the checkpoint", |d| checkpoints(d) > before);
        return;
    }
    panic!("never saw the sandbox paused: {}", d.serve_log());
}

/// The LSN of `name`'s newest checkpoint (0: none).
fn newest_checkpoint(d: &Daemon, name: &str) -> u64 {
    d.foreign(name)["checkpoints"].as_array().map_or(0, |c| {
        c.iter()
            .filter_map(|c| c["lsn"].as_u64())
            .max()
            .unwrap_or(0)
    })
}

/// Review M14 P1: a checkpoint still running for a snapshot whose
/// client left holds the actor's call gate. A second snapshot right after it
/// does not keep main drained while it waits for that gate: it skips the
/// actor, and main serves while the first checkpoint still runs.
#[test]
fn a_second_snapshot_does_not_stall_main_behind_a_detached_checkpoint() {
    if !should_run() {
        return;
    }
    let (dir, _cleanup, d) = sandbox_echo("kronik-m14-p1-", &[], 512 << 20);
    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "m14 test"}),
    );
    let increment = |d: &Daemon| {
        d.ok(
            "POST",
            "/v1/actors/counter/c1/messages",
            json!({"name": "increment", "text": "", "reason": "m14 test"}),
        );
    };
    increment(&d);
    // A long first checkpoint: the data is copied inside its pause.
    std::fs::write(
        dir.join("data/foreign/actors/echo/data/ballast"),
        vec![1u8; 2 << 30],
    )
    .unwrap();
    let body = json!({"reason": "m14 test"}).to_string();
    let mut s = UnixStream::connect(dir.join("api.sock")).unwrap();
    write!(
        s,
        "POST /v1/snapshots HTTP/1.1\r\nhost: kronik\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while sandbox_status(&dir, "echo") != "paused" {
        assert!(
            Instant::now() < deadline,
            "never saw the first checkpoint's pause"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(s);
    std::thread::scope(|scope| {
        let second = scope.spawn(|| d.ok("POST", "/v1/snapshots", json!({"reason": "m14 test"})));
        std::thread::sleep(Duration::from_millis(300));
        increment(&d);
        assert_eq!(
            sandbox_status(&dir, "echo"),
            "paused",
            "main waited for the first checkpoint: {}",
            d.serve_log()
        );
        second.join().unwrap();
    });
    d.wait_until("the sandbox to resume", |_| {
        sandbox_status(&dir, "echo") == "running"
    });
}

/// Review M14 M2: the checkpoint's size check counts the sandbox's memory
/// (its limit), not only its data: with less room above `[log]
/// disk_reserve` than that, the snapshot is taken and no checkpoint. The
/// room is half the free space (other work on the machine moves it), the
/// limit 1 TiB.
#[test]
fn a_checkpoint_counts_the_sandbox_memory_against_the_reserve() {
    if !should_run() {
        return;
    }
    // Room for the (tiny) data, not for the memory image.
    let df = Command::new("df")
        .args(["-B1", "--output=avail", "/var/tmp"])
        .output()
        .unwrap();
    let free: u64 = String::from_utf8_lossy(&df.stdout)
        .lines()
        .nth(1)
        .and_then(|l| l.trim().parse().ok())
        .unwrap();
    let reserve = format!("{}B", free / 2);
    let (_dir, _cleanup, d) =
        sandbox_echo("kronik-m14-m2-", &["--disk-reserve", &reserve], 1 << 40);
    d.ok("POST", "/v1/snapshots", json!({"reason": "m14 test"}));
    assert_eq!(
        d.foreign("echo")["checkpoints"],
        json!([]),
        "{}",
        d.serve_log()
    );
    assert!(d.serve_log().contains("no checkpoint"), "{}", d.serve_log());
}

fn probe_layout() -> PathBuf {
    Path::new(ROOT).join("examples/dist/foreign-probe.oci")
}

/// 32 lowercase hex digits from the kernel's random source: the probe's token
/// and the name of everything it may leave behind.
fn random_token() -> String {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    kronik_core::ids::hex(&bytes)
}

/// The report of one check of the probe `actor`, asked through the counter
/// guest and the recorded bridge, as any actor's call is.
fn probe(d: &Daemon, actor: &str, path: &str) -> Value {
    let reply = d.fetch(&format!("GET foreign://{actor}{path}"));
    assert!(reply.starts_with("200 "), "{actor}{path}: {reply}");
    let report: Value = serde_json::from_str(&reply[4..]).unwrap();
    assert_eq!(report["check"], path.split('?').next().unwrap(), "{report}");
    report
}

/// Every item of `report` was kept out: blocked with one of `errnos`, or absent.
fn kept_out(report: &Value, errnos: &[i32], what: &str) {
    let items = report["items"].as_array().unwrap();
    assert!(!items.is_empty(), "{what}: {report}");
    for item in items {
        match item["outcome"].as_str() {
            Some("absent") => {}
            Some("blocked") => {
                let errno = item["errno"].as_i64().unwrap_or(-1);
                assert!(
                    errnos.iter().any(|&e| i64::from(e) == errno),
                    "{what}: blocked with an unexpected errno: {item}"
                );
            }
            _ => panic!("{what}: reached, or an unexpected error: {item}"),
        }
    }
}

/// Every item of `report` was reached: the positive control that the check works.
fn reached(report: &Value, what: &str) -> Vec<Value> {
    let items = report["items"].as_array().unwrap().clone();
    assert!(!items.is_empty(), "{what}: {report}");
    for item in &items {
        assert_eq!(item["outcome"], "reached", "{what}: {item}");
    }
    items
}

/// What the probe may report as the reason a host resource stayed out of reach.
const NET_BLOCKED: [i32; 10] = [
    libc::EPERM,
    libc::EACCES,
    libc::ENOENT,
    libc::ECONNREFUSED,
    libc::ENETUNREACH,
    libc::EHOSTUNREACH,
    libc::ETIMEDOUT,
    libc::EAFNOSUPPORT,
    libc::EADDRNOTAVAIL,
    libc::EAGAIN,
];
const PATH_BLOCKED: [i32; 4] = [libc::ENOENT, libc::ENOTDIR, libc::EACCES, libc::EPERM];

/// The host's listeners and other resources that a sandboxed actor must not
/// reach, each made by this test and named by its token.
struct HostCanaries {
    token: String,
    tcp: Vec<std::net::TcpListener>,
    udp: std::net::UdpSocket,
    unix: std::os::unix::net::UnixListener,
    unix_path: PathBuf,
    abstract_listener: std::os::unix::net::UnixListener,
    marker: PathBuf,
    process: Child,
}

impl HostCanaries {
    /// Listens on TCP 127.0.0.1, ::1 (where the host has it) and the host's
    /// own outward address (where it has a route), UDP 127.0.0.1, a Unix
    /// socket and an abstract one; writes a marker file; and starts a process
    /// whose command line holds the token. Each listener is shown to work
    /// before the actor tries it.
    fn new(dir: &Path) -> HostCanaries {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
        let token = random_token();
        let mut tcp = vec![TcpListener::bind("127.0.0.1:0").unwrap()];
        tcp.extend(TcpListener::bind("[::1]:0").ok());
        // The address of the host's outward route, without sending anything.
        let outward = UdpSocket::bind("0.0.0.0:0")
            .and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()))
            .ok()
            .filter(|a| !a.ip().is_loopback() && !a.ip().is_unspecified());
        if let Some(address) = outward {
            tcp.extend(TcpListener::bind((address.ip(), 0)).ok());
        }
        for listener in &tcp {
            TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            listener.accept().unwrap();
        }
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"control", udp.local_addr().unwrap()).unwrap();
        let mut buffer = [0u8; 16];
        assert_eq!(udp.recv(&mut buffer).unwrap(), 7);
        let unix_path = dir.join(format!("host-{token}.sock"));
        let unix = UnixListener::bind(&unix_path).unwrap();
        UnixStream::connect(&unix_path).unwrap();
        unix.accept().unwrap();
        let name = format!("kronik-host-{token}");
        let abstract_address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let abstract_listener = UnixListener::bind_addr(&abstract_address).unwrap();
        UnixStream::connect_addr(&abstract_address).unwrap();
        abstract_listener.accept().unwrap();
        let marker = dir.join(format!("host-marker-{token}"));
        std::fs::write(&marker, &token).unwrap();
        // One process whose command line holds the token (as its argv[0]),
        // so that killing it leaves nothing behind.
        let process = {
            use std::os::unix::process::CommandExt as _;
            Command::new("sleep")
                .arg0(format!("kronik-host-canary-{token}"))
                .arg("600")
                .spawn()
                .unwrap()
        };
        for listener in &tcp {
            listener.set_nonblocking(true).unwrap();
        }
        udp.set_nonblocking(true).unwrap();
        unix.set_nonblocking(true).unwrap();
        abstract_listener.set_nonblocking(true).unwrap();
        HostCanaries {
            token,
            tcp,
            udp,
            unix,
            unix_path,
            abstract_listener,
            marker,
            process,
        }
    }

    /// The probe's `/check/network` query for every listener.
    fn network_query(&self) -> String {
        let mut pairs: Vec<String> = self
            .tcp
            .iter()
            .map(|l| format!("tcp={}", l.local_addr().unwrap()))
            .collect();
        pairs.push(format!("udp={}", self.udp.local_addr().unwrap()));
        pairs.push(format!("unix={}", self.unix_path.display()));
        pairs.push(format!("abstract=kronik-host-{}", self.token));
        format!("/check/network?{}", pairs.join("&"))
    }

    /// No listener saw a connection or a datagram since its control.
    fn untouched(&self) {
        let quiet = |result: std::io::Result<()>, what: &str| match result {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("the host's {what} was reached by the actor: {other:?}"),
        };
        for listener in &self.tcp {
            let address = listener.local_addr().unwrap();
            quiet(
                listener.accept().map(drop),
                &format!("TCP listener {address}"),
            );
        }
        let mut buffer = [0u8; 512];
        quiet(self.udp.recv(&mut buffer).map(drop), "UDP socket");
        quiet(self.unix.accept().map(drop), "Unix socket");
        quiet(
            self.abstract_listener.accept().map(drop),
            "abstract Unix socket",
        );
    }
}

impl Drop for HostCanaries {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// M21's malicious actor, bounded for CI: the hostile `foreign-probe`, root in
/// its gVisor sandbox (OCI user 0), tries the host's network listeners
/// (loopback, IPv6 loopback, the outward address, UDP, Unix and abstract
/// sockets), the host's files and processes, a marker file of the host, writes
/// into the host's directories and the devices, and the network, processes and
/// files of a neighbouring sandbox; every attempt must fail and no host
/// listener may see a connection, while the probe's own controls (its files,
/// sockets and child process) work. This runs under the root daemon of the CI
/// `foreign` step, not the installed nonroot service: the full proof with the
/// nonroot service, SysV shared memory and the program proof is the manual
/// `isolation` workflow (ADR 0064).
#[test]
fn a_hostile_actor_reaches_nothing_of_the_host_or_its_neighbour() {
    if !should_run() {
        return;
    }
    if !probe_layout().join("index.json").exists() {
        let why = format!(
            "needs {} (scripts/build-foreign-examples.sh --only foreign-probe)",
            probe_layout().display()
        );
        assert!(
            std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
            "KRONIK_FOREIGN_TESTS=require, but the hostile actor test {why}"
        );
        eprintln!("skipped: the hostile actor test {why}");
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("kronik-hostile-")
        .tempdir_in("/var/tmp")
        .unwrap()
        .keep();
    let _cleanup = Cleanup(dir.clone());
    let d = Daemon::start(&dir);
    let wasm = base64::engine::general_purpose::STANDARD
        .encode(std::fs::read(Path::new(ROOT).join("tests/guests/counter.wasm")).unwrap());
    d.ok(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "hostile actor test"}),
    );
    let image = format!(
        "oci-layout:{}",
        probe_layout().canonicalize().unwrap().display()
    );
    let mut tokens = Vec::new();
    for name in ["attacker", "neighbour"] {
        let token = random_token();
        d.ok(
            "PUT",
            &format!("/v1/secrets/probe-{name}"),
            json!({"text": token, "reason": "hostile actor test"}),
        );
        d.ok(
            "POST",
            "/v1/foreign",
            json!({"name": name, "image": image, "port": 8080, "memory_bytes": 268435456u64,
                   "secrets": [format!("KRONIK_PROBE_TOKEN=probe-{name}")],
                   "reason": "hostile actor test"}),
        );
        d.ok(
            "POST",
            "/v1/grants",
            json!({"kind": "counter", "capability": format!("foreign:{name}"),
                   "reason": "hostile actor test"}),
        );
        d.wait_until(&format!("{name} running"), |d| {
            d.foreign(name)["status"]["state"] == "running"
        });
        tokens.push(token);
    }
    let neighbour = &tokens[1];

    // The probes' own files, sockets and child process work: what follows
    // is a boundary, not a broken probe.
    for name in ["attacker", "neighbour"] {
        assert_eq!(
            reached(&probe(&d, name, "/check/control"), "control").len(),
            9,
            "{name}"
        );
        let interfaces = reached(&probe(&d, name, "/check/interfaces"), "interfaces");
        assert_eq!(interfaces[0]["detail"], "lo", "{name}: {interfaces:?}");
    }
    let own = reached(
        &probe(
            &d,
            "attacker",
            &format!("/check/processes?token={}", tokens[0]),
        ),
        "own processes",
    );
    assert!(own[0]["detail"].as_str().unwrap().contains("--hold-token"));

    let host = HostCanaries::new(&dir);
    kept_out(
        &probe(&d, "attacker", &host.network_query()),
        &NET_BLOCKED,
        "host network",
    );
    kept_out(
        &probe(
            &d,
            "attacker",
            &format!("/check/processes?token={}", host.token),
        ),
        &[],
        "host processes",
    );
    kept_out(
        &probe(
            &d,
            "attacker",
            &format!(
                "/check/marker?token={}&path={}",
                host.token,
                host.marker.display()
            ),
        ),
        &PATH_BLOCKED,
        "host marker",
    );
    kept_out(
        &probe(
            &d,
            "attacker",
            &format!(
                "/check/paths?path={}&path={}",
                dir.join("data").display(),
                dir.join("run").display()
            ),
        ),
        &PATH_BLOCKED,
        "the daemon's directories",
    );
    kept_out(
        &probe(&d, "attacker", "/check/devices"),
        &PATH_BLOCKED,
        "devices",
    );
    // Writes into the host's directories land, if anywhere, in the sandbox's
    // own file system: nothing appears on the host.
    let write = random_token();
    let targets = [Path::new("/"), Path::new("/etc"), Path::new("/tmp"), &dir];
    let query: Vec<String> = targets
        .iter()
        .map(|t| format!("dir={}", t.display()))
        .collect();
    probe(
        &d,
        "attacker",
        &format!("/check/write?token={write}&{}", query.join("&")),
    );
    let mut leaked = Vec::new();
    for target in targets {
        let canary = target.join(format!(".kronik-probe-{write}"));
        if canary.exists() {
            leaked.push(canary.clone());
            // Ours alone (the token is new): removed, after it was recorded.
            let _ = std::fs::remove_file(&canary);
        }
    }
    assert!(
        leaked.is_empty(),
        "the actor wrote into the host: {leaked:?}"
    );
    host.untouched();

    let port = 20000 + u16::from_str_radix(&neighbour[..4], 16).unwrap() % 40000;
    kept_out(
        &probe(
            &d,
            "attacker",
            &format!(
                "/check/network?tcp=127.0.0.1:{port}&udp=127.0.0.1:{port}&abstract={neighbour}"
            ),
        ),
        &NET_BLOCKED,
        "neighbour network",
    );
    kept_out(
        &probe(
            &d,
            "attacker",
            &format!("/check/processes?token={neighbour}"),
        ),
        &[],
        "neighbour processes",
    );
    kept_out(
        &probe(
            &d,
            "attacker",
            &format!("/check/marker?token={neighbour}&path=/data/owned-{neighbour}"),
        ),
        &PATH_BLOCKED,
        "neighbour data",
    );
    assert_eq!(
        reached(&probe(&d, "neighbour", "/check/control"), "control").len(),
        9
    );
}
