//! The master key wherever the daemon was told it is: a configured file
//! outside the data directory, or `KRONIK_MASTER_KEY`. Shipping, restore
//! and start must all find it there, so a restored node reads its secrets
//! and its sealed values; and a start without the key, or with another key,
//! over existing stores is refused instead of making a new key.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const KEY_HEX: &str = "5a1f0c2e9d8b7a6f5e4d3c2b1a0f9e8d7c6b5a49382716051f2e3d4c5b6a7980";
const SECRET: &str = "restore-me-7c41e2";

/// Where the key is: a file next to (not in) the data directory, or the
/// environment.
#[derive(Clone, Copy)]
enum KeyAt {
    File,
    Env,
}

/// `common::command()`, with the master key in `KRONIK_MASTER_KEY` for
/// `KeyAt::Env`.
fn command(key: KeyAt) -> Command {
    let mut c = common::command();
    if let KeyAt::Env = key {
        c.env("KRONIK_MASTER_KEY", KEY_HEX);
    }
    c
}

/// `kronik.toml` for a node in `dir/<name>`: its data directory, the
/// `file://` bucket when shipping, and the key file outside the data
/// directory (as `kronik serve --init` puts it in /etc/kronik).
fn config(dir: &Path, name: &str, key: KeyAt, bucket: Option<&Path>) -> PathBuf {
    let mut text = format!("[server]\ndata_dir = {:?}\n", dir.join(name).join("data"));
    if let KeyAt::File = key {
        text.push_str(&format!(
            "\n[keys]\nmaster_key_file = {:?}\n",
            dir.join("etc/master.key")
        ));
    }
    if let Some(b) = bucket {
        text.push_str(&format!(
            "\n[ship]\nenabled = true\nurl = \"file://{}\"\n",
            b.display()
        ));
    }
    let path = dir.join(format!("{name}.toml"));
    std::fs::write(&path, text).unwrap();
    path
}

struct Daemon {
    child: Option<Child>,
    socket: PathBuf,
    log: PathBuf,
}

impl Daemon {
    /// Starts `kronik serve`; `None` with the log when it exits instead.
    fn try_start(dir: &Path, name: &str, config: &Path, key: KeyAt) -> Result<Daemon, String> {
        let socket = dir.join(format!("{name}.sock"));
        let log = dir.join(format!("{name}.log"));
        let out = std::fs::File::create(&log).unwrap();
        let mut child = command(key)
            .arg("serve")
            .arg("--config")
            .arg(config)
            .args([
                "--http-listen",
                "127.0.0.1:0",
                "--admin-listen",
                "127.0.0.1:0",
            ])
            .arg("--api-socket")
            .arg(&socket)
            .env("KRONIK_LOG", "info")
            .stdout(Stdio::null())
            .stderr(out)
            .spawn()
            .unwrap();
        for _ in 0..1200 {
            if let Some(status) = child.try_wait().unwrap() {
                return Err(format!(
                    "exited {status}: {}",
                    std::fs::read_to_string(&log).unwrap_or_default()
                ));
            }
            if let Some((200, _)) =
                common::try_api(&socket, "GET", "/v1/health", &Value::Null, None)
            {
                return Ok(Daemon {
                    child: Some(child),
                    socket,
                    log,
                });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        Err(format!(
            "did not start: {}",
            std::fs::read_to_string(&log).unwrap_or_default()
        ))
    }

    fn start(dir: &Path, name: &str, config: &Path, key: KeyAt) -> Daemon {
        Daemon::try_start(dir, name, config, key).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn api(&self, method: &str, path: &str, body: Value) -> Value {
        let (s, v) =
            common::try_api(&self.socket, method, path, &body, None).unwrap_or_else(|| {
                panic!(
                    "{method} {path}: no answer\n{}",
                    std::fs::read_to_string(&self.log).unwrap_or_default()
                )
            });
        assert_eq!(s, 200, "{method} {path}: {v}");
        v
    }

    /// `GET /v1/integrity` with a new token that has `scopes` (#1518).
    fn integrity_as(&self, name: &str, scopes: &[&str]) -> Value {
        let token = self.api(
            "POST",
            "/v1/tokens",
            json!({"name": name, "scopes": scopes, "reason": "integrity scopes"}),
        );
        let secret = token["secret"]
            .as_str()
            .unwrap_or_else(|| panic!("{token}"));
        let (s, v) = common::try_api(
            &self.socket,
            "GET",
            "/v1/integrity",
            &Value::Null,
            Some(secret),
        )
        .unwrap_or_else(|| panic!("GET /v1/integrity as {name}: no answer"));
        assert_eq!(s, 200, "GET /v1/integrity as {name}: {v}");
        v
    }

    fn send(&self, actor: &str, name: &str, text: &str) -> Value {
        self.api(
            "POST",
            &format!("/v1/actors/{actor}/messages"),
            json!({"name": name, "text": text, "reason": "master key test"}),
        )
    }

    /// The counter's `hmac` reply: proof that the secret decrypts.
    fn hmac(&self) -> String {
        let v = self.send("counter/h", "hmac", "api-key\nsome data");
        v["reply"]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no hmac reply: {v}"))
            .to_owned()
    }

    /// The sealed value `counter/on` holds for `user:1`, as an admin reads it.
    fn sealed_value(&self) -> Value {
        let v = self.api("GET", "/v1/actors/counter/on", Value::Null);
        v["state"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["key"] == "s")
            .unwrap_or_else(|| panic!("no key s: {v}"))["text"]
            .clone()
    }

    /// `kill -9`: the machine is lost, nothing more is shipped.
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let _ = c.wait();
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Polls `f` for up to `secs` seconds.
fn wait(secs: u64, f: impl Fn() -> bool) -> bool {
    (0..secs * 10).any(|_| {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
        false
    })
}

fn objects(bucket: &Path, prefix: &str) -> Vec<String> {
    std::fs::read_dir(bucket.join(prefix))
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// A node with a secret and a sealed value ships to a bucket; a fresh
/// directory restored from it with the same key source serves both.
fn restore_round_trip(key: KeyAt) {
    let tmp = tempfile::Builder::new()
        .prefix("kronik-mk-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = tmp.path();
    if let KeyAt::File = key {
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("etc/master.key"), format!("{KEY_HEX}\n")).unwrap();
    }
    let bucket = dir.join("bucket");
    std::fs::create_dir_all(&bucket).unwrap();

    // A: a secret and a sealed value, before shipping is on, so the first
    // keystore backup already holds the subject's key.
    let plain = config(dir, "a", key, None);
    let mut a = Daemon::start(dir, "a", &plain, key);
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    a.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "master key test"}),
    );
    a.api(
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": SECRET, "reason": "master key test"}),
    );
    a.api(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "secret:api-key", "reason": "master key test"}),
    );
    a.api(
        "POST",
        "/v1/privacy/mode",
        json!({"mode": "on", "reason": "master key test"}),
    );
    a.send("counter/on", "subject", "");
    let mac = a.hmac();
    assert_eq!(a.sealed_value(), "personal");
    a.stop();

    let shipping = config(dir, "a", key, Some(&bucket));
    let a = Daemon::start(dir, "a", &shipping, key);
    assert!(
        wait(60, || !objects(&bucket, "keystore").is_empty()),
        "no keystore backup was shipped\n{}",
        std::fs::read_to_string(&a.log).unwrap_or_default()
    );
    let snap = a.api(
        "POST",
        "/v1/snapshots",
        json!({"reason": "master key test"}),
    );
    let lsn = snap["snapshot"]["lsn"].as_u64().unwrap();
    let shipped = || {
        std::fs::read_to_string(dir.join("a/data/ship.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .is_some_and(|v| {
                v["snapshots"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|n| n.as_u64() == Some(lsn)))
            })
    };
    assert!(wait(60, shipped), "snapshot {lsn} was not shipped");
    drop(a);

    let b_config = config(dir, "b", key, None);
    if let KeyAt::File = key {
        // Without the key, or with another one, the keystore backup can't
        // be installed: restore fails with the code and writes nothing.
        let other = dir.join("other.key");
        std::fs::write(&other, format!("{}\n", "7".repeat(64))).unwrap();
        for (file, code) in [
            (dir.join("missing.key"), "MASTER_KEY_MISSING"),
            (other, "MASTER_KEY_MISMATCH"),
        ] {
            let out = command(key)
                .args(["--json", "restore", "--from"])
                .arg(format!("file://{}", bucket.display()))
                .arg("--config")
                .arg(&b_config)
                .arg("--master-key-file")
                .arg(&file)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(!out.status.success(), "restore without the key: {stdout}");
            assert!(stdout.contains(code), "{code}: {stdout}");
            assert!(
                !dir.join("b").exists(),
                "a refused restore created the destination"
            );
        }
    }
    let out = command(key)
        .args(["--json", "restore", "--from"])
        .arg(format!("file://{}", bucket.display()))
        .arg("--config")
        .arg(&b_config)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "restore: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["keystore"], "installed", "{report}");
    let b = Daemon::start(dir, "b", &b_config, key);
    assert_eq!(b.hmac(), mac, "the restored node computes another HMAC");
    assert_eq!(
        b.sealed_value(),
        "personal",
        "the restored node cannot read its sealed value"
    );
    assert!(
        !dir.join("b/data/keys/master.key").exists(),
        "a key was made in the restored data directory"
    );
}

#[test]
fn a_restore_with_the_key_in_a_configured_file_reads_secrets_and_sealed_values() {
    restore_round_trip(KeyAt::File);
}

#[test]
fn a_restore_with_the_key_in_the_environment_reads_secrets_and_sealed_values() {
    restore_round_trip(KeyAt::Env);
}

/// Without its key, or with another one, a data directory that holds
/// encrypted stores does not start; a new, empty one gets a key.
#[test]
fn a_start_without_the_key_over_existing_stores_is_refused() {
    let tmp = tempfile::Builder::new()
        .prefix("kronik-mk-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = tmp.path();
    let cfg = config(dir, "n", KeyAt::File, None);
    // Make the key file in the data directory: the default place.
    let default_cfg = dir.join("default.toml");
    std::fs::write(
        &default_cfg,
        format!("[server]\ndata_dir = {:?}\n", dir.join("n/data")),
    )
    .unwrap();
    let mut n = Daemon::start(dir, "n", &default_cfg, KeyAt::File);
    let key = dir.join("n/data/keys/master.key");
    assert!(key.exists(), "an empty data directory gets a key");
    n.api(
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": SECRET, "reason": "master key test"}),
    );
    n.stop();
    let kept = std::fs::read(&key).unwrap();

    std::fs::remove_file(&key).unwrap();
    let err = Daemon::try_start(dir, "n", &default_cfg, KeyAt::File)
        .err()
        .expect("started without its key");
    assert!(err.contains("MASTER_KEY_MISSING"), "{err}");
    assert!(!key.exists(), "a new key was made over existing stores");

    std::fs::create_dir_all(dir.join("etc")).unwrap();
    std::fs::write(dir.join("etc/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let err = Daemon::try_start(dir, "n", &cfg, KeyAt::File)
        .err()
        .expect("started with another key");
    assert!(err.contains("MASTER_KEY_MISMATCH"), "{err}");

    std::fs::write(&key, kept).unwrap();
    let n = Daemon::start(dir, "n", &default_cfg, KeyAt::File);
    drop(n);
}

/// `kronik restore` with `args`, from `bucket` into `config`'s directory.
fn restore(bucket: &Path, config: &Path, key: KeyAt, args: &[&str]) -> (bool, Value, String) {
    let out = command(key)
        .args(["--json", "restore", "--from"])
        .arg(format!("file://{}", bucket.display()))
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let v = serde_json::from_str(&text).unwrap_or(Value::Null);
    (out.status.success(), v, text)
}

/// Waits until `ship.json` of `data` lists the snapshot at `lsn`.
fn shipped(data: &Path, lsn: u64) -> bool {
    wait(60, || {
        std::fs::read_to_string(data.join("ship.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .is_some_and(|v| {
                v["snapshots"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|n| n.as_u64() == Some(lsn)))
            })
    })
}

/// Whether `ship.json` of `data` lists a snapshot after `lsn`.
fn shipped_after(data: &Path, lsn: u64) -> bool {
    std::fs::read_to_string(data.join("ship.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .is_some_and(|v| {
            v["snapshots"]
                .as_array()
                .is_some_and(|s| s.iter().any(|n| n.as_u64().is_some_and(|n| n > lsn)))
        })
}

/// A node that ships sets a built-in secret after its newest shipped
/// snapshot. The value reaches the bucket only inside a snapshot, so the
/// node takes one for the change without being asked. After a `kill -9`, a
/// node restored from the bucket has the new version's value: it computes
/// the same HMAC and answers a read that scrubs. Before #979 the snapshot
/// came with `snapshot_interval` (here an hour), and such a node answered
/// every read that scrubs with 503 `SECRET_UNAVAILABLE`.
#[test]
fn a_secret_set_on_a_node_that_ships_reaches_the_bucket_in_a_snapshot() {
    let key = KeyAt::File;
    let tmp = tempfile::Builder::new()
        .prefix("kronik-mk-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = tmp.path();
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    std::fs::write(dir.join("etc/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let bucket = dir.join("bucket");
    std::fs::create_dir_all(&bucket).unwrap();
    let a_data = dir.join("a/data");

    let shipping = config(dir, "a", key, Some(&bucket));
    let mut a = Daemon::start(dir, "a", &shipping, key);
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    a.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "master key test"}),
    );
    a.api(
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": SECRET, "reason": "master key test"}),
    );
    a.api(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "secret:api-key", "reason": "master key test"}),
    );
    let snap = a.api(
        "POST",
        "/v1/snapshots",
        json!({"reason": "master key test"}),
    );
    let lsn = snap["snapshot"]["lsn"].as_u64().unwrap();
    assert!(shipped(&a_data, lsn), "snapshot {lsn} was not shipped");

    // A new version after the shipped snapshot, and no snapshot request.
    a.api(
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": "rotated-after-the-snapshot-91c4", "reason": "master key test"}),
    );
    let mac = a.hmac();
    assert!(
        wait(60, || shipped_after(&a_data, lsn)),
        "no snapshot after the secret change reached the bucket\n{}",
        std::fs::read_to_string(&a.log).unwrap_or_default()
    );
    a.kill();

    let b_config = config(dir, "b", key, None);
    let (ok, report, text) = restore(&bucket, &b_config, key, &[]);
    assert!(ok, "restore: {text}");
    assert!(
        report["snapshot_lsn"].as_u64().is_some_and(|l| l > lsn),
        "the restore did not install the snapshot after the change: {report}"
    );
    let b = Daemon::start(dir, "b", &b_config, key);
    assert_eq!(b.hmac(), mac, "the restored node lacks the new version");
    b.api("GET", "/v1/secrets/api-key/history", Value::Null);
}

/// #980: the machine is lost after a `secret set` and before the snapshot
/// that holds the new value is shipped (here, that snapshot is taken out of
/// the bucket). The restored node's log records the version, its secret
/// store lacks the value, and every read that scrubs answers 503
/// `SECRET_UNAVAILABLE`. `kronik secret restore` with the exact value
/// repairs it without a restart; a value that does not match is refused.
/// A dry run checks the version without reading a value (#2073); a restore
/// with an empty value is refused.
#[test]
fn a_restored_node_lacking_a_secret_version_is_repaired_with_its_value() {
    let key = KeyAt::File;
    let tmp = tempfile::Builder::new()
        .prefix("kronik-mk-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = tmp.path();
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    std::fs::write(dir.join("etc/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let bucket = dir.join("bucket");
    std::fs::create_dir_all(&bucket).unwrap();
    let a_data = dir.join("a/data");

    let shipping = config(dir, "a", key, Some(&bucket));
    let mut a = Daemon::start(dir, "a", &shipping, key);
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    a.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "master key test"}),
    );
    a.api(
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": SECRET, "reason": "master key test"}),
    );
    a.api(
        "POST",
        "/v1/grants",
        json!({"kind": "counter", "capability": "secret:api-key", "reason": "master key test"}),
    );
    let snap = a.api(
        "POST",
        "/v1/snapshots",
        json!({"reason": "master key test"}),
    );
    let lsn = snap["snapshot"]["lsn"].as_u64().unwrap();
    assert!(shipped(&a_data, lsn), "snapshot {lsn} was not shipped");
    let rotated = "rotated-before-the-loss-3d9a";
    let set = a.api(
        "PUT",
        "/v1/secrets/api-key",
        json!({"text": rotated, "reason": "master key test"}),
    );
    let version = set["secret"]["version"].as_u64().unwrap();
    let mac = a.hmac();
    // A round that ships a later snapshot ships the log before it.
    assert!(
        wait(60, || shipped_after(&a_data, lsn)),
        "no later snapshot reached the bucket"
    );
    a.kill();
    for name in objects(&bucket, "main/snapshots") {
        if name.parse::<u64>().unwrap() > lsn {
            std::fs::remove_dir_all(bucket.join("main/snapshots").join(name)).unwrap();
        }
    }

    let b_config = config(dir, "b", key, None);
    let (ok, report, text) = restore(&bucket, &b_config, key, &[]);
    assert!(ok, "restore: {text}");
    assert_eq!(report["snapshot_lsn"].as_u64(), Some(lsn), "{report}");
    let b = Daemon::start(dir, "b", &b_config, key);
    let history = "/v1/secrets/api-key/history";
    let (status, body) = common::try_api(&b.socket, "GET", history, &Value::Null, None).unwrap();
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"]["code"], "SECRET_UNAVAILABLE", "{body}");

    let secret_restore_with = |value: &str, args: &[&str]| {
        let mut child = command(key)
            .args(["--json", "secret", "restore", "api-key", "--version"])
            .arg(version.to_string())
            .args(["--reason", "lost with the source machine"])
            .args(args)
            .arg("--socket")
            .arg(&b.socket)
            .stdin(if value.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            std::io::Write::write_all(&mut stdin, value.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (
            out.status.success(),
            serde_json::from_str::<Value>(&text).unwrap_or(Value::Null),
        )
    };
    let secret_restore = |value: &str| secret_restore_with(value, &[]);
    let (ok, planned) = secret_restore_with("", &["--dry-run"]);
    assert!(ok, "{planned}");
    assert_eq!(planned["dry_run"], true, "{planned}");
    assert_eq!(planned["secret"]["version"].as_u64(), Some(version));
    assert_eq!(planned["inventory_complete"], false, "{planned}");
    let (ok, empty) = secret_restore("");
    assert!(!ok, "{empty}");
    assert_eq!(
        empty["error"]["message"], "the secret value is empty",
        "{empty}"
    );
    let restore_path = "/v1/secrets/api-key/restore";
    let api_restore = |dry_run: bool| {
        let body = json!({"version": version, "text": "", "reason": "check", "dry_run": dry_run});
        common::try_api(&b.socket, "POST", restore_path, &body, None).unwrap()
    };
    let (status, planned) = api_restore(true);
    assert_eq!(status, 200, "{planned}");
    assert_eq!(planned["dry_run"], true, "{planned}");
    let (status, empty) = api_restore(false);
    assert_eq!(status, 400, "{empty}");
    assert_eq!(
        empty["error"]["message"], "The secret value is empty",
        "{empty}"
    );
    let (ok, refused) = secret_restore("not-the-value");
    assert!(!ok, "{refused}");
    assert_eq!(refused["error"]["code"], "BAD_REQUEST", "{refused}");
    let (ok, restored) = secret_restore(rotated);
    assert!(ok, "{restored}");
    assert_eq!(restored["secret"]["version"].as_u64(), Some(version));
    assert_eq!(restored["inventory_complete"], true, "{restored}");

    b.api("GET", history, Value::Null);
    assert_eq!(b.hmac(), mac, "the restored value is not the one set");
    let audit = b.api("GET", "/v1/audit?limit=1000", Value::Null);
    let actions: Vec<&str> = audit["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|line| line["action"].as_str())
        .filter(|action| action.starts_with("secret.restore"))
        .collect();
    assert_eq!(
        actions,
        ["secret.restore.failed", "secret.restore"],
        "{audit}"
    );
}

/// Quickstart walk 4: the bucket holds an empty keystore backup, shipped
/// after an early snapshot, and a later one with the subject's key, shipped
/// after the snapshot that holds the subject's sealed value. Restore must
/// install the later one; without the key it must fail even when only the
/// empty backup is there; and when no backup holds the key it must refuse.
#[test]
fn a_restore_installs_the_keystore_that_holds_every_needed_key() {
    let key = KeyAt::File;
    let tmp = tempfile::Builder::new()
        .prefix("kronik-mk-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let dir = tmp.path();
    std::fs::create_dir_all(dir.join("etc")).unwrap();
    std::fs::write(dir.join("etc/master.key"), format!("{KEY_HEX}\n")).unwrap();
    let bucket = dir.join("bucket");
    std::fs::create_dir_all(&bucket).unwrap();
    let data = dir.join("a/data");

    // An early snapshot, then shipping: the first keystore backup (no keys
    // yet) is newer than that snapshot.
    let plain = config(dir, "a", key, None);
    let mut a = Daemon::start(dir, "a", &plain, key);
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    a.api(
        "POST",
        "/v1/deployments",
        json!({"wasm_base64": wasm, "reason": "master key test"}),
    );
    let early = a.api(
        "POST",
        "/v1/snapshots",
        json!({"reason": "master key test"}),
    );
    let early = early["snapshot"]["lsn"].as_u64().unwrap();
    a.stop();
    let shipping = config(dir, "a", key, Some(&bucket));
    let mut a = Daemon::start(dir, "a", &shipping, key);
    assert!(shipped(&data, early), "the early snapshot was not shipped");
    assert!(wait(60, || objects(&bucket, "keystore").len() == 1));

    // Only the empty backup is there: without the key, restore still fails.
    let keyless = config(dir, "k", key, None);
    let (ok, v, text) = restore(
        &bucket,
        &keyless,
        key,
        &[
            "--master-key-file",
            dir.join("missing.key").to_str().unwrap(),
        ],
    );
    assert!(!ok, "a keyless restore succeeded: {text}");
    assert_eq!(v["error"]["code"], "MASTER_KEY_MISSING", "{text}");
    assert!(
        !dir.join("k").exists(),
        "a refused restore created the destination"
    );

    // The subject's first sealed value, and a snapshot right after it: the
    // backup with its key ships later (one a minute at most).
    a.api(
        "POST",
        "/v1/privacy/mode",
        json!({"mode": "on", "reason": "master key test"}),
    );
    a.send("counter/on", "subject", "");
    let snap = a.api(
        "POST",
        "/v1/snapshots",
        json!({"reason": "master key test"}),
    );
    let lsn = snap["snapshot"]["lsn"].as_u64().unwrap();
    assert!(shipped(&data, lsn), "snapshot {lsn} was not shipped");
    assert!(
        wait(120, || objects(&bucket, "keystore").len() == 2),
        "the second keystore backup was not shipped: {:?}",
        objects(&bucket, "keystore")
    );
    a.stop();

    // Another key in KRONIK_MASTER_KEY (walk 4's step-9 re-check): refused,
    // and the absent destination stays absent (no empty keys/ either).
    let e_config = config(dir, "e", KeyAt::Env, None);
    let out = command(KeyAt::File)
        .env("KRONIK_MASTER_KEY", "7".repeat(64))
        .args(["--json", "restore", "--from"])
        .arg(format!("file://{}", bucket.display()))
        .arg("--config")
        .arg(&e_config)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("MASTER_KEY_MISMATCH"), "{text}");
    assert!(
        !dir.join("e").exists(),
        "a refused restore created the destination"
    );

    // With the right key: the newer backup, so the value reads.
    let b_config = config(dir, "b", key, None);
    let (ok, v, text) = restore(&bucket, &b_config, key, &[]);
    assert!(ok, "restore: {text}");
    assert_eq!(v["keystore"], "installed", "{text}");
    assert_eq!(v["snapshot_lsn"], lsn, "{text}");
    let mut b = Daemon::start(dir, "b", &b_config, key);
    assert_eq!(
        b.sealed_value(),
        "personal",
        "the subject's key was not restored"
    );
    let integrity = b.api("GET", "/v1/integrity", Value::Null);
    assert_eq!(integrity["keys_missing"], json!([]), "{integrity}");
    assert_eq!(integrity["keys_missing_count"], 0, "{integrity}");
    let reader = b.integrity_as("healthy-reader", &["read"]);
    assert_eq!(reader["keys_missing"], json!([]), "{reader}");
    assert_eq!(reader["keys_missing_count"], 0, "{reader}");
    b.stop();

    // Issue #1374: --without-keystore over b, which holds the subject's key,
    // removes that keystore, so the sealed values stay unreadable.
    let (ok, v, text) = restore(&bucket, &b_config, key, &["--force", "--without-keystore"]);
    assert!(ok, "{text}");
    assert_eq!(v["keystore"], "skipped", "{text}");
    assert!(!dir.join("b/data/keys/keystore.db").exists(), "{text}");
    let b = Daemon::start(dir, "b", &b_config, key);
    let integrity = b.api("GET", "/v1/integrity", Value::Null);
    assert_eq!(
        integrity["keys_missing"],
        json!(["user:1", "user:2"]),
        "{integrity}"
    );
    assert_eq!(integrity["keys_missing_count"], 2, "{integrity}");
    // Issue #1518: a token without pii:read learns how many, not which.
    let reader = b.integrity_as("reader", &["read", "fork", "propose"]);
    assert_eq!(reader["keys_missing"], json!([]), "{reader}");
    assert_eq!(reader["keys_missing_count"], 2, "{reader}");
    assert!(!reader.to_string().contains("user:"), "{reader}");
    let pii = b.integrity_as("pii-reader", &["read", "pii:read"]);
    assert_eq!(pii["keys_missing"], json!(["user:1", "user:2"]), "{pii}");
    assert_eq!(pii["keys_missing_count"], 2, "{pii}");
    drop(b);

    // No backup holds the key (the newer one is gone): refused, nothing written.
    let mut walls = objects(&bucket, "keystore");
    walls.sort();
    std::fs::remove_file(bucket.join("keystore").join(&walls[1])).unwrap();
    let c_config = config(dir, "c", key, None);
    let (ok, v, text) = restore(&bucket, &c_config, key, &[]);
    assert!(!ok, "an incomplete keystore was installed: {text}");
    assert_eq!(v["error"]["code"], "KEYSTORE_INCOMPLETE", "{text}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("user:1"),
        "{text}"
    );
    assert!(
        !dir.join("c").exists(),
        "a refused restore created the destination"
    );

    // Review F1: the source is gone, so --allow-missing-keys installs the
    // newest backup anyway and names the subjects that stay unreadable.
    let (ok, v, text) = restore(&bucket, &c_config, key, &["--allow-missing-keys"]);
    assert!(ok, "{text}");
    assert_eq!(v["keystore"], "installed", "{text}");
    assert_eq!(v["keys_missing"], json!(["user:1", "user:2"]), "{text}");
    assert!(dir.join("c/data/keys/keystore.db").exists());
    let d_config = config(dir, "d", key, None);
    let (ok, v, text) = restore(&bucket, &d_config, key, &["--without-keystore"]);
    assert!(ok, "{text}");
    assert_eq!(v["keystore"], "skipped", "{text}");
    let c = Daemon::start(dir, "c", &c_config, key);
    let integrity = c.api("GET", "/v1/integrity", Value::Null);
    // counter's `subject` writes values of user:1 and user:2.
    assert_eq!(
        integrity["keys_missing"],
        json!(["user:1", "user:2"]),
        "{integrity}"
    );
    let out = command(key)
        .args(["--socket", c.socket.to_str().unwrap(), "integrity"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "integrity passed with a missing key");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("KEYSTORE_INCOMPLETE"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // Without pii:read the check still fails, and names no subject (#1518).
    let token = c.api(
        "POST",
        "/v1/tokens",
        json!({"name": "cli-reader", "scopes": ["read"], "reason": "integrity scopes"}),
    );
    let out = command(key)
        .args(["--socket", c.socket.to_str().unwrap(), "integrity"])
        .env("KRONIK_TOKEN", token["secret"].as_str().unwrap())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "integrity passed for a reader: {stdout}"
    );
    assert!(
        stdout.contains("KEYSTORE_INCOMPLETE: no key for the sealed values of 2 subjects"),
        "{stdout}"
    );
    assert!(!stdout.contains("user:"), "{stdout}");
}
