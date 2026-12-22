//! Remote control (M10) against a real `kronik serve`: the CLI over TLS with
//! `$KRONIK_URL` and `$KRONIK_TOKEN` (or `--url` and `--token`), plain HTTP
//! refused except to this machine; a proposal whose replay outlives the CLI
//! that started it, followed with `kronik proposal status` and `wait`.

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use common::{Daemon, command, free_port};
use serde_json::Value;

const GUESTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests");

fn guest(name: &str) -> String {
    format!("{GUESTS}/{name}.wasm")
}

impl Daemon {
    /// `kronik serve` in `dir` with the API on TCP; with TLS from a
    /// self-signed certificate for `localhost` and 127.0.0.1 when `tls`.
    fn start(dir: &Path, tls: bool, extra: &[&str]) -> (Daemon, String) {
        Daemon::start_with(
            dir,
            tls.then_some(&["localhost", "127.0.0.1"][..]),
            &[],
            extra,
        )
    }

    /// [`Daemon::start`] with TLS from a self-signed certificate for
    /// `cert_names`, when given. The daemon and the `host:port` of its API.
    fn start_with(
        dir: &Path,
        cert_names: Option<&[&str]>,
        domains: &[&str],
        extra: &[&str],
    ) -> (Daemon, String) {
        let mut tls = String::new();
        if let Some(names) = cert_names {
            let key = rcgen::KeyPair::generate().unwrap();
            let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
            let cert = rcgen::CertificateParams::new(names)
                .unwrap()
                .self_signed(&key)
                .unwrap();
            std::fs::write(dir.join("cert.pem"), cert.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), key.serialize_pem()).unwrap();
            tls = format!(
                "[tls]\nmode = \"files\"\ndomains = {domains:?}\ncert_file = {:?}\nkey_file = {:?}\n",
                dir.join("cert.pem"),
                dir.join("key.pem"),
            );
        }
        let api = format!("127.0.0.1:{}", free_port());
        let mut serve = Daemon::command(env!("CARGO_BIN_EXE_kronik"), dir, Some(&tls));
        serve.args(["--api-listen", &api]).args(extra);
        (Daemon::spawn(dir, serve), api)
    }

    /// `kronik` on the daemon's socket.
    fn local(&self, args: &[&str]) -> Output {
        command()
            .arg("--socket")
            .arg(self.socket())
            .args(args)
            .output()
            .unwrap()
    }

    fn local_json(&self, args: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let out = self.local(&all);
        assert!(out.status.success(), "{args:?}: {out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// A token with every scope, made on the socket.
    fn token(&self) -> String {
        self.local_json(&[
            "token",
            "create",
            "--name",
            "ci",
            "--scopes",
            "admin",
            "--reason",
            "remote test",
        ])["secret"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

/// `kronik` with only environment variables (no --socket).
fn remote(env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut c = command();
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn error_code(out: &Output) -> String {
    let v: Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("no error JSON: {out:?}"));
    v["error"]["code"].as_str().unwrap_or_default().to_owned()
}

#[test]
fn a_proposal_uses_one_configuration_for_the_socket_and_replay_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let (d, _) = Daemon::start(dir.path(), false, &[]);
    let config = dir.path().join("staging.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\napi_socket = {:?}\n[replay]\ndefault_mode = \"isolated\"\nsample = \"50%\"\n",
            d.socket()
        ),
    )
    .unwrap();
    d.local_json(&["deploy", &guest("counter"), "--reason", "first deploy"]);
    d.local_json(&[
        "send",
        "counter/staging",
        "increment",
        "--reason",
        "traffic",
    ]);
    let token = d.token();
    let env = [
        ("KRONIK_CONFIG", config.to_str().unwrap()),
        ("KRONIK_TOKEN", token.as_str()),
    ];
    let list: common::Out = remote(&env, &["--json", "actors", "list"]).into();
    assert_eq!(list.json()["actors"][0]["key"], "staging", "{list:?}");
    let proposed: common::Out = remote(
        &env,
        &[
            "--json",
            "propose",
            &guest("counter-step2"),
            "--reason",
            "check staging",
        ],
    )
    .into();
    assert_eq!(proposed.code, 0, "{proposed:?}");
    let proposal = proposed.json();
    let id = proposal["proposal"]["id"].as_str().unwrap();
    let diff = d.local_json(&["diff", "show", id]);
    assert_eq!(diff["options"]["mode"], "isolated", "{diff}");
    assert_eq!(diff["options"]["sample"], 0.5, "{diff}");
}

#[test]
fn local_clients_require_the_selected_file_only_for_socket_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let (d, _) = Daemon::start(dir.path(), false, &[]);
    let missing = dir.path().join("missing.toml");
    let invalid = dir.path().join("invalid.toml");
    std::fs::write(&invalid, "[server").unwrap();
    for args in [&["actors", "list"][..], &["mcp"]] {
        let client = || {
            let mut cmd = command();
            cmd.args(args)
                .args(["--json", "--token", "not_a_live_token"]);
            cmd
        };
        for path in [&missing, &invalid] {
            let out = client().env("KRONIK_CONFIG", path).output().unwrap();
            assert_eq!(error_code(&out), "BAD_REQUEST", "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).contains(path.to_str().unwrap()));
        }

        for cmd in [
            client()
                .env_remove("KRONIK_CONFIG")
                .env("KRONIK_API_SOCKET", d.socket()),
            client()
                .env("KRONIK_CONFIG", &invalid)
                .env("KRONIK_API_SOCKET", d.socket()),
            client()
                .env("KRONIK_CONFIG", &missing)
                .env("KRONIK_API_SOCKET", dir.path().join("other.sock"))
                .env("KRONIK_URL", "https://example.invalid:7443")
                .arg("--socket")
                .arg(d.socket()),
        ] {
            let out = cmd.output().unwrap();
            assert_eq!(error_code(&out), "UNAUTHENTICATED", "{out:?}");
        }
    }
}

#[test]
fn a_dry_run_reminds_of_the_socket_that_overrode_the_url() {
    let dir = tempfile::tempdir().unwrap();
    let staging = dir.path().join("team's staging");
    std::fs::create_dir(&staging).unwrap();
    let (d, _) = Daemon::start(&staging, false, &[]);
    let token = d.token();
    let run = |args: &[&str]| {
        let out = command()
            .current_dir(dir.path())
            .env("KRONIK_URL", "http://localhost:1")
            .args(["--socket", "team's staging/api.sock", "--token", &token])
            .args([
                "deploy",
                &guest("counter"),
                "--dry-run",
                "--reason",
                "review",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains(&token));
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&token));
        stdout
    };
    let text = run(&[]);
    assert!(
        text.ends_with(&format!(
            "Next     kronik deploy {} --reason review\n         (each with --socket 'team'\\''s staging/api.sock')\n",
            guest("counter")
        )),
        "{text}"
    );
    let json: Value = serde_json::from_str(&run(&["--json"])).unwrap();
    assert_eq!(json["dry_run"], true);
    assert_eq!(json["deployment"]["lsn"], 0);
}

#[test]
fn remote_deploy_suggests_only_a_known_public_gateway() {
    for domains in [
        &["app.example", "localhost"][..],
        &[],
        &["localhost"],
        &["localHost."],
        &["app.localhost"],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (d, api) = Daemon::start_with(
            dir.path(),
            Some(&["localhost", "127.0.0.1", "app.example"]),
            domains,
            &[],
        );
        let out: common::Out = remote(
            &[
                ("KRONIK_URL", &format!("https://{api}")),
                ("KRONIK_TOKEN", &d.token()),
                ("SSL_CERT_FILE", d.dir.join("cert.pem").to_str().unwrap()),
                ("KRONIK_HTTP_LISTEN", "127.0.0.1:8080"),
            ],
            &["deploy", &guest("counter"), "--reason", "remote"],
        )
        .into();
        assert_eq!(out.code, 0, "{out:?}");
        if domains.first() == Some(&"app.example") {
            let port = d.http.rsplit_once(':').unwrap().1;
            let hint =
                format!("Next     curl -X POST 'https://app.example:{port}/counter/<key>/<op>'");
            assert!(out.stdout.contains(&hint), "{out:?}");
        } else {
            assert!(!out.stdout.contains("curl"), "{out:?}");
            assert!(
                out.stdout.contains("Next     kronik send counter/"),
                "{out:?}"
            );
        }
    }
}

#[test]
fn deploy_over_a_url_does_not_suggest_the_daemons_loopback_listener() {
    let dir = tempfile::tempdir().unwrap();
    let (d, api) = Daemon::start(dir.path(), false, &[]);
    let out: common::Out = remote(
        &[("KRONIK_TOKEN", &d.token())],
        &[
            "--url",
            &format!("http://{api}"),
            "deploy",
            &guest("counter"),
            "--reason",
            "remote",
        ],
    )
    .into();
    assert_eq!(out.code, 0, "{out:?}");
    assert!(!out.stdout.contains("curl"), "{out:?}");
    assert!(out.stdout.contains("kronik history counter/"), "{out:?}");
}

/// Criterion 1: the CLI against a remote API with `$KRONIK_URL` and
/// `$KRONIK_TOKEN`, over TLS; plain HTTP only to this machine.
#[test]
fn the_cli_drives_a_remote_api_over_tls() {
    let dir = tempfile::tempdir().unwrap();
    let (d, api) = Daemon::start(dir.path(), true, &[]);
    let token = d.token();
    let port = api.rsplit(':').next().unwrap().to_owned();
    let url = format!("https://localhost:{port}");
    let ca = d.dir.join("cert.pem");
    let ca = ca.to_str().unwrap();
    let env = [
        ("KRONIK_URL", url.as_str()),
        ("KRONIK_TOKEN", token.as_str()),
        ("SSL_CERT_FILE", ca),
    ];

    let out = remote(
        &env,
        &["--json", "deploy", &guest("counter"), "--reason", "remote"],
    );
    assert!(out.status.success(), "{out:?}");
    let out = remote(
        &env,
        &["send", "counter/a", "increment", "--reason", "remote"],
    );
    assert!(out.status.success(), "{out:?}");
    let v: Value =
        serde_json::from_slice(&remote(&env, &["--json", "actors", "list"]).stdout).unwrap();
    assert_eq!(v["actors"][0]["key"], "a", "{v}");
    let ip_url = format!("https://127.0.0.1:{port}");
    let out = remote(
        &[("SSL_CERT_FILE", ca)],
        &[
            "--json", "--url", &ip_url, "--token", &token, "actors", "list",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    // The token is what the daemon records with the mutation.
    let v: Value =
        serde_json::from_slice(&remote(&env, &["--json", "deployments", "list"]).stdout).unwrap();
    assert_eq!(v["deployments"][0]["token_id"], "token:ci", "{v}");

    // Without a token the remote API answers 401; without trusting the CA,
    // TLS fails before anything is sent.
    let out = remote(
        &[("KRONIK_URL", &url), ("SSL_CERT_FILE", ca)],
        &["--json", "actors", "list"],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(error_code(&out), "UNAUTHENTICATED", "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("needs a bearer token"),
        "{out:?}"
    );
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(d.dir.join("other.pem"), other.cert.pem()).unwrap();
    let out = remote(
        &[
            ("KRONIK_URL", &url),
            ("KRONIK_TOKEN", &token),
            ("SSL_CERT_FILE", d.dir.join("other.pem").to_str().unwrap()),
        ],
        &["--json", "actors", "list"],
    );
    assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("TLS"),
        "{out:?}"
    );

    // Plain HTTP to another machine is refused by the CLI itself; the TEST-NET
    // address is never dialled.
    for url in ["http://192.0.2.10:7443", "http://kronik.example.com"] {
        let out = remote(
            &[("KRONIK_URL", url), ("KRONIK_TOKEN", &token)],
            &["--json", "actors", "list"],
        );
        assert_eq!(error_code(&out), "BAD_REQUEST", "{url}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("in the clear"),
            "{out:?}"
        );
    }
}

/// L7 and N4: a certificate for another name fails with UNAVAILABLE "TLS to
/// … failed", and `proposal wait` does not retry it until its timeout.
#[test]
fn a_certificate_for_another_name_fails_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (d, api) = Daemon::start_with(dir.path(), Some(&["kronik.example"]), &[], &[]);
    let token = d.token();
    let url = format!("https://{api}");
    let ca = d.dir.join("cert.pem");
    let env = [
        ("KRONIK_URL", url.as_str()),
        ("KRONIK_TOKEN", token.as_str()),
        ("SSL_CERT_FILE", ca.to_str().unwrap()),
    ];
    let started = std::time::Instant::now();
    let out = remote(
        &env,
        &[
            "--json",
            "proposal",
            "wait",
            "p-000000000001",
            "--timeout",
            "30s",
        ],
    );
    let took = started.elapsed();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TLS to") && stdout.contains("not valid for name"),
        "{out:?}"
    );
    assert!(
        took < Duration::from_secs(10),
        "retried for {took:?}: {out:?}"
    );
}

/// Criterion 1, the exception: plain HTTP to a loopback API, by address
/// and by `localhost`, which the CLI dials as [::1] then 127.0.0.1 without
/// looking it up (M2).
#[test]
fn plain_http_is_accepted_to_this_machine() {
    let dir = tempfile::tempdir().unwrap();
    let (d, api) = Daemon::start(dir.path(), false, &[]);
    let token = d.token();
    let port = api.rsplit(':').next().unwrap().to_owned();
    for url in [format!("http://{api}"), format!("http://localhost:{port}")] {
        let out = remote(
            &[
                ("KRONIK_URL", &url),
                ("KRONIK_TOKEN", &token),
                ("KRONIK_CONFIG", "missing.toml"),
                ("KRONIK_API_SOCKET", "unused.sock"),
            ],
            &["--json", "actors", "list"],
        );
        assert!(out.status.success(), "{url}: {out:?}");
    }
    // A port is required: 80 is usually the gateway's.
    let out = remote(
        &[("KRONIK_URL", "http://localhost"), ("KRONIK_TOKEN", &token)],
        &["--json", "actors", "list"],
    );
    assert_eq!(error_code(&out), "BAD_REQUEST", "{out:?}");
}

fn proposals(d: &Daemon) -> Vec<Value> {
    d.local_json(&["proposals", "list"])["proposals"]
        .as_array()
        .unwrap()
        .clone()
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1200 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("never: {what}");
}

/// Criterion 2: a proposal's replay survives the CLI that started it, and
/// `kronik proposal wait` shows its progress. The replay is held at known
/// points (the hidden `--test-replay-permits`), so nothing here depends on
/// how long the replay takes.
#[test]
fn a_proposal_outlives_its_client_and_wait_shows_progress() {
    let dir = tempfile::tempdir().unwrap();
    let permits = dir.path().join("permits");
    std::fs::write(&permits, "0").unwrap();
    let (d, _) = Daemon::start(
        dir.path(),
        false,
        &["--test-replay-permits", permits.to_str().unwrap()],
    );
    d.local_json(&["deploy", &guest("counter"), "--reason", "jobs"]);
    for i in 0..20 {
        let key = format!("counter/k{}", i % 4);
        let out = d.local(&["send", &key, "increment", "--reason", "traffic"]);
        assert!(out.status.success(), "{out:?}");
    }
    let socket = d.socket();

    // A plain (waiting) propose, killed while its replay is held.
    let mut client = command()
        .arg("--socket")
        .arg(&socket)
        .args([
            "propose",
            &guest("counter-step2"),
            "--mode",
            "isolated",
            "--threads",
            "1",
            "--reason",
            "outlive the client",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("the running proposal", || {
        proposals(&d)
            .iter()
            .any(|p| p["status"] == "running" && p["progress"]["isolated_total"] == 20)
    });
    client.kill().unwrap();
    client.wait().unwrap();
    let id = proposals(&d)[0]["id"].as_str().unwrap().to_owned();

    // M10 criterion 2 at full length: KRONIK_TEST_HOLD_SECS (default 0)
    // keeps the replay held that long with no client attached but one
    // `wait` started before the hold, so no job reaping, token or
    // connection timeout and not `wait`'s own clock may end it (the
    // test VPS runs it at 31 minutes).
    let hold: u64 = std::env::var("KRONIK_TEST_HOLD_SECS").map_or(0, |s| {
        s.parse()
            .unwrap_or_else(|e| panic!("KRONIK_TEST_HOLD_SECS={s:?}: {e}"))
    });
    let long_wait = (hold > 0).then(|| {
        command()
            .arg("--socket")
            .arg(&socket)
            .args(["proposal", "wait", &id, "--timeout"])
            .arg(format!("{}s", hold + 600))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    });
    std::thread::sleep(Duration::from_secs(hold));
    assert_eq!(
        d.local_json(&["proposal", "status", &id])["status"],
        "running",
        "the held proposal ended during the hold\n{}",
        d.log()
    );

    // Held: status shows the progress, and what needs the finished
    // proposal says it is still running.
    std::fs::write(&permits, "5").unwrap();
    wait_for("5 root inputs replayed", || {
        d.local_json(&["proposal", "status", &id])["progress"]["isolated_done"] == 5
    });
    let out = d.local(&["proposal", "status", &id]);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("isolated 5 of 20 root inputs"),
        "{out:?}"
    );
    let out = d.local(&["--json", "promote", &id, "--reason", "too early"]);
    assert_eq!(error_code(&out), "PROPOSAL_RUNNING", "{out:?}");
    let out = d.local(&["--json", "proposal", "wait", &id, "--timeout", "1s"]);
    assert_eq!(error_code(&out), "PROPOSAL_RUNNING", "{out:?}");

    let mut wait = command()
        .arg("--socket")
        .arg(&socket)
        .args(["proposal", "wait", &id, "--timeout", "10m"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let stderr = wait.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let first = rx.recv_timeout(Duration::from_secs(60)).unwrap();
    assert_eq!(first, format!("{id}: isolated 5 of 20 root inputs"));
    std::fs::write(&permits, "12").unwrap();
    let mut seen = vec![first];
    while !seen.last().unwrap().contains("12 of 20") {
        seen.push(rx.recv_timeout(Duration::from_secs(60)).unwrap());
    }
    std::fs::write(&permits, "1000").unwrap();
    let out = wait.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?} {seen:?}\n{}", d.log());
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(
        shown.starts_with(&format!("Proposal {id}   counter   b3:"))
            && shown.contains("(evaluated)"),
        "{shown}"
    );
    if let Some(long_wait) = long_wait {
        let out = long_wait.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "the wait started before the hold: {out:?}"
        );
    }
    let v = d.local_json(&["proposal", "wait", &id]);
    assert_eq!(v["status"], "evaluated", "{v}");
    assert_eq!(v["summary"]["replayed"], 20, "{v}");
    assert!(v.get("progress").is_none(), "{v}");

    let v = d.local_json(&[
        "propose",
        &guest("counter-step2"),
        "--async",
        "--reason",
        "async",
    ]);
    assert_eq!(v["proposal"]["status"], "running", "{v}");
    let id2 = v["proposal"]["id"].as_str().unwrap().to_owned();
    let v = d.local_json(&["proposal", "wait", &id2, "--timeout", "10m"]);
    assert_eq!(v["status"], "evaluated", "{v}");
    let out = d.local(&[
        "propose",
        &guest("counter-step2"),
        "--async",
        "--dry-run",
        "--reason",
        "x",
    ]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "--async with --dry-run: {out:?}"
    );
}

/// A fake API on 127.0.0.1: the n-th connection (from 0) gets
/// `answer(n, request line)`, a status and a JSON body, after its request
/// is read; `None` closes it unanswered.
fn fake_api(answer: impl Fn(usize, &str) -> Option<(u16, String)> + Send + 'static) -> String {
    fake_api_raw(move |n, request| {
        answer(n, request).map(|(status, body)| {
            format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        })
    })
}

/// [`fake_api`] whose `answer` is the whole response as sent.
fn fake_api_raw(answer: impl Fn(usize, &str) -> Option<String> + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            let _ = reader.read_line(&mut request);
            let mut length = 0;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                    break;
                }
                if let Some(v) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            if let Some(response) = answer(n, request.trim_end()) {
                let _ = stream.write_all(response.as_bytes());
            }
        }
    });
    url
}

/// A proposal as `GET /v1/proposals/{id}` answers it.
fn proposal_json(status: &str) -> String {
    let mut p = serde_json::json!({
        "id": "p-000000000001", "fork": "p-000000000001", "status": status,
        "fork_lsn": 1, "verified_through_lsn": 1, "diff_hash": "",
        "policy": null, "summary": null, "kinds": [],
    });
    match status {
        "running" => {
            p["progress"] = serde_json::json!({
                "isolated_done": 1, "isolated_total": 2,
                "continuous_done": 0, "continuous_total": 0,
            });
        }
        "failed" => {
            p["error"] = serde_json::json!({"error": {"code": "INTERNAL", "message": "boom"}});
        }
        _ => {}
    }
    p.to_string()
}

#[test]
fn promote_shows_the_catch_up_diff_but_only_claims_the_shard_zero_gap() {
    let url = fake_api(|n, _| {
        let diff: Value = serde_json::from_str(include_str!(
            "../../../docs/design/fixtures/diff-cluster.json"
        ))
        .unwrap();
        Some((200, serde_json::json!({
            "dry_run": n == 0,
            "deployment": {
                "epoch": 5, "lsn": 10, "effective_lsn": 0, "kinds": [],
                "verified_through_lsn": 2, "unverified_inputs": 1,
                "cluster": diff["base"]["cluster"], "diff_hash": format!("b3:{}", "ab".repeat(32))
            },
            "policy": {"outcome": "allow", "fired": [], "errors": []}
        }).to_string()))
    });
    let args = [
        "promote",
        "p-000000000001",
        "--reason",
        "reviewed",
        "--dry-run",
    ];
    for call in [&args[..], &args[..4]] {
        let output = remote(&[("KRONIK_URL", &url)], call);
        assert!(output.status.success(), "{output:?}");
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(
            shown.contains("Shard 2       lsn (0, 1], verified through 1"),
            "{shown}"
        );
        assert!(shown.contains("Diff hash     b3:abab"), "{shown}");
        if call.contains(&"--dry-run") {
            assert!(shown.contains("nothing was written"), "{shown}");
        } else {
            assert!(shown.contains("Shard 0 gap   1 root input"), "{shown}");
        }
    }
}

#[test]
fn status_and_wait_report_a_nonzero_shard_advancing() {
    let url = fake_api(|n, line| {
        let mut diff: Value = serde_json::from_str(include_str!(
            "../../../docs/design/fixtures/diff-cluster.json"
        ))
        .unwrap();
        diff.as_object_mut().unwrap().remove("expected_policy");
        if line.contains("/diff ") {
            return Some((200, diff.to_string()));
        }
        let mut proposal: Value =
            serde_json::from_str(&proposal_json(if n == 0 { "running" } else { "evaluated" }))
                .unwrap();
        proposal["cluster"] = diff["base"]["cluster"].take();
        proposal["fork_lsn"] = 0.into();
        if n == 0 {
            proposal["verified_through_lsn"] = 0.into();
            for w in proposal["cluster"]["windows"].as_array_mut().unwrap() {
                w["verified_through_lsn"] = 0.into();
            }
        } else {
            proposal["summary"] = diff["summary"].take();
            proposal["verified_through_lsn"] = 2.into();
            proposal["diff_hash"] = format!("b3:{}", "ab".repeat(32)).into();
            proposal["policy"] =
                serde_json::json!({"outcome": "require_approval", "fired": [], "errors": []});
        }
        Some((200, proposal.to_string()))
    });
    let env = [("KRONIK_URL", url.as_str())];
    let id = "p-000000000001";
    let status = remote(&env, &["proposal", "status", id]);
    assert!(status.status.success(), "{status:?}");
    let status = String::from_utf8(status.stdout).unwrap();
    assert!(
        status.contains("Shard 1       lsn (0, 1], verified through 0"),
        "{status}"
    );
    assert!(!status.contains("Diff hash"), "{status}");

    let done = remote(&env, &["proposal", "wait", id]);
    assert!(done.status.success(), "{done:?}");
    let done = String::from_utf8(done.stdout).unwrap();
    assert!(
        done.contains("Shard 1       lsn (0, 1], verified through 1"),
        "{done}"
    );
    assert!(
        done.contains("kronik approve p-000000000001 --diff-hash b3:abab"),
        "{done}"
    );

    let json = remote(&env, &["--json", "proposal", "wait", id]);
    assert!(json.status.success(), "{json:?}");
    let value: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["cluster"]["windows"][1]["verified_through_lsn"], 1);
    assert_eq!(value["verified_through_lsn"], 2);
}

/// M3: a daemon that accepts and never answers ends `proposal wait` at its
/// timeout instead of hanging.
#[test]
fn wait_gives_up_on_a_silent_daemon_at_its_timeout() {
    // Never accepted: the kernel completes the connection, nothing answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", silent.local_addr().unwrap().port());
    let started = std::time::Instant::now();
    let out = remote(
        &[("KRONIK_URL", &url)],
        &[
            "--json",
            "proposal",
            "wait",
            "p-000000000001",
            "--timeout",
            "2s",
        ],
    );
    let took = started.elapsed();
    assert!(took < Duration::from_secs(10), "took {took:?}: {out:?}");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("did not answer within"),
        "{out:?}"
    );
}

/// M3 and L6: `proposal wait` retries connections that break and a proxy's
/// 502, and with --json still prints its progress on stderr.
#[test]
fn wait_retries_broken_connections_and_reports_progress() {
    let url = fake_api(|n, _| match n {
        0 | 1 => None,
        2 => Some((502, "<html>bad gateway</html>".into())),
        3 => Some((200, proposal_json("running"))),
        _ => Some((200, proposal_json("evaluated"))),
    });
    let out = remote(
        &[("KRONIK_URL", &url)],
        &[
            "--json",
            "proposal",
            "wait",
            "p-000000000001",
            "--timeout",
            "30s",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "evaluated", "{v}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("retrying"), "{stderr}");
    assert!(
        stderr.contains("p-000000000001: isolated 1 of 2 root inputs"),
        "{stderr}"
    );
}

/// N4: a response cut short by a clean close (fewer bytes than its
/// Content-Length) is retried like a broken connection, not reported as a
/// malformed reply.
#[test]
fn wait_retries_a_response_cut_short() {
    let url = fake_api_raw(|n, _| {
        Some(match n {
            0 => "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{".to_owned(),
            _ => {
                let body = proposal_json("evaluated");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            }
        })
    });
    let out = remote(
        &[("KRONIK_URL", &url)],
        &[
            "--json",
            "proposal",
            "wait",
            "p-000000000001",
            "--timeout",
            "30s",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("retrying"), "{stderr}");
}

/// L13: with --url, an error whose hint names a command reminds that the
/// command needs --url too, as the `Next` lines do.
#[test]
fn an_error_hint_reminds_of_the_url() {
    let url = fake_api(|_, _| Some((200, proposal_json("running"))));
    let out = remote(
        &[],
        &[
            "--url",
            &url,
            "proposal",
            "wait",
            "p-000000000001",
            "--timeout",
            "1s",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hint:  Wait longer: kronik proposal wait"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("with --url {url}, or export KRONIK_URL={url}")),
        "{stderr}"
    );
}

/// L2: with --json, a proxy's HTML error page becomes an UNAVAILABLE error
/// JSON on stdout.
#[test]
fn a_proxy_error_page_is_reported_as_error_json() {
    let url = fake_api(|_, _| Some((502, "<html>bad gateway</html>".into())));
    let out = remote(&[("KRONIK_URL", &url)], &["--json", "actors", "list"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
}

#[test]
fn partial_event_stream_matches_the_cli_reference() {
    use kronik_fleet::events::{Event, Identity, ResumeCursor, event_id, resume_after, sse_event};

    let (_, reference) = include_str!("../../../docs/reference/cli.md")
        .split_once("\n## kronik events tail\n")
        .unwrap();
    let block = |start: &str| {
        let (_, text) = reference.split_once(start).unwrap();
        text.split_once("\n```").unwrap().0
    };
    let example = block("```ndjson\n");
    let event: Event = serde_json::from_str(example.lines().next().unwrap()).unwrap();
    let cursor = ResumeCursor::new(Identity {
        installation: event.installation.clone(),
        branch: "main".into(),
    });
    let serve = |body: String| {
        fake_api_raw(move |_, _| {
            Some(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ))
        })
    };
    let url = serve(sse_event(&event, &cursor).unwrap());
    let out: common::Out = remote(
        &[("KRONIK_URL", &url)],
        &["events", "tail", "--json", "--limit", "2"],
    )
    .into();
    assert_eq!(out.code, 1, "{out:?}");
    let lines = |text: &str| {
        text.lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(lines(&out.stdout), lines(example));

    let script = block("```sh\n");
    let bin = Path::new(env!("CARGO_BIN_EXE_kronik")).parent().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = dir.path().join("checkpoint.json");
    let run = |url: &str| -> common::Out {
        std::process::Command::new("sh")
            .args(["-c", script])
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("KRONIK_CONFIG", "/dev/null")
            .env("KRONIK_URL", url)
            .output()
            .unwrap()
            .into()
    };
    let interrupted = || {
        let run = run(&url);
        assert_eq!(run.code, 1, "{run:?}");
        assert!(run.stderr.contains("UNAVAILABLE"), "{run:?}");
        let saved = std::fs::read_to_string(dir.path().join(run.stdout.trim())).unwrap();
        assert_eq!(saved, out.stdout);
    };
    interrupted();
    assert!(!checkpoint.exists());

    let mut batch = sse_event(&event, &cursor).unwrap();
    let mut next = event;
    next.subindex += 1;
    next.id = event_id(
        &cursor.identity,
        next.source,
        next.branch.as_deref(),
        next.subindex,
        &next.data.record_hash,
    )
    .unwrap();
    batch.push_str(&sse_event(&next, &cursor).unwrap());
    let complete = run(&serve(batch));
    assert_eq!(complete.code, 0, "{complete:?}");
    let expected = resume_after(&next, &cursor).unwrap();
    let footer = format!("{}\n", serde_json::to_string(&expected).unwrap());
    assert_eq!(std::fs::read_to_string(&checkpoint).unwrap(), footer);

    interrupted();
    assert_eq!(std::fs::read_to_string(&checkpoint).unwrap(), footer);
}

#[test]
fn json_validates_the_response_before_printing_any_bytes() {
    let wasm = guest("counter");
    let deploy = &["--json", "deploy", &wasm, "--reason", "test"][..];
    for (args, status, reply) in [
        (deploy, 200, "<html>maintenance</html>"),
        (deploy, 200, r#"{"dry_run":false,"maintenance":"#),
        (deploy, 204, ""),
        (deploy, 200, "{}"),
        (&["--json", "deployments", "list"], 200, "[[]]"),
        (&["--json", "promote", "p-1", "--reason", "test"], 200, "{}"),
        (&["--json", "proposal", "status", "p-1"], 200, "{}"),
        (&["--json", "watches", "show", "w-1"], 200, "{}"),
        (&["--json", "keys", "status"], 200, "{}"),
        (&["--json", "events", "webhooks", "status"], 200, "{}"),
    ] {
        let url = fake_api(move |_, _| Some((status, reply.to_owned())));
        let out = remote(&[("KRONIK_URL", &url)], args);
        assert_eq!(out.status.code(), Some(1), "{args:?} {out:?}");
        assert_eq!(error_code(&out), "UNAVAILABLE", "{args:?} {out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("maintenance"));
    }
}

#[test]
fn interrupted_secret_changes_warn_against_retrying_in_both_output_modes() {
    let (tx, rx) = mpsc::channel();
    let url = fake_api_raw(move |_, request| {
        tx.send(request.to_owned()).unwrap();
        Some("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{".to_owned())
    });
    for (action, method) in [("set", "PUT"), ("delete", "DELETE")] {
        for json in [false, true] {
            let mut cmd = command();
            cmd.env("KRONIK_URL", &url);
            if json {
                cmd.arg("--json");
            }
            if action == "set" {
                let (input, mut writer) = std::io::pipe().unwrap();
                writer.write_all(b"test-value").unwrap();
                cmd.stdin(input);
            }
            let out = cmd
                .args(["secret", action, "api-key", "--reason", "rotate"])
                .output()
                .unwrap();
            assert_eq!(
                rx.try_iter().collect::<Vec<_>>(),
                [format!("{method} /v1/secrets/api-key HTTP/1.1")],
                "{out:?}"
            );
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            let text = if json {
                assert!(out.stderr.is_empty(), "{out:?}");
                assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
                String::from_utf8(out.stdout).unwrap()
            } else {
                assert!(out.stdout.is_empty(), "{out:?}");
                let stderr = String::from_utf8(out.stderr).unwrap();
                assert!(stderr.starts_with("error: UNAVAILABLE:"), "{stderr}");
                stderr
            };
            assert!(text.contains("outcome is unknown"), "{text}");
            assert!(text.contains("Do not retry automatically"), "{text}");
            assert!(!text.contains("Retry shortly"), "{text}");
        }
    }
}

#[test]
fn unreadable_turns_have_unknown_outcomes_and_are_never_retried() {
    let send = &["--json", "send", "counter/a", "inc", "--reason", "test"][..];
    let fork = &[
        "--json",
        "send",
        "counter/a",
        "inc",
        "--fork",
        "f",
        "--reason",
        "test",
    ][..];
    let resend = &[
        "--json",
        "dead-letters",
        "resend",
        "main:1",
        "--reason",
        "test",
    ][..];
    for (args, reply) in [
        (send, "<html>maintenance</html>"),
        (send, r#"{"dry_run":false}"#),
        (send, r#"{"dry_run":true}"#),
        (send, r#"{"dry_run":false,"outcome":{"kind":"committed"}}"#),
        (
            send,
            r#"{"dry_run":false,"turn_id":"main:2","outcome":{"kind":"maintenance"}}"#,
        ),
        (fork, "{}"),
        (resend, r#"{"dry_run":false,"turn_id":"main:2","outcome":"#),
        (resend, r#"{"dry_run":false,"turn_id":"main:2"}"#),
    ] {
        let (tx, rx) = mpsc::channel();
        let url = fake_api(move |n, _| {
            tx.send(n).unwrap();
            Some((200, reply.to_owned()))
        });
        let out = remote(&[("KRONIK_URL", &url)], args);
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [0], "{out:?}");
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("outcome is unknown"), "{stdout}");
        assert!(!stdout.contains("maintenance"), "{stdout}");
    }
}

#[test]
fn json_keeps_valid_turn_bytes_and_exit_codes() {
    for (reply, code) in [
        (
            r#" {"dry_run":false,"turn_id":"main:2","outcome":{"kind":"committed"},"extra":2} "#,
            0,
        ),
        (
            r#" {"dry_run":false,"turn_id":"main:2","outcome":{"kind":"rejected"}} "#,
            1,
        ),
    ] {
        let url = fake_api(move |_, _| Some((200, reply.to_owned())));
        let out = remote(
            &[("KRONIK_URL", &url)],
            &["--json", "send", "counter/a", "inc", "--reason", "test"],
        );
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        assert_eq!(out.stdout, format!("{reply}\n").as_bytes());
    }
}

#[test]
fn blobs_get_refuses_non_blob_success_before_writing() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.pdf");
    std::fs::write(&file, b"original").unwrap();
    let hash = format!("b3:{}", "ab".repeat(32));
    for reply in [
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>maintenance</html>",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\n\r\nno type",
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Type: text/html\r\n\r\nambiguous",
        "HTTP/1.1 204 No Content\r\nContent-Type: application/octet-stream\r\n\r\n",
        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\r\npart",
    ] {
        let url = fake_api_raw(move |_, _| Some(reply.to_owned()));
        let env = [("KRONIK_URL", url.as_str())];
        let out = remote(&env, &["blobs", "get", &hash]);
        assert_eq!(out.status.code(), Some(1), "{reply}: {out:?}");
        assert!(out.stdout.is_empty(), "{reply}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("application/octet-stream"), "{stderr}");

        let out = remote(
            &env,
            &[
                "--json",
                "blobs",
                "get",
                &hash,
                "-o",
                file.to_str().unwrap(),
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{reply}: {out:?}");
        assert_eq!(error_code(&out), "UNAVAILABLE", "{out:?}");
        assert_eq!(std::fs::read(&file).unwrap(), b"original", "{reply}");
    }
}

#[test]
fn blobs_get_publishes_only_complete_transfers_including_empty_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("report.pdf");
    let hash = format!("b3:{}", "ab".repeat(32));
    let args = ["blobs", "get", &hash, "-o", file.to_str().unwrap()];
    let url = fake_api_raw(|n, _| {
        let (length, body) = match n {
            0 => (4, "blob"),
            1 => (10, "cut"),
            _ => (0, ""),
        };
        Some(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: Application/Octet-Stream; name=report.pdf\r\n\
             Content-Length: {length}\r\nX-Kronik-Blob-Size: 12\r\n\r\n{body}"
        ))
    });
    let env = [("KRONIK_URL", url.as_str())];
    let out = remote(&env, &args);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"blob");

    let out = remote(&env, &args);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"blob");

    let out = remote(&env, &args);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"");
}

/// L8: a failed proposal exits 1 with and without --json, and `proposals
/// show` works for a running and a failed proposal.
#[test]
fn status_and_show_agree_on_failed_and_running_proposals() {
    let failed = fake_api(|_, _| Some((200, proposal_json("failed"))));
    let id = "p-000000000001";
    for args in [
        vec!["proposal", "status", id],
        vec!["--json", "proposal", "status", id],
        vec!["proposals", "show", id],
        vec!["--json", "proposals", "show", id],
    ] {
        let out = remote(&[("KRONIK_URL", &failed)], &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
    }
    let out = remote(&[("KRONIK_URL", &failed)], &["proposals", "show", id]);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("boom"),
        "{out:?}"
    );
    let out = remote(
        &[("KRONIK_URL", &failed)],
        &["--json", "proposal", "status", id],
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "failed", "{v}");

    let running = fake_api(|_, _| Some((200, proposal_json("running"))));
    let out = remote(&[("KRONIK_URL", &running)], &["proposals", "show", id]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("isolated 1 of 2 root inputs"),
        "{out:?}"
    );
}

/// L9: `propose` starts a job and follows it; when following it fails, the
/// error names the proposal and how to follow it.
#[test]
fn propose_names_its_proposal_when_following_it_fails() {
    let url = fake_api(|n, request| match n {
        0 => {
            assert!(request.starts_with("POST /v1/proposals "), "{request}");
            Some((
                202,
                format!(
                    r#"{{"dry_run": false, "proposal": {}}}"#,
                    proposal_json("running")
                ),
            ))
        }
        _ => None,
    });
    let out = remote(
        &[("KRONIK_URL", &url)],
        &[
            "--json",
            "propose",
            &guest("counter-step2"),
            "--reason",
            "follow",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["code"], "UNAVAILABLE", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("p-000000000001"),
        "{v}"
    );
    assert!(
        v["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("kronik proposal wait p-000000000001"),
        "{v}"
    );
}

/// H2 and L13: commands that do not talk to the API refuse --url and
/// --token instead of ignoring them.
#[test]
fn commands_without_the_api_refuse_url_and_token() {
    for args in [
        &["doctor", "--url", "https://kronik.example.com:7443"][..],
        &["init", "x", "--token", "t"],
        &["serve", "--token", "t"],
    ] {
        let out = remote(&[], args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--url") && stderr.contains("--token"),
            "{stderr}"
        );
    }
}
