//! The client commands against a real `kronik serve` in a temporary data
//! directory: every command in human and `--json` mode, and the error paths.

// Test helpers outside #[test] functions may unwrap too.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{Daemon, Out};
use kronik_runtime::{KRONIK_VERSION, WASMTIME_VERSION};
use serde_json::{Value, json};

const KRONIK: &str = env!("CARGO_BIN_EXE_kronik");
const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
const NOTES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests/notes.wasm");
const FS_PROBE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/fs-probe.wasm"
);
const WEBHOOK_RELAY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/webhook-relay.wasm"
);
const STEP2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-step2.wasm"
);

impl Out {
    /// The second word of the first line, e.g. the turn id in
    /// "Turn main:5 committed on counter/a".
    fn second_word(&self) -> String {
        self.stdout.split_whitespace().nth(1).unwrap().to_owned()
    }
}

/// Runs the CLI against `socket`, with a clean environment for the options
/// it reads.
fn kronik(socket: &Path, args: &[&str], http: Option<&str>) -> Out {
    kronik_with(socket, args, http, None)
}

/// Like [`kronik`], with `input` on stdin (else stdin is empty).
fn kronik_with(socket: &Path, args: &[&str], http: Option<&str>, input: Option<&[u8]>) -> Out {
    let mut cmd = Command::new(KRONIK);
    cmd.arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("KRONIK_API_SOCKET")
        .env_remove("KRONIK_HTTP_LISTEN")
        .env_remove("KRONIK_TOKEN")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(http) = http {
        cmd.env("KRONIK_HTTP_LISTEN", http);
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap().into()
}

/// The value after `Reply` in a turn's human output.
fn reply(o: &Out) -> String {
    o.stdout
        .lines()
        .find_map(|l| l.strip_prefix("  Reply"))
        .unwrap_or_else(|| panic!("no reply: {o:?}"))
        .trim()
        .to_owned()
}

/// Asserts the human form of an error: code and message, hint and docs on
/// stderr, exit code 1.
fn assert_error(o: &Out, code: &str) {
    assert_eq!(o.code, 1, "{o:?}");
    assert!(o.stderr.starts_with(&format!("error: {code}: ")), "{o:?}");
    assert!(o.stderr.contains("\nhint:  "), "{o:?}");
    assert!(
        o.stderr
            .ends_with(&format!("\ndocs:  kronik explain {code}\n")),
        "{o:?}"
    );
}

/// Asserts the `--json` form of an error: the error JSON on stdout, exit 1.
fn assert_json_error(o: &Out, code: &str) {
    assert_eq!(o.code, 1, "{o:?}");
    let v = o.json();
    assert_eq!(v["error"]["code"], code, "{o:?}");
    assert_eq!(
        v["error"]["docs"],
        format!("kronik explain {code}"),
        "{o:?}"
    );
    assert!(v["error"]["hint"].is_string(), "{o:?}");
}

impl Daemon {
    /// `kronik serve` in `dir`.
    fn start(dir: &Path) -> Daemon {
        Daemon::spawn(dir, Daemon::command(KRONIK, dir, None))
    }

    fn run(&self, args: &[&str]) -> Out {
        kronik(&self.socket(), args, Some(&self.http))
    }

    fn socket_reminder(&self) -> String {
        format!(
            "         (each with --socket {})\n",
            self.socket().display()
        )
    }

    fn run_with_input(&self, args: &[&str], input: &str) -> Out {
        kronik_with(
            &self.socket(),
            args,
            Some(&self.http),
            Some(input.as_bytes()),
        )
    }
}

#[test]
fn explain_needs_no_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let none = dir.path().join("none.sock");

    let o = kronik(&none, &["explain", "actor_not_found"], None);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout
            .starts_with("ACTOR_NOT_FOUND (HTTP 404): No such actor or actor type\n\n"),
        "{o:?}"
    );
    let o = kronik(&none, &["explain", "Fork"], None);
    assert!(o.stdout.starts_with("fork: "), "{o:?}");
    let v = kronik(&none, &["--json", "explain", "fork"], None).json();
    assert_eq!(
        (&v["name"], &v["kind"]),
        (&json!("fork"), &json!("concept"))
    );

    let o = kronik(&none, &["explain", "--list"], None);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!o.stdout.contains("--socket"), "{o:?}");
    for want in [
        "Concepts\n",
        "\nError codes\n",
        "  turn-id ",
        "  TURN_FAILED ",
        "Next     kronik explain <topic>\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let v = kronik(&none, &["explain", "--list", "--json"], None).json();
    let topics = v["topics"].as_array().unwrap();
    assert!(topics.iter().any(|t| t["name"] == "STORAGE_CORRUPT"));
    assert!(topics.iter().any(|t| t["name"] == "causal-key"));

    let o = kronik(&none, &["explain", "no-such-topic"], None);
    assert_error(&o, "BAD_REQUEST");
    assert!(o.stderr.contains("kronik explain --list"), "{o:?}");
    assert_json_error(
        &kronik(&none, &["--json", "explain", "no-such-topic"], None),
        "BAD_REQUEST",
    );
    assert_eq!(kronik(&none, &["explain"], None).code, 2);
}

#[test]
fn fork_create_help_explains_when_values_are_masked() {
    let o: Out = common::command()
        .args(["fork", "create", "--help"])
        .output()
        .unwrap()
        .into();
    assert_eq!(o.code, 0, "{o:?}");
    let help = o.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    for want in [
        "--no-pii",
        "subject-tagged values as pseudonyms",
        "even when privacy mode is off",
        "automatic for tokens without pii:read",
    ] {
        assert!(help.contains(want), "{want}: {o:?}");
    }
}

#[test]
fn rollback_help_describes_replay_across_shards() {
    let o: Out = common::command()
        .args(["rollback", "--help"])
        .output()
        .unwrap()
        .into();
    assert_eq!(o.code, 0, "{o:?}");
    let help = o.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help.contains("--by-replay"), "{o:?}");
    assert!(help.contains("replay covers all shards"), "{o:?}");
    assert!(
        !help.contains("Not available with more than one shard"),
        "{o:?}"
    );
}

#[test]
fn version_flag_prints_kronik_wasmtime_and_engine_versions() {
    let output = Command::new(KRONIK).arg("--version").output().unwrap();
    assert!(
        output.status.success(),
        "kronik --version failed: {output:?}"
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "kronik {KRONIK_VERSION}\n\
             wasmtime {WASMTIME_VERSION}\n\
             engine kronik-{KRONIK_VERSION}+wasmtime-{WASMTIME_VERSION}\n"
        )
    );
}

#[test]
fn without_a_daemon_the_cli_says_how_to_start_one() {
    let dir = tempfile::tempdir().unwrap();
    let none = dir.path().join("none.sock");
    let shown = none.display().to_string();

    let o = kronik(&none, &["actors", "list"], None);
    assert_error(&o, "UNAVAILABLE");
    assert!(o.stderr.contains(&shown), "{o:?}");
    assert!(
        o.stderr
            .contains(&format!("`kronik serve --api-socket {shown}`")),
        "{o:?}"
    );
    let o = kronik(&none, &["--json", "history", "counter/a"], None);
    assert_json_error(&o, "UNAVAILABLE");
    assert!(o.stderr.is_empty(), "{o:?}");

    // Mutations without a reason and malformed arguments fail before
    // anything is sent, so they fail the same way without a daemon.
    for args in [
        &["deploy", COUNTER][..],
        &["send", "counter/a", "increment", "--reason", "  "],
        &["dead-letters", "resend", "main:1", "--dry-run"],
    ] {
        assert_error(&kronik(&none, args, None), "REASON_REQUIRED");
    }
    assert_json_error(
        &kronik(&none, &["--json", "deploy", COUNTER], None),
        "REASON_REQUIRED",
    );
    assert_error(
        &kronik(&none, &["history", "Counter/a"], None),
        "BAD_REQUEST",
    );
    let o = kronik(
        &none,
        &["deploy", "/no/such/file.wasm", "--reason", "r"],
        None,
    );
    assert_error(&o, "BAD_REQUEST");
    assert!(o.stderr.contains("/no/such/file.wasm"), "{o:?}");
}

#[test]
fn serve_rejects_client_options() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(KRONIK)
        .args(["serve", "--json", "--data-dir"])
        .arg(dir.path())
        .args(["--http-listen", "127.0.0.1:0", "--api-socket"])
        .arg(dir.path().join("api.sock"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(2));
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("kronik serve --json kept running");
}

/// `kronik --json init` and `build` print one JSON object on stdout, and
/// the error JSON on failure (docs/reference/json.md).
#[test]
fn init_and_build_print_json() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(KRONIK)
            .args(args)
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let o = run(&["--json", "init", "--lang", "rust", "json-demo"]);
    assert!(o.status.success(), "{o:?}");
    let created: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(created["project"], "json-demo");
    assert_eq!(created["kind"], "json-demo");
    assert_eq!(created["lang"], "rust");
    assert!(
        created["files"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("src/lib.rs")),
        "{created}"
    );
    assert_eq!(created["next"][0], "cd json-demo");
    assert!(dir.path().join("json-demo/Cargo.toml").is_file());

    let again = run(&["--json", "init", "json-demo"]);
    assert_eq!(again.status.code(), Some(1));
    let error: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(error["error"]["code"], "BAD_REQUEST", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already exists"),
        "{error}"
    );

    std::fs::create_dir(dir.path().join("empty")).unwrap();
    let build = run(&["--json", "build", "--dir", "empty"]);
    assert_eq!(build.status.code(), Some(1));
    let error: serde_json::Value = serde_json::from_slice(&build.stdout).unwrap();
    assert_eq!(error["error"]["code"], "BAD_REQUEST", "{error}");
    assert!(
        error["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("kronik init"),
        "{error}"
    );
}

#[test]
fn init_and_the_repository_ignore_credentials_but_keep_examples_and_fixtures() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = || {
        let mut cmd = Command::new("git");
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .current_dir(root);
        cmd
    };
    assert!(git().args(["init", "-q"]).status().unwrap().success());
    let check = |project: &Path| {
        let ignored = [
            ".env",
            "app/.env.production.local",
            "cloudflare.env",
            "app/ship.env",
            "keys/master.key",
            "app/data/keys/master.key",
        ];
        let out = git()
            .current_dir(project)
            .arg("check-ignore")
            .args(ignored)
            .args([
                ".env.example",
                "app/.env.local.sample",
                "app/.env.template",
                "cloudflare.env.example",
                "tests/fixtures/example.key",
                "tests/fixtures/keys/keystore.db",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{project:?}: {out:?}");
        let paths = String::from_utf8(out.stdout).unwrap();
        assert_eq!(paths.lines().collect::<Vec<_>>(), ignored, "{project:?}");
    };

    for lang in ["ts", "rust", "python", "go"] {
        let out = Command::new(KRONIK)
            .current_dir(root)
            .args(["init", "--lang", lang, lang])
            .env_remove("KRONIK_URL")
            .env_remove("KRONIK_API_SOCKET")
            .env_remove("KRONIK_TOKEN")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        check(&root.join(lang));
    }

    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../.gitignore"),
        root.join(".gitignore"),
    )
    .unwrap();
    check(root);
}

/// I12: `kronik build` of a package.json with no name prints the stable
/// code, a hint and the documentation command. `--json` stays the standard
/// error object.
#[test]
fn build_names_a_missing_package_name() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("nameless");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("package.json"), "{}").unwrap();
    let run = |args: &[&str]| {
        Command::new(KRONIK)
            .args(args)
            .arg(&project)
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let human = run(&["build", "--dir"]);
    assert_eq!(human.status.code(), Some(1), "{human:?}");
    let stderr = String::from_utf8(human.stderr).unwrap();
    let stdout = String::from_utf8(human.stdout).unwrap();
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.starts_with("error: BAD_REQUEST: package.json has no name\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "hint:  Fix the field or value named in the message and send the request again.\n"
        ),
        "{stderr}"
    );
    assert!(
        stderr.ends_with("docs:  kronik explain BAD_REQUEST\n"),
        "{stderr}"
    );

    let json = run(&["--json", "build", "--dir"]);
    assert_eq!(json.status.code(), Some(1), "{json:?}");
    assert!(json.stderr.is_empty(), "{json:?}");
    let error: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(error["error"]["code"], "BAD_REQUEST", "{error}");
    assert_eq!(
        error["error"]["message"], "package.json has no name",
        "{error}"
    );
    assert_eq!(
        error["error"]["hint"],
        "Fix the field or value named in the message and send the request again.",
        "{error}"
    );
    assert_eq!(
        error["error"]["docs"], "kronik explain BAD_REQUEST",
        "{error}"
    );
}

/// I12: a human `kronik init` error has the same shape: code, hint and docs.
#[test]
fn init_names_a_bad_project_name() {
    let o = Command::new(KRONIK)
        .args(["init", "Not-A-Name"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let stderr = String::from_utf8(o.stderr).unwrap();
    assert!(
        stderr.starts_with("error: BAD_REQUEST: \"Not-A-Name\" is not a project name:"),
        "{stderr}"
    );
    assert!(stderr.contains("\nhint:  "), "{stderr}");
    assert!(
        stderr.ends_with("docs:  kronik explain BAD_REQUEST\n"),
        "{stderr}"
    );
}

/// #1931: a failed `init` or `build` is reported as other commands report
/// theirs: with `--json`, one error object on stdout in its declared order
/// (code, message, hint, docs); without, the human form on stderr; exit 1.
#[test]
fn init_and_build_report_errors_like_other_commands() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("empty")).unwrap();
    let run = |args: &[&str]| -> Out {
        Command::new(KRONIK)
            .args(args)
            .current_dir(dir.path())
            .env_remove("KRONIK_URL")
            .env_remove("KRONIK_API_SOCKET")
            .env_remove("KRONIK_TOKEN")
            .stdin(Stdio::null())
            .output()
            .unwrap()
            .into()
    };
    for args in [
        &["init", "Not-A-Name"][..],
        &["build", "--dir", "empty"],
        &["mcp", "--url", "https://x:1"],
        &["explain", "no-such-topic"],
    ] {
        let json = run(&[&["--json"][..], args].concat());
        assert_eq!(json.code, 1, "{json:?}");
        assert!(json.stderr.is_empty(), "{json:?}");
        let v = json.json();
        let e = &v["error"];
        assert_eq!(e["code"], "BAD_REQUEST", "{json:?}");
        assert_eq!(e["docs"], "kronik explain BAD_REQUEST", "{json:?}");
        assert_eq!(
            json.stdout,
            format!(
                "{{\"error\":{{\"code\":{},\"message\":{},\"hint\":{},\"docs\":{}}}}}\n",
                e["code"], e["message"], e["hint"], e["docs"]
            ),
            "{args:?}"
        );

        let human = run(args);
        assert_eq!(human.code, 1, "{human:?}");
        assert!(human.stdout.is_empty(), "{human:?}");
        assert_eq!(
            human.stderr,
            format!(
                "error: BAD_REQUEST: {}\nhint:  {}\ndocs:  kronik explain BAD_REQUEST\n",
                e["message"].as_str().unwrap(),
                e["hint"].as_str().unwrap()
            ),
            "{args:?}"
        );
    }
}

/// `kronik build` of a TypeScript project checks Node.js before it runs the
/// toolchain: a missing or old `node` is a clear error, not one from jco.
#[test]
fn build_checks_node_before_the_typescript_toolchain() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("billing");
    for (file, text) in [
        ("package.json", r#"{"name": "billing"}"#),
        ("src/actor.ts", "export default {};\n"),
        ("node_modules/.bin/jco", ""),
        ("node_modules/@kronik/sdk/package.json", "{}"),
        (
            "node_modules/@bytecodealliance/jco/package.json",
            r#"{"version": "1.39.0"}"#,
        ),
        (
            "node_modules/@bytecodealliance/componentize-js/package.json",
            r#"{"version": "0.23.0"}"#,
        ),
        (
            "node_modules/typescript/package.json",
            r#"{"version": "7.0.2"}"#,
        ),
    ] {
        let path = project.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    // PATH has a `node` that answers like Ubuntu 24.04's, then none at all.
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let build = |path: &Path| {
        let o = Command::new(KRONIK)
            .args(["--json", "build", "--dir"])
            .arg(&project)
            .env("PATH", path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        let error: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(error["error"]["code"], "BAD_REQUEST", "{error}");
        assert!(
            error["error"]["hint"]
                .as_str()
                .unwrap()
                .contains("install Node.js 22.20 or later"),
            "{error}"
        );
        error["error"]["message"].as_str().unwrap().to_owned()
    };
    let node = bin.join("node");
    std::fs::write(&node, "#!/bin/sh\necho v18.19.1\n").unwrap();
    std::fs::set_permissions(&node, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(
        build(&bin),
        "Node.js v18.19.1 is too old for the TypeScript toolchain, which needs 22.20 or later"
    );
    std::fs::remove_file(&node).unwrap();
    assert!(
        build(&bin).starts_with("Node.js is not installed: "),
        "no node on PATH"
    );
    // With a recent `node` the build reads the SDK's WIT next. This SDK has
    // none: the error says to install it again, not which file was missing.
    std::fs::write(&node, "#!/bin/sh\necho v22.20.0\n").unwrap();
    std::fs::set_permissions(&node, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let o = Command::new(KRONIK)
        .args(["--json", "build", "--dir"])
        .arg(&project)
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let error: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(error["error"]["code"], "BAD_REQUEST", "{error}");
    let message = error["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("the SDK has no WIT file ")
            && message.ends_with("kronik-actor.wit: it is incomplete, or older than this kronik"),
        "{error}"
    );
    assert!(
        error["error"]["hint"]
            .as_str()
            .unwrap()
            .ends_with("&& npm install)"),
        "{error}"
    );
}

#[test]
fn every_command_against_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let reminder = d.socket_reminder();

    let o = d.run(&["actors", "list"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("No actors yet"), "{o:?}");
    assert_eq!(
        d.run(&["dead-letters", "list"]).stdout,
        "No dead letters.\n"
    );

    // deploy: a dry run writes nothing.
    let o = d.run(&["deploy", COUNTER, "--reason", "first deploy", "--dry-run"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("Dry run: counter b3:"), "{o:?}");
    assert!(o.stdout.contains("nothing was written"), "{o:?}");
    assert!(
        o.stdout.contains(&format!(
            "Next     kronik deploy {COUNTER} --reason 'first deploy'\n"
        )),
        "{o:?}"
    );
    let v = d
        .run(&["--json", "deploy", COUNTER, "--reason", "r", "--dry-run"])
        .json();
    assert_eq!(
        (&v["dry_run"], &v["deployment"]["lsn"]),
        (&json!(true), &json!(0))
    );
    assert_error(
        &d.run(&["send", "counter/a", "increment", "--reason", "r"]),
        "ACTOR_NOT_FOUND",
    );

    let o = d.run(&["deploy", COUNTER, "--reason", "first deploy"]);
    assert_eq!(o.code, 0, "{o:?}\n{}", d.log());
    assert!(o.stdout.starts_with("Deployed counter b3:"), "{o:?}");
    for want in [
        "  Routes        POST /counter/{key}/{op}\n",
        "                GET /counter/{key}\n",
        "  Capabilities  none\n",
        &format!(
            "Next     curl -X POST 'http://{}/counter/<key>/<op>'\n",
            d.http
        ),
        "         kronik send counter/<key> <name> --reason \"...\"\n",
        "         kronik history counter/<key>\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&["deploy", COUNTER, "--reason", "again"]);
    assert!(o.stdout.starts_with("counter already runs b3:"), "{o:?}");
    let v = d
        .run(&["--json", "deploy", NOTES, "--reason", "notes"])
        .json();
    assert_eq!(v["deployment"]["kind"], "notes");
    assert!(v["deployment"]["lsn"].as_u64().unwrap() > 0, "{v}");
    let o = d.run(&["deploy", FS_PROBE, "--reason", "file system"]);
    assert_error(&o, "IMPORT_NOT_ALLOWED");
    assert!(o.stderr.contains("wasi:filesystem"), "{o:?}");

    let o = d.run(&["send", "counter/a", "increment", "--reason", "test"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("Turn main:"), "{o:?}");
    for want in [
        " committed on counter/a\n",
        "  Reply         1\n",
        "Next     kronik history counter/a\n",
        "         kronik actors inspect counter/a\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&[
        "--json",
        "send",
        "counter/a",
        "increment",
        "--reason",
        "test",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let v = o.json();
    assert_eq!(
        (&v["outcome"]["kind"], &v["reply"]["text"]),
        (&json!("committed"), &json!("2"))
    );
    let note = d.dir.join("note.txt");
    std::fs::write(&note, "from a file").unwrap();
    for body in [["--text", "hello"], ["--file", note.to_str().unwrap()]] {
        let mut args = vec!["send", "notes/n", "add"];
        args.extend(body);
        args.extend(["--reason", "test"]);
        let o = d.run(&args);
        assert_eq!(o.code, 0, "{o:?}");
        assert!(o.stdout.contains(" committed on notes/n\n"), "{o:?}");
    }
    for (actor, word) in [("counter/a", "counter/a"), ("counter/a;b", "'counter/a;b'")] {
        let o = d.run(&["send", actor, "increment", "--reason", "test", "--dry-run"]);
        assert_eq!(o.code, 0, "{o:?}");
        assert_eq!(
            o.stdout,
            format!(
                "Dry run: the message is valid; nothing was sent\n\
                 Next     kronik send {word} increment --reason test\n{reminder}"
            )
        );
    }

    // A failing message is a failed turn and a dead letter.
    let o = d.run(&["send", "counter/a", "fail", "--reason", "test"]);
    assert_eq!(o.code, 1, "{o:?}");
    let failed = o.second_word();
    for want in [
        " failed on counter/a\n",
        "  Error         TURN_FAILED: deliberate failure\n",
        &format!("Next     kronik dead-letters resend {failed} --reason \"...\"\n"),
        "         kronik explain TURN_FAILED\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&["--json", "send", "counter/a", "reject", "--reason", "test"]);
    assert_eq!(o.code, 1, "{o:?}");
    assert_eq!(o.json()["outcome"]["kind"], "rejected");

    let o = d.run(&["actors", "list"]);
    assert_eq!(o.code, 0, "{o:?}");
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert!(lines[0].starts_with("ACTOR "), "{o:?}");
    assert!(
        lines[1].starts_with("counter/a ") && lines[1].ends_with("no"),
        "{o:?}"
    );
    assert!(
        lines[2].starts_with("notes/n ") && lines[2].ends_with("yes"),
        "{o:?}"
    );
    assert_eq!(lines[3], "Next     kronik actors inspect counter/a");
    let v = d.run(&["--json", "actors", "list"]).json();
    let names: Vec<String> = v["actors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            format!(
                "{}/{}",
                a["kind"].as_str().unwrap(),
                a["key"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(names, ["counter/a", "notes/n"]);
    let o = d.run(&["actors", "list", "--kind", "notes"]);
    assert!(
        o.stdout.contains("notes/n") && !o.stdout.contains("counter/a"),
        "{o:?}"
    );
    let o = d.run(&["actors", "list", "--limit", "1"]);
    assert!(
        o.stdout
            .contains("         kronik actors list --limit 1 --after counter/a\n"),
        "{o:?}"
    );
    let o = d.run(&["actors", "inspect", "counter/a"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout.starts_with("Actor    counter/a (schema 0, "),
        "{o:?}"
    );
    assert!(o.stdout.contains("\nState    n = 2  (lsn "), "{o:?}");
    assert!(
        o.stdout.ends_with(&format!(
            "Next     kronik history counter/a\n         kronik actors timers counter/a\n{reminder}"
        )),
        "{o:?}"
    );
    let o = d.run(&["actors", "inspect", "notes/n"]);
    assert!(o.stdout.contains("\nSQL      notes: 2 rows\n"), "{o:?}");
    let v = d.run(&["--json", "actors", "inspect", "counter/a"]).json();
    assert_eq!(
        (&v["state"][0]["key"], &v["state"][0]["text"]),
        (&json!("n"), &json!("2"))
    );

    let o = d.run(&["history", "counter/a"]);
    assert_eq!(o.code, 0, "{o:?}");
    let code = d.run(&["--json", "history", "counter/a"]).json()["turns"][0]["code_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    for want in [
        "TURN ",
        "CHANGES  CODE\n",
        format!("  {code}\n").as_str(),
        "increment from operator",
        "fail from operator",
        "committed",
        "set n",
        "failed (TURN_FAILED: deliberate failure)",
        "Next     kronik dead-letters list\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&["history", "counter/a", "--limit", "1"]);
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(lines.len(), 5, "{o:?}");
    assert_eq!(lines[4], reminder.trim_end());
    let before = lines[2]
        .strip_prefix("Next     kronik history counter/a --before ")
        .and_then(|rest| rest.strip_suffix(" --limit 1"))
        .unwrap_or_else(|| panic!("{o:?}"));
    let o2 = d.run(&["history", "counter/a", "--limit", "1", "--before", before]);
    assert_eq!(o2.code, 0, "{o2:?}");
    assert_ne!(o2.stdout.lines().nth(1), o.stdout.lines().nth(1));
    let v = d.run(&["--json", "history", "notes/n"]).json();
    let types: Vec<&str> = v["turns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["input"]["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["message", "message", "migrate"]);

    let o = d.run(&["dead-letters", "list"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains(&failed), "{o:?}");
    assert!(
        o.stdout.contains(&format!(
            "Next     kronik dead-letters resend {failed} --reason \"...\"\n"
        )),
        "{o:?}"
    );
    let v = d.run(&["--json", "dead-letters", "list"]).json();
    assert_eq!(
        (
            &v["dead_letters"][0]["id"],
            &v["dead_letters"][0]["resent_as"]
        ),
        (&json!(failed), &Value::Null)
    );
    // A full page that ends the list offers no next page (#1362).
    let all = v["dead_letters"].as_array().unwrap().len().to_string();
    let o = d.run(&["dead-letters", "list", "--limit", &all]);
    assert!(!o.stdout.contains("--after"), "{o:?}");
    assert_eq!(
        d.run(&["--json", "dead-letters", "list", "--limit", &all])
            .json()["next"],
        Value::Null
    );
    let o = d.run(&[
        "dead-letters",
        "resend",
        &failed,
        "--reason",
        "retry",
        "--dry-run",
    ]);
    assert_eq!(
        o.stdout,
        format!(
            "Dry run: the dead letter can be resent; nothing was sent\n\
             If the original error was EFFECT_OUTCOME_UNKNOWN: Check the target system; \
             resend the dead letter only if the effect did not happen.\n\
             Next     kronik dead-letters resend {failed} --reason retry\n{reminder}"
        )
    );
    // The input runs again as a new turn; `fail` fails every time.
    let o = d.run(&["dead-letters", "resend", &failed, "--reason", "retry"]);
    assert_eq!(o.code, 1, "{o:?}");
    assert!(
        o.stdout
            .starts_with(&format!("Resent {failed} as turn main:")),
        "{o:?}"
    );
    let again = o
        .stdout
        .split_whitespace()
        .nth(4)
        .unwrap()
        .trim_end_matches(',')
        .to_owned();
    let v = d.run(&["--json", "dead-letters", "list"]).json();
    assert_eq!(v["dead_letters"][0]["resent_as"], json!(again), "{v}");
    let o = d.run(&["history", "counter/a"]);
    assert!(
        o.stdout.contains(&format!("fail from resend of {failed}")),
        "{o:?}"
    );
    let o = d.run(&["dead-letters", "resend", &failed, "--reason", "retry"]);
    assert_error(&o, "DEAD_LETTER_ALREADY_RESENT");
    assert_json_error(
        &d.run(&[
            "--json",
            "dead-letters",
            "resend",
            &failed,
            "--reason",
            "retry",
        ]),
        "DEAD_LETTER_ALREADY_RESENT",
    );
    assert_error(
        &d.run(&["dead-letters", "resend", "main:999999", "--reason", "retry"]),
        "DEAD_LETTER_NOT_FOUND",
    );

    let o = d.run(&["actors", "inspect", "counter/zzz"]);
    assert_error(&o, "ACTOR_NOT_FOUND");
    assert!(
        o.stderr
            .contains("\nhint:  Check the kind and key with `kronik actors list`.\n"),
        "{o:?}"
    );
    let o = d.run(&["--json", "actors", "inspect", "counter/zzz"]);
    assert_json_error(&o, "ACTOR_NOT_FOUND");
    assert!(o.stderr.is_empty(), "{o:?}");
    assert_error(&d.run(&["history", "nobody/x"]), "ACTOR_NOT_FOUND");
    let o = d.run(&[
        "send",
        "counter/a",
        "increment",
        "--file",
        "/no/such/body",
        "--reason",
        "r",
    ]);
    assert_error(&o, "BAD_REQUEST");
    let o = d.run(&[
        "send",
        "counter/a",
        "increment",
        "--text",
        "x",
        "--file",
        "y",
        "--reason",
        "r",
    ]);
    assert_eq!(o.code, 2, "{o:?}");
}

#[test]
fn m3_commands_against_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let deploy = d.run(&["deploy", COUNTER, "--reason", "first deploy"]);
    assert_eq!(deploy.code, 0, "{deploy:?}");
    // Fresh logs begin with the startup SecretVersion/AuditEvent records, so
    // the counter deployment's LSN is the last state before the traffic below.
    // Fork there instead of at a hardcoded 1.
    let setup: u64 = deploy
        .stdout
        .split_once(" at lsn ")
        .and_then(|(_, rest)| rest.split(',').next())
        .and_then(|lsn| lsn.trim().parse().ok())
        .unwrap_or_else(|| panic!("no deployment lsn in {deploy:?}"));
    for _ in 0..3 {
        let o = d.run(&["send", "counter/a", "increment", "--reason", "traffic"]);
        assert_eq!(o.code, 0, "{o:?}");
    }

    assert!(d.run(&["fork", "list"]).stdout.starts_with("No forks.\n"));
    let at = setup.to_string();
    let create = [
        "fork",
        "create",
        "--at",
        at.as_str(),
        "--name",
        "try",
        "--reason",
        "try step 2",
    ];
    let o = d.run(&[&create[..], &["--dry-run"]].concat());
    assert!(
        o.stdout.starts_with(
            format!("Dry run: main can be forked at lsn {setup} as try; nothing was written\n")
                .as_str()
        ),
        "{o:?}"
    );
    let o = d.run(&create);
    assert!(
        o.stdout
            .starts_with(format!("Forked main at lsn {setup} -> fork try\n").as_str()),
        "{o:?}"
    );
    let o = d.run(&["fork", "deploy", "try", STEP2, "--reason", "step 2"]);
    assert!(
        o.stdout.starts_with("Deployed counter b3:") && o.stdout.contains(" in fork try\n"),
        "{o:?}"
    );
    // A message into the fork runs under the fork's code, from its state at
    // the fork point; it has no dry run.
    let o = d.run(&[
        "send",
        "counter/a",
        "increment",
        "--fork",
        "try",
        "--reason",
        "try it",
    ]);
    assert!(
        o.stdout.starts_with("Turn try:")
            && o.stdout.contains(" committed on counter/a in fork try\n"),
        "{o:?}"
    );
    assert_eq!(reply(&o), "2", "step 2 from the fork point: {o:?}");
    let o = d.run(&[
        "send",
        "counter/a",
        "increment",
        "--fork",
        "try",
        "--dry-run",
        "--reason",
        "x",
    ]);
    assert_eq!(o.code, 2, "{o:?}");
    assert_error(&d.run(&["replay", "try"]), "REASON_REQUIRED");
    let o = d.run(&[
        "replay",
        "try",
        "--threads",
        "2",
        "--reason",
        "see the diff",
    ]);
    for want in [
        "Replayed 3 of 3 root inputs in fork try (isolated and continuous), verified through lsn ",
        "\n  Causes        3 origins, 0 consequences\n",
        "\n  Responses     no HTTP root inputs\n",
        "\n  State         1 actor changed\n",
        "Next     kronik diff show try --md\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&["diff", "show", "try"]);
    assert!(
        o.stdout.starts_with("Diff of fork try: main lsn ")
            && o.stdout.contains("\n  counter   b3:"),
        "{o:?}"
    );
    let o = d.run(&["diff", "show", "try", "--md"]);
    assert!(o.stdout.starts_with("# Behavior diff: try\n"), "{o:?}");
    assert!(o.stdout.contains("live 0 (confidence 100.0 %)"), "{o:?}");
    let v = d.run(&["--json", "diff", "show", "try"]).json();
    assert_eq!(v["schema"], "kronik.diff/v1");
    assert_json_error(
        &d.run(&["--json", "diff", "show", "try", "--md"]),
        "BAD_REQUEST",
    );
    assert_error(&d.run(&["diff", "show", "nope"]), "FORK_NOT_FOUND");
    let o = d.run(&["fork", "list"]);
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert!(lines[0].starts_with("Main is at lsn "), "{o:?}");
    let words: Vec<&str> = lines[2].split_whitespace().collect();
    assert_eq!(
        (words[0], words[1], words[3]),
        ("try", at.as_str(), "-"),
        "{o:?}"
    );

    let o = d.run(&["policy", "show"]);
    assert!(
        o.stdout
            .starts_with("The default policy rules (no policy has been set):\n\n[[rule]]\n"),
        "{o:?}"
    );
    assert!(
        o.stdout
            .contains("The default guards apply (the policy has no `guard` key):\n\n[[guard]]\nname = \"error-rate-up\"\n"),
        "{o:?}"
    );
    assert!(
        d.run(&["policy", "test", "try"])
            .stdout
            .contains("\nPolicy   ALLOW\n")
    );
    let strict = d.dir.join("strict.toml");
    std::fs::write(
        &strict,
        "[[rule]]\nname = \"any-change\"\nwhen = \"diff.summary.changed\"\naction = \"require_approval\"\n",
    )
    .unwrap();
    let strict = strict.to_str().unwrap();
    let o = d.run(&["policy", "test", "try", "--rules", strict]);
    assert!(
        o.stdout
            .contains("\nPolicy   any-change -> APPROVAL REQUIRED\n"),
        "{o:?}"
    );
    let o = d.run(&["policy", "set", strict, "--reason", "review every change"]);
    assert!(o.stdout.starts_with("Set the policy at lsn "), "{o:?}");
    assert_eq!(
        d.run(&["--json", "policy", "show"]).json()["default"],
        false
    );

    let o = d.run(&["propose", STEP2, "--threads", "2", "--reason", "step by 2"]);
    assert_eq!(o.code, 0, "{o:?}");
    for want in [
        "\nProposal p-",
        "   counter   b3:",
        "   (evaluated)\n",
        "\nPolicy   any-change -> APPROVAL REQUIRED\n",
        "\n         kronik approve p-",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    assert!(o.stdout.starts_with("Forked main at lsn "), "{o:?}");
    let v = d.run(&["--json", "proposals", "list"]).json();
    let id = v["proposals"][0]["id"].as_str().unwrap().to_owned();
    let o = d.run(&["proposals", "show", &id]);
    assert!(
        o.stdout
            .starts_with(&format!("Proposal {id}   counter   b3:")),
        "{o:?}"
    );
    assert_error(
        &d.run(&["promote", &id, "--reason", "ship it"]),
        "APPROVAL_REQUIRED",
    );
    let o = d.run(&["approve", &id, "--reason", "reviewed the diff"]);
    assert!(
        o.stdout
            .starts_with(&format!("Approved proposal {id} at lsn ")),
        "{o:?}"
    );
    let o = d.run(&["promote", &id, "--reason", "ship it"]);
    let first = o.stdout.lines().next().unwrap_or_default();
    assert!(
        first.starts_with(&format!("Promoted proposal {id} at lsn ")),
        "{o:?}"
    );
    let epoch = first.rsplit(' ').next().unwrap().to_owned();
    let increment =
        |reason: &str| reply(&d.run(&["send", "counter/a", "increment", "--reason", reason]));
    assert_eq!(increment("new code"), "5", "step 2 after 3");
    let o = d.run(&["deployments", "list"]);
    assert!(
        o.stdout.contains("  promote  counter b3:")
            && o.stdout.ends_with(&format!(
                "Next     kronik rollback {epoch} --reason \"...\"\n{}",
                d.socket_reminder()
            )),
        "{o:?}"
    );
    let o = d.run(&["rollback", &epoch, "--reason", "back to step 1"]);
    assert!(
        o.stdout
            .starts_with(&format!("Rolled back epoch {epoch} at lsn ")),
        "{o:?}"
    );
    assert_eq!(increment("old code"), "6");
    assert_error(
        &d.run(&["rollback", "99", "--reason", "x"]),
        "DEPLOYMENT_NOT_FOUND",
    );
    assert_error(
        &d.run(&["proposals", "show", "p-000000000000"]),
        "PROPOSAL_NOT_FOUND",
    );
    let o = d.run(&[
        "--json", "fork", "create", "--at", "now", "--no-pii", "--reason", "x",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let forked: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(forked["fork"]["no_pii"], true, "{o:?}");

    let o = d.run(&[
        "send",
        "counter/t",
        "fanout",
        "--text",
        "2",
        "--reason",
        "fan out",
    ]);
    let root = o.second_word();
    // `send` answers when the root turn commits; its children (counter/f0,
    // counter/f1) commit after it. Wait for them before tracing.
    for child in ["counter/f0", "counter/f1"] {
        for attempt in 0.. {
            let v = d.run(&["--json", "history", child]).json();
            let committed = v["turns"]
                .as_array()
                .is_some_and(|t| t.iter().any(|t| t["outcome"]["kind"] == "committed"));
            if committed {
                break;
            }
            assert!(attempt < 600, "{child} never committed: {v}");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let o = d.run(&["trace", &root]);
    for want in [
        &format!("Trace of {root} on counter/t\n"),
        "\nRoot     message fanout from operator at lsn ",
        &format!("\n{root}  counter/t  message fanout from operator  committed   <- this turn\n"),
        "\n├─ main:",
        "\n└─ main:",
        "  message note from counter/t  committed\n",
        "Next     kronik history counter/t\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let v = d.run(&["--json", "history", "counter/f0"]).json();
    let child = v["turns"][0]["turn_id"].as_str().unwrap().to_owned();
    let o = d.run(&["trace", &child]);
    assert!(
        o.stdout.contains(&format!(
            "\n{root}  message fanout from operator  committed\n└─ {child}  counter/f0  "
        )) && o.stdout.contains("   <- this turn\n"),
        "{o:?}"
    );
    assert_error(&d.run(&["trace", "main:9999"]), "TURN_NOT_FOUND");

    let o = d.run(&["fork", "delete", "try", "--reason", "done"]);
    assert!(o.stdout.starts_with("Deleted fork try\n"), "{o:?}");
    assert_error(
        &d.run(&["fork", "delete", "try", "--reason", "again"]),
        "FORK_NOT_FOUND",
    );
    for args in [
        &["propose", "--reason", "x"][..],
        &[
            "propose", STEP2, "--window", "1h", "--at", "3", "--reason", "x",
        ],
        &["replay", "try", "--sample", "150%", "--reason", "x"],
    ] {
        assert_eq!(d.run(args).code, 2, "{args:?}");
    }
}

#[test]
fn propose_reports_the_configured_or_explicit_replay_mode() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let deploy = d.run(&["deploy", COUNTER, "--reason", "first deploy"]);
    assert_eq!(deploy.code, 0, "{deploy:?}");
    let send = d.run(&["send", "counter/a", "increment", "--reason", "traffic"]);
    assert_eq!(send.code, 0, "{send:?}");

    let config = dir.path().join("client.toml");
    for (default, flags, expected) in [
        ("isolated", &[][..], "isolated"),
        ("continuous", &[], "continuous"),
        ("isolated", &["--mode", "continuous"], "continuous"),
    ] {
        std::fs::write(&config, format!("[replay]\ndefault_mode = \"{default}\"\n")).unwrap();
        let out: Out = common::command()
            .env("KRONIK_CONFIG", &config)
            .arg("--socket")
            .arg(d.socket())
            .args(["propose", STEP2, "--reason", "step by 2"])
            .args(flags)
            .output()
            .unwrap()
            .into();
        assert_eq!(out.code, 0, "{out:?}");
        let replayed = format!("Replayed 1 of 1 root inputs ({expected}),");
        assert!(
            out.stdout.contains(&replayed),
            "{default} {flags:?}: {out:?}"
        );
    }
}

/// Issue #1187: an approval is for the diff the reviewer read. `kronik diff
/// show` names that diff by its hash, in full, and `kronik approve
/// --diff-hash` approves that one. After a real promote replaced the diff,
/// an approval that names the one read before is refused, a dry run too,
/// and nothing is recorded.
#[test]
fn approve_names_the_diff_it_read() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let deploy = d.run(&["deploy", COUNTER, "--reason", "first deploy"]);
    assert_eq!(deploy.code, 0, "{deploy:?}");
    let traffic = || {
        let o = d.run(&["send", "counter/a", "increment", "--reason", "traffic"]);
        assert_eq!(o.code, 0, "{o:?}");
    };
    for _ in 0..3 {
        traffic();
    }
    let strict = d.dir.join("strict.toml");
    std::fs::write(
        &strict,
        "[[rule]]\nname = \"any-change\"\nwhen = \"diff.summary.changed\"\naction = \"require_approval\"\n",
    )
    .unwrap();
    let o = d.run(&[
        "policy",
        "set",
        strict.to_str().unwrap(),
        "--reason",
        "review every change",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let o = d.run(&["propose", STEP2, "--threads", "2", "--reason", "step by 2"]);
    assert_eq!(o.code, 0, "{o:?}");
    let id = d.run(&["--json", "proposals", "list"]).json()["proposals"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let diff_hash = || {
        d.run(&["--json", "proposals", "show", &id]).json()["diff_hash"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // The reviewer reads the diff. A proposal's names itself by its hash,
    // which is the proposal's, in full, with the command that approves it.
    let read = diff_hash();
    assert!(read.starts_with("b3:") && read.len() == 67, "{read}");
    let approve = o
        .stdout
        .lines()
        .map(str::trim_start)
        .find(|line| line.starts_with("kronik approve "))
        .unwrap();
    assert_eq!(
        approve,
        format!("kronik approve {id} --diff-hash {read} --reason \"...\"")
    );
    let o = d.run(&["diff", "show", &id]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout.contains(&format!(
            "\n  Diff hash     {read}   (kronik approve --diff-hash <hash>)\n"
        )),
        "{o:?}"
    );
    assert!(
        o.stdout.starts_with(&format!("Diff of fork {id}: ")),
        "{o:?}"
    );
    assert!(
        o.stdout.contains(&format!(
            "\n         kronik approve {id} --diff-hash {read} --reason \"...\"\n"
        )),
        "{o:?}"
    );
    assert!(!o.stdout.contains('…'), "the hash is clipped: {o:?}");

    // Traffic arrives, and a real promote catches up and is refused: the
    // proposal's diff is another one now.
    traffic();
    let refused = d.run(&["promote", &id, "--reason", "ship it"]);
    assert_error(&refused, "APPROVAL_REQUIRED");
    let current = diff_hash();
    assert_ne!(current, read, "catch-up did not change the diff");
    assert!(
        refused.stderr.contains(&format!(
            "kronik approve {id} --diff-hash {current} --reason"
        )),
        "{refused:?}"
    );

    // An approval for the diff read before that promote: refused, and it
    // says the diff changed and which one the proposal holds now.
    let args = approve.replace("\"...\"", "reviewed");
    let stale = d.run(&args.split_whitespace().skip(1).collect::<Vec<_>>());
    assert_error(&stale, "APPROVAL_DIFF_MISMATCH");
    assert!(
        stale.stderr.contains("the diff of proposal ") && stale.stderr.contains(" changed: "),
        "{}",
        stale.stderr
    );
    for hash in [&read, &current] {
        assert!(stale.stderr.contains(hash.as_str()), "{}", stale.stderr);
    }
    assert_error(
        &d.run(&[
            "approve",
            &id,
            "--reason",
            "reviewed",
            "--diff-hash",
            &read,
            "--dry-run",
        ]),
        "APPROVAL_DIFF_MISMATCH",
    );
    let v = d.run(&["--json", "proposals", "show", &id]).json();
    assert_eq!(v["status"], "evaluated", "{v}");
    assert_eq!(v["approvals"].as_array().map(Vec::len), Some(0), "{v}");

    // A dry run names the diff it validated, in full, and the real command
    // that approves that same diff.
    let o = d.run(&["approve", &id, "--reason", "reviewed the diff", "--dry-run"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout.starts_with(&format!(
            "Dry run: proposal {id} can be approved, for its diff {current}; nothing was written\n"
        )),
        "{o:?}"
    );
    assert!(
        o.stdout.contains(&format!(
            "kronik approve {id} --diff-hash {current} --reason 'reviewed the diff'\n"
        )),
        "{o:?}"
    );

    // The current diff, by the hash just shown; the approval names it too.
    let o = d.run(&[
        "approve",
        &id,
        "--reason",
        "reviewed the diff",
        "--diff-hash",
        &current,
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let first = o.stdout.lines().next().unwrap_or_default().to_owned();
    assert!(
        first.starts_with(&format!("Approved proposal {id} at lsn "))
            && first.ends_with(&format!(", for its diff {current}")),
        "{first}"
    );
    assert_eq!(diff_hash(), current, "an approval changed the diff");
    let v = d.run(&["--json", "proposals", "show", &id]).json();
    assert_eq!(
        (
            v["status"].as_str(),
            v["approvals"][0]["diff_hash"].as_str()
        ),
        (Some("approved"), Some(current.as_str())),
        "{v}"
    );
    let o = d.run(&["promote", &id, "--reason", "ship it"]);
    assert!(
        o.stdout
            .starts_with(&format!("Promoted proposal {id} at lsn ")),
        "{o:?}"
    );
}

/// Issue #1798: an approval of the first diff is still in the log after
/// catch-up. Status asks for approval until one names the new diff.
#[test]
fn proposal_status_suggests_approval_for_the_current_diff() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let run = |args: &[&str]| {
        let out = d.run(args);
        assert_eq!(out.code, 0, "{out:?}");
        out
    };
    run(&["deploy", COUNTER, "--reason", "first deploy"]);
    let rules = d.dir.join("rules.toml");
    std::fs::write(
        &rules,
        r#"
        [[rule]]
        name = "review-larger-window"
        when = "diff.summary.root_inputs > 1"
        action = "require_approval"
        "#,
    )
    .unwrap();
    run(&[
        "policy",
        "set",
        rules.to_str().unwrap(),
        "--reason",
        "review",
    ]);
    let traffic = || run(&["send", "counter/a", "increment", "--reason", "traffic"]);
    traffic();
    let made = run(&["--json", "propose", STEP2, "--reason", "step by 2"]).json();
    let id = made["proposal"]["id"].as_str().unwrap();
    let approve = || run(&["approve", id, "--reason", "reviewed"]);
    let info = || run(&["--json", "proposal", "wait", id]).json();
    approve();
    traffic();
    let dry = d.run(&["promote", id, "--reason", "ship", "--dry-run"]);
    assert_error(&dry, "APPROVAL_REQUIRED");
    assert!(!dry.stderr.contains("kronik approve"), "{dry:?}");
    let original = info();
    assert_eq!(original["status"], "approved");
    assert_eq!(original["diff_hash"], made["proposal"]["diff_hash"]);
    assert_error(
        &d.run(&["promote", id, "--reason", "ship"]),
        "APPROVAL_REQUIRED",
    );
    let caught = info();
    assert_eq!(caught["status"], "evaluated", "{caught}");
    assert_eq!(caught["policy"]["outcome"], "require_approval");
    assert_ne!(caught["diff_hash"], original["diff_hash"]);
    assert_eq!(caught["approvals"][0]["diff_hash"], original["diff_hash"]);
    let status = || run(&["proposal", "status", id]).stdout;
    let hash = caught["diff_hash"].as_str().unwrap();
    let hint = format!("kronik approve {id} --diff-hash {hash} --reason");
    let before = status();
    assert!(before.contains("APPROVAL REQUIRED"), "{before}");
    assert!(before.contains(&hint), "{before}");
    approve();
    assert_eq!(info()["status"], "approved");
    let after = status();
    assert!(!after.contains("kronik approve"), "{after}");
    assert!(after.contains(&format!("kronik promote {id}")), "{after}");
}

/// M9: a directory proposes every component in it as one system proposal;
/// a component main already runs is skipped.
#[test]
fn propose_takes_a_directory_of_components() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    for wasm in [COUNTER, NOTES, WEBHOOK_RELAY] {
        assert_eq!(d.run(&["deploy", wasm, "--reason", "first deploy"]).code, 0);
    }
    for _ in 0..2 {
        let o = d.run(&["send", "counter/a", "increment", "--reason", "traffic"]);
        assert_eq!(o.code, 0, "{o:?}");
    }
    let dist = d.dir.join("dist");
    std::fs::create_dir(&dist).unwrap();
    for (name, from) in [
        ("counter.wasm", "counter-calls-tally"),
        ("notes.wasm", "notes-tally"),
        ("webhook-relay.wasm", "webhook-relay"),
    ] {
        std::fs::copy(format!("{}/{from}.wasm", guests()), dist.join(name)).unwrap();
    }
    std::fs::write(dist.join("README.txt"), "not a component").unwrap();
    let dist = dist.to_str().unwrap();

    let o = d.run(&["propose", dist, "--dry-run", "--reason", "tally"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("\nSkipped webhook-relay   b3:"), "{o:?}");
    assert!(
        o.stdout
            .contains(&format!("\nNext     kronik propose {dist} ")),
        "{o:?}"
    );
    let o = d.run(&["propose", dist, "--reason", "tally"]);
    assert_eq!(o.code, 0, "{o:?}");
    for want in [
        "   counter   b3:",
        "\n                          notes   b3:",
        "\nSkipped webhook-relay   b3:",
        "\n  Kinds         counter (changed code): ",
        "\n                notes (changed code): ",
        ", 0 errors introduced\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let v = d.run(&["--json", "proposals", "list"]).json();
    let p = &v["proposals"][0];
    assert_eq!(p["kinds"].as_array().unwrap().len(), 2, "{p}");
    assert_eq!(p["unchanged"][0]["kind"], "webhook-relay", "{p}");
    let diff = d
        .run(&["--json", "diff", "show", p["id"].as_str().unwrap()])
        .json();
    assert_eq!(diff["kinds"].as_array().unwrap().len(), 3, "{diff}");

    assert_error(
        &d.run(&["propose", COUNTER, NOTES, "--reason", "same"]),
        "NOTHING_TO_PROPOSE",
    );
    let empty = d.dir.join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_error(
        &d.run(&["propose", empty.to_str().unwrap(), "--reason", "x"]),
        "BAD_REQUEST",
    );
}

#[test]
fn deploy_names_the_grants_a_component_asks_for() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let o = d.run(&["deploy", WEBHOOK_RELAY, "--reason", "relay webhooks"]);
    assert_eq!(o.code, 0, "{o:?}");
    for want in [
        "  Capabilities  http:webhooks.example.com\n                secret:relay-signing-key\n",
        "  Warnings      capability http:webhooks.example.com is not granted\n\
         \x20               capability secret:relay-signing-key is not granted\n",
        "Next     kronik grant webhook-relay http:webhooks.example.com --reason '...'\n\
         \x20        kronik grant webhook-relay secret:relay-signing-key --reason '...'\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    // Once one is granted, deploying again warns about the other only.
    let o = d.run(&[
        "grant",
        "webhook-relay",
        "http:webhooks.example.com",
        "--reason",
        "the relay target",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let o = d.run(&["deploy", WEBHOOK_RELAY, "--reason", "again"]);
    assert!(
        o.stdout.starts_with("webhook-relay already runs b3:"),
        "{o:?}"
    );
    assert!(
        o.stdout
            .contains("  Warnings      capability secret:relay-signing-key is not granted\n")
            && !o
                .stdout
                .contains("http:webhooks.example.com is not granted"),
        "{o:?}"
    );
    assert!(
        o.stdout.contains(
            "Next     kronik grant webhook-relay secret:relay-signing-key --reason '...'\n"
        ),
        "{o:?}"
    );
}

#[test]
fn the_secret_prompt_restores_the_terminal_even_when_interrupted() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt as _;

    use rustix::fs::{Mode, OFlags};
    use rustix::process::{Pid, Signal, kill_process};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let mut user = std::fs::File::from(openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap());
    grantpt(&user).unwrap();
    unlockpt(&user).unwrap();
    let name = ptsname(&user, Vec::new()).unwrap();
    let tty = rustix::fs::open(
        &name,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let modes = || tcgetattr(&tty).unwrap().local_modes;
    assert!(modes().contains(LocalModes::ECHO));
    let mut run = |args: &[&str], access: OFlags, input: &[u8], signal: Option<Signal>| {
        let before = modes();
        let stdin = rustix::fs::open(&name, access | OFlags::NOCTTY, Mode::empty()).unwrap();
        let (mut reader, stderr) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut child = Command::new(KRONIK)
            .arg("--socket")
            .arg(d.socket())
            .args(["--json", "secret"])
            .args(args)
            .args(["--reason", "terminal input"])
            .env_remove("KRONIK_TOKEN")
            .stdin(stdin)
            .stderr(OwnedFd::from(stderr))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        const PROMPT: &[u8] = b"Value of secret api-key (not shown): ";
        let mut shown = [0; PROMPT.len()];
        reader.read_exact(&mut shown).unwrap();
        assert_eq!(shown, PROMPT);
        if !access.contains(OFlags::NONBLOCK) {
            assert_eq!(modes(), before - LocalModes::ECHO);
            user.write_all(input).unwrap();
            if let Some(signal) = signal {
                kill_process(Pid::from_child(&child), signal).unwrap();
            }
        }
        if let Err(e) = std::io::copy(&mut reader, &mut std::io::sink()) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("secret prompt did not exit: {args:?} {signal:?}: {e}");
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(modes(), before, "{args:?} {signal:?}");
        assert_eq!(out.status.signal(), signal.map(Signal::as_raw), "{out:?}");
        out
    };

    let set = &["set", "api-key"];
    for signal in [Signal::INT, Signal::TERM, Signal::HUP] {
        run(set, OFlags::RDWR, b"unfinished", Some(signal));
    }
    let restore = &["restore", "api-key", "--version", "1"];
    run(restore, OFlags::RDWR, b"unfinished", Some(Signal::INT));
    let eof: Out = run(set, OFlags::RDWR, b"\x04", None).into();
    assert_json_error(&eof, "BAD_REQUEST");
    assert_eq!(eof.json()["error"]["message"], "the secret value is empty");
    let error: Out = run(set, OFlags::RDONLY | OFlags::NONBLOCK, b"", None).into();
    assert_json_error(&error, "BAD_REQUEST");
    assert!(
        error
            .stdout
            .contains("reading the secret from stdin failed")
    );
    let list = || d.run(&["--json", "secret", "list"]).json();
    assert_eq!(list()["secrets"], json!([]));
    let stored = run(set, OFlags::RDWR, b"accepted\n", None);
    assert!(stored.status.success(), "{stored:?}");
    assert_eq!(list()["secrets"][0]["version"], 1);

    let mut quiet = tcgetattr(&tty).unwrap();
    quiet.local_modes -= LocalModes::ECHO;
    tcsetattr(&tty, OptionalActions::Now, &quiet).unwrap();
    run(set, OFlags::RDWR, b"unfinished", Some(Signal::INT));
}

#[test]
fn m2_commands_against_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let (target, _) = common::http_target("127.0.0.1", "pong");
    assert_eq!(
        d.run(&["deploy", COUNTER, "--reason", "first deploy"]).code,
        0
    );

    // Without a grant the guest gets denied; history shows the effect and
    // the exact command that grants it.
    let fetch = format!("GET http://{target}/ping");
    let o = d.run(&[
        "send",
        "counter/a",
        "fetch-ok",
        "--text",
        &fetch,
        "--reason",
        "fetch",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        reply(&o).contains("CAPABILITY_NOT_GRANTED: http:127.0.0.1"),
        "{o:?}"
    );
    let o = d.run(&["history", "counter/a"]);
    // A denied pre-grant HTTP fetch has no prepared disclosure scope, so its
    // free host target is explicitly withheld (docs/design/m2-effects.md);
    // the real DENIED status and the stable machine code are unchanged.
    for want in [
        "committed  1 effect  b3:",
        "http.fetch  http:[withheld]  -         denied  CAPABILITY_NOT_GRANTED: http:127.0.0.1\n",
        "Next     kronik grant counter http:127.0.0.1 --reason '...'\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let v = d.run(&["--json", "history", "counter/a"]).json();
    assert_eq!(v["turns"][0]["effects"][0]["status"], "denied");

    // grant: the reason and the delivery class are checked locally.
    assert_error(
        &d.run(&["grant", "counter", "http:127.0.0.1"]),
        "REASON_REQUIRED",
    );
    let o = d.run(&[
        "grant",
        "counter",
        "http:127.0.0.1",
        "--delivery",
        "maybe",
        "--reason",
        "x",
    ]);
    assert_eq!(o.code, 2, "{o:?}");
    let grant = [
        "grant",
        "counter",
        "http:127.0.0.1",
        "--delivery",
        "idempotency-keyed",
        "--rate",
        "5/s",
        "--reason",
        "the test target",
    ];
    let o = d.run(&[&grant[..], &["--dry-run"]].concat());
    assert!(
        o.stdout
            .starts_with("Dry run: counter can be granted http:127.0.0.1 at epoch "),
        "{o:?}"
    );
    let v = d.run(&["--json", "grants", "list"]).json();
    assert_eq!(v["grants"], json!([]), "a dry run writes nothing");
    let o = d.run(&grant);
    assert!(
        o.stdout
            .starts_with("Granted http:127.0.0.1 to counter at lsn "),
        "{o:?}"
    );
    for want in [
        "  Delivery      idempotency-keyed\n",
        "  Rate          5/s\n",
        "Next     kronik grants list --kind counter\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&["grants", "list"]);
    assert!(
        o.stdout
            .contains("\ncounter  http:127.0.0.1  idempotency-keyed  5/s   "),
        "{o:?}"
    );
    let v = d
        .run(&["--json", "grants", "list", "--kind", "counter"])
        .json();
    let g = &v["grants"][0];
    assert_eq!(
        (&g["capability"], &g["delivery"], &g["rate"]),
        (
            &json!("http:127.0.0.1"),
            &json!("idempotency-keyed"),
            &json!("5/s")
        )
    );
    assert_error(
        &d.run(&["grant", "counter", "ftp:x", "--reason", "x"]),
        "BAD_REQUEST",
    );

    let o = d.run(&[
        "send",
        "counter/a",
        "fetch-ok",
        "--text",
        &fetch,
        "--reason",
        "fetch again",
    ]);
    assert_eq!(reply(&o), "200 pong", "{o:?}");
    let o = d.run(&["history", "counter/a", "--limit", "1"]);
    assert!(
        o.stdout.contains(&format!(
            "http.fetch  GET {target}/ping  idempotency-keyed  ok      -\n"
        )),
        "{o:?}"
    );
    let v = d
        .run(&["--json", "history", "counter/a", "--limit", "1"])
        .json();
    assert_eq!(
        v["turns"][0]["effects"][0]["request"],
        format!("GET {target}/ping"),
        "{v}"
    );

    let o = d.run(&["revoke", "counter", "http:127.0.0.1", "--reason", "done"]);
    assert!(
        o.stdout
            .starts_with("Revoked http:127.0.0.1 from counter at lsn "),
        "{o:?}"
    );
    let again = ["revoke", "counter", "http:127.0.0.1", "--reason", "again"];
    assert_error(&d.run(&again), "CAPABILITY_NOT_GRANTED");
    assert_json_error(
        &d.run(&[&["--json"][..], &again].concat()),
        "CAPABILITY_NOT_GRANTED",
    );
    assert!(
        d.run(&["grants", "list"])
            .stdout
            .starts_with("No grants: every external effect is denied.\n")
    );

    let o = d.run(&[
        "limits",
        "set",
        "counter",
        "--fuel",
        "100M",
        "--memory",
        "128Mi",
        "--effect-timeout",
        "2s",
        "--reason",
        "bigger turns",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    for want in [
        "Set the limits of counter at lsn ",
        "\n  Fuel              100000000\n",
        "\n  Memory            128 MiB\n",
        "\n  Effect timeout    2s\n",
        "\n  SQL size          1 GiB\n",
        "Next     kronik limits show --kind counter\n",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let v = d
        .run(&["--json", "limits", "show", "--kind", "counter"])
        .json();
    let l = &v["limits"][0];
    assert_eq!(
        (&l["fuel"], &l["memory_bytes"], &l["effect_timeout_ms"]),
        (&json!(100_000_000), &json!(134_217_728), &json!(2000))
    );
    let o = d.run(&["limits", "show"]);
    assert!(
        o.stdout.contains("\ncounter  100000000  128 MiB  1 MiB "),
        "{o:?}"
    );
    let o = d.run(&[
        "limits",
        "set",
        "counter",
        "--memory",
        "64MiB",
        "--reason",
        "x",
        "--dry-run",
    ]);
    assert!(
        o.stdout
            .contains("Next     kronik limits set counter --memory 64Mi --reason x\n"),
        "{o:?}"
    );
    assert_eq!(
        d.run(&["limits", "set", "counter", "--reason", "x"]).code,
        2
    );
    let o = d.run(&[
        "limits", "set", "counter", "--memory", "12XB", "--reason", "x",
    ]);
    assert_eq!(o.code, 2, "{o:?}");

    // secrets: read from stdin, never shown.
    const VALUE: &str = "k3y-value-123";
    let o = d.run_with_input(
        &["secret", "set", "api-key", "--reason", "the hmac key"],
        &format!("{VALUE}\n"),
    );
    assert!(
        o.stdout.starts_with("Stored secret api-key, version 1\n"),
        "{o:?}"
    );
    assert!(
        !o.stdout.contains(VALUE) && !o.stderr.contains(VALUE),
        "{o:?}"
    );
    let o = d.run_with_input(
        &["secret", "set", "api-key2", "--reason", "without a newline"],
        VALUE,
    );
    assert_eq!(o.code, 0, "{o:?}");
    let o = d.run(&["secret", "list"]);
    assert!(
        o.stdout.starts_with("NAME      VERSION  VERSION HASH  ") && !o.stdout.contains(VALUE),
        "{o:?}"
    );
    let v = d.run(&["--json", "secret", "list"]).json();
    assert_eq!(
        (&v["secrets"][0]["name"], &v["secrets"][1]["name"]),
        (&json!("api-key"), &json!("api-key2"))
    );
    assert!(!v.to_string().contains(VALUE));
    // Both hold the same value: the trailing newline was dropped.
    for cap in ["secret:api-key", "secret:api-key2"] {
        assert_eq!(
            d.run(&["grant", "counter", cap, "--reason", "sign"]).code,
            0
        );
    }
    let hmac = |secret: &str| {
        reply(&d.run(&[
            "send",
            "counter/h",
            "hmac",
            "--text",
            &format!("{secret}\ndata"),
            "--reason",
            "sign",
        ]))
    };
    let (h1, h2) = (hmac("api-key"), hmac("api-key2"));
    assert!(
        h1.len() == 64 && h1.bytes().all(|b| b.is_ascii_hexdigit()),
        "{h1}"
    );
    assert_eq!(h1, h2);
    let o = d.run(&["history", "counter/h", "--limit", "1"]);
    assert!(
        o.stdout
            .contains("crypto.hmac-sha256  secret:api-key2  -         ok"),
        "{o:?}"
    );
    // The last column names the version each effect used (M23): the secret,
    // its version and the first 8 hex characters of its version hash.
    let hash8 = |name: &str| {
        let listed = d.run(&["--json", "secret", "list"]).json();
        let secret = listed["secrets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("no secret {name}: {listed}"))
            .clone();
        secret["version_hash"].as_str().unwrap()[..8].to_owned()
    };
    let (first, other) = (hash8("api-key"), hash8("api-key2"));
    assert!(
        o.stdout.lines().any(|l| l.ends_with("ERROR  SECRETS"))
            && o.stdout
                .lines()
                .any(|l| l.ends_with(&format!("secret:api-key2@v1 ({other})"))),
        "{o:?}"
    );
    // A rotation shows up as a new version in the turns after it; the turns
    // before it keep the version they used.
    let o = d.run_with_input(
        &[
            "secret",
            "set",
            "api-key",
            "--reason",
            "rotate the hmac key",
        ],
        "k3y-value-456\n",
    );
    assert!(
        o.stdout.starts_with("Stored secret api-key, version 2\n"),
        "{o:?}"
    );
    let second = hash8("api-key");
    assert_ne!(first, second);
    assert_ne!(hmac("api-key"), h1, "the rotated key signs differently");
    let o = d.run(&["history", "counter/h"]);
    let rows: Vec<&str> = o
        .stdout
        .lines()
        .filter(|l| l.contains("crypto.hmac-sha256"))
        .collect();
    let used = [
        format!("secret:api-key@v2 ({second})"),
        format!("secret:api-key2@v1 ({other})"),
        format!("secret:api-key@v1 ({first})"),
    ];
    assert_eq!(rows.len(), 3, "{o:?}");
    for (row, used) in rows.iter().zip(&used) {
        assert!(row.ends_with(used.as_str()), "{used}: {o:?}");
    }
    let v = d.run(&["--json", "history", "counter/h"]).json();
    assert_eq!(
        v["turns"][0]["effects"][0]["secrets"],
        json!([{"name": "api-key", "version": 2, "version_hash": second}])
    );
    assert_eq!(
        v["turns"][2]["effects"][0]["secrets"],
        json!([{"name": "api-key", "version": 1, "version_hash": first}])
    );
    assert!(!v.to_string().contains("k3y-value") && !o.stdout.contains("k3y-value"));
    assert_error(
        &d.run_with_input(&["secret", "set", "empty", "--reason", "x"], ""),
        "BAD_REQUEST",
    );
    assert_error(
        &d.run_with_input(&["secret", "set", "Bad Name", "--reason", "x"], "v"),
        "BAD_REQUEST",
    );
    assert_error(&d.run(&["secret", "set", "api-key"]), "REASON_REQUIRED");
    let delete = ["secret", "delete", "api-key2", "--reason", "not needed"];
    let o = d.run(&[&delete[..], &["--dry-run"]].concat());
    assert!(
        o.stdout
            .starts_with("Dry run: secret api-key2 can be deleted; nothing was written\n"),
        "{o:?}"
    );
    let o = d.run(&delete);
    assert!(
        o.stdout.starts_with("Deleted secret api-key2: 1 version\n"),
        "{o:?}"
    );
    assert_error(&d.run(&delete), "SECRET_NOT_FOUND");

    // Orphaned changes: counter/c calls counter/d, then fails.
    let o = d.run(&["history", "--orphans"]);
    assert!(
        o.stdout.starts_with("No unresolved orphaned changes.\n"),
        "{o:?}"
    );
    let o = d.run(&[
        "send",
        "counter/c",
        "call-fail",
        "--text",
        "counter/d increment",
        "--reason",
        "orphan it",
    ]);
    assert_eq!(o.code, 1, "{o:?}");
    let o = d.run(&["history", "--orphans"]);
    let lines: Vec<&str> = o.stdout.lines().collect();
    let words = |l: &str| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        words(lines[0]),
        [
            "ACTOR",
            "TURN",
            "CALLER",
            "CALLER",
            "TURN",
            "COMPENSATION",
            "RESOLVED",
            "BY"
        ],
        "{o:?}"
    );
    let row = words(lines[1]);
    assert_eq!(
        (
            row[0].as_str(),
            row[2].as_str(),
            row[4].as_str(),
            row[5].as_str()
        ),
        ("counter/d", "counter/c", "none", "-"),
        "{o:?}"
    );
    assert_eq!(lines[2], "Next     kronik history counter/d", "{o:?}");
    let v = d.run(&["--json", "history", "--orphans"]).json();
    let orphan = &v["orphans"][0];
    assert_eq!(
        (&orphan["actor"], &orphan["caller"], &orphan["compensation"]),
        (&json!("counter/d"), &json!("counter/c"), &Value::Null)
    );
    let v = d.run(&["--json", "history", "--orphans", "--all"]).json();
    assert_eq!(v["orphans"].as_array().unwrap().len(), 1);
    // An actor or --orphans, not both; --all only with --orphans.
    for args in [
        &["history"][..],
        &["history", "counter/a", "--orphans"],
        &["history", "--all"],
    ] {
        assert_eq!(d.run(args).code, 2, "{args:?}");
    }

    let o = d.run(&[
        "send",
        "counter/t",
        "schedule",
        "--text",
        "3600000 increment",
        "--reason",
        "a timer",
    ]);
    let id = reply(&o);
    let o = d.run(&["actors", "timers", "counter/t"]);
    assert!(o.stdout.starts_with("ID  "), "{o:?}");
    assert!(
        o.stdout.contains(&format!("\n{id}  ")) && o.stdout.contains("Z  increment\n"),
        "{o:?}"
    );
    let v = d.run(&["--json", "actors", "timers", "counter/t"]).json();
    assert_eq!(
        (&v["timers"][0]["id"], &v["timers"][0]["name"]),
        (&json!(id), &json!("increment"))
    );
    assert!(
        d.run(&["actors", "timers", "counter/none"])
            .stdout
            .starts_with("counter/none has no pending timers.\n")
    );
}

#[test]
fn privacy_mode_status_and_erase() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let o = d.run(&["privacy", "status"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout.contains("Mode          off (epoch none yet)"),
        "{o:?}"
    );
    let o = d.run(&["--json", "privacy", "status"]);
    assert_eq!(o.json()["mode"], "off", "{o:?}");

    let o = d.run(&["privacy", "mode", "on", "--reason", "gdpr", "--dry-run"]);
    assert!(
        o.stdout
            .starts_with("Dry run: privacy mode would turn on (epoch "),
        "{o:?}"
    );
    assert_eq!(
        d.run(&["--json", "privacy", "status"]).json()["mode"],
        "off"
    );
    let o = d.run(&["privacy", "mode", "on", "--reason", "gdpr"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("Privacy mode is on (epoch "), "{o:?}");
    assert!(
        o.stdout.contains("sealed with their subject's key"),
        "{o:?}"
    );
    let o = d.run(&["privacy", "mode", "on", "--reason", "again"]);
    assert!(
        o.stdout
            .starts_with("Privacy mode was already on; nothing was recorded\n"),
        "{o:?}"
    );
    let v = d.run(&["--json", "privacy", "status"]).json();
    assert_eq!(v["mode"], "on", "{v}");
    assert!(v["epoch"].as_u64().is_some(), "{v}");
    let o = d.run(&["privacy", "status"]);
    assert!(
        o.stdout
            .contains("Next     kronik privacy mode off --reason"),
        "{o:?}"
    );
    assert_error(
        &d.run(&["privacy", "mode", "off", "--reason", " "]),
        "REASON_REQUIRED",
    );

    let o = d.run(&[
        "privacy",
        "erase",
        "user:1",
        "--reason",
        "art. 17",
        "--dry-run",
    ]);
    assert!(
        o.stdout
            .starts_with("Dry run: subject user:1 can be erased (epoch "),
        "{o:?}"
    );
    let o = d.run(&["privacy", "erase", "user:1", "--reason", "art. 17"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.starts_with("Erased subject user:1: "), "{o:?}");
    let v = d
        .run(&[
            "--json", "privacy", "erase", "user:2", "--reason", "art. 17",
        ])
        .json();
    assert_eq!(v["subject"], "user:2", "{v}");
    assert!(v["lsn"].as_u64().is_some(), "{v}");
}

/// `kronik privacy reseal` against a real `kronik serve`. Fails if the route
/// is not wired.
#[test]
fn privacy_reseal_is_wired() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());

    let off = d.run(&["privacy", "reseal", "--reason", "too soon"]);
    assert_eq!(off.code, 1, "{off:?}");
    assert!(off.stderr.contains("BAD_REQUEST"), "{off:?}");
    assert!(off.stderr.contains("privacy mode is off"), "{off:?}");

    assert_eq!(
        d.run(&["privacy", "mode", "on", "--reason", "gdpr"]).code,
        0
    );

    let dry = d.run(&["privacy", "reseal", "--reason", "seal history", "--dry-run"]);
    assert_eq!(dry.code, 0, "{dry:?}");
    assert!(dry.stdout.contains("nothing was written"), "{dry:?}");
    assert!(
        dry.stdout
            .contains("Next     kronik privacy reseal --reason 'seal history'"),
        "{dry:?}"
    );

    let done = d.run(&["--json", "privacy", "reseal", "--reason", "seal history"]);
    assert_eq!(done.code, 0, "{done:?}");
    let v = done.json();
    assert_eq!(v["dry_run"], false, "{v}");
    assert!(v["segments"].is_u64(), "{v}");

    let status = d.run(&["--json", "privacy", "status"]);
    assert_eq!(status.code, 0, "{status:?}");
    let s = status.json();
    for field in [
        "segments_done",
        "segments_total",
        "values_sealed",
        "tombstones",
        "pending_segments",
    ] {
        assert!(s["reseal"][field].is_u64(), "{field}: {s}");
    }
    assert!(s["pending_erasures"].is_u64(), "{s}");

    let human = d.run(&["privacy", "status"]);
    assert!(human.stdout.contains("Reseal"), "{human:?}");
    assert!(human.stdout.contains("Erasures"), "{human:?}");
}

/// `POST path` with `body` to the gateway at `addr`: the response body.
fn gateway_post(addr: &str, path: &str, body: &str) -> String {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    s.read_to_string(&mut response).unwrap();
    response
}

/// An HTTP input fails before the GET in production, so replay can only
/// answer it live. A message to the same build does record the GET, giving
/// the same target one exact answer too (#1799).
#[test]
fn live_gets_are_counted_in_diffs_and_dry_runs() {
    let dir = tempfile::tempdir().unwrap();
    let config = "[fork]\nlive_allowlist = [\"127.0.0.1\"]\n";
    let d = Daemon::spawn(
        dir.path(),
        Daemon::command(KRONIK, dir.path(), Some(config)),
    );
    let (target, hits) = common::http_target("127.0.0.1", "pong");
    let fetch = format!("GET http://{target}/ping");
    let fail = format!("{}/counter-fail-line.wasm", guests());
    let run = |args: &[&str]| {
        let o = d.run(args);
        assert_eq!(o.code, 0, "{args:?}: {o:?}");
        o.stdout
    };
    run(&["deploy", &fail, "--reason", "live test"]);
    run(&[
        "grant",
        "counter",
        "http:127.0.0.1",
        "--reason",
        "live test",
    ]);
    let response = gateway_post(&d.http, "/counter/a/fetch-ok", &fetch);
    assert!(response.contains("TURN_FAILED"), "{response}");

    run(&[
        "propose",
        COUNTER,
        "--mode",
        "both",
        "--reason",
        "live test",
    ]);
    assert_eq!(
        hits.swap(0, std::sync::atomic::Ordering::SeqCst),
        2,
        "one live GET per replay pass"
    );

    let check = |exact: u64, ratio: &str, pct: &str| {
        let args = [
            "propose",
            COUNTER,
            "--mode",
            "isolated",
            "--reason",
            "live test",
        ];
        let dry = run(&[&args[..], &["--dry-run"]].concat());
        let proposal = d.run(&[&args[..], &["--json"]].concat()).json();
        let id = proposal["proposal"]["id"].as_str().unwrap();
        let text = run(&["diff", "show", id]);
        let counts = format!("{exact} exact, 0 approximate, 0 synthetic, 1 live");
        for out in [&dry, &text] {
            assert!(
                out.contains(&format!("Grounding     {counts} (confidence {ratio})")),
                "{out}"
            );
        }
        assert!(
            text.contains(&format!("127.0.0.1 GET /ping: {counts}")),
            "{text}"
        );

        let full = run(&["diff", "show", id, "--md"]);
        let public = run(&["diff", "show", id, "--summary"]);
        let overview = format!(
            "| Effects | exact {exact}, approximate 0, synthetic 0, live 1 (confidence {pct}) |"
        );
        for md in [&full, &public] {
            assert!(md.contains(&overview), "{md}");
            assert!(md.contains("| Synthetic | Live | Confidence |"), "{md}");
        }
        let cells = format!("| {exact} | 0 | 0 | 1 | {pct} |");
        assert!(
            full.contains(&format!("| http.fetch | GET | 127.0.0.1 | /ping {cells}")),
            "{full}"
        );
        assert!(
            public.contains(&format!("| `http.fetch` | `GET` | `127.0.0.1` {cells}")),
            "{public}"
        );
        assert!(!public.contains("/ping"), "{public}");
    };
    check(0, "0.00", "0.0 %");
    run(&[
        "send",
        "counter/a",
        "fetch-ok",
        "--text",
        &fetch,
        "--reason",
        "record",
    ]);
    check(1, "0.50", "50.0 %");
    // One live GET per replay, including each dry run, plus the recording.
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 5);
}

/// `--stub` files answer effects that have no recording; such an effect
/// counts as synthetic grounding, and the diff records the rules.
#[test]
fn replay_and_propose_take_stub_rules() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let (target, _) = common::http_target("127.0.0.1", "pong");
    assert_eq!(d.run(&["deploy", COUNTER, "--reason", "stub test"]).code, 0);
    let o = d.run(&[
        "grant",
        "counter",
        "http:127.0.0.1",
        "--reason",
        "stub test",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    for i in 0..2 {
        let answer = gateway_post(
            &d.http,
            &format!("/counter/s{i}/fetch-ok"),
            &format!("GET http://{target}/items/{i}"),
        );
        assert!(answer.contains("pong"), "{answer}");
    }

    // fetch-extra also GETs <url>/extra, which was never recorded.
    let toml = d.dir.join("stubs.toml");
    std::fs::write(
        &toml,
        format!(
            "[[stub]]\nmethod = \"GET\"\nurl_prefix = \"http://{target}/items/\"\n\
             headers = [[\"content-type\", \"text/plain\"]]\nbody = \"stubbed\"\n"
        ),
    )
    .unwrap();
    let extra = format!("{}/counter-fetch-extra.wasm", guests());
    let o = d.run(&[
        "--json",
        "propose",
        &extra,
        "--stub",
        toml.to_str().unwrap(),
        "--reason",
        "stub test",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    let proposal = o.json()["proposal"].clone();
    assert_eq!(proposal["summary"]["synthetic"], 2, "{proposal}");
    let id = proposal["id"].as_str().unwrap();
    let diff = d.run(&["--json", "diff", "show", id]).json();
    assert_eq!(diff["options"]["stubs"][0]["body"], "stubbed", "{diff}");
    assert!(diff.to_string().contains("200 stubbed"), "{diff}");
    let shown = d.run(&["diff", "show", id]);
    assert!(
        shown
            .stdout
            .contains(&format!("Stubs         GET http://{target}/items/ -> 200")),
        "{shown:?}"
    );

    // Without a rule the effect fails closed, also synthetic.
    let o = d.run(&["--json", "propose", &extra, "--reason", "stub test"]);
    let closed = o.json()["proposal"].clone();
    assert_eq!(closed["summary"]["synthetic"], 2, "{closed}");
    let diff = d
        .run(&["--json", "diff", "show", closed["id"].as_str().unwrap()])
        .json();
    assert_eq!(diff["options"]["stubs"], json!([]), "{diff}");
    assert!(diff.to_string().contains("replay: no recording"), "{diff}");

    let json_rules = d.dir.join("stubs.json");
    std::fs::write(
        &json_rules,
        format!(r#"[{{"url_prefix": "http://{target}/items/", "error": "timeout"}}]"#),
    )
    .unwrap();
    // The fork starts after the grant (its configuration allows the
    // target) and before the two requests, which the replay runs.
    let grant_lsn = d.run(&["--json", "grants", "list"]).json()["grants"][0]["lsn"]
        .as_u64()
        .unwrap()
        .to_string();
    let fork = d.run(&[
        "--json",
        "fork",
        "create",
        "--at",
        &grant_lsn,
        "--reason",
        "stub test",
    ]);
    let fork = fork.json()["fork"]["name"].as_str().unwrap().to_owned();
    let o = d.run(&["fork", "deploy", &fork, &extra, "--reason", "stub test"]);
    assert_eq!(o.code, 0, "{o:?}");
    let o = d.run(&[
        "--json",
        "replay",
        &fork,
        "--stub",
        json_rules.to_str().unwrap(),
        "--reason",
        "stub test",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.json()["summary"]["synthetic"], 2, "{o:?}");
    let diff = d.run(&["--json", "diff", "show", &fork]).json();
    assert_eq!(diff["options"]["stubs"][0]["error"], "timeout", "{diff}");

    std::fs::write(
        &json_rules,
        r#"[{"url_prefix": "http://a/", "error": "boom"}]"#,
    )
    .unwrap();
    let o = d.run(&[
        "replay",
        &fork,
        "--stub",
        json_rules.to_str().unwrap(),
        "--reason",
        "x",
    ]);
    assert_error(&o, "BAD_REQUEST");
    assert!(
        o.stderr.contains("network, timeout, too-large or denied"),
        "{o:?}"
    );
    std::fs::write(&toml, "[[stub]]\nurl = \"x\"\n").unwrap();
    let o = d.run(&[
        "propose",
        &extra,
        "--stub",
        toml.to_str().unwrap(),
        "--reason",
        "x",
    ]);
    assert_error(&o, "BAD_REQUEST");
    assert!(o.stderr.contains("is not a stub rules file"), "{o:?}");
}

/// The directory of the test guests.
fn guests() -> String {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/guests").to_owned()
}

/// M11 criterion 1 through the CLI against a daemon: `kronik watch` on a
/// promoted build that fails, under the default guards, prints the guard
/// as it fires, rolls back (a rollback deployment of the watched epoch)
/// and exits non-zero, as a rolled-back watch does.
#[test]
#[allow(clippy::disallowed_methods)] // the CLI waits in a thread while the test sends traffic
fn watch_rolls_back_a_failing_build_against_a_daemon() {
    const FAIL_GET: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/guests/counter-fail-get.wasm"
    );
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    assert_eq!(d.run(&["deploy", COUNTER, "--reason", "v1"]).code, 0);
    let send = |op: &str| d.run(&["send", "counter/a", op, "--reason", "traffic"]);
    for _ in 0..25 {
        assert_eq!(send("increment").code, 0);
    }
    let o = d.run(&["propose", FAIL_GET, "--reason", "get is broken"]);
    assert_eq!(o.code, 0, "{o:?}");
    let id = d.run(&["--json", "proposals", "list"]).json()["proposals"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let o = d.run(&["promote", &id, "--reason", "ship it"]);
    let first = o.stdout.lines().next().unwrap_or_default().to_owned();
    assert!(first.starts_with("Promoted proposal "), "{o:?}");
    let epoch = first.rsplit(' ').next().unwrap().to_owned();

    let (socket, http) = (d.socket(), d.http.clone());
    let watch = std::thread::spawn({
        let epoch = epoch.clone();
        move || {
            kronik(
                &socket,
                &[
                    "watch",
                    &epoch,
                    "--for",
                    "5m",
                    "--reason",
                    "watch the release",
                ],
                Some(&http),
            )
        }
    });
    d.wait_until("the watch to start", |d| {
        d.api("GET", "/v1/watches", Value::Null)["watches"]
            .as_array()
            .is_some_and(|w| !w.is_empty())
    });
    // 25 failing turns after the deployment: the default error-rate-up
    // guard needs 20 turns and 3 failures.
    for _ in 0..25 {
        send("get");
    }
    let o = watch.join().unwrap();
    assert_eq!(o.code, 1, "a rolled-back watch exits 1: {o:?}\n{}", d.log());
    assert!(o.stdout.contains(": rolled_back\n"), "{o:?}");
    assert!(
        o.stdout
            .contains("Fired         error-rate-up (rollback): rolled_back at lsn "),
        "{o:?}"
    );
    let v = d.run(&["--json", "deployments", "list"]).json();
    let last = v["deployments"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["cause"], "rollback", "{v}");
    assert_eq!(last["token_id"], "kronik", "{v}");
    assert_eq!(
        last["kinds"], v["deployments"][0]["kinds"],
        "back to the code before epoch {epoch}: {v}"
    );
}

/// M12: `kronik stubs set` and `kronik simulators list` against a daemon:
/// a target's simulators are written as history and listed (text and
/// --json); a rule off the target is refused with BAD_REQUEST.
#[test]
fn stubs_set_and_simulators_list_against_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    let rules = d.dir.join("rules.toml");
    std::fs::write(
        &rules,
        "neighbor = true\n\n[[stub]]\nmethod = \"GET\"\nurl_prefix = \"https://api.example.com/v1/\"\nbody = \"stubbed\"\n",
    )
    .unwrap();
    let rules_arg = rules.to_str().unwrap();

    let o = d.run(&[
        "stubs",
        "set",
        "http:api.example.com",
        rules_arg,
        "--reason",
        "test",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        o.stdout
            .starts_with("http:api.example.com now has 1 stub rule, neighbor (epoch "),
        "{o:?}"
    );
    assert!(o.stdout.contains("kronik simulators list"), "{o:?}");

    let o = d.run(&["simulators", "list"]);
    assert_eq!(o.code, 0, "{o:?}");
    for want in [
        "SIMULATOR",
        "fail-closed",
        "placeholder",
        "TARGET",
        "http:api.example.com",
        "test",
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let v = d.run(&["--json", "simulators", "list"]).json();
    let t = &v["targets"][0];
    assert_eq!(
        (&t["target"], &t["stubs"], &t["neighbor"], &t["model"]),
        (
            &json!("http:api.example.com"),
            &json!(1),
            &json!(true),
            &json!(false)
        ),
        "{v}"
    );

    // A stub whose URL is not on the target is refused, and nothing is written.
    std::fs::write(
        &rules,
        "[[stub]]\nurl_prefix = \"https://elsewhere.example.com/\"\nbody = \"x\"\n",
    )
    .unwrap();
    let o = d.run(&[
        "stubs",
        "set",
        "http:api.example.com",
        rules_arg,
        "--reason",
        "test",
    ]);
    assert_error(&o, "BAD_REQUEST");
    let v = d.run(&["--json", "simulators", "list"]).json();
    assert_eq!(v["targets"][0]["stubs"], 1, "{v}");
}

/// M13: `kronik rollback --by-replay` end to end: the rebase proposal (dry
/// run, then for real), approval, and the switch back to the old code's
/// state (docs/design/m13-rebase.md).
#[test]
fn rollback_by_replay_against_a_daemon() {
    let (target, _) = common::http_target("127.0.0.1", "pong");
    let dir = tempfile::tempdir().unwrap();
    let d = Daemon::start(dir.path());
    assert_eq!(
        d.run(&["deploy", COUNTER, "--reason", "first deploy"]).code,
        0
    );
    let o = d.run(&["grant", "counter", "http:127.0.0.1", "--reason", "fetch"]);
    assert_eq!(o.code, 0, "{o:?}");
    let quiet = d.dir.join("quiet.toml");
    std::fs::write(
        &quiet,
        "[[rule]]\nname = \"quiet\"\nwhen = \"false\"\naction = \"allow\"\n",
    )
    .unwrap();
    let o = d.run(&[
        "policy",
        "set",
        quiet.to_str().unwrap(),
        "--reason",
        "quiet",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
    for _ in 0..2 {
        assert_eq!(
            d.run(&["send", "counter/a", "increment", "--reason", "t"])
                .code,
            0
        );
    }
    let fetch = |i: u32| {
        let text = format!("POST http://{target}/v1/charges/{i}\n\namount=1");
        let o = d.run(&[
            "send",
            "counter/pay",
            "fetch-ok",
            "--text",
            &text,
            "--reason",
            "pay",
        ]);
        assert_eq!(o.code, 0, "{o:?}");
    };
    fetch(0);

    // The schema-1 build migrates and also GETs <url>/extra.
    let schema1 = format!("{}/counter-schema1-extra.wasm", guests());
    let o = d.run(&["--json", "propose", &schema1, "--reason", "schema 1"]);
    let id = o.json()["proposal"]["id"].as_str().unwrap().to_owned();
    let o = d.run(&["--json", "promote", &id, "--reason", "ship it"]);
    let epoch = o.json()["deployment"]["epoch"]
        .as_u64()
        .unwrap()
        .to_string();
    let o = d.run(&["send", "counter/a", "increment", "--reason", "t"]);
    assert_eq!(reply(&o), "3", "{o:?}");
    fetch(1);

    let refused = d.run(&["rollback", &epoch, "--reason", "undo the schema change"]);
    assert_error(&refused, "ROLLBACK_SCHEMA_CHANGED");
    let explanation = d.run(&["explain", "ROLLBACK_SCHEMA_CHANGED"]);
    for advice in [&refused.stderr, &explanation.stdout] {
        for want in [
            "--by-replay",
            "`propose`",
            "`pii:read`",
            "`read`",
            "kronik approve",
            "kronik promote",
            "more than one shard",
        ] {
            assert!(advice.contains(want), "missing {want}: {advice}");
        }
    }

    // A dry run writes nothing; the rebase proposal shows the irreversible
    // effect and the next commands.
    let cmd = [
        "rollback",
        &epoch,
        "--by-replay",
        "--reason",
        "undo the schema change",
    ];
    let o = d.run(&[&cmd[..], &["--dry-run"]].concat());
    assert!(
        o.stdout.starts_with(&format!(
            "Dry run: epoch {epoch} can be rolled back by replay from lsn "
        )) && o.stdout.contains("; nothing was written\n"),
        "{o:?}"
    );
    assert!(
        o.stdout
            .contains("\nIrreversible  1 external effects of the rolled-back code\n"),
        "{o:?}"
    );
    assert!(
        o.stdout.contains(&format!(
            "Next     kronik rollback {epoch} --by-replay --reason 'undo the schema change'\n"
        )),
        "{o:?}"
    );
    let o = d.run(&cmd);
    assert_eq!(o.code, 0, "{o:?}");
    let rid = o.stdout.split_whitespace().nth(2).unwrap().to_owned();
    assert!(rid.starts_with("r-"), "{o:?}");
    let v = d.run(&["--json", "proposals", "show", &rid]).json();
    let hash = v["diff_hash"].as_str().unwrap();
    let approve = format!("         kronik approve {rid} --diff-hash {hash} --reason \"...\"\n");
    let promote = format!(
        "         kronik promote {rid} --reason \"...\"   (switches main's state and code)\n"
    );
    let check_next = |out: &Out, approval: &str| {
        assert_eq!(out.code, 0, "{out:?}");
        let expected =
            format!("\nPolicy   ALLOW\nNext     kronik diff show {rid} --md\n{approval}{promote}");
        assert!(out.stdout.contains(&expected), "{expected}: {out:?}");
    };
    check_next(&o, &approve);
    for want in [
        format!("Rebase proposal {rid} rolls back epoch {epoch}: replayed main since lsn "),
        "\n  Irreversible  1 external effect of the rolled-back code the old code would not \
         have made (cannot be undone)\n"
            .to_owned(),
        "                http.fetch GET 127.0.0.1/v1/charges/{}/extra (ok, replay-safe) in main:"
            .to_owned(),
    ] {
        assert!(o.stdout.contains(&want), "{want}: {o:?}");
    }
    assert_eq!(v["rebase"]["rolled_back_epoch"].to_string(), epoch, "{v}");
    let check_status = |approval: &str| {
        for [noun, verb] in [
            ["proposal", "status"],
            ["proposals", "show"],
            ["proposal", "wait"],
        ] {
            check_next(&d.run(&[noun, verb, &rid]), approval);
        }
    };
    check_status(&approve);

    // The switch needs an approval; then main runs the old code on the old
    // code's state.
    assert_error(
        &d.run(&["promote", &rid, "--reason", "undo"]),
        "APPROVAL_REQUIRED",
    );
    assert_eq!(d.run(&["approve", &rid, "--reason", "read it"]).code, 0);
    check_status("");
    let o = d.run(&["promote", &rid, "--reason", "undo"]);
    assert!(o.stdout.starts_with("Rebased main at lsn "), "{o:?}");
    for want in [
        ": the state is the old code's from lsn ",
        "\n  Code          counter b3:",
        " (schema 0)\n",
        "\n  Rebased       ",
        " replayed turns, verified through lsn ",
        "; 1 irreversible effect\n",
        &format!("Next     kronik diff show {rid} --md\n"),
    ] {
        assert!(o.stdout.contains(want), "{want}: {o:?}");
    }
    let o = d.run(&["send", "counter/a", "increment", "--reason", "t"]);
    assert_eq!(reply(&o), "4", "{o:?}");
    let v = d.run(&["--json", "actors", "inspect", "counter/a"]).json();
    let keys: Vec<&str> = v["state"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["n"], "no migrated key: {v}");
}
