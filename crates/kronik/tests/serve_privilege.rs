//! `kronik serve` without `--rootless` starts as it did before M21, for root
//! and for an ordinary user alike (developer and CI use): it makes no
//! acceptor process and sets no `no_new_privs`. `--rootless` is the nonroot
//! service, which the unit that `serve --init --rootless` writes asks for: it
//! refuses to run as root, and as an ordinary user it empties every capability
//! set and serves the API through an acceptor of its own.
//!
//! Whoever runs this test is who `serve` runs as, so each arm covers one
//! kind of host: the plain daemon (root on a developer's machine, an ordinary
//! user on a CI runner) always, `--rootless` as root for the refusal,
//! `--rootless` as an ordinary user for the nonroot service, and the plain
//! daemon as root over a data directory that is another user's.

// Test harness code: unwraps and std threads are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::Daemon;

/// `kronik serve` with every path in `dir`.
fn serve(dir: &Path, extra: &[&str]) -> Command {
    let mut c = Daemon::command(env!("CARGO_BIN_EXE_kronik"), dir, None);
    c.args(extra);
    c
}

impl Daemon {
    fn start(dir: &Path, extra: &[&str]) -> Daemon {
        Daemon::spawn(dir, serve(dir, extra))
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }
}

fn status_field(pid: u32, field: &str) -> String {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix(field))
        .unwrap_or_else(|| panic!("no {field} in /proc/{pid}/status"))
        .trim()
        .to_owned()
}

/// The processes whose parent is `pid` and that run the same program: a
/// forked helper of the daemon, not `runsc` or another tool it starts.
///
/// The daemon that has loaded its master key is not dumpable (no core dump can
/// carry the key, `protect_process` in kronik-privacy), and `/proc/<pid>/exe`
/// and `cmdline` are EACCES to the same uid once that is so, unless it has
/// CAP_SYS_PTRACE. That is why root can ask for the executable and an ordinary
/// runner cannot: fall back to the command name, which `/proc/<pid>/comm`
/// exposes to everyone and which a forked helper shares with its parent.
fn forked_children(pid: u32) -> Vec<u32> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok();
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&child| {
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{child}/stat")) else {
                return false;
            };
            // The command name may hold spaces and parentheses; the parent pid
            // is the second field after the last `)`.
            let ppid = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                .and_then(|p| p.parse::<u32>().ok());
            if ppid != Some(pid) {
                return false;
            }
            match &exe {
                Some(exe) => {
                    std::fs::read_link(format!("/proc/{child}/exe")).ok() == Some(exe.clone())
                }
                None => std::fs::read_to_string(format!("/proc/{child}/comm")).ok() == comm,
            }
        })
        .collect()
}

#[test]
fn serve_without_rootless_keeps_the_process_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(dir.path(), &[]);
    // No no_new_privs: the nonroot service sets it, a plain daemon never did.
    assert_eq!(
        status_field(daemon.pid(), "NoNewPrivs:"),
        "0",
        "{}",
        daemon.log()
    );
    // No acceptor: the daemon serves the API socket itself.
    assert!(forked_children(daemon.pid()).is_empty(), "{}", daemon.log());
    assert!(
        !daemon.log().contains("ROOTLESS_UNAVAILABLE"),
        "{}",
        daemon.log()
    );
}

/// Whether this run is root's. A test that needs it is skipped without it,
/// unless `KRONIK_FOREIGN_TESTS=require`.
fn runs_as_root() -> bool {
    let root = kronik_foreign::sys::is_root();
    if !root {
        assert!(
            std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
            "KRONIK_FOREIGN_TESTS=require, but showing this refusal needs root"
        );
        eprintln!("skipped: only root can show the refusal");
    }
    root
}

/// What `serve` in `dir` logs when it refuses to start.
fn refusal(dir: &Path, extra: &[&str]) -> String {
    // A file, not a pipe: a daemon that started despite the refusal may fork
    // an acceptor that inherits stderr, and a pipe would keep the read open
    // after the direct child is gone.
    let log = dir.join("serve.stderr");
    let mut child = serve(dir, extra)
        .stdout(Stdio::null())
        .stderr(Stdio::from(std::fs::File::create(&log).unwrap()))
        .spawn()
        .unwrap();
    // Bound the wait: a missing refusal would otherwise serve forever and
    // hang CI instead of failing it.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            panic!("serve {extra:?} did not refuse within 30 s: {text}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = child.wait().unwrap();
    assert!(!status.success(), "{status:?}");
    assert!(!dir.join("api.sock").exists());
    std::fs::read_to_string(&log).unwrap()
}

#[test]
fn serve_rootless_refuses_to_run_as_root() {
    if !runs_as_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let text = refusal(dir.path(), &["--rootless"]);
    assert!(text.contains("ROOTLESS_UNAVAILABLE"), "{text}");
    assert!(text.contains("unprivileged service user"), "{text}");
    assert!(!dir.path().join("data").exists());
}

/// #1905: the owner of a root daemon's data directory put a token store in it
/// that holds an admin token they know. The daemon names what is not root's,
/// one thing at a time, and touches nothing before all of it is. The token is
/// never taken.
#[test]
fn serve_refuses_a_token_store_that_another_user_planted() {
    use kronik_api::tokens::{Change, TokenStore, parse_scopes};
    use std::os::unix::fs::{MetadataExt as _, chown};
    if !runs_as_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let keys = data.join("keys");
    let planted = keys.join("tokens.db");
    let change = Change {
        wall_ms: 1,
        by: "unix:uid=65534",
        reason: "forged",
    };
    let (_, forged) = TokenStore::open_file(&planted)
        .unwrap()
        .create(
            "evil",
            parse_scopes(&["admin"]).unwrap(),
            [6; 32],
            &change,
            false,
        )
        .unwrap();
    for path in [&planted, &keys, &data] {
        chown(path, Some(65_534), Some(65_534)).unwrap();
    }
    for path in [&data, &keys, &planted] {
        let mode = std::fs::metadata(path).unwrap().mode() & 0o7777;
        let text = refusal(dir.path(), &[]);
        for says in [
            "BAD_REQUEST",
            &format!("{} ", path.display()),
            "uid 65534",
            &format!("mode {mode:04o}"),
        ] {
            assert!(text.contains(says), "{says:?} is not in: {text}");
        }
        assert!(!data.join("branches").exists(), "{text}");
        chown(path, Some(0), Some(0)).unwrap();
    }
    std::fs::remove_file(&planted).unwrap();
    let daemon = Daemon::start(dir.path(), &[]);
    let (status, answer) = common::try_api(
        &daemon.socket(),
        "GET",
        "/v1/tokens",
        &serde_json::Value::Null,
        forged.as_deref(),
    )
    .unwrap();
    assert_eq!(status, 401, "{answer}");
    assert_eq!(answer["error"]["code"], "UNAUTHENTICATED", "{answer}");
}

#[test]
fn serve_rootless_as_an_ordinary_user_drops_every_capability_and_forks_an_acceptor() {
    if kronik_foreign::sys::is_root() {
        eprintln!("skipped: root is refused (see above); the nonroot service needs a user");
        return;
    }
    if let Err(why) = kronik_foreign::sys::acceptor_view() {
        // A rootless container or a nested user namespace: the very case the
        // service refuses, which the daemon's own start would show.
        let dir = tempfile::tempdir().unwrap();
        let out = serve(dir.path(), &["--rootless"]).output().unwrap();
        assert!(!out.status.success(), "{out:?}");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("ROOTLESS_UNAVAILABLE"), "{text}");
        assert!(text.contains(&why.to_string()), "{text}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(dir.path(), &["--rootless"]);
    let pid = daemon.pid();
    let log = daemon.log();
    // Every capability set of the daemon is empty and it cannot gain any.
    for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        assert_eq!(
            status_field(pid, field),
            "0000000000000000",
            "{field} {log}"
        );
    }
    assert_eq!(status_field(pid, "NoNewPrivs:"), "1", "{log}");
    // One acceptor, with the same user, no capability and no new privileges.
    let acceptors = forked_children(pid);
    assert_eq!(acceptors.len(), 1, "{acceptors:?}\n{log}");
    let acceptor = acceptors[0];
    assert_eq!(
        status_field(acceptor, "CapEff:"),
        "0000000000000000",
        "{log}"
    );
    assert_eq!(status_field(acceptor, "NoNewPrivs:"), "1", "{log}");
    assert_eq!(
        status_field(acceptor, "Uid:"),
        status_field(pid, "Uid:"),
        "{log}"
    );
    // Without the pinned namespace foreign actors say so; Wasm actors run.
    assert!(log.contains("foreign actors are unavailable"), "{log}");
}
