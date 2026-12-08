//! Cluster members under the nonroot service (#1078), with the real binary:
//! `kronik cluster init` and `cluster join` run as root against data
//! directories that the service user owns, and two members run as
//! `kronik serve --rootless`, as that user.
//!
//! The binary runs in a mount namespace of its own in which `/etc` is a small
//! tree the test writes, with a `kronik` user (`support/played_user.rs`), so
//! nothing of the host's accounts changes; the daemons become that user with
//! `setpriv`, as the unit's `User=` makes them. The test needs root, `unshare`
//! and `setpriv`; elsewhere it says so and skips, or fails under
//! `KRONIK_FOREIGN_TESTS=require`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "support/played_user.rs"]
mod played_user;

use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use played_user::{OWNER, chown, mkdir, synthetic_etc};

/// Member 1's master key, which the joiner receives.
const KEY: &str = "5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de5a17c0de";

fn can_run() -> Option<String> {
    if !rustix::process::geteuid().is_root() {
        return Some(
            "cluster commands as root over the nonroot service's directory need root".into(),
        );
    }
    let namespace = Command::new("unshare")
        .args(["--mount", "--propagation", "private", "sh", "-c"])
        .arg("mount --bind /etc /etc && setpriv --version")
        .stdout(Stdio::null())
        .status();
    match namespace {
        Ok(status) if status.success() => None,
        _ => Some("a private mount namespace (unshare --mount) or setpriv is not available".into()),
    }
}

/// The test's directory, its `/etc`, and a path the binary is mounted at:
/// the service user cannot reach the test's build directory, under `/root`.
struct World {
    dir: tempfile::TempDir,
    etc: PathBuf,
    bin: PathBuf,
}

impl World {
    fn new() -> Option<World> {
        if let Some(why) = can_run() {
            assert!(
                std::env::var("KRONIK_FOREIGN_TESTS").as_deref() != Ok("require"),
                "KRONIK_FOREIGN_TESTS=require, but {why}"
            );
            eprintln!("skipped: {why}");
            return None;
        }
        let dir = tempfile::Builder::new()
            .prefix("kronik-cluster-nonroot-")
            .tempdir_in("/tmp")
            .unwrap();
        mkdir(dir.path(), 0o755);
        let world = World {
            etc: dir.path().join("etc"),
            bin: dir.path().join("kronik"),
            dir,
        };
        synthetic_etc(&world.etc);
        std::fs::write(&world.bin, b"").unwrap();
        std::fs::set_permissions(&world.bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        Some(world)
    }

    /// `kronik ARGS` in the world, as root, or as the service user.
    fn kronik(&self, as_owner: bool, args: &[&str]) -> Command {
        let mut command = Command::new("unshare");
        command
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("WORLD_ETC", &self.etc)
            .env("WORLD_BIN", &self.bin)
            .env("KRONIK_BIN", env!("CARGO_BIN_EXE_kronik"))
            .env("KRONIK_LOG", "info")
            .args(["--mount", "--propagation", "private", "sh", "-c"])
            .arg(
                r#"mount --bind "$WORLD_ETC" /etc && mount --bind "$KRONIK_BIN" "$WORLD_BIN" && exec "$0" "$@""#,
            );
        if as_owner {
            command.args([
                "setpriv",
                &format!("--reuid={OWNER}"),
                &format!("--regid={OWNER}"),
                "--clear-groups",
                "--",
            ]);
        }
        command.arg(&self.bin).args(args).stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = self.kronik(false, args).output().unwrap();
        assert!(out.status.success(), "kronik {args:?}: {}", text(&out));
        out
    }

    /// `kronik serve --rootless` for `member`, as the service user, with the
    /// key where its unit's credential would be.
    fn serve(&self, member: &Member) -> Daemon {
        let credentials = member.dir.join("credentials");
        mkdir(&credentials, 0o500);
        let credential = credentials.join("master-key");
        std::fs::copy(member.key(), &credential).unwrap();
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o400)).unwrap();
        chown(&credential, OWNER, OWNER);
        chown(&credentials, OWNER, OWNER);
        let log = member.dir.join("serve.log");
        let config = member.config();
        let child = self
            .kronik(
                true,
                &[
                    "serve",
                    "--rootless",
                    "--config",
                    config.to_str().unwrap(),
                    "--master-key-file",
                    credential.to_str().unwrap(),
                ],
            )
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap();
        Daemon { child, log }
    }

    /// `kronik cluster status` of `member`, once `ready` holds for it.
    fn status_until(
        &self,
        member: &Member,
        daemon: &mut Daemon,
        ready: impl Fn(&serde_json::Value) -> bool,
    ) -> serde_json::Value {
        let config = member.config();
        let args = ["cluster", "status", "--config", config.to_str().unwrap()];
        wait(daemon, || {
            let out = self.kronik(false, &args).output().unwrap();
            match serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                Ok(status) if ready(&status) => Ok(status),
                Ok(status) => Err(status.to_string()),
                Err(_) => Err(text(&out)),
            }
        })
    }
}

/// A member's files below its directory, as `serve --init --rootless` lays
/// them out: the data directory is the service user's, the key root's.
struct Member {
    dir: PathBuf,
    gateway: u16,
    admin: u16,
    cluster: u16,
}

impl Member {
    fn new(world: &World, name: &str) -> Member {
        let member = Member {
            dir: world.dir.path().join(name),
            gateway: common::free_port(),
            admin: common::free_port(),
            cluster: common::free_port(),
        };
        mkdir(&member.dir, 0o755);
        mkdir(&member.data(), 0o700);
        chown(&member.data(), OWNER, OWNER);
        // The unit's runtime directory: the API socket, the foreign runtime.
        mkdir(&member.run(), 0o750);
        chown(&member.run(), OWNER, OWNER);
        mkdir(member.key().parent().unwrap(), 0o700);
        std::fs::write(
            member.config(),
            format!(
                "[server]\ndata_dir = {:?}\napi_socket = {:?}\nhttp_listen = \"127.0.0.1:{}\"\n\
                 admin_listen = \"127.0.0.1:{}\"\n\n[log]\ndisk_reserve = \"0B\"\n\n\
                 [keys]\nmaster_key_file = {:?}\n\n[foreign]\nrun_dir = {:?}\n",
                member.data(),
                member.socket(),
                member.gateway,
                member.admin,
                member.key(),
                member.run(),
            ),
        )
        .unwrap();
        member
    }

    fn data(&self) -> PathBuf {
        self.dir.join("data")
    }

    fn run(&self) -> PathBuf {
        self.dir.join("run")
    }

    fn socket(&self) -> PathBuf {
        self.run().join("api.sock")
    }

    fn key(&self) -> PathBuf {
        self.dir.join("etc-kronik/master.key")
    }

    fn config(&self) -> PathBuf {
        self.dir.join("kronik.toml")
    }

    fn advertise(&self) -> String {
        format!("127.0.0.1:{}", self.cluster)
    }

    /// `cluster init` or `cluster join` arguments for this member.
    fn args<'a>(&'a self, command: &'a str, config: &'a str, address: &'a str) -> Vec<&'a str> {
        vec![
            "cluster",
            command,
            "--config",
            config,
            "--advertise",
            address,
            "--listen",
            address,
            "--reason",
            "a nonroot member",
        ]
    }
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

/// Polls `check` until it gives a value, for up to 120 s, while `daemon`
/// runs.
fn wait<T>(daemon: &mut Daemon, check: impl Fn() -> Result<T, String>) -> T {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = daemon.child.try_wait().unwrap() {
            panic!("the daemon exited ({status}): {}", daemon.log());
        }
        match check() {
            Ok(value) => return value,
            Err(last) => assert!(
                Instant::now() < deadline,
                "not ready within 120 s: {last}\n{}",
                daemon.log()
            ),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Waits until `member`'s API socket answers `GET /v1/health`: its node
/// serves.
fn serving(member: &Member, daemon: &mut Daemon) {
    wait(daemon, || {
        let api =
            std::os::unix::net::UnixStream::connect(member.socket()).map_err(|e| e.to_string())?;
        api.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let answer = ask(api, "/v1/health");
        answer
            .starts_with("HTTP/1.1 200")
            .then_some(())
            .ok_or(answer)
    });
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Everything in `dir` that is not the service user's, without following a
/// link.
fn not_the_owners(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(path) = todo.pop() {
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if (meta.uid(), meta.gid()) != (OWNER, OWNER) {
            found.push(format!("{} {}:{}", path.display(), meta.uid(), meta.gid()));
        }
        if meta.is_dir() {
            todo.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        }
    }
    found
}

/// One HTTP/1.1 request over `stream`; the whole answer, which must come
/// within 10 s.
fn ask(mut stream: impl std::io::Read + std::io::Write, path: &str) -> String {
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: kronik\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

fn leader(status: &serde_json::Value) -> Option<u64> {
    status["metadata"]["leader_member_id"].as_u64()
}

#[test]
fn nonroot_members_form_a_cluster_and_root_writes_nothing_of_its_own_in_their_directories() {
    let Some(world) = World::new() else {
        return;
    };
    let one = Member::new(&world, "one");
    let two = Member::new(&world, "two");
    std::fs::write(one.key(), format!("{KEY}\n")).unwrap();
    std::fs::set_permissions(one.key(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let (one_config, two_config) = (
        one.config().display().to_string(),
        two.config().display().to_string(),
    );
    let (one_address, two_address) = (one.advertise(), two.advertise());

    // `cluster init` as root writes the member's files, and with shards the
    // log, as the data directory's owner.
    let mut init = one.args("init", &one_config, &one_address);
    init.extend(["--shards", "2"]);
    world.run(&init);
    assert_eq!(not_the_owners(&one.data()), Vec::<String>::new());
    assert!(one.data().join("cluster/member.json").exists());

    let mut first = world.serve(&one);
    world.status_until(&one, &mut first, |s| leader(s) == Some(1));
    serving(&one, &mut first);
    let pid = first.child.id();
    let uid = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(
        uid.lines().any(|l| l
            .split_whitespace()
            .eq(["Uid:", "64999", "64999", "64999", "64999"])),
        "{uid}"
    );

    // `cluster join` as root: the key where root alone controls it, the
    // member's files as the data directory's owner.
    let token = world.run(&["cluster", "token", "--config", &one_config]);
    let token = String::from_utf8(token.stdout).unwrap();
    let mut join = two.args("join", &two_config, &two_address);
    join.push(token.trim());
    world.run(&join);
    assert_eq!(not_the_owners(&two.data()), Vec::<String>::new());
    let key = std::fs::metadata(two.key()).unwrap();
    assert_eq!((key.uid(), key.gid(), key.mode() & 0o777), (0, 0, 0o600));
    assert_eq!(std::fs::read_to_string(two.key()).unwrap().trim(), KEY);

    // Member 2 follows shard 0 under `serve --rootless`.
    let mut second = world.serve(&two);
    world.status_until(&two, &mut second, |s| {
        leader(s) == Some(1)
            && s["members"]
                .as_array()
                .is_some_and(|m| m.len() == 2 && m.iter().all(|m| m["persisted_phase"] == "ACTIVE"))
    });
    // Its gateway, on the listener bound before it gave up its privileges,
    // forwards to the leader's, which has no route for the path.
    let gateway = std::net::TcpStream::connect(("127.0.0.1", two.gateway)).unwrap();
    gateway
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let answer = ask(gateway, "/nowhere");
    assert!(
        answer.starts_with("HTTP/1.1 404") && answer.contains("ROUTE_NOT_FOUND"),
        "{answer}\n{}",
        second.log()
    );
    // Its API socket, which the acceptor holds from the start, answers at
    // once that the API is the leader's, as a root follower without a
    // socket refuses at once; its admin listener closes the connection.
    let api = std::os::unix::net::UnixStream::connect(two.socket()).unwrap();
    api.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let answer = ask(api, "/v1/health");
    assert!(
        answer.starts_with("HTTP/1.1 503") && answer.contains("NOT_LEADER"),
        "{answer}\n{}",
        second.log()
    );
    let mut admin = std::net::TcpStream::connect(("127.0.0.1", two.admin)).unwrap();
    admin
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut rest = Vec::new();
    assert_eq!(admin.read_to_end(&mut rest).unwrap(), 0);
    assert_eq!(not_the_owners(&one.data()), Vec::<String>::new());
    assert_eq!(not_the_owners(&two.data()), Vec::<String>::new());
}
