//! Members of one cluster on this machine, each a process of the real binary.
//! [`until`] starts a member again when its daemon exits, as a service
//! manager would.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::common;

const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";

pub struct Member {
    pub dir: PathBuf,
    address: String,
    serve_args: Vec<String>,
    pub daemon: Option<Child>,
}

impl Member {
    pub fn new(root: &Path, name: &str) -> Member {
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
            serve_args: Vec::new(),
            daemon: None,
        }
    }

    pub fn cluster(&self, args: &[&str]) -> Command {
        let mut command = common::command();
        command.arg("cluster").arg(args[0]).arg("--config");
        command.arg(self.dir.join("kronik.toml")).args(&args[1..]);
        command
    }

    pub fn try_enter(&self, command: &str, arguments: &[&str]) -> common::Out {
        let mut args = vec![command, "--advertise", &self.address];
        args.extend(["--listen", &self.address, "--reason", "a test member"]);
        args.extend(arguments);
        common::Out::from(self.cluster(&args).output().unwrap())
    }

    pub fn enter(&self, command: &str, arguments: &[&str]) -> common::Out {
        let out = self.try_enter(command, arguments);
        assert_eq!(out.code, 0, "cluster {command}: {out:?}");
        out
    }

    pub fn join(&self, leader: &Member) {
        let token = common::Out::from(leader.cluster(&["token"]).output().unwrap());
        assert_eq!(token.code, 0, "cluster token: {token:?}");
        self.enter("join", &[token.stdout.trim()]);
    }

    pub fn run(&mut self) {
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
            .args(&self.serve_args)
            .env("KRONIK_LOG", "info")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.daemon = Some(child);
    }

    pub fn kill(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn status(&self) -> Result<Value, String> {
        let out = common::Out::from(self.cluster(&["status"]).output().unwrap());
        if out.code != 0 {
            return Err(format!("{out:?}"));
        }
        serde_json::from_str(&out.stdout).map_err(|_| format!("{out:?}"))
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        self.kill();
    }
}

pub fn until<T>(
    members: &mut [Member],
    what: &str,
    mut check: impl FnMut(&[Member]) -> Result<T, String>,
) -> T {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        for member in members.iter_mut() {
            if member.daemon.is_some() {
                member.run();
            }
        }
        match check(members) {
            Ok(value) => return value,
            Err(last) if Instant::now() > deadline => {
                for member in members.iter() {
                    let log = std::fs::read_to_string(member.dir.join("serve.log"));
                    eprintln!("{}:\n{}", member.dir.display(), log.unwrap_or_default());
                }
                panic!("{what}: not within 120 s: {last}");
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

pub fn init(members: &mut [Member], shards: &str) {
    init_with(members, &["--shards", shards]);
}

pub fn init_with(members: &mut [Member], args: &[&str]) {
    std::fs::write(
        members[0].dir.join("keys/master.key"),
        format!("{KEY_HEX}\n"),
    )
    .unwrap();
    members[0].enter("init", args);
    members[0].run();
    let socket = members[0].dir.join("api.sock");
    until(members, "member 1 serves", |_| {
        common::try_api(&socket, "GET", "/v1/health", &Value::Null, None)
            .filter(|a| a.0 == 200)
            .map(|_| ())
            .ok_or_else(|| "no answer".to_owned())
    });
}

/// Three members of `shards` shards, formed as the operations guide says:
/// member 1 initializes the cluster and the others join. The configuration
/// of each ends with `sections`.
pub fn three_members(root: &Path, shards: &str, sections: &str) -> [Member; 3] {
    three_members_with(root, shards, sections, &[])
}

pub fn three_members_with(
    root: &Path,
    shards: &str,
    sections: &str,
    serve_args: &[&str],
) -> [Member; 3] {
    let mut members = ["one", "two", "three"].map(|name| Member::new(root, name));
    for member in &mut members {
        member
            .serve_args
            .extend(serve_args.iter().map(|arg| arg.to_string()));
        let path = member.dir.join("kronik.toml");
        let config = std::fs::read_to_string(&path).unwrap();
        std::fs::write(path, config + sections).unwrap();
    }
    init(&mut members, shards);
    for joiner in 1..3 {
        members[joiner].join(&members[0]);
        members[joiner].run();
        until(&mut members, "the joiner votes", |members| {
            let status = members[0].status()?;
            let voters = status["members"].as_array().into_iter().flatten();
            let active = voters.filter(|m| m["persisted_phase"] == "ACTIVE").count();
            (active == joiner + 1)
                .then_some(())
                .ok_or_else(|| status.to_string())
        });
    }
    members
}
