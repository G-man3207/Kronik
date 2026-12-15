//! Members of the real binary on this machine that leave and join again. A
//! member whose data directory was emptied joins again from the same
//! address with a fresh id (#1869), and receives the log from the leader
//! that had matched the old one (#1184). A member that leaves is told so
//! once every shard has taken it out (#1190).

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const KEY_HEX: &str = "c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25c1a57e25";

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

    fn cluster(&self, args: &[&str]) -> Command {
        let mut command = common::command();
        command.arg("cluster").arg(args[0]).arg("--config");
        command.arg(self.dir.join("kronik.toml")).args(&args[1..]);
        command
    }

    fn try_enter(&self, command: &str, arguments: &[&str]) -> common::Out {
        let mut args = vec![command, "--advertise", &self.address];
        args.extend(["--listen", &self.address, "--reason", "a test member"]);
        args.extend(arguments);
        common::Out::from(self.cluster(&args).output().unwrap())
    }

    fn enter(&self, command: &str, arguments: &[&str]) -> common::Out {
        let out = self.try_enter(command, arguments);
        assert_eq!(out.code, 0, "cluster {command}: {out:?}");
        out
    }

    fn join(&self, leader: &Member) {
        let token = common::Out::from(leader.cluster(&["token"]).output().unwrap());
        assert_eq!(token.code, 0, "cluster token: {token:?}");
        self.enter("join", &[token.stdout.trim()]);
    }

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

    fn status(&self) -> Result<Value, String> {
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

fn until<T>(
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

fn held(status: &Value) -> Result<u64, String> {
    status["metadata_durable_index"]
        .as_u64()
        .ok_or_else(|| status.to_string())
}

/// How far a member is behind shard 0's commit, as the leader reports it.
fn lag_of(status: &Value, id: u64) -> Result<u64, String> {
    status["members"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|m| m["member_id"] == id)
        .and_then(|m| m["metadata_lag"].as_u64())
        .ok_or_else(|| status.to_string())
}

fn init(members: &mut [Member], shards: &str) {
    std::fs::write(
        members[0].dir.join("keys/master.key"),
        format!("{KEY_HEX}\n"),
    )
    .unwrap();
    members[0].enter("init", &["--shards", shards]);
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
/// member 1 initializes the cluster and the others join.
fn three_members(root: &Path, shards: &str) -> [Member; 3] {
    let mut members = ["one", "two", "three"].map(|name| Member::new(root, name));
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

fn root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("kronik-cluster-rejoin-")
        .tempdir_in("/var/tmp")
        .unwrap()
}

/// #1739: keep the learner offline until the only voter is marked removed.
/// The voter has to promote it before it can hand over shard 0. As the
/// service manager would, `until` restarts the old leader after the transfer.
#[test]
fn a_sole_voter_leaves_once_its_learner_takes_over_and_removes_it() {
    let root = root();
    let mut members = ["one", "two"].map(|name| Member::new(root.path(), name));
    init(&mut members, "1");
    members[1].join(&members[0]);
    let mut leave = members[0].cluster(&["leave", "--reason", "the first member leaves"]);
    let leaving = std::thread::spawn(move || common::Out::from(leave.output().unwrap()));
    until(&mut members, "member 1 is leaving", |members| {
        assert!(!leaving.is_finished(), "left without another voter");
        let status = members[0].status()?;
        let removed = status["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["member_id"] == 1 && m["persisted_phase"] == "REMOVED");
        if !removed {
            return Err(status.to_string());
        }
        let local = &status["metadata"]["local"];
        assert_eq!(local["voters"], serde_json::json!([1]));
        assert_eq!(local["learners"], serde_json::json!([2]));
        Ok(())
    });

    members[1].run();
    // Observe the step down during the transfer. Once removed, the old
    // member stops hearing heartbeats and can start a pre-vote.
    let mut stepped_down = false;
    until(&mut members, "the only voter hands over", |members| {
        let status = members[0].status()?;
        stepped_down |= status["metadata"]["local"]["role"] == "FOLLOWER";
        leaving
            .is_finished()
            .then_some(())
            .ok_or_else(|| status.to_string())
    });
    let out = leaving.join().unwrap();
    assert_eq!(out.code, 0, "cluster leave: {out:?}");
    assert!(stepped_down, "the departing voter never became a follower");
    let status = members[1].status().unwrap();
    let local = &status["metadata"]["local"];
    assert_eq!(local["role"], "LEADER", "{status}");
    assert_eq!(local["voters"], serde_json::json!([2]));
    assert_eq!(local["learners"], serde_json::json!([]));
    assert!(
        local["configuration_index"].as_u64().unwrap() <= local["commit_index"].as_u64().unwrap(),
        "leave returned before the removal committed: {status}"
    );
}

/// Wait for the four shards to settle on their preferred leaders before
/// asking members 2 or 3 to give up the shards they lead.
fn four_shards(root: &Path) -> [Member; 3] {
    let mut members = three_members(root, "4");
    until(
        &mut members,
        "the shards have their preferred leaders",
        |members| {
            let status = members[0].status()?;
            let shards = status["shards"]
                .as_array()
                .ok_or_else(|| status.to_string())?;
            let settled = shards.len() == 4
                && shards.iter().zip([1, 2, 3, 1]).all(|(g, leader)| {
                    g["local"]["voters"] == serde_json::json!([1, 2, 3])
                        && g["leader_member_id"] == leader
                });
            settled.then_some(()).ok_or_else(|| status.to_string())
        },
    );
    members
}

/// #1827: with every voter caught up, members 2 and 3 used to hand their
/// shards to each other forever. Both must hand them to member 1 instead.
#[test]
fn two_members_leave_while_each_leads_a_shard() {
    let root = root();
    let mut members = four_shards(root.path());
    let leaving = [1, 2].map(|i| {
        let mut leave = members[i].cluster(&["leave", "--reason", "two members leave"]);
        std::thread::spawn(move || common::Out::from(leave.output().unwrap()))
    });
    let status = until(&mut members, "both members leave", |members| {
        if leaving.iter().all(|leave| leave.is_finished()) {
            members[0].status()
        } else {
            Err(members[0].status()?.to_string())
        }
    });
    for leave in leaving {
        let out = leave.join().unwrap();
        assert_eq!(out.code, 0, "cluster leave: {out:?}");
    }

    let shards = status["shards"].as_array().unwrap();
    assert_eq!(shards.len(), 4);
    for shard in shards {
        let local = &shard["local"];
        assert_eq!(local["role"], "LEADER", "{shard}");
        assert_eq!(local["voters"], serde_json::json!([1]), "{shard}");
        assert_eq!(local["learners"], serde_json::json!([]), "{shard}");
        assert!(
            local["configuration_index"].as_u64().unwrap()
                <= local["commit_index"].as_u64().unwrap(),
            "leave returned before the removal committed: {shard}"
        );
    }
}

/// A member that leaves no longer hears shard 0's leader once shard 0 has
/// taken it out, which comes before the shards it led have: `leave` asks the
/// others which shards still have it, returns, and does not give up after
/// three minutes saying that the member is still in some shard (#1190).
#[test]
fn a_member_that_leaves_is_told_once_every_shard_took_it_out() {
    let root = root();
    let mut members = four_shards(root.path());
    // #1196: the dry run names the shards that have member 3 and the one it
    // leads, and changes nothing.
    let mut plan = members[2].cluster(&["leave", "--reason", "plan", "--dry-run"]);
    let plan = common::Out::from(plan.output().unwrap());
    assert_eq!(plan.code, 0, "cluster leave --dry-run: {plan:?}");
    assert!(
        plan.stdout.contains("\nin        4 shards: 0-3\n"),
        "{plan:?}"
    );
    assert!(
        plan.stdout
            .contains("\nleads     1 shard, handed over first: 2\n"),
        "{plan:?}"
    );
    let started = Instant::now();
    let mut leave = members[2].cluster(&["leave", "--reason", "a test member leaves"]);
    let out = common::Out::from(leave.output().unwrap());
    assert_eq!(out.code, 0, "cluster leave: {out:?}");
    assert!(out.stdout.contains("member 3 left cluster"), "{out:?}");
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "leave took {:?}",
        started.elapsed()
    );
    members[2].kill();
    until(
        &mut members,
        "members 1 and 2 hold every shard",
        |members| {
            let status = members[0].status()?;
            let removed = status["members"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|m| m["member_id"] == 3 && m["persisted_phase"] == "REMOVED");
            let shards = status["shards"].as_array().into_iter().flatten();
            let mut voters = shards.map(|g| &g["local"]["voters"]);
            (removed
                && voters.all(|v| *v == serde_json::json!([1, 2]))
                && status["metadata"]["under_replicated"] == false)
                .then_some(())
                .ok_or_else(|| status.to_string())
        },
    );
    // #1196: each membership command is a line of the audit, with its reason.
    let socket = members[0].dir.join("api.sock");
    let (code, page) =
        common::try_api(&socket, "GET", "/v1/audit?limit=1000", &Value::Null, None).unwrap();
    assert_eq!(code, 200, "{page}");
    let lines = page["lines"].as_array().unwrap();
    let membership: Vec<(&str, &str, u64)> = lines
        .iter()
        .filter(|l| l["kind"] == "cluster_member")
        .map(|l| {
            let action = l["action"].as_str().unwrap();
            let reason = l["reason"].as_str().unwrap();
            (action, reason, l["details"]["node"].as_u64().unwrap())
        })
        .collect();
    assert_eq!(
        membership,
        [
            ("cluster.init", "a test member", 1),
            ("cluster.join", "a test member", 2),
            ("cluster.join", "a test member", 3),
            ("cluster.leave", "a test member leaves", 3),
        ],
        "{page}"
    );
}

#[test]
fn a_member_that_joins_again_from_an_emptied_directory_gets_the_log() {
    let root = root();
    // Lose the leader of shard 2, not just a follower of shard 0.
    let mut members = four_shards(root.path());
    let (before, term) = until(&mut members, "member 3 has the log", |members| {
        let (leader, third) = (members[0].status()?, members[2].status()?);
        let (held_l, held_3) = (held(&leader)?, held(&third)?);
        let term = leader["metadata"]["local"]["term"].as_u64().unwrap_or(0);
        let who = leader["metadata"]["leader_member_id"].as_u64();
        (held_l > 0 && held_l == held_3 && who == Some(1))
            .then_some((held_l, term))
            .ok_or_else(|| format!("leader {held_l} member {who:?}, member 3 {held_3}"))
    });

    let leave = |node| ["leave", "--lost", node, "--reason", "lost disk"];
    for (caller, id, why) in [
        (0, "1", "this member"),
        (0, "99", "unknown"),
        (0, "3", "recently active"),
        (1, "3", "leader of shard 0"),
    ] {
        let out = common::Out::from(members[caller].cluster(&leave(id)).output().unwrap());
        assert_ne!(out.code, 0, "{out:?}");
        assert!(out.stderr.contains(why), "{out:?}");
    }

    members[2].kill();
    let data = members[2].dir.join("data");
    std::fs::remove_dir_all(&data).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    let token = common::Out::from(members[0].cluster(&["token"]).output().unwrap());
    assert_eq!(token.code, 0, "cluster token: {token:?}");
    // A join token cannot take over a voter, even if it is offline.
    let refused = members[2].try_enter("join", &[token.stdout.trim()]);
    assert_ne!(refused.code, 0, "{refused:?}");
    assert!(refused.stderr.contains("member 3"), "{refused:?}");
    assert!(!data.join("cluster/member.json").exists());

    let mut plan = members[0].cluster(&leave("3"));
    let plan = common::Out::from(plan.arg("--dry-run").output().unwrap());
    assert_eq!(plan.code, 0, "{plan:?}");
    assert!(plan.stdout.contains("lost member 3"), "{plan:?}");
    until(
        &mut members,
        "the leader stops hearing member 3",
        |members| {
            let status = members[0].status()?;
            let third = &status["members"][2];
            assert_eq!(third["persisted_phase"], "ACTIVE", "{status}");
            (third["live"] == false)
                .then_some(())
                .ok_or_else(|| status.to_string())
        },
    );
    // A retry after a lost reply must also confirm removal, not append a
    // second retirement or affect another member at the address.
    for _ in 0..2 {
        let out = common::Out::from(members[0].cluster(&leave("3")).output().unwrap());
        assert_eq!(out.code, 0, "{out:?}");
    }
    let socket = members[0].dir.join("api.sock");
    let (code, page) =
        common::try_api(&socket, "GET", "/v1/audit?limit=1000", &Value::Null, None).unwrap();
    assert_eq!(code, 200, "{page}");
    let mut leaves = page["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["action"] == "cluster.leave");
    let line = leaves.next().unwrap();
    assert_eq!(line["details"]["node"], 3);
    assert_eq!(line["reason"], "lost disk");
    assert!(leaves.next().is_none());
    let joined = members[2].enter("join", &[token.stdout.trim()]);
    assert!(joined.stdout.contains("as member 4"), "{joined:?}");
    let status = members[0].status().unwrap();
    let local = &status["metadata"]["local"];
    assert_eq!(local["voters"], serde_json::json!([1, 2]), "{status}");
    assert_eq!(local["learners"], serde_json::json!([4]), "{status}");
    assert_eq!(status["members"][2]["persisted_phase"], "REMOVED");
    members[2].run();

    let mut low_lag = 0u32;
    until(&mut members, "member 4 has the log again", |members| {
        let leader = members[0].status()?;
        let third = members[2].status()?;
        let (held_l, held_4) = (held(&leader)?, held(&third)?);
        let commit = leader["metadata"]["local"]["commit_index"]
            .as_u64()
            .ok_or_else(|| leader.to_string())?;
        let lag = lag_of(&leader, 4)?;
        let who = leader["metadata"]["leader_member_id"].as_u64();
        let term_now = leader["metadata"]["local"]["term"].as_u64();
        if who != Some(1) || term_now != Some(term) {
            panic!("leader changed: member {who:?} term {term_now:?}, was member 1 term {term}");
        }
        // A new identity starts with no match. Its lag must not inherit
        // the old disk's acknowledged entries (#1184).
        if held_4.saturating_add(lag).saturating_add(1) < commit {
            low_lag += 1;
            if low_lag > 30 {
                panic!(
                    "lag {lag} is smaller than the entries member 4 lacks \
                     (commit {commit}, holds {held_4}, leader holds {held_l})"
                );
            }
        } else {
            low_lag = 0;
        }
        (held_l >= before && held_4 == held_l && lag == 0)
            .then_some(())
            .ok_or_else(|| {
                format!(
                    "leader {held_l} (was {before}), member 4 {held_4}, lag {lag}, commit {commit}"
                )
            })
    });

    // As in the recovery guide, check each shard on its own leader.
    until(&mut members, "member 4 votes on every shard", |members| {
        let mut ready = [false; 4];
        for member in members {
            let status = member.status()?;
            for shard in status["shards"].as_array().unwrap() {
                let local = &shard["local"];
                if local["role"] == "LEADER" {
                    ready[shard["shard_id"].as_u64().unwrap() as usize] = local["voters"]
                        == serde_json::json!([1, 2, 4])
                        && local["configuration_index"].as_u64().unwrap()
                            <= local["commit_index"].as_u64().unwrap()
                        && shard["under_replicated"] == false;
                }
            }
        }
        ready
            .into_iter()
            .all(|ok| ok)
            .then_some(())
            .ok_or_else(|| format!("ready shards: {ready:?}"))
    });
}
