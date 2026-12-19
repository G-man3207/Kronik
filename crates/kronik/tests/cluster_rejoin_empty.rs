//! Members of the real binary on this machine that leave and join again. A
//! member whose data directory was emptied joins again from the same
//! address with a fresh id (#1869), and receives the log from the leader
//! that had matched the old one (#1184). A member that leaves is told so
//! once every shard has taken it out (#1190).

// Test harness code: unwraps, std threads and std time are fine here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;
#[path = "support/members.rs"]
mod members;

use std::path::Path;
use std::time::{Duration, Instant};

use kronik_core::ids::{ActorRef, TurnId, shard_of};
use members::{Member, init, three_members, until};
use serde_json::{Value, json};

fn held(status: &Value) -> Result<u64, String> {
    status["metadata_durable_index"]
        .as_u64()
        .ok_or_else(|| status.to_string())
}

fn member_by_id(status: &Value, id: u64) -> Result<&Value, String> {
    status["members"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|m| m["member_id"] == id)
        .ok_or_else(|| status.to_string())
}

/// How far a member is behind shard 0's commit, as the leader reports it.
fn lag_of(status: &Value, id: u64) -> Result<u64, String> {
    member_by_id(status, id)?["metadata_lag"]
        .as_u64()
        .ok_or_else(|| status.to_string())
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
    let mut members = three_members(root, "4", "");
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

#[test]
fn a_member_whose_node_cannot_start_follows_that_shard_until_restart() {
    let root = root();
    let mut members = four_shards(root.path());
    let socket = members[0].dir.join("api.sock");
    let counter = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guests/counter.wasm");
    let deployed = common::command()
        .arg("--socket")
        .arg(&socket)
        .arg("deploy")
        .arg(counter)
        .args(["--reason", "test"])
        .output()
        .unwrap();
    assert!(deployed.status.success(), "{deployed:?}");
    let actor = (0..64)
        .map(|i| ActorRef::new("counter", format!("k{i}")).unwrap())
        .find(|a| shard_of(a, 4) == 1)
        .unwrap();
    let path = format!("/v1/actors/counter/{}/messages", actor.key);
    let send = || {
        let body = json!({"name": "increment", "reason": "test"});
        match common::try_api(&socket, "POST", &path, &body, None) {
            Some((200, reply)) => {
                let turn = TurnId::parse(reply["turn_id"].as_str().unwrap()).unwrap();
                assert_eq!(turn.shard, 1);
                Ok(turn.lsn)
            }
            other => Err(format!("send: {other:?}")),
        }
    };
    until(&mut members, "the preferred leader runs a turn", |_| send());
    members[1].kill();
    let branch = members[1].dir.join("data/shards/1/branches/main");
    for name in ["state.db-wal", "state.db-shm"] {
        let file = branch.join(name);
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
    let state = branch.join("state.db");
    assert!(state.is_file());
    std::fs::write(&state, [0xff; 4096]).unwrap();
    members[1].run();
    let log = members[1].dir.join("serve.log");
    let failure = "starting a shard's node failed";
    until(&mut members, "shard 1 fails to start on member 2", |_| {
        let text = std::fs::read_to_string(&log).unwrap();
        text.lines()
            .any(|l| l.contains(failure) && l.contains("shard=1") && l.contains("state.db"))
            .then_some(())
            .ok_or(text)
    });
    let failed = Instant::now();
    let (leader, term, lsn) = until(&mut members, "another member runs shard 1", |m| {
        let local = &m[1].status()?["shards"][1]["local"];
        let leader = local["leader_member_id"].as_u64().unwrap_or(0);
        if !matches!(leader, 1 | 3) || local["role"] != "FOLLOWER" {
            return Err(local.to_string());
        }
        Ok((leader, local["term"].as_u64().unwrap(), send()?))
    });
    let recovery = failed.elapsed();
    assert!(
        recovery < Duration::from_secs(15),
        "recovery took {recovery:?}"
    );
    until(&mut members, "member 2 replicates the turn", |m| {
        let local = &m[1].status()?["shards"][1]["local"];
        (local["commit_index"].as_u64().unwrap_or(0) >= lsn)
            .then_some(())
            .ok_or_else(|| local.to_string())
    });
    std::thread::sleep(Duration::from_secs(3));
    until(&mut members, "all members report the same leader", |m| {
        for member in m {
            let local = &member.status()?["shards"][1]["local"];
            assert_eq!(local["leader_member_id"], leader, "{local}");
            assert_eq!(local["term"], term, "{local}");
            assert_eq!(local["voters"], json!([1, 2, 3]), "{local}");
        }
        Ok(())
    });
    let text = std::fs::read_to_string(log).unwrap();
    assert_eq!(text.matches(failure).count(), 1, "{text}");
    assert!(text.contains("refusing leadership of this shard"), "{text}");
    members[1].kill();
    std::fs::remove_file(state).unwrap();
    members[1].run();
    until(&mut members, "the repaired member runs shard 1", |m| {
        let local = &m[1].status()?["shards"][1]["local"];
        if local["role"] != "LEADER" {
            return Err(local.to_string());
        }
        send()
    });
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
            assert_eq!(status["metadata"]["leader_member_id"], 1, "{status}");
            assert_eq!(status["local_member_id"], 1, "{status}");
            let third = member_by_id(&status, 3)?;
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
    until(&mut members, "both ids at the same address", |members| {
        let status = members[0].status()?;
        let retired = member_by_id(&status, 3)?;
        let replacement = member_by_id(&status, 4)?;
        assert_eq!(retired["persisted_phase"], "REMOVED", "{status}");
        assert_eq!(replacement["persisted_phase"], "JOINING", "{status}");
        assert_eq!(
            replacement["advertise"].as_str().unwrap(),
            retired["advertise"].as_str().unwrap()
        );
        let local = &status["metadata"]["local"];
        assert_eq!(local["voters"], serde_json::json!([1, 2]), "{status}");
        assert_eq!(local["learners"], serde_json::json!([4]), "{status}");
        Ok(())
    });
    members[2].run();

    let mut low_lag = 0u32;
    until(&mut members, "member 4 has the log again", |members| {
        let leader = members[0].status()?;
        let third = members[2].status()?;
        assert_eq!(third["local_member_id"], 4, "{third}");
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
                } else {
                    assert_eq!(shard.get("under_replicated"), Some(&Value::Null), "{shard}");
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
