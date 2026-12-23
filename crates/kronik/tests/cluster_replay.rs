#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test harness code"
)]

mod common;
#[path = "support/members.rs"]
mod members;
#[path = "../../kronik-sched/tests/common/revocable.rs"]
mod revocable;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use kronik_api::auth::Scope;
use kronik_api::tokens::TokenCopy;
use kronik_cluster::transport::{self, Identity};
use kronik_core::env::Env;
use kronik_core::ids::{ActorRef, TurnId, shard_of};
use kronik_fork::cluster::{ClusterHistory, Point, Start};
use kronik_fork::diff::{Mode, diff_hash};
use kronik_fork::privacy::ForkPrivacy;
use kronik_fork::replay::cluster::distributed::{PATH, Pool, Work};
use kronik_fork::{ForkKind, ReplayError};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_proto::sealables::input_sealed;
use kronik_runtime::{CodeStore, PoolSize, build_engine};
use members::{Member, three_members, three_members_with, until};
use serde_json::{Value, json};

fn identity(member: &Member) -> Arc<rustls::ClientConfig> {
    let read =
        |file: &str| std::fs::read_to_string(member.dir.join("data/cluster").join(file)).unwrap();
    transport::client_config(&Identity {
        ca: read("ca.pem"),
        cert: read("node.pem"),
        key: read("node.key"),
    })
    .unwrap()
}

fn guest(name: &str) -> Vec<u8> {
    let guests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guests");
    std::fs::read(guests.join(format!("{name}.wasm"))).unwrap()
}

fn counters(shard: u32) -> impl Iterator<Item = ActorRef> {
    (0..)
        .map(|i| ActorRef::new("counter", format!("k{i}")).unwrap())
        .filter(move |a| shard_of(a, 2) == shard)
}

fn inputs(members: &mut [Member]) -> (Value, [u64; 2]) {
    let socket = members[0].dir.join("api.sock");
    until(
        members,
        "the preferred leaders serve two replicated shards",
        |m| {
            let status = m[0].status()?;
            let ready = [0, 1].into_iter().all(|i| {
                let shard = &status["shards"][i];
                shard["leader_member_id"] == i + 1 && shard["local"]["voters"] == json!([1, 2, 3])
            });
            ready.then_some(()).ok_or_else(|| status.to_string())
        },
    );
    for (name, scopes) in [
        ("replayer", json!(["propose", "pii:read"])),
        ("masked", json!(["fork"])),
    ] {
        let token = json!({"name":name, "scopes":scopes, "reason":"test"});
        let (status, _) = common::try_api(&socket, "POST", "/v1/tokens", &token, None).unwrap();
        assert_eq!(status, 200);
    }
    let wasm = base64::engine::general_purpose::STANDARD.encode(guest("counter"));
    let deploy = json!({"wasm_base64":wasm, "reason":"test"});
    let (status, reply) =
        common::try_api(&socket, "POST", "/v1/deployments", &deploy, None).unwrap();
    assert_eq!(status, 200, "{reply}");
    let heads = [0, 1].map(|shard| {
        let actor = counters(shard).next().unwrap();
        let path = format!("/v1/actors/counter/{}/messages", actor.key);
        let input = json!({"name":"increment", "reason":"test"});
        until(
            members,
            "one increment on each shard",
            |_| match common::try_api(&socket, "POST", &path, &input, None) {
                Some((200, reply)) => {
                    let turn = TurnId::parse(reply["turn_id"].as_str().unwrap()).unwrap();
                    assert_eq!(turn.shard, shard);
                    Ok(turn.lsn)
                }
                other => Err(format!("send: {other:?}")),
            },
        )
    });
    (replicated(members, heads), heads)
}

fn replicated(members: &mut [Member], heads: [u64; 2]) -> Value {
    until(members, "both shards committed on all members", |m| {
        for member in m {
            let status = member.status()?;
            if status["metadata"]["leader_member_id"] != 1
                || heads.iter().enumerate().any(|(i, head)| {
                    status["shards"][i]["local"]["commit_index"]
                        .as_u64()
                        .unwrap_or(0)
                        < *head
                })
            {
                return Err(status.to_string());
            }
        }
        m[0].status()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_port_replays_the_same_proposal_on_one_or_several_members() {
    let root = tempfile::Builder::new()
        .prefix("kronik-replay-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut members = three_members(root.path(), "2", "");
    let (leader, heads) = inputs(&mut members);
    let env = Env::real(tokio::runtime::Handle::current());
    let data = members[0].dir.join("data");
    let history = ClusterHistory {
        env: &env,
        data: &data,
        cluster_id: leader["cluster_id"].as_str().unwrap(),
        shards: 2,
        pinned: &BTreeSet::new(),
        history: Duration::from_secs(7 * 86400),
        privacy: &ForkPrivacy::plain(),
        committed: &|s| heads.get(s as usize).copied(),
    };
    history
        .capture(Start::Window(86_400_000), Point::Head)
        .await
        .unwrap()
        .save(root.path())
        .unwrap();
    let code = CodeStore::new(build_engine(PoolSize::instances(8)).unwrap(), None).unwrap();
    code.add(&guest("counter")).unwrap();
    let (hash, program) = code.add(&guest("counter-step2")).unwrap();
    let proposal = ForkKind {
        hash,
        program,
        schema_version: 0,
    };
    let replay = history
        .reopen(root.path())
        .await
        .unwrap()
        .into_replay(
            "trial",
            &code,
            &[("counter".into(), proposal)],
            None,
            |_| None,
        )
        .unwrap();

    let tokens = Arc::new(TokenCopy::new(data.join("keys/tokens.db")));
    tokens.reload().unwrap();
    let owner = tokens
        .authority("replayer", Scope::Propose, revocable::lease())
        .unwrap();
    let term = leader["metadata"]["local"]["term"].as_u64().unwrap();
    let socket = members[0].dir.join("api.sock");
    let pool = Pool {
        env: &env,
        leader: 1,
        term,
        members: &[1],
        authority: &owner,
        current: &|| {
            common::try_api(&socket, "GET", "/v1/cluster/status", &Value::Null, None).is_some_and(
                |(code, status)| {
                    code == 200
                        && status["metadata"]["leader_member_id"] == 1
                        && status["metadata"]["local"]["term"] == term
                },
            )
        },
    };
    let addresses: BTreeMap<_, _> = leader["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["member_id"].as_u64().unwrap(),
                m["advertise"].as_str().unwrap(),
            )
        })
        .collect();
    let tls = identity(&members[0]);
    let received = Mutex::new(BTreeMap::new());
    let call = |id, body: Vec<u8>, client| {
        let address = addresses[&id];
        let received = &received;
        async move {
            let work = Work::decode(&body)?;
            let (status, reply) = transport::call(address, client, PATH, body.into())
                .await
                .unwrap();
            if status != 200 {
                return Err(ReplayError::Unavailable(format!("{status}: {reply:?}")));
            }
            assert_eq!(work.member(), id);
            if !work.shards().is_empty() {
                received.lock().unwrap().insert(id, work.shards().to_vec());
            }
            Ok(reply.to_vec())
        }
    };
    let rpc = |id, body| call(id, body, tls.clone());
    let one = replay
        .distributed(&pool, &code, Mode::Both, rpc)
        .await
        .unwrap();
    let workers = Pool {
        members: &[2, 3],
        ..pool
    };
    let two = replay
        .distributed(&workers, &code, Mode::Both, rpc)
        .await
        .unwrap();
    let placement = std::mem::take(&mut *received.lock().unwrap());
    assert_eq!(placement[&1], [0, 1]);
    let mut assigned = [placement[&2].as_slice(), placement[&3].as_slice()];
    assigned.sort_unstable();
    assert_eq!(assigned, [&[0][..], &[1][..]]);
    let (one, two, original, parallel) = (
        one.continuous.unwrap(),
        two.continuous.unwrap(),
        one.isolated.unwrap(),
        two.isolated.unwrap(),
    );
    assert_eq!(
        (one.len(), two.len(), original.len(), parallel.len()),
        (2, 2, 2, 2)
    );
    for (a, b) in one.iter().zip(&two) {
        assert_eq!(a.turns, b.turns);
        assert_eq!(a.store.state_hash().unwrap(), b.store.state_hash().unwrap());
        assert_eq!(b.turns.len(), 1);
        let outcome = b.turns[0].record.outcome.as_ref().unwrap();
        let Some(pb::outcome::Output::Reply(m)) = &outcome.output else {
            panic!("{outcome:?}")
        };
        assert_eq!(
            m.body.as_ref().unwrap().value,
            Some(pb::sealable::Value::Plain(b"2".to_vec()))
        );
    }
    for (a, b) in original.iter().zip(parallel) {
        assert_eq!(a.root, b.root);
        assert_eq!(a.shards, b.shards);
    }
    for (member, shards) in placement {
        eprintln!(
            "member {member} {}: replayed shards {shards:?}; turns and state match",
            addresses[&member]
        );
    }

    let target = Pool {
        members: &[3],
        ..workers
    };
    let wrong = identity(&members[1]);
    let result = replay
        .distributed(&target, &code, Mode::Continuous, |id, body| {
            call(id, body, wrong.clone())
        })
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
    let result = replay
        .distributed(&target, &code, Mode::Continuous, |_, body| rpc(2, body))
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
    let stale = Pool {
        term: term - 1,
        ..target
    };
    let result = replay
        .distributed(&stale, &code, Mode::Continuous, rpc)
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("409:")));
    let log = fs::read_to_string(members[2].dir.join("serve.log")).unwrap();
    assert!(
        log.lines().any(|line| line.contains("WARN")
            && line.contains("cannot confirm shard 0's leader")
            && line.contains("requested_term")
            && line.contains("local_term")),
        "{log}"
    );
    let masked = tokens
        .authority("masked", Scope::Fork, revocable::lease())
        .unwrap();
    let limited = Pool {
        authority: &masked,
        ..target
    };
    let result = replay
        .distributed(&limited, &code, Mode::Continuous, rpc)
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
    let (status, _) = common::try_api(
        &socket,
        "POST",
        "/v1/tokens/replayer/revoke",
        &json!({"reason":"test"}),
        None,
    )
    .unwrap();
    assert_eq!(status, 200);
    let result = replay
        .distributed(&pool, &code, Mode::Continuous, rpc)
        .await;
    assert!(matches!(result, Err(ReplayError::Unavailable(e)) if e.starts_with("403:")));
}

const STEP2: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-step2.wasm"
);
const BROKEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter-fail-get.wasm"
);

fn cli(socket: &Path, args: &[&str]) -> Command {
    let mut cmd = common::command();
    cmd.arg("--socket").arg(socket).arg("--json").args(args);
    cmd
}

/// Runs a command that must succeed. One that fails with `UNAVAILABLE` or
/// `NOT_LEADER` runs again, up to five times a second apart, as `kronik
/// explain` says to: on a busy runner a member can miss shard 0's leader for
/// an election timeout and refuse its part of a cluster replay (#2491). A
/// failure prints every member's log, which names the member's reason.
fn run(socket: &Path, args: &[&str]) -> Value {
    let mut tries = 0;
    loop {
        let out = common::Out::from(cli(socket, args).output().unwrap());
        if out.code == 0 {
            return out.json();
        }
        let code = serde_json::from_str::<Value>(&out.stdout)
            .ok()
            .and_then(|v| v["error"]["code"].as_str().map(str::to_owned));
        tries += 1;
        if tries < 5 && matches!(code.as_deref(), Some("UNAVAILABLE" | "NOT_LEADER")) {
            eprintln!("{args:?}: {code:?}, running it again");
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let root = socket.parent().and_then(Path::parent).unwrap();
        for member in fs::read_dir(root).unwrap().flatten() {
            let log = fs::read_to_string(member.path().join("serve.log")).unwrap_or_default();
            eprintln!("{}:\n{log}", member.path().display());
        }
        panic!("{args:?}: {out:?}");
    }
}

fn refused(socket: &Path, args: &[&str], code: &str) {
    let out = common::Out::from(cli(socket, args).output().unwrap());
    assert_eq!(out.code, 1, "{args:?}: {out:?}");
    let error = &out.json()["error"];
    assert_eq!(error["code"], code, "{args:?}: {out:?}");
    assert!(error["hint"].is_string(), "{out:?}");
    eprintln!("{code}: {}", error["message"]);
}

fn api(socket: &Path, method: &str, path: &str, body: Value) -> Value {
    let (code, answer) = common::try_api(socket, method, path, &body, None).unwrap();
    assert_eq!(code, 200, "{method} {path}: {answer}");
    answer
}

fn send(socket: &Path, actor: &ActorRef, name: &str, text: &str) -> Value {
    let body = json!({"name": name, "text": text, "reason": "traffic"});
    let turn = api(
        socket,
        "POST",
        &format!("/v1/actors/{actor}/messages"),
        body,
    );
    assert_eq!(turn["outcome"]["kind"], "committed", "{turn}");
    turn
}

fn ends(cluster: &Value, full: bool) -> [u64; 2] {
    let windows = cluster["windows"].as_array().unwrap();
    assert_eq!(windows.len(), 2, "{cluster}");
    [0, 1].map(|i| {
        let w = &windows[i];
        assert_eq!(w["shard"], i);
        let boundary = if full { "to_lsn" } else { "fork_lsn" };
        assert_eq!(w["verified_through_lsn"], w[boundary], "{cluster}");
        w["to_lsn"].as_u64().unwrap()
    })
}

fn fork_modes(socket: &Path, at: &str, heads: [u64; 2]) {
    let create = [
        "fork",
        "create",
        "--at",
        at,
        "--name",
        "trial",
        "--reason",
        "compare",
        "--dry-run",
    ];
    let dry = run(socket, &create);
    assert_eq!(run(socket, &["fork", "list"])["forks"], json!([]));
    let created = run(socket, &create[..create.len() - 1]);
    let cluster = &created["fork"]["cluster"];
    assert_eq!(dry["fork"]["cluster"], *cluster);
    ends(cluster, false);
    run(
        socket,
        &["fork", "deploy", "trial", STEP2, "--reason", "step by two"],
    );
    for (mode, sample, replayed) in [
        ("isolated", "50%", 1),
        ("continuous", "100%", 2),
        ("both", "100%", 2),
    ] {
        let replay = run(
            socket,
            &[
                "replay", "trial", "--mode", mode, "--sample", sample, "--reason", "compare",
            ],
        );
        let diff = run(socket, &["diff", "show", "trial"]);
        assert_eq!(diff["options"]["mode"], mode);
        assert!(diff["base"].get("shards").is_none());
        assert_eq!(diff["base"]["cluster"], replay["cluster"]);
        assert_eq!(diff["summary"], replay["summary"]);
        assert_eq!(replay["summary"]["root_inputs"], 2);
        assert_eq!(replay["summary"]["replayed"], replayed);
        let through = ends(&replay["cluster"], replayed == 2);
        assert!(through[0] >= heads[0] && through[1] >= heads[1]);
        eprintln!("replay {mode}: {replayed}/2 roots, {}", replay["cluster"]);
    }
}

fn privacy_cluster(root: &Path) -> [Member; 3] {
    let mut members = three_members_with(
        root,
        "2",
        "",
        &["--test-hold", "replay-reply", "--concurrency", "24"],
    );
    inputs(&mut members);
    let socket = members[0].dir.join("api.sock");
    run(&socket, &["privacy", "mode", "on", "--reason", "test"]);
    members
}

const PRIVATE_TEXT: &str = "private-replay-payload";

fn private_message(socket: &Path, shard: u32, name: &str, subject: &str) -> u64 {
    let actor = counters(shard).next().unwrap();
    let turn = api(
        socket,
        "POST",
        &format!("/v1/actors/{actor}/messages"),
        json!({"name":name, "text":PRIVATE_TEXT, "subject":subject, "reason":"test"}),
    );
    assert_eq!(turn["outcome"]["kind"], "committed", "{turn}");
    let id = TurnId::parse(turn["turn_id"].as_str().unwrap()).unwrap();
    assert_eq!(id.shard, shard);
    id.lsn
}

fn replayed(members: &mut [Member], worker: usize, id: &str) {
    let reached = members[worker].dir.join("data/test-hold-reached");
    until(members, "the member has replayed its assignment", |m| {
        fs::remove_file(&reached).map_err(|e| {
            let socket = m[0].dir.join("api.sock");
            let job = api(&socket, "GET", &format!("/v1/proposals/{id}"), Value::Null);
            assert_eq!(job["status"], "running", "no work on {reached:?}: {job}");
            e.to_string()
        })
    });
}

#[test]
fn sealed_proposals_match_on_one_and_three_members_before_and_after_erasure() {
    let root = tempfile::Builder::new()
        .prefix("kronik-replay-sealed-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut members = privacy_cluster(root.path());
    let socket = members[0].dir.join("api.sock");
    let subject = "user:replay-subject";
    let heads = [0, 1].map(|shard| {
        private_message(&socket, shard, "note", subject);
        private_message(&socket, shard, "increment", subject)
    });
    replicated(&mut members, heads);
    let records = common::log_records(&members[0].dir);
    let sealed = records
        .iter()
        .filter_map(Record::turn)
        .filter(|t| t.input.as_ref().is_some_and(input_sealed))
        .count();
    assert_eq!(sealed, 2);

    let wasm = base64::engine::general_purpose::STANDARD.encode(guest("counter-step2"));
    for erased in [false, true] {
        if erased {
            run(&socket, &["privacy", "erase", subject, "--reason", "test"]);
            let heads = leader_heads(&members);
            replicated(&mut members, heads);
        }
        for no_pii in [false, true] {
            let propose = |threads, dry_run: bool| {
                api(
                    &socket,
                    "POST",
                    "/v1/proposals",
                    json!({
                        "wasm_base64":[wasm], "mode":"both", "no_pii":no_pii,
                        "threads":threads, "dry_run":dry_run, "async":!dry_run, "reason":"test"
                    }),
                )
            };
            let one = &propose(1, true)["proposal"];
            for member in &members {
                fs::write(member.dir.join("data/test-hold-armed"), "").unwrap();
            }
            let job = propose(3, false);
            let id = job["proposal"]["id"].as_str().unwrap();
            for worker in 0..members.len() {
                replayed(&mut members, worker, id);
                fs::remove_file(members[worker].dir.join("data/test-hold-armed")).unwrap();
            }
            let three = run(&socket, &["proposal", "wait", id, "--timeout", "30s"]);
            assert_eq!(three["cluster"], one["cluster"]);
            assert_eq!(three["policy"], one["policy"]);
            let out = common::Out::from(cli(&socket, &["diff", "show", id]).output().unwrap());
            assert_eq!(out.code, 0, "{out:?}");
            assert_eq!(diff_hash(out.stdout.as_bytes()), three["diff_hash"]);
            let same_id = out.stdout.replace(id, one["id"].as_str().unwrap());
            assert_eq!(diff_hash(same_id.as_bytes()), one["diff_hash"]);
            let diff = out.json();
            assert_eq!(diff["options"]["no_pii"], no_pii);
            let summary = &diff["summary"];
            assert_eq!(summary["replayed"], 6, "{summary}");
            assert_eq!(summary["unverifiable"], if erased { 4 } else { 0 });
            if no_pii || erased {
                assert!(!out.stdout.contains(PRIVATE_TEXT));
                assert!(!out.stdout.contains(subject));
            }
            if !erased {
                let masked = summary["pii_masked"].as_u64().unwrap();
                assert_eq!(masked > 0, no_pii, "{summary}");
            }
        }
    }
}

#[test]
fn a_follower_can_finish_with_a_new_subject_key_but_not_after_a_privacy_change() {
    let root = tempfile::Builder::new()
        .prefix("kronik-replay-privacy-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut members = privacy_cluster(root.path());
    let socket = members[0].dir.join("api.sock");
    let follower = members[1].dir.join("data");
    let armed = follower.join("test-hold-armed");
    let first = private_message(&socket, 1, "note", "user:1");
    replicated(&mut members, [0, first]);
    let held = |members: &mut [Member]| {
        fs::write(&armed, "").unwrap();
        let job = run(
            &socket,
            &[
                "propose",
                STEP2,
                "--window",
                "1h",
                "--threads",
                "2",
                "--mode",
                "continuous",
                "--async",
                "--reason",
                "test",
            ],
        );
        let id = job["proposal"]["id"].as_str().unwrap();
        replayed(members, 1, id);
        id.to_owned()
    };
    let id = held(&mut members);
    let next = private_message(&socket, 0, "note", "user:2");
    replicated(&mut members, [next, 0]);
    fs::remove_file(&armed).unwrap();
    let done = run(&socket, &["proposal", "wait", &id, "--timeout", "30s"]);
    assert_eq!(done["status"], "evaluated", "{done}");
    assert_eq!(done["summary"]["root_inputs"], 3);
    assert!(ends(&done["cluster"], true)[0] < next);

    let id = held(&mut members);
    let erased = run(&socket, &["privacy", "erase", "user:1", "--reason", "test"]);
    assert_eq!(erased["key_version"], 1);
    let heads = leader_heads(&members);
    replicated(&mut members, heads);
    fs::remove_file(&armed).unwrap();
    refused(&socket, &["proposal", "wait", &id], "UNAVAILABLE");
    refused(&socket, &["diff", "show", &id], "BAD_REQUEST");
    let branch = members[0].dir.join("data/branches").join(&id);
    assert!(!branch.join("diff.json").try_exists().unwrap());
    assert!(
        fs::read_to_string(members[1].dir.join("serve.log"))
            .unwrap()
            .contains("cluster replay privacy changed")
    );

    let id = held(&mut members);
    run(&socket, &["privacy", "mode", "off", "--reason", "test"]);
    fs::remove_file(&armed).unwrap();
    refused(&socket, &["proposal", "wait", &id], "UNAVAILABLE");
}

fn disconnected_job(members: &mut [Member], at: &str, permits: &Path) -> Value {
    let socket = members[0].dir.join("api.sock");
    let dry = run(
        &socket,
        &[
            "propose",
            STEP2,
            "--window",
            "1h",
            "--dry-run",
            "--reason",
            "preview",
        ],
    );
    assert_eq!(run(&socket, &["proposals", "list"])["proposals"], json!([]));
    let mut client = cli(
        &socket,
        &[
            "propose",
            STEP2,
            "--window",
            "1h",
            "--threads",
            "3",
            "--reason",
            "review",
        ],
    )
    .stdout(Stdio::null())
    .spawn()
    .unwrap();
    let running = until(members, "isolated replay held on the coordinator", |_| {
        let proposals = api(&socket, "GET", "/v1/proposals", Value::Null);
        let job = &proposals["proposals"][0];
        (job["status"] == "running" && job["progress"]["isolated_total"] == 2)
            .then(|| job.clone())
            .ok_or_else(|| proposals.to_string())
    });
    client.kill().unwrap();
    client.wait().unwrap();
    let id = running["id"].as_str().unwrap();
    let held = run(&socket, &["proposal", "status", id]);
    assert_eq!(held["status"], "running");
    let planned = ends(&held["cluster"], false);
    refused(
        &socket,
        &["promote", id, "--reason", "too early"],
        "PROPOSAL_RUNNING",
    );

    let sampled = run(
        &socket,
        &[
            "propose", STEP2, "--at", at, "--mode", "isolated", "--sample", "50%", "--async",
            "--reason", "sample",
        ],
    );
    assert_eq!(sampled["proposal"]["status"], "running");
    let sample_id = sampled["proposal"]["id"].as_str().unwrap();
    fs::write(permits, "1000").unwrap();
    let wait = |id| run(&socket, &["proposal", "wait", id, "--timeout", "60s"]);
    let sample = wait(sample_id);
    assert_eq!(sample["summary"]["replayed"], 1);
    assert_eq!(sample["summary"]["root_inputs"], 2);
    ends(&sample["cluster"], false);
    refused(
        &socket,
        &["promote", sample_id, "--dry-run", "--reason", "sample"],
        "BAD_REQUEST",
    );
    refused(
        &socket,
        &["promote", sample_id, "--reason", "sample"],
        "BAD_REQUEST",
    );
    let done = wait(id);
    assert_eq!(done["status"], "evaluated");
    assert_eq!(done["summary"], dry["proposal"]["summary"]);
    assert_eq!(done["cluster"], dry["proposal"]["cluster"]);
    assert_eq!(ends(&done["cluster"], true), planned);
    assert_eq!(done["verified_through_lsn"], planned[0]);
    eprintln!("proposal {id} after client exit: {}", done["cluster"]);
    done
}

fn approve(socket: &Path, p: &Value) {
    let id = p["id"].as_str().unwrap();
    let hash = p["diff_hash"].as_str().unwrap();
    let approved = run(
        socket,
        &["approve", id, "--diff-hash", hash, "--reason", "reviewed"],
    );
    assert_eq!(approved["approval"]["diff_hash"], hash);
    assert_eq!(approved["approval"]["cluster"], p["cluster"]);
}

fn idle_zero(members: &mut [Member], proposal: &Value, at: &str) -> String {
    let socket = members[0].dir.join("api.sock");
    let broken = run(
        &socket,
        &[
            "propose",
            BROKEN,
            "--at",
            at,
            "--mode",
            "continuous",
            "--reason",
            "review",
        ],
    );
    let bad = &broken["proposal"];
    let bad_id = bad["id"].as_str().unwrap();
    let id = proposal["id"].as_str().unwrap();
    for p in [proposal, bad] {
        assert_eq!(p["policy"]["outcome"], "allow", "{p}");
        approve(&socket, p);
    }
    let status = || run(&socket, &["proposal", "status", id]);
    let deployments = || run(&socket, &["deployments", "list"]);
    let before = deployments();
    let approved = status();
    let allowed = run(&socket, &["promote", id, "--reason", "check", "--dry-run"]);
    let [zero, one] = ends(&allowed["deployment"]["cluster"], true);
    let read = send(&socket, &counters(1).next().unwrap(), "get", "");
    assert_eq!(read["reply"]["text"], "1");
    let turn = TurnId::parse(read["turn_id"].as_str().unwrap()).unwrap();
    assert_eq!(turn.shard, 1);
    assert!(turn.lsn > one);
    let leader = replicated(members, [zero, turn.lsn]);
    assert_eq!(leader["shards"][0]["local"]["commit_index"], zero);
    for (name, code) in [(id, "APPROVAL_REQUIRED"), (bad_id, "POLICY_DENIED")] {
        refused(
            &socket,
            &["promote", name, "--reason", "check", "--dry-run"],
            code,
        );
    }
    assert_eq!(status(), approved);
    assert_eq!(deployments(), before);
    refused(
        &socket,
        &["promote", id, "--reason", "ship"],
        "APPROVAL_REQUIRED",
    );
    let changed = status();
    assert_eq!(changed["policy"]["outcome"], "require_approval");
    assert_eq!(changed["summary"]["root_inputs"], 3);
    assert_eq!(ends(&changed["cluster"], true), [zero, turn.lsn]);
    assert_ne!(changed["diff_hash"], approved["diff_hash"]);
    let old = approved["diff_hash"].as_str().unwrap();
    refused(
        &socket,
        &["approve", id, "--diff-hash", old, "--reason", "obsolete"],
        "APPROVAL_DIFF_MISMATCH",
    );
    refused(
        &socket,
        &["promote", bad_id, "--reason", "ship"],
        "POLICY_DENIED",
    );
    let denied = run(&socket, &["proposal", "status", bad_id]);
    assert_eq!(denied["status"], "rejected");
    assert_eq!(denied["policy"]["outcome"], "deny");
    assert_eq!(
        run(&socket, &["diff", "show", bad_id])["errors"]["introduced"],
        1
    );
    assert_eq!(deployments(), before);
    eprintln!(
        "shard 0 idle at {zero}; shard 1 {one} -> {}: both switches refused",
        turn.lsn
    );
    bad_id.to_owned()
}

fn leader_heads(members: &[Member]) -> [u64; 2] {
    [0, 1].map(|i| {
        members[i].status().unwrap()["shards"][i]["local"]["commit_index"]
            .as_u64()
            .unwrap()
    })
}

fn in_flight(members: &mut [Member], at: &str) -> Value {
    let socket = members[0].dir.join("api.sock");
    let data = members[1].dir.join("data");
    let armed = data.join("test-hold-armed");
    let reached = data.join("test-hold-reached");
    fs::write(&armed, "").unwrap();
    let held = |members: &mut [Member], what| {
        until(members, what, |_| {
            reached
                .exists()
                .then_some(())
                .ok_or_else(|| "not held".into())
        });
        fs::remove_file(&reached).unwrap();
    };
    let local = counters(0).next().unwrap();
    let remote = counters(1).next().unwrap();
    let sent = send(&socket, &local, "forward", &remote.key);
    held(members, "shard 1 holds the receive before commit");
    let call_socket = socket.clone();
    let call = std::thread::spawn(move || {
        send(
            &call_socket,
            &counters(1).nth(1).unwrap(),
            "call",
            &format!("{local} increment"),
        )
    });
    held(members, "shard 1 holds the caller after shard 0 answered");
    let heads = leader_heads(members);
    replicated(members, heads);
    let job = run(
        &socket,
        &[
            "propose",
            STEP2,
            "--at",
            at,
            "--mode",
            "both",
            "--threads",
            "3",
            "--async",
            "--reason",
            "crossing",
        ],
    );
    fs::remove_file(armed).unwrap();
    let reply = call.join().unwrap();
    assert_eq!(reply["reply"]["text"], "reply 3");
    let id = job["proposal"]["id"].as_str().unwrap();
    let p = run(&socket, &["proposal", "wait", id, "--timeout", "60s"]);
    let end = ends(&p["cluster"], true);
    assert_eq!(p["cluster"]["end_shortened"], true);
    assert_eq!(p["summary"]["root_inputs"], 4);
    assert!(
        end[0]
            >= TurnId::parse(sent["turn_id"].as_str().unwrap())
                .unwrap()
                .lsn
    );
    assert!(
        end[1]
            < TurnId::parse(reply["turn_id"].as_str().unwrap())
                .unwrap()
                .lsn
    );
    until(members, "the send was acknowledged", |m| {
        common::log_records(&m[0].dir)
            .iter()
            .any(|r| matches!(r, Record::OutboxDelivered(_)))
            .then_some(())
            .ok_or_else(|| "no acknowledgement".to_owned())
    });
    let inspected = api(&socket, "GET", &format!("/v1/actors/{remote}"), Value::Null);
    assert_eq!(inspected["state"][0]["text"], "2");
    eprintln!(
        "proposal {id} with a pending send and an open call: {}",
        p["cluster"]
    );
    p
}

fn recorded_switch(dir: &Path, id: &str, deployment: &Value) {
    let verified = ends(&deployment["cluster"], true);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        for (i, data) in [dir.join("data"), dir.join("data/shards/1")]
            .into_iter()
            .enumerate()
        {
            let reader =
                kronik_log::LogReader::new(env.clone(), data.join("branches/main/log"), "main");
            let mut found = false;
            reader
                .read(1, u64::MAX, |entry| {
                    if let Record::Deployment(d) = entry.record
                        && d.proposal_id == id
                    {
                        assert!(!found, "duplicate switch on shard {i}");
                        found = true;
                        assert_eq!(deployment["epoch"], d.epoch);
                        assert_eq!(d.verified_through_lsn, verified[i]);
                        assert_eq!(d.unverified_inputs, 0);
                        assert_eq!(d.audit.unwrap().reason, "ship reviewed code");
                        eprintln!(
                            "shard {i}: deployment epoch {} at {}, verified {}, gap {}",
                            d.epoch, entry.lsn, d.verified_through_lsn, d.unverified_inputs
                        );
                    }
                    Ok(())
                })
                .await
                .unwrap();
            assert!(found, "missing switch on shard {i}");
        }
    });
}

fn reopen(members: &mut [Member], id: &str, promoted: &Value, diff: &Value) {
    for target in [&["3"][..], &["1"], &["1", "--end"], &["2"]] {
        let mut drain = common::command();
        drain
            .args(["node", "drain", "--config"])
            .arg(members[2].dir.join("kronik.toml"))
            .args(target)
            .args(["--reason", "leadership handoff"]);
        let draining = std::thread::spawn(move || common::Out::from(drain.output().unwrap()));
        until(members, "handoff and restart", |_| {
            draining
                .is_finished()
                .then_some(())
                .ok_or_else(|| format!("draining {target:?}"))
        });
        let out = draining.join().unwrap();
        assert_eq!(out.code, 0, "{out:?}");
    }
    let socket = members[0].dir.join("api.sock");
    let path = format!("/v1/proposals/{id}");
    let reopened = until(
        members,
        "the restarted coordinator reopens its proposal",
        |_| {
            common::try_api(&socket, "GET", &path, &Value::Null, None)
                .filter(|(s, _)| *s == 200)
                .map(|(_, p)| p)
                .ok_or_else(|| "not reopened".to_owned())
        },
    );
    assert_eq!(reopened, *promoted);
    assert_eq!(run(&socket, &["diff", "show", id]), *diff);
    refused(
        &socket,
        &["promote", id, "--reason", "duplicate"],
        "BAD_REQUEST",
    );
    eprintln!(
        "proposal {id} after leadership handoff and restart: {}",
        reopened["diff_hash"]
    );
}

#[test]
fn the_operator_reviews_and_promotes_one_cluster_window() {
    let root = tempfile::Builder::new()
        .prefix("kronik-jobs-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let permits = root.path().join("permits");
    let mut members = three_members_with(
        root.path(),
        "2",
        "",
        &[
            "--test-replay-permits",
            permits.to_str().unwrap(),
            "--test-hold",
            "before-commit",
            "--concurrency",
            "24",
        ],
    );
    let (_, heads) = inputs(&mut members);
    let at = (heads[0] - 1).to_string();
    let socket = members[0].dir.join("api.sock");
    let rules = r#"
        [[rule]]
        name = "review-more-traffic"
        when = "diff.summary.root_inputs > 2"
        action = "require_approval"
        [[rule]]
        name = "no-new-errors"
        when = "diff.errors.introduced > 0"
        action = "deny"
    "#;
    api(
        &socket,
        "PUT",
        "/v1/policy",
        json!({"rules_toml": rules, "reason":"review all shards"}),
    );
    fork_modes(&socket, &at, heads);
    let initial = disconnected_job(&mut members, &at, &permits);
    let conflicting = idle_zero(&mut members, &initial, &at);
    let crossing = in_flight(&mut members, &at);
    let id = crossing["id"].as_str().unwrap();
    approve(&socket, &crossing);

    let marker = send(&socket, &counters(0).next().unwrap(), "increment", "");
    assert_eq!(marker["reply"]["text"], "4");
    let heads = leader_heads(&members);
    replicated(&mut members, heads);
    let checked = run(
        &socket,
        &["promote", id, "--dry-run", "--reason", "ship reviewed code"],
    );
    assert_eq!(leader_heads(&members), heads);
    assert_eq!(ends(&checked["deployment"]["cluster"], true), heads);
    let approved = run(&socket, &["proposal", "status", id]);
    assert_eq!(approved["diff_hash"], crossing["diff_hash"]);
    assert_eq!(approved["cluster"], crossing["cluster"]);
    let switched = run(&socket, &["promote", id, "--reason", "ship reviewed code"]);
    let deployment = &switched["deployment"];
    assert_eq!(deployment["cluster"], checked["deployment"]["cluster"]);
    assert_eq!(switched["policy"], checked["policy"]);
    assert_eq!(deployment["unverified_inputs"], 0);
    let promoted = run(&socket, &["proposal", "status", id]);
    assert_eq!(promoted["status"], "promoted");
    assert_eq!(promoted["cluster"], deployment["cluster"]);
    assert_eq!(promoted["summary"]["root_inputs"], 6);
    assert_eq!(promoted["summary"]["turns_prod"], 8);
    assert_eq!(promoted["diff_hash"], deployment["diff_hash"]);
    assert_eq!(promoted["approvals"][0]["diff_hash"], crossing["diff_hash"]);
    let diff = run(&socket, &["diff", "show", id]);
    assert_eq!(diff["base"]["cluster"], deployment["cluster"]);
    let through = deployment["verified_through_lsn"].to_string();
    run(
        &socket,
        &[
            "replay",
            "trial",
            "--mode",
            "both",
            "--threads",
            "3",
            "--to",
            &through,
            "--reason",
            "fresh comparison",
        ],
    );
    let fresh = run(&socket, &["diff", "show", "trial"]);
    assert_eq!(
        diff["base"]["cluster"]["windows"],
        fresh["base"]["cluster"]["windows"]
    );
    for field in [
        "summary",
        "state",
        "cumulative",
        "kinds",
        "errors",
        "resources",
    ] {
        assert_eq!(diff[field], fresh[field], "{field} after catch-up");
    }
    eprintln!("fresh replay and catch-up agree: {}", diff["summary"]);
    assert_eq!(
        send(&socket, &counters(1).next().unwrap(), "increment", "")["reply"]["text"],
        "4"
    );
    assert_eq!(
        send(&socket, &counters(0).next().unwrap(), "increment", "")["reply"]["text"],
        "6"
    );
    recorded_switch(&members[1].dir, id, deployment);
    refused(
        &socket,
        &["promote", &conflicting, "--reason", "outdated"],
        "PROPOSAL_STALE",
    );
    members[2].kill();
    refused(
        &socket,
        &[
            "replay",
            "trial",
            "--mode",
            "isolated",
            "--threads",
            "3",
            "--reason",
            "one worker down",
        ],
        "UNAVAILABLE",
    );
    assert_eq!(run(&socket, &["diff", "show", "trial"]), fresh);
    members[2].run();
    let heads = leader_heads(&members);
    replicated(&mut members, heads);
    reopen(&mut members, id, &promoted, &diff);
}

#[test]
fn rollback_replays_both_shards_and_installs_the_approved_state() {
    let root = tempfile::Builder::new()
        .prefix("rebase-")
        .tempdir_in("/var/tmp")
        .unwrap();
    let mut members = three_members(root.path(), "2", "");
    inputs(&mut members);
    let socket = members[0].dir.join("api.sock");
    let update = run(
        &socket,
        &["propose", STEP2, "--window", "1h", "--reason", "double"],
    );
    let update = &update["proposal"];
    approve(&socket, update);
    let deployed = run(
        &socket,
        &[
            "promote",
            update["id"].as_str().unwrap(),
            "--reason",
            "double",
        ],
    );
    let epoch = deployed["deployment"]["epoch"].as_u64().unwrap();
    let [a, b] = [0, 1].map(|s| counters(s).next().unwrap());
    for actor in [&a, &b] {
        assert_eq!(send(&socket, actor, "increment", "")["reply"]["text"], "3");
    }
    let heads = leader_heads(&members);
    replicated(&mut members, heads);
    let epoch_text = epoch.to_string();
    let rollback = [
        "rollback",
        &epoch_text,
        "--by-replay",
        "--reason",
        "undo double",
    ];
    let dry = run(&socket, &[&rollback[..], &["--dry-run"]].concat());
    assert_eq!(ends(&dry["proposal"]["cluster"], true), heads);
    assert_eq!(leader_heads(&members), heads);
    let p = &run(&socket, &rollback)["proposal"];
    let id = p["id"].as_str().unwrap();
    assert_eq!(p["summary"]["root_inputs"], 2);
    assert_eq!(
        p["cluster"],
        run(&socket, &["diff", "show", id])["base"]["cluster"]
    );
    refused(
        &socket,
        &["promote", id, "--reason", "not yet reviewed"],
        "APPROVAL_REQUIRED",
    );
    approve(&socket, &run(&socket, &["proposal", "status", id]));
    assert_eq!(send(&socket, &b, "increment", "")["reply"]["text"], "5");
    let promoted = run(&socket, &["promote", id, "--reason", "reviewed"]);
    let deployment = &promoted["deployment"];
    assert_eq!(deployment["epoch"], epoch + 1);
    assert_eq!(promoted["rebase"]["turns"], 3);
    assert_eq!(
        deployment["cluster"],
        run(&socket, &["diff", "show", id])["base"]["cluster"]
    );
    assert_eq!(send(&socket, &a, "increment", "")["reply"]["text"], "3");
    assert_eq!(send(&socket, &b, "increment", "")["reply"]["text"], "4");
}
