//! `kronik node drain` on members of the real binary (M17, #1999): the
//! member that leads shard 0 and another shard is drained under counter
//! traffic, stopped, started again and given its shard back, with no
//! increment lost or run twice. And a drain with nobody to take over is
//! refused.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test harness code"
)]

mod common;
#[path = "support/members.rs"]
mod members;

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine as _;
use kronik_proto::Record;
use kronik_proto::log::v1::cluster_meta::Change;
use members::{Member, init, init_with, three_members, until};
use serde_json::{Value, json};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);

fn root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("kronik-cluster-drain-")
        .tempdir_in("/var/tmp")
        .unwrap()
}

/// `kronik --json node drain <args>` with the config of `member`.
fn drain(member: &Member, args: &[&str]) -> Command {
    let mut command = common::command();
    command.args(["--json", "node", "drain", "--config"]);
    command.arg(member.dir.join("kronik.toml")).args(args);
    command
}

fn run(mut command: Command) -> common::Out {
    let out = common::Out::from(command.output().unwrap());
    assert_eq!(out.code, 0, "{out:?}");
    out
}

fn succeeds(command: Command) -> Value {
    run(command).json()
}

fn refused(mut command: Command) -> (String, String) {
    let out = common::Out::from(command.output().unwrap());
    assert_eq!(out.code, 1, "{out:?}");
    let error = &out.json()["error"];
    let text = |field: &str| error[field].as_str().unwrap().to_owned();
    (text("code"), text("message"))
}

/// Who leads each shard, as `member` sees it, and member 1 in its book.
fn seen_by(member: &Member) -> Result<(Vec<Option<u64>>, Value), String> {
    let status = member.status()?;
    let shards = status["shards"].as_array().into_iter().flatten();
    let leaders = shards.map(|s| s["leader_member_id"].as_u64()).collect();
    let mut book = status["members"].as_array().into_iter().flatten();
    let first = book.find(|m| m["member_id"] == 1);
    Ok((leaders, first.ok_or_else(|| status.to_string())?.clone()))
}

/// For `time`, no member that runs sees member 1 lead, and all have it as
/// the drained member with its old id.
fn member_1_leads_nothing(members: &mut [Member], time: Duration) {
    let until = Instant::now() + time;
    loop {
        for member in members.iter().filter(|m| m.daemon.is_some()) {
            let (leaders, first) = seen_by(member).unwrap();
            assert!(!leaders.contains(&Some(1)), "{leaders:?}");
            assert_eq!(first["persisted_phase"], "ACTIVE", "{first}");
            assert_eq!(first["drained"], true, "{first}");
        }
        if Instant::now() > until {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The status, body and turn of an increment, or `None` if its answer did
/// not arrive whole.
fn increment(gateway: &str, key: &str, operation: &str) -> Option<(u16, String, String)> {
    let mut stream = std::net::TcpStream::connect(gateway).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "POST /counter/{key}/increment HTTP/1.1\r\nhost: x\r\nidempotency-key: {operation}\r\n\
         content-length: 0\r\nconnection: close\r\n\r\n"
    )
    .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    let header = |name: &str| {
        let mut fields = head.lines().filter_map(|line| line.split_once(": "));
        fields.find(|(n, _)| n.eq_ignore_ascii_case(name))
    };
    if header("content-length")?.1.parse() != Ok(body.len()) {
        return None;
    }
    let turn = header("kronik-turn-id").map_or("", |(_, turn)| turn);
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, body.to_owned(), turn.to_owned()))
}

/// Clients that each increment a counter of their own without a pause,
/// through every member's gateway in turn. One repeats an increment under
/// its `Idempotency-Key` until it is answered.
struct Traffic {
    stop: Arc<AtomicBool>,
    answered: Arc<AtomicUsize>,
    shards: Arc<Mutex<BTreeSet<u64>>>,
    clients: Vec<JoinHandle<(String, Vec<u64>)>>,
}

impl Traffic {
    fn start(members: &[Member], clients: usize) -> Traffic {
        let gateways: Vec<String> = members
            .iter()
            .map(|m| {
                let config = std::fs::read_to_string(m.dir.join("kronik.toml")).unwrap();
                let mut lines = config.lines();
                let listen = lines.find_map(|l| l.strip_prefix("http_listen = "));
                listen.unwrap().trim_matches('"').to_owned()
            })
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        let answered = Arc::new(AtomicUsize::new(0));
        let shards = Arc::new(Mutex::new(BTreeSet::new()));
        let clients = (0..clients)
            .map(|client| {
                let (gateways, stop) = (gateways.clone(), stop.clone());
                let (answered, shards) = (answered.clone(), shards.clone());
                std::thread::spawn(move || {
                    let key = format!("k{client}");
                    let (mut values, mut next) = (Vec::new(), client);
                    while !stop.load(Ordering::SeqCst) {
                        let operation = format!("{key}-{}", values.len());
                        let until = Instant::now() + Duration::from_secs(60);
                        let (value, turn) = loop {
                            next += 1;
                            let gateway = &gateways[next % gateways.len()];
                            let answer = increment(gateway, &key, &operation);
                            if let Some((200, value, turn)) = answer {
                                break (value, turn);
                            }
                            assert!(Instant::now() < until, "{operation}: {answer:?}");
                            std::thread::sleep(Duration::from_millis(20));
                        };
                        values.push(value.parse().unwrap());
                        let ids: Vec<&str> = turn.split(':').collect();
                        let shard = if ids.len() == 3 {
                            ids[1].parse()
                        } else {
                            Ok(0)
                        };
                        shards.lock().unwrap().insert(shard.unwrap());
                        answered.fetch_add(1, Ordering::SeqCst);
                    }
                    (key, values)
                })
            })
            .collect();
        Traffic {
            stop,
            answered,
            shards,
            clients,
        }
    }

    fn cover_all_shards(&self, members: &mut [Member]) {
        self.shards.lock().unwrap().clear();
        until(members, "every shard has traffic", |_| {
            let shards = self.shards.lock().unwrap();
            (*shards == BTreeSet::from([0, 1, 2, 3]))
                .then_some(())
                .ok_or(format!("{shards:?}"))
        });
    }

    /// Ends the traffic once every increment has its answer. Each client
    /// got 1, 2, 3 and so on, each from one committed turn: an increment that
    /// was lost or ran twice would repeat a value, skip one or add a turn.
    fn finish(self, api: &Path) {
        self.stop.store(true, Ordering::SeqCst);
        for client in self.clients {
            let (key, values) = client.join().unwrap();
            let count = values.len() as u64;
            assert!(count > 0, "{key} was never answered");
            assert!(values.iter().copied().eq(1..=count), "{key}: {values:?}");
            assert_eq!(committed_turns(api, &key), count, "{key}");
        }
    }
}

/// The committed turns in the history of `counter/<key>`. A shard whose
/// leadership is moving answers 503 and is asked again (#2002).
fn committed_turns(api: &Path, key: &str) -> u64 {
    let (mut turns, mut before) = (0, String::new());
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let path = format!("/v1/actors/counter/{key}/history?limit=1000{before}");
        let (status, page) = common::try_api(api, "GET", &path, &Value::Null, None).unwrap();
        if status == 503 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        assert_eq!(status, 200, "{page}");
        let page_turns = page["turns"].as_array().unwrap().iter();
        turns += page_turns
            .filter(|t| t["outcome"]["kind"] == "committed")
            .count() as u64;
        let Some(lsn) = page["next"].as_u64() else {
            return turns;
        };
        before = format!("&before={lsn}");
    }
}

fn deploy_counter(member: &Member) {
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    let deployed = common::try_api(
        &member.dir.join("api.sock"),
        "POST",
        "/v1/deployments",
        &json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    assert_eq!(deployed.as_ref().unwrap().0, 200, "{deployed:?}");
}

/// Shard 0's leader, once every member has the voters that the zones select.
/// Without `traffic` every other shard is with the leader it prefers; with
/// it, a shard can be with a voter that carries less (#2002).
fn zone_placement(members: &mut [Member], zones: &[&str], traffic: bool) -> u64 {
    until(members, "the committed voters of every shard", |members| {
        let mut leaders = [0; 4];
        for (i, member) in members.iter().enumerate() {
            let status = member.status()?;
            let shards = status["shards"].as_array().unwrap();
            let me = status["local_member_id"].as_u64().unwrap();
            if me != (i + 1) as u64 || shards.len() != 4 {
                return Err(status.to_string());
            }
            for (j, &zone) in zones.iter().enumerate() {
                let entry = &status["members"][j];
                if entry["member_id"] != j + 1
                    || entry["labels"]["zone"] != zone
                    || entry["persisted_phase"]
                        != if j >= members.len() {
                            "REMOVED"
                        } else {
                            "ACTIVE"
                        }
                {
                    return Err(status["members"].to_string());
                }
            }
            for (s, shard) in shards.iter().enumerate() {
                let (voters, learners): (&[u64], &[u64]) = match (members.len(), s % 2) {
                    (2, _) => (&[1, 2], &[]),
                    (4, 0) => (&[1, 2, 3], &[4]),
                    (4, _) => (&[2, 3, 4], &[1]),
                    _ => (&[1, 2, 3], &[]),
                };
                let local = &shard["local"];
                let leader = shard["leader_member_id"].as_u64().unwrap_or(0);
                let index = local["configuration_index"].as_u64().unwrap();
                let committed = index > 0
                    && index <= local["commit_index"].as_u64().unwrap()
                    && index <= local["persisted_index"].as_u64().unwrap();
                if !committed
                    || shard["shard_id"] != s
                    || local["voters"] != json!(voters)
                    || local["learners"] != json!(learners)
                    || !voters.contains(&leader)
                    || (s != 0 && !traffic && leader != voters[s % voters.len()])
                    || (local["role"] == "LEADER") != (leader == me)
                    || (i > 0 && leader != leaders[s])
                {
                    return Err(format!("member {me}: {shard}"));
                }
                leaders[s] = leader;
            }
        }
        Ok(leaders[0])
    })
}

#[test]
fn shard_voters_span_zones_before_and_after_a_member_leaves() {
    let root = root();
    let mut members = ["one", "two", "three", "four"].map(|name| Member::new(root.path(), name));
    let zones = ["a", "b", "c", "a"];
    let args = ["--shards", "4", "--zone", zones[0]];
    let plan = members[0].enter("init", &[&args[..], &["--dry-run"]].concat());
    assert!(plan.stdout.contains(", zone a\n"), "{plan:?}");
    init_with(&mut members, &args);
    deploy_counter(&members[0]);
    for (i, &zone) in zones.iter().enumerate().skip(1) {
        let token = run(members[0].cluster(&["token"]));
        let args = [token.stdout.trim(), "--zone", zone];
        let plan = members[i].enter("join", &[&args[..], &["--dry-run"]].concat());
        assert!(
            plan.stdout.contains(&format!(", zone {zone}\n")),
            "{plan:?}"
        );
        members[i].enter("join", &args);
        members[i].run();
        zone_placement(&mut members[..=i], &zones[..=i], false);
        let status = run(members[0].cluster(&["status"]));
        assert_eq!(status.stderr.contains("zone"), i == 1, "{status:?}");
        let json = run(members[0].cluster(&["status", "--json"]));
        assert!(!json.stderr.contains("zone"), "{json:?}");
    }

    let traffic = Traffic::start(&members[..3], 12);
    traffic.cover_all_shards(&mut members);
    let plan = run(members[3].cluster(&["leave", "--reason", "plan", "--dry-run"]));
    assert!(plan.stdout.contains("4 shards: 0-3"), "{plan:?}");
    let left = run(members[3].cluster(&["leave", "--reason", "retire member 4"]));
    assert!(left.stdout.contains("member 4 left cluster"), "{left:?}");
    members[3].kill();
    let leader = zone_placement(&mut members[..3], &zones, true);
    traffic.cover_all_shards(&mut members[..3]);
    traffic.finish(&members[leader as usize - 1].dir.join("api.sock"));
}

#[test]
fn a_drained_member_leads_nothing_until_the_end_and_no_increment_is_lost() {
    let root = root();
    let mut members = three_members(root.path(), "4", "");
    until(&mut members, "every shard has its preferred leader", |m| {
        let (leaders, _) = seen_by(&m[0])?;
        let settled = leaders == [Some(1), Some(2), Some(3), Some(1)];
        settled.then_some(()).ok_or(format!("{leaders:?}"))
    });
    deploy_counter(&members[0]);
    let traffic = Traffic::start(&members, 12);
    traffic.cover_all_shards(&mut members);

    let led = until(&mut members, "a plan of what member 1 leads", |m| {
        let plan = succeeds(drain(&m[1], &["1", "--dry-run", "--reason", "a plan"]));
        assert_eq!(plan["dry_run"], true, "{plan}");
        let mut led = Vec::new();
        for member in m {
            let (leaders, first) = seen_by(member)?;
            assert_eq!(first["drained"], false, "{first}");
            led = (0..4).filter(|s| leaders[*s] == Some(1)).collect();
            if plan["led_shards"] != json!(led) {
                return Err(format!("{plan}: {leaders:?}"));
            }
        }
        Ok(led)
    });
    assert_eq!(led[0], 0, "member 1 led shard 0: {led:?}");

    let drain_1 = drain(&members[1], &["1", "--reason", "a kernel update"]);
    let draining = std::thread::spawn(move || succeeds(drain_1));
    until(&mut members, "the drain is complete", |_| {
        let done = draining.is_finished();
        done.then_some(()).ok_or_else(|| "it runs".to_owned())
    });
    let drained = draining.join().unwrap();
    assert_eq!(
        (
            &drained["member_id"],
            &drained["drained"],
            &drained["led_shards"]
        ),
        (&json!(1), &json!(true), &json!(led)),
        "{drained}"
    );
    member_1_leads_nothing(&mut members, Duration::from_secs(3));
    let log = std::fs::read_to_string(members[0].dir.join("serve.log")).unwrap();
    let stopped = log
        .lines()
        .find(|line| line.contains("kronik serve stopped"))
        .expect("the old leader of shard 0 logged its restart");
    assert!(
        stopped.contains("INFO") && stopped.contains("shard 0"),
        "{stopped}"
    );

    members[0].kill();
    let before = traffic.answered.load(Ordering::SeqCst);
    member_1_leads_nothing(&mut members, Duration::from_secs(3));
    let after = traffic.answered.load(Ordering::SeqCst);
    assert!(after > before, "no increment while member 1 was away");
    members[0].run();
    until(&mut members, "member 1 is back", |m| {
        seen_by(&m[0]).map(|_| ())
    });
    member_1_leads_nothing(&mut members, Duration::from_secs(3));

    let ended = succeeds(drain(&members[2], &["1", "--end", "--reason", "updated"]));
    assert_eq!(ended["drained"], false, "{ended}");
    let leader = until(&mut members, "member 1 leads shard 3 again", |m| {
        let (leaders, first) = seen_by(&m[0])?;
        assert_ne!(leaders[0], Some(1), "shard 0 moved without need");
        let back = leaders[3] == Some(1) && !leaders.contains(&None) && first["drained"] == false;
        leaders[0].filter(|_| back).ok_or(format!("{leaders:?}"))
    });
    traffic.finish(&members[leader as usize - 1].dir.join("api.sock"));

    let drains: Vec<_> = common::log_records(&members[1].dir)
        .into_iter()
        .filter_map(|record| match record {
            Record::ClusterMeta(meta) => match meta.change? {
                Change::Member(m) => Some((m.node, m.drained?, m.audit?.reason)),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let expected = [(1, true, "a kernel update"), (1, false, "updated")];
    assert_eq!(
        drains,
        expected.map(|(id, on, why)| (id, on, why.to_owned()))
    );
}

#[test]
fn a_drain_with_nobody_to_take_over_is_refused_and_writes_nothing() {
    let root = root();
    let mut members = [Member::new(root.path(), "one")];
    init(&mut members, "2");
    let reason = ["--reason", "a kernel update"];
    for dry_run in [&["--dry-run"][..], &[]] {
        let args = [&["1"], &reason[..], dry_run].concat();
        let (code, message) = refused(drain(&members[0], &args));
        assert_eq!(code, "UNAVAILABLE");
        assert_eq!(
            message,
            "no other member can take over shards 0-1 from member 1: the cluster has no other \
             member"
        );
    }
    let (code, message) = refused(drain(&members[0], &[&["2"], &reason[..]].concat()));
    assert_eq!(code, "BAD_REQUEST");
    assert!(message.ends_with("has no member 2"), "{message}");
    let (code, _) = refused(drain(&members[0], &["1"]));
    assert_eq!(code, "REASON_REQUIRED");
    let (leaders, first) = seen_by(&members[0]).unwrap();
    assert_eq!(leaders, [Some(1), Some(1)]);
    assert_eq!(first["drained"], false, "{first}");
}
