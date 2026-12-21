//! An engine change on a member of a cluster of several shards (M19, #2001,
//! ADR 0203), with the real binary: `kronik upgrade check` replays the
//! member's copy of every shard and writes a report for each, and a shard's
//! node runs on another engine's history only with the passing report of
//! its own log, after it has recorded the switch there.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test harness code"
)]

mod common;
#[path = "support/members.rs"]
#[allow(dead_code, reason = "one member is enough here")]
mod members;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use kronik_core::ids::{ActorRef, shard_of};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use kronik_runtime::ENGINE_VERSION;
use members::{Member, init, until};
use serde_json::{Value, json};

const COUNTER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/guests/counter.wasm"
);
/// The engine that wrote the data, as far as its state says.
const OLD: &str = "kronik-0.0.1+wasmtime-1.0.0";

fn root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("kronik-cluster-upgrade-")
        .tempdir_in("/var/tmp")
        .unwrap()
}

/// A counter of `shard` in a cluster of two shards.
fn key(shard: u32, n: u32) -> String {
    let of = |key: &String| {
        let actor = ActorRef {
            kind: "counter".into(),
            key: key.clone(),
        };
        shard_of(&actor, 2)
    };
    let mut keys = (0..).map(|i| format!("s{shard}-{n}-{i}"));
    keys.find(|key| of(key) == shard).unwrap()
}

/// The data directory of `shard` on `member`.
fn data(member: &Member, shard: u32) -> PathBuf {
    match shard {
        0 => member.dir.join("data"),
        s => member.dir.join("data/shards").join(s.to_string()),
    }
}

fn gateway(member: &Member) -> String {
    let config = std::fs::read_to_string(member.dir.join("kronik.toml")).unwrap();
    let mut lines = config.lines();
    let listen = lines.find_map(|l| l.strip_prefix("http_listen = "));
    listen.unwrap().trim_matches('"').to_owned()
}

/// The status, the body and the turn of `POST /counter/<key>/<op>`, or
/// `None` if no whole answer arrived.
fn post(member: &Member, key: &str, op: &str, body: &str) -> Option<(u16, String, String)> {
    let mut stream = std::net::TcpStream::connect(gateway(member)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "POST /counter/{key}/{op} HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).ok()?;
    let (head, body) = answer.split_once("\r\n\r\n")?;
    let header = |name: &str| {
        let mut fields = head.lines().filter_map(|line| line.split_once(": "));
        fields.find(|(n, _)| n.eq_ignore_ascii_case(name))
    };
    let turn = header("kronik-turn-id").map_or("", |(_, turn)| turn);
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, body.to_owned(), turn.to_owned()))
}

/// Every record of `shard`'s log on `member`, with its LSN.
fn records(member: &Member, shard: u32) -> Vec<(u64, Record)> {
    let log = data(member, shard).join("branches/main/log");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let reader = kronik_log::LogReader::new(env, log, "main");
        let mut out = Vec::new();
        let read = reader.read(1, u64::MAX, |c| {
            out.push((c.lsn, c.record));
            Ok(())
        });
        read.await.unwrap();
        out
    })
}

fn turns(member: &Member, shard: u32) -> Vec<(u64, pb::TurnRecord)> {
    let all = records(member, shard).into_iter();
    all.filter_map(|(lsn, record)| match record {
        Record::TurnRecord(turn) => Some((lsn, turn)),
        _ => None,
    })
    .collect()
}

fn upgrades(member: &Member, shard: u32) -> Vec<(u64, pb::EngineUpgrade)> {
    let all = records(member, shard).into_iter();
    all.filter_map(|(lsn, record)| match record {
        Record::EngineUpgrade(upgrade) => Some((lsn, upgrade)),
        _ => None,
    })
    .collect()
}

/// `kronik <global> upgrade check --config <member's> <args>`.
fn check(member: &Member, global: &[&str], args: &[&str]) -> common::Out {
    let mut command = common::command();
    command.args(global).args(["upgrade", "check", "--config"]);
    command.arg(member.dir.join("kronik.toml")).args(args);
    common::Out::from(command.output().unwrap())
}

fn report_path(member: &Member, shard: u32) -> PathBuf {
    data(member, shard)
        .join("upgrade")
        .join(format!("{ENGINE_VERSION}.json"))
}

/// Rewrites `shard`'s report on `member`.
fn edit_report(member: &Member, shard: u32, edit: impl FnOnce(&mut Value)) {
    let path = report_path(member, shard);
    let mut report: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut report);
    std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
}

/// One member of a cluster of two shards with the counter deployed and, on
/// each shard: an increment of its own, a message that an actor of the
/// other shard sent, and a call that an actor of the other shard made.
fn served(root: &Path) -> [Member; 1] {
    let mut members = [Member::new(root, "one")];
    init(&mut members, "2");
    let wasm = base64::engine::general_purpose::STANDARD.encode(std::fs::read(COUNTER).unwrap());
    let deployed = common::try_api(
        &members[0].dir.join("api.sock"),
        "POST",
        "/v1/deployments",
        &json!({"wasm_base64": wasm, "reason": "test"}),
        None,
    );
    assert_eq!(deployed.as_ref().unwrap().0, 200, "{deployed:?}");
    for (here, there) in [(0, 1), (1, 0)] {
        let requests = [
            (key(here, 0), "increment", String::new()),
            (key(here, 1), "forward", key(there, 2)),
            (
                key(here, 1),
                "call",
                format!("counter/{} increment", key(there, 3)),
            ),
        ];
        for (key, op, body) in requests {
            until(&mut members, "the request is answered", |m| {
                let answer = post(&m[0], &key, op, &body);
                answer
                    .filter(|(status, ..)| *status == 200)
                    .ok_or_else(|| format!("{key} {op}"))
            });
        }
    }
    until(&mut members, "the forwarded increments ran", |m| {
        let ran = [turns(&m[0], 0).len(), turns(&m[0], 1).len()];
        (ran == [5, 5]).then_some(()).ok_or(format!("{ran:?}"))
    });
    members
}

/// Stops the member and makes both shards' state say that `OLD` wrote it,
/// with the reports of its checks as the checks of `OLD`'s data.
fn another_engine_wrote_it(members: &mut [Member; 1]) {
    members[0].kill();
    for shard in [0, 1] {
        let state = data(&members[0], shard).join("branches/main/state.db");
        let db = rusqlite::Connection::open(state).unwrap();
        db.execute("UPDATE meta SET v = ?1 WHERE k = 'engine_version'", [OLD])
            .unwrap();
        edit_report(&members[0], shard, |report| {
            report["from_engine"] = OLD.into()
        });
    }
}

fn serve_log(member: &Member) -> String {
    std::fs::read_to_string(member.dir.join("serve.log")).unwrap_or_default()
}

/// Waits until the member has said `text` about a shard it does not run.
fn says(members: &mut [Member; 1], text: &str) {
    until(members, "the member refuses the shard", |m| {
        let log = serve_log(&m[0]);
        let said = log
            .lines()
            .any(|line| line.contains("ENGINE_VERSION_MISMATCH") && line.contains(text));
        said.then_some(()).ok_or(log)
    });
}

#[test]
fn a_member_checks_every_shard_and_each_switches_on_its_own_report() {
    let root = root();
    let mut members = served(root.path());

    let ran = check(&members[0], &["--json"], &[]);
    assert_eq!(ran.code, 0, "{ran:?}");
    assert_eq!(ran.stderr, "", "{ran:?}");
    let v = ran.json();
    assert_eq!(v["passed"], true, "{v}");
    assert_eq!(v["shards"].as_array().unwrap().len(), 2, "{v}");
    assert!(v.get("shards_without_log").is_none(), "{v}");
    for shard in [0, 1] {
        let checked = &v["shards"][shard as usize];
        assert_eq!(checked["shard"], shard, "{v}");
        assert_eq!(checked["passed"], true, "{v}");
        assert_eq!(checked["root_inputs"], 5, "{v}");
        assert_eq!(checked["turns"], 5, "{v}");
        assert_eq!(checked["unverifiable"], 0, "{v}");
        let path = report_path(&members[0], shard);
        assert_eq!(checked["report_path"], path.to_str().unwrap(), "{v}");
        let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(file["shard"], shard, "{file}");
        assert_eq!(file["passed"], true, "{file}");
        assert_eq!(
            file["checked_through_hash"], checked["checked_through_hash"],
            "{file}"
        );
        let hash = file["checked_through_hash"].as_str().unwrap();
        assert!(hash.starts_with("b3:") && hash.len() == 67, "{file}");
    }
    for field in [
        "fork_lsn",
        "checked_through_lsn",
        "diff_hash",
        "report_path",
    ] {
        assert_eq!(v[field], v["shards"][0][field], "{field}: {v}");
    }
    let text = check(&members[0], &[], &[]);
    assert_eq!(text.code, 0, "{text:?}");
    let first = format!("Upgrade check passed: to {ENGINE_VERSION}, window 6h, 2 shards\n");
    assert!(text.stdout.starts_with(&first), "{text:?}");
    for shard in [
        "  Shard 0       passed: from ",
        "  Shard 1       passed: from ",
    ] {
        assert!(text.stdout.contains(shard), "{text:?}");
    }
    assert!(text.stdout.contains("Next     kronik serve"), "{text:?}");
    let heads = [0, 1].map(|shard| records(&members[0], shard).last().unwrap().0);

    another_engine_wrote_it(&mut members);
    let own = std::fs::read(report_path(&members[0], 1)).unwrap();
    edit_report(&members[0], 1, |report| report["passed"] = false.into());
    members[0].run();
    says(&mut members, "the upgrade is not safe");
    let served = until(&mut members, "shard 0 serves", |m| {
        let answer = post(&m[0], &key(0, 0), "increment", "");
        answer
            .filter(|(status, ..)| *status == 200)
            .ok_or_else(|| "no answer".to_owned())
    });
    assert_eq!(served.1, "2");
    let refused = post(&members[0], &key(1, 0), "increment", "").unwrap();
    assert_ne!(refused.0, 200, "{refused:?}");

    std::fs::remove_file(report_path(&members[0], 1)).unwrap();
    says(
        &mut members,
        &format!("shard 1 was last written by engine {OLD}"),
    );
    std::fs::copy(report_path(&members[0], 0), report_path(&members[0], 1)).unwrap();
    says(&mut members, "is the check of shard 0, and this is shard 1");
    assert_eq!(upgrades(&members[0], 0).len(), 1);
    assert_eq!(upgrades(&members[0], 1), []);
    let ran: Vec<u64> = turns(&members[0], 1).iter().map(|(lsn, _)| *lsn).collect();
    assert!(ran.iter().all(|lsn| *lsn <= heads[1]), "{ran:?}");

    std::fs::write(report_path(&members[0], 1), own).unwrap();
    let (_, count, turn) = until(&mut members, "shard 1 serves", |m| {
        let answer = post(&m[0], &key(1, 0), "increment", "");
        answer
            .filter(|(status, ..)| *status == 200)
            .ok_or_else(|| serve_log(&m[0]))
    });
    assert_eq!(count, "2");
    for shard in [0, 1] {
        let recorded = upgrades(&members[0], shard);
        assert_eq!(recorded.len(), 1, "shard {shard}: {recorded:?}");
        let (at, upgrade) = &recorded[0];
        assert_eq!(upgrade.from_engine_version, OLD);
        assert_eq!(upgrade.to_engine_version, ENGINE_VERSION);
        assert_eq!(upgrade.checked_through_lsn, heads[shard as usize]);
        let report = std::fs::read(report_path(&members[0], shard)).unwrap();
        assert_eq!(
            upgrade.check_report_hash,
            blake3::hash(&report).as_bytes().to_vec()
        );
        let ran = turns(&members[0], shard);
        let before = ran.iter().filter(|(lsn, _)| lsn < at).count();
        let after: Vec<u64> = ran.iter().map(|(lsn, _)| *lsn).filter(|l| l > at).collect();
        assert_eq!(before, 5, "shard {shard}");
        assert_eq!(after.len(), 1, "shard {shard}: {after:?}");
        assert!(*at > heads[shard as usize], "shard {shard}");
    }
    let (at, _) = upgrades(&members[0], 1)[0];
    let lsn: u64 = turn.strip_prefix("main:1:").unwrap().parse().unwrap();
    assert!(lsn > at, "{turn} is not after the switch at {at}");
    for (shard, source) in [(0, "actor-native"), (1, "actor-1")] {
        let (at, _) = upgrades(&members[0], shard)[0];
        let page = events(&members[0], source);
        assert!(
            page["events"].as_array().unwrap().iter().any(|e| {
                e["record_kind"] == 13
                    && e["source"]["lsn"] == at
                    && e["data"]["kind"] == "engine_upgrade"
                    && e["data"]["action"] == "engine.upgrade"
            }),
            "no engine upgrade event of shard {shard} at {at}: {page}"
        );
    }
}

/// The first page of the member's `GET /v1/events?source=<source>`.
fn events(member: &Member, source: &str) -> Value {
    let mut socket = std::os::unix::net::UnixStream::connect(member.dir.join("api.sock")).unwrap();
    write!(
        socket,
        "GET /v1/events?source={source}&limit=256 HTTP/1.1\r\nhost: kronik\r\n\
         connection: close\r\n\r\n"
    )
    .unwrap();
    let answer = common::read_answer(socket);
    let page: Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(answer.status, 200, "{page}");
    page
}

/// A turn of `shard` like its first one under a root of its own, recorded
/// as failed: its replay commits, which is a verified difference.
fn forge_a_failed_turn(member: &Member, shard: u32) {
    let (_, mut turn) = turns(member, shard).remove(0);
    turn.execution_id = String::new();
    turn.causal_key = Some(pb::CausalKey {
        root: "forged".into(),
        path: Vec::new(),
    });
    turn.effects.clear();
    turn.writes.clear();
    turn.messages.clear();
    turn.timers.clear();
    turn.outcome = Some(pb::Outcome {
        kind: pb::OutcomeKind::Failed as i32,
        error_code: "TURN_FAILED".into(),
        message: "forged: the recording says this failed".into(),
        output: None,
    });
    let log = data(member, shard).join("branches/main/log");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let env = kronik_core::env::Env::real(tokio::runtime::Handle::current());
        let (committed, _applied) = tokio::sync::mpsc::unbounded_channel();
        let (fatal, _fatal) = tokio::sync::oneshot::channel();
        let config = kronik_log::LogConfig::new(log, "main");
        let (log, _) = kronik_log::Log::open(&env, config, committed, fatal)
            .await
            .unwrap();
        log.append(Record::TurnRecord(turn)).await.unwrap();
    });
}

/// A difference on one shard is the member's verdict: the other shard's
/// pass clears nothing, and the shard's report says that it diverged.
#[test]
fn a_divergence_on_one_shard_fails_the_members_check() {
    let root = root();
    let mut members = served(root.path());
    members[0].kill();
    forge_a_failed_turn(&members[0], 1);

    let ran = check(&members[0], &["--json"], &[]);
    assert_eq!(ran.code, 1, "{ran:?}");
    let v = ran.json();
    assert_eq!(v["passed"], false, "{v}");
    assert_eq!(v["code"], "ENGINE_UPGRADE_DIVERGED", "{v}");
    assert_eq!(v["shards"][0]["passed"], true, "{v}");
    assert_eq!(v["shards"][1]["passed"], false, "{v}");
    assert!(v["shards"][0].get("diff_path").is_none(), "{v}");
    let diff = v["shards"][1]["diff_path"].as_str().unwrap();
    assert!(diff.contains("/shards/1/upgrade/"), "{diff}");
    assert!(Path::new(diff).is_file(), "{diff}");
    let report = |shard| -> Value {
        serde_json::from_slice(&std::fs::read(report_path(&members[0], shard)).unwrap()).unwrap()
    };
    assert_eq!(report(0)["passed"], true);
    assert_eq!(report(1)["passed"], false);

    let text = check(&members[0], &[], &["--dry-run"]);
    assert_eq!(text.code, 1, "{text:?}");
    let first =
        format!("Dry run: Upgrade check diverged: to {ENGINE_VERSION}, window 6h, 2 shards\n");
    assert!(text.stdout.starts_with(&first), "{text:?}");
    assert!(text.stdout.contains("  Shard 0       passed: "), "{text:?}");
    assert!(
        text.stdout.contains("  Shard 1       diverged: "),
        "{text:?}"
    );
    assert!(
        text.stderr
            .contains("ENGINE_UPGRADE_DIVERGED: identity replay of the last 6h has a verified difference on shard 1 ("),
        "{text:?}"
    );
}
