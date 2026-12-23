//! History and trace read their records by position and open each segment
//! once, not once a record (#1947), and a trace reads a bounded part of its
//! causal tree (#2052).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::call;
use kronik_api::Api;
use kronik_core::env::Env;
use kronik_core::env::test_fs::{FsCall, Then, hooked};
use kronik_log::{encode_entry, segment_header, segment_name};
use kronik_proto::{Record, log::v1 as pb};
use kronik_sched::{Node, NodeConfig, start_local};
use serde_json::{Value, json};

/// The turns of `counter/a` in each segment, ...
const PER_SEGMENT: u64 = 60;
/// ... and in the log: more than a connection-filtered history scans.
const TURNS: u64 = 6000;
/// A causal tree, `(lsn, path)`: its root, then two children of the root in
/// a later segment, the second with a child of its own.
const TREE: [(u64, &[u32]); 4] = [(100, &[]), (200, &[0]), (230, &[1]), (235, &[1, 0])];
/// A wide causal tree: its root, then each turn up to [`WIDE_LAST`] a child
/// of the root, more turns than a trace reads.
const WIDE: u64 = 1000;
const WIDE_LAST: u64 = 5000;

/// The turn at `lsn`: in [`TREE`] or the wide tree, or the root of a tree of
/// its own.
fn turn(lsn: u64) -> Record {
    let actor = pb::ActorRef {
        kind: "counter".into(),
        key: "a".into(),
    };
    let (root, path) = match TREE.iter().find(|(at, _)| *at == lsn) {
        Some((_, path)) => ("7".repeat(32), path.to_vec()),
        None if lsn == WIDE => ("8".repeat(32), Vec::new()),
        None if (WIDE..=WIDE_LAST).contains(&lsn) => ("8".repeat(32), vec![lsn as u32]),
        None => (format!("{lsn:032x}"), Vec::new()),
    };
    Record::TurnRecord(pb::TurnRecord {
        execution_id: format!("e{lsn}"),
        actor: Some(actor.clone()),
        causal_key: Some(pb::CausalKey {
            root,
            path: path
                .iter()
                .map(|&ordinal| pb::CausalStep {
                    actor: Some(actor.clone()),
                    ordinal,
                })
                .collect(),
        }),
        input: Some(pb::Input {
            kind: Some(pb::input::Kind::Migrate(pb::MigrateInput {
                from_schema_version: 0,
                to_schema_version: 1,
            })),
        }),
        outcome: Some(pb::Outcome {
            kind: pb::OutcomeKind::Committed as i32,
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// The start of the segment that holds `lsn`.
fn segment_of(lsn: u64) -> u64 {
    (lsn - 1) / PER_SEGMENT * PER_SEGMENT + 1
}

/// The start a `.seg` file is named after.
fn start_of(path: &Path) -> u64 {
    path.file_stem().unwrap().to_str().unwrap().parse().unwrap()
}

struct Site {
    api: Api,
    node: Arc<Node>,
    /// The opens, lengths and reads of segment files.
    calls: Arc<Mutex<Vec<FsCall>>>,
    _data: tempfile::TempDir,
}

/// A node over [`TURNS`] turns of `counter/a`, [`PER_SEGMENT`] a segment.
async fn site() -> Site {
    site_with(turn).await
}

async fn site_with(record: impl Fn(u64) -> Record) -> Site {
    let data = tempfile::tempdir().unwrap();
    let log = data.path().join("branches/main/log");
    std::fs::create_dir_all(&log).unwrap();
    for first in (1..=TURNS).step_by(PER_SEGMENT as usize) {
        let mut image = segment_header("main", first);
        for lsn in first..first + PER_SEGMENT {
            encode_entry(lsn, &record(lsn), &mut image);
        }
        std::fs::write(log.join(segment_name(first)), image).unwrap();
    }
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut env = Env::real(tokio::runtime::Handle::current());
    env.fs = hooked(env.fs.clone(), {
        let calls = calls.clone();
        move |call| {
            if let FsCall::Open(path, _) | FsCall::Len(path) | FsCall::ReadAt { path, .. } = call
                && path.extension().is_some_and(|x| x == "seg")
            {
                calls.lock().unwrap().push(call.clone());
            }
            Then::Forward
        }
    });
    let node = start_local(env, data.path(), NodeConfig::default())
        .await
        .unwrap();
    Site {
        api: Api::new(node.clone()),
        node,
        calls,
        _data: data,
    }
}

impl Site {
    /// The answer to `GET path` and the segment calls it made.
    async fn get(&self, path: &str) -> (Value, Vec<FsCall>) {
        self.calls.lock().unwrap().clear();
        let (status, v) = call(&self.api, "GET", path, Value::Null).await;
        assert_eq!(status, 200, "{path}: {v}");
        (v, std::mem::take(&mut *self.calls.lock().unwrap()))
    }
}

/// `calls` opened each segment of `lsns` once and took its length once, and
/// read each of `reads` records with two reads: its envelope and its body.
fn assert_each_segment_once(calls: &[FsCall], lsns: &[u64], reads: usize) {
    let opened: Vec<u64> = calls
        .iter()
        .filter_map(|c| match c {
            FsCall::Open(path, _) => Some(start_of(path)),
            _ => None,
        })
        .collect();
    let segments: BTreeSet<u64> = lsns.iter().map(|&lsn| segment_of(lsn)).collect();
    assert_eq!(opened.len(), segments.len(), "{opened:?}");
    assert_eq!(opened.into_iter().collect::<BTreeSet<_>>(), segments);
    let lengths = calls.iter().filter(|c| matches!(c, FsCall::Len(_))).count();
    assert_eq!(lengths, segments.len());
    let read = calls
        .iter()
        .filter(|c| matches!(c, FsCall::ReadAt { .. }))
        .count();
    assert_eq!(read, 2 * reads);
}

/// The default page: the 100 newest turns, across two segments.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_page_opens_each_segment_once() {
    let site = site().await;
    let (page, calls) = site.get("/v1/actors/counter/a/history").await;
    let lsns: Vec<u64> = page["turns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["lsn"].as_u64().unwrap())
        .collect();
    assert_eq!(lsns, (TURNS - 99..=TURNS).rev().collect::<Vec<_>>());
    assert_eq!(page["next"], TURNS - 99);
    assert_each_segment_once(&calls, &lsns, lsns.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_page_opens_each_segment_once_even_with_interleaved_ids() {
    use pb::connection_input::Event;

    let openings = [61, 1, 62, 2, 121];
    let site = site_with(|lsn| {
        let mut record = turn(lsn);
        let t = record.turn_mut().unwrap();
        t.logical_time_ms = lsn * 10;
        let Some(id) = openings.iter().position(|&at| lsn == at || lsn == at + 180) else {
            return record;
        };
        let event = if lsn == openings[id] {
            t.outcome.as_mut().unwrap().output =
                Some(pb::outcome::Output::Accept(pb::ConnectionAccept::default()));
            let body = pb::body::Value::Inline(pb::Sealable::new_plain(None, b""));
            Event::Open(pb::ConnectionOpen {
                request: Some(pb::HttpInput {
                    method: "GET".into(),
                    body: Some(pb::Body { value: Some(body) }),
                    ..Default::default()
                }),
            })
        } else {
            Event::Close(pb::ConnectionClose {
                cause: pb::CloseCause::Client as i32,
                code: 1000,
                frames_written_known: true,
                ..Default::default()
            })
        };
        t.input = Some(pb::Input {
            kind: Some(pb::input::Kind::Connection(pb::ConnectionInput {
                connection: format!("c-{id:032x}"),
                protocol: pb::ConnectionProtocol::Websocket as i32,
                event: Some(event),
                ..Default::default()
            })),
        });
        record
    })
    .await;

    let path = "/v1/connections?state=closed&limit=4";
    let (page, calls) = site.get(path).await;
    assert_each_segment_once(&calls, &openings[..4], 4);
    assert_eq!(page["next"], format!("c-{:032x}", 3));
    for (id, &lsn) in openings[..4].iter().enumerate() {
        let row = &page["connections"][id];
        assert_eq!(row["id"], format!("c-{id:032x}"));
        assert_eq!(row["opened"]["turn_id"], format!("main:{lsn}"));
        assert_eq!(row["opened"]["logical_time_ms"], lsn * 10);
    }

    site.node.store().db().compact(61, 0).unwrap();
    let (page, calls) = site.get(path).await;
    assert_each_segment_once(&calls, &[61, 62], 2);
    assert_eq!(page["connections"].as_array().unwrap().len(), 4);
    assert_eq!(
        page["connections"][1]["opened"]["logical_time_ms"],
        Value::Null
    );
    assert_eq!(page["connections"][2]["opened"]["logical_time_ms"], 620);
}

/// No turn is the connection's, so the scan reads its 5,000 turns, 25
/// pages of `state.db`, and stops there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_filtered_history_opens_each_segment_once() {
    let site = site().await;
    let none = format!("c-{}", "0".repeat(32));
    let (page, calls) = site
        .get(&format!("/v1/actors/counter/a/history?connection={none}"))
        .await;
    assert_eq!(page["turns"], json!([]), "{page}");
    assert_eq!(page["next"], TURNS - 4999);
    let lsns: Vec<u64> = (TURNS - 4999..=TURNS).collect();
    assert_each_segment_once(&calls, &lsns, lsns.len());
}

/// The trace of the root's second child, in a later segment than the root
/// and in the same one as the first child and its own child: the request
/// reads the turn, then each turn of its tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_opens_each_segment_of_its_tree_once() {
    let site = site().await;
    assert_eq!(segment_of(200), segment_of(235));
    assert_ne!(segment_of(100), segment_of(230));
    let (trace, calls) = site.get("/v1/turns/main:230/trace").await;
    assert_eq!(trace["turn"]["lsn"], 230, "{trace}");
    assert_eq!(trace["root"]["lsn"], 100, "{trace}");
    let ancestors: Vec<&Value> = trace["ancestors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| &t["turn_id"])
        .collect();
    assert_eq!(ancestors, [&json!("main:100")]);
    assert_eq!(trace["descendants"][0]["turn_id"], "main:235", "{trace}");
    assert_eq!(trace["descendants"].as_array().unwrap().len(), 1);
    assert_eq!(trace["truncated"], false, "{trace}");
    assert!(trace.get("truncated_by").is_none(), "{trace}");
    assert_each_segment_once(&calls, &[230, 100, 200, 235], 4);
}

/// A trace in a tree of more than 2,000 other turns reads the 1,000 nearest
/// on each side and the root input's first turns, whatever the tree's size,
/// and names the bound (#2052): a child in the middle of the wide tree
/// finds its parent, the root, outside the turns beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trace_of_a_large_tree_reads_the_turns_nearest_it() {
    let site = site().await;
    let (trace, calls) = site.get("/v1/turns/main:3000/trace").await;
    assert_eq!(trace["root"]["lsn"], WIDE, "{trace}");
    assert_eq!(trace["ancestors"].as_array().unwrap().len(), 1, "{trace}");
    assert_eq!(trace["ancestors"][0]["turn_id"], "main:1000", "{trace}");
    assert_eq!(trace["descendants"], json!([]), "{trace}");
    assert_eq!(trace["truncated"], true, "{trace}");
    assert_eq!(trace["truncated_by"], json!(["turns"]), "{trace}");
    let mut lsns = vec![3000, WIDE, WIDE + 1];
    lsns.extend((2000..3000).chain(3001..=4000));
    assert_each_segment_once(&calls, &lsns, lsns.len());

    let (trace, calls) = site.get(&format!("/v1/turns/main:{WIDE}/trace")).await;
    assert_eq!(trace["root"]["lsn"], WIDE, "{trace}");
    assert_eq!(trace["ancestors"], json!([]), "{trace}");
    let children: Vec<&Value> = trace["descendants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| &t["turn_id"])
        .collect();
    let first: Vec<Value> = (WIDE + 1..=WIDE + 1000)
        .map(|lsn| json!(format!("main:{lsn}")))
        .collect();
    assert_eq!(children, first.iter().collect::<Vec<_>>());
    assert_eq!(
        trace["truncated_by"],
        json!(["descendants", "turns"]),
        "{trace}"
    );
    let lsns: Vec<u64> = (WIDE..=WIDE + 2000).collect();
    assert_each_segment_once(&calls, &lsns, lsns.len());
}
