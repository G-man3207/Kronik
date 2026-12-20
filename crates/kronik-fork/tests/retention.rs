//! The retention window (docs/design/m6-storage.md §5): forks, replay and
//! proposals may only start within `retention.history` of the newest
//! record's logical time.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{Proc, audit, branch_names, diff_json, guest, propose_request, tempdir};
use kronik_core::error::ErrorCode;
use kronik_core::ids::Lsn;
use kronik_fork::diff::DiffOptions;
use kronik_fork::proposal::{Proposals, ProposeRequest};
use kronik_sched::NodeConfig;
use kronik_sched::snapshots::StorageConfig;

fn start(dir: &Path, history: Option<Duration>, segment: Option<u64>) -> Proc {
    let mut storage = StorageConfig::new(dir.to_path_buf());
    if let Some(h) = history {
        storage.history = h;
    }
    Proc::open(
        dir,
        NodeConfig {
            concurrency: 8,
            storage: Some(storage),
            segment_max_bytes: segment,
            ..NodeConfig::default()
        },
    )
}

fn first_turn(p: &Proc) -> Lsn {
    let mut found = None;
    let head = p.node.applied_lsn();
    p.rt.block_on(p.node.reader().read(1, head, |c| {
        if found.is_none() && matches!(c.record, kronik_proto::Record::TurnRecord(_)) {
            found = Some(c.lsn);
        }
        Ok(())
    }))
    .unwrap();
    found.expect("a turn")
}

/// Two turns whose logical times differ, without sleeping: a restart sets
/// the logical clock to the recovered high-water mark plus 1 ms, so the
/// second turn is strictly later even in the same wall millisecond.
fn two_turns(dir: &Path, history: Option<Duration>) -> (Proc, Lsn) {
    let p = start(dir, history, None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    let early = first_turn(&p);
    drop(p);
    let p = start(dir, history, None);
    p.send("counter/b", "increment", "");
    let hwm = p.node.store().db().time_hwm().unwrap();
    let early_time =
        p.rt.block_on(p.node.logical_time_at(early))
            .unwrap()
            .expect("the early turn");
    assert!(
        early_time < hwm,
        "early logical time {early_time} is not before the high-water mark {hwm}"
    );
    (p, early)
}

fn open_props(p: &Proc, dir: &Path) -> Arc<Proposals> {
    Arc::new(Proposals::open(p.node.clone(), dir.to_path_buf()).unwrap())
}

#[test]
fn fork_create_refuses_invalid_names_without_writing() {
    let dir = tempdir();
    let data = dir.path().join("data");
    let p = Proc::start(&data);
    let props = open_props(&p, &data);
    let head = p.node.applied_lsn();
    let create = |name: &str| {
        p.rt.block_on(props.create_fork(Some(name.into()), head, false, audit(), false, p.owner()))
    };
    let entries = || {
        [dir.path(), &data, &data.join("branches")].map(|path| {
            std::fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<BTreeSet<_>>()
        })
    };
    let before = entries();
    for name in [
        "main",
        "p-abc123",
        "v-abc123",
        "../..",
        "a/b",
        "Foo",
        "a_b",
        "-lead",
        &"a".repeat(64),
    ] {
        let err = create(name).unwrap_err();
        assert_eq!(err.code, ErrorCode::BadRequest, "{name:?}: {err}");
        assert!(
            err.message
                .contains(&format!("{name:?} is not a valid fork name")),
            "{name:?}: {err}"
        );
        assert_eq!(
            entries(),
            before,
            "refusing {name:?} changed the directory entries"
        );
    }
    assert!(p.rt.block_on(props.list()).is_empty());

    let (fork, dry_run) = create("abc-1").unwrap();
    assert!(!dry_run);
    assert_eq!(fork.id, "abc-1");
    assert!(data.join("branches/abc-1/proposal.json").is_file());
    assert!(p.rt.block_on(props.list()).iter().any(|f| f.id == fork.id));
}

#[test]
fn zero_history_refuses_an_early_fork_and_accepts_head() {
    let dir = tempdir();
    let (p, early) = two_turns(dir.path(), Some(Duration::ZERO));
    let props = open_props(&p, dir.path());
    let before = branch_names(dir.path());

    let dry = p.rt.block_on(props.create_fork(
        Some("early".into()),
        early,
        false,
        audit(),
        true,
        p.owner(),
    ));
    let err = dry.unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(err.message.contains("outside retention"), "{err}");
    assert!(err.message.contains(&early.to_string()), "{err}");
    assert!(err.message.contains("cutoff"), "{err}");
    assert!(err.message.contains("0ms"), "{err}");
    assert!(
        err.hint
            .as_deref()
            .is_some_and(|h| h.contains("kronik integrity")),
        "{err:?}"
    );
    assert_eq!(branch_names(dir.path()), before, "dry-run wrote a fork");

    let again =
        p.rt.block_on(props.create_fork(
            Some("early".into()),
            early,
            false,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap_err();
    assert!(again.message.contains("outside retention"), "{again}");
    assert_eq!(branch_names(dir.path()), before);

    let head = p.node.applied_lsn();
    let (made, dry_run) = p
        .rt
        .block_on(props.create_fork(Some("head".into()), head, false, audit(), false, p.owner()))
        .unwrap();
    assert!(!dry_run);
    assert_eq!(made.fork_lsn, head);
    assert!(dir.path().join("branches/head/proposal.json").is_file());
}

#[test]
fn zero_history_refuses_a_point_before_the_first_turn() {
    let dir = tempdir();
    let (p, early) = two_turns(dir.path(), Some(Duration::ZERO));
    assert!(early > 0, "the first turn has no preceding LSN");
    let before_first = early - 1;
    let props = open_props(&p, dir.path());
    let names = branch_names(dir.path());
    let err =
        p.rt.block_on(props.create_fork(
            Some("before".into()),
            before_first,
            false,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
    assert!(err.message.contains("outside retention"), "{err}");
    assert!(err.message.contains(&before_first.to_string()), "{err}");
    assert!(err.message.contains("cutoff"), "{err}");
    assert_eq!(branch_names(dir.path()), names, "create wrote a fork");
}

#[test]
fn propose_refuses_an_early_point_without_writing() {
    let dir = tempdir();
    let (p, early) = two_turns(dir.path(), Some(Duration::ZERO));
    let props = open_props(&p, dir.path());
    let wasm = std::fs::read(guest("counter-step2")).unwrap();
    let err =
        p.rt.block_on(props.propose(
            ProposeRequest {
                at: Some(early),
                dry_run: true,
                ..propose_request(vec![wasm])
            },
            p.owner(),
        ))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(err.message.contains("outside retention"), "{err}");
    assert!(err.message.contains(&early.to_string()), "{err}");
    assert!(
        !branch_names(dir.path()).iter().any(|n| n.starts_with("p-")),
        "propose wrote a proposal directory"
    );
}

#[test]
fn promote_is_stale_when_the_window_shrinks() {
    let dir = tempdir();
    // Default history (7 days): the early point is still inside.
    let (p, early) = two_turns(dir.path(), None);
    let props = open_props(&p, dir.path());
    let wasm = std::fs::read(guest("counter-step2")).unwrap();
    let (prop, _) =
        p.rt.block_on(props.propose(
            ProposeRequest {
                at: Some(early),
                ..propose_request(vec![wasm])
            },
            p.owner(),
        ))
        .unwrap();
    let id = prop.id.clone();
    let deployments = p.node.store().db().deployments().unwrap().len();
    drop(props);
    drop(p);

    let p = start(dir.path(), Some(Duration::ZERO), None);
    let props = open_props(&p, dir.path());
    let err =
        p.rt.block_on(props.promote(&id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProposalStale, "{err}");
    assert!(err.message.contains("outside retention"), "{err}");
    assert!(err.message.contains(&early.to_string()), "{err}");
    assert!(err.message.contains("cutoff"), "{err}");
    assert!(
        err.hint
            .as_deref()
            .is_some_and(|h| h.contains("kronik propose") && h.contains("--window 1h")),
        "{err:?}"
    );
    let saved = p.rt.block_on(props.get(&id)).unwrap();
    assert_eq!(saved.status, "stale");
    let file = std::fs::read_to_string(dir.path().join("branches").join(&id).join("proposal.json"))
        .unwrap();
    assert!(file.contains("\"status\": \"stale\""), "{file}");
    assert_eq!(
        p.node.store().db().deployments().unwrap().len(),
        deployments,
        "promote wrote a deployment"
    );
}

#[test]
fn promote_dry_run_of_an_aged_proposal_does_not_mark_it_stale() {
    let dir = tempdir();
    let (p, early) = two_turns(dir.path(), None);
    let props = open_props(&p, dir.path());
    let wasm = std::fs::read(guest("counter-step2")).unwrap();
    let (prop, _) =
        p.rt.block_on(props.propose(
            ProposeRequest {
                at: Some(early),
                ..propose_request(vec![wasm])
            },
            p.owner(),
        ))
        .unwrap();
    let id = prop.id.clone();
    let status = prop.status.clone();
    assert_ne!(status, "stale");
    drop(props);
    drop(p);

    let p = start(dir.path(), Some(Duration::ZERO), None);
    let props = open_props(&p, dir.path());
    let path = dir.path().join("branches").join(&id).join("proposal.json");
    let before = std::fs::read(&path).unwrap();
    let err =
        p.rt.block_on(props.promote(&id, audit(), true, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProposalStale, "{err}");
    assert!(err.message.contains("outside retention"), "{err}");
    let saved = p.rt.block_on(props.get(&id)).unwrap();
    assert_eq!(saved.status, status);
    assert_ne!(saved.status, "stale");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn replay_refuses_after_the_window_shrinks() {
    let dir = tempdir();
    let (p, early) = two_turns(dir.path(), None);
    let props = open_props(&p, dir.path());
    p.rt.block_on(props.create_fork(Some("try".into()), early, false, audit(), false, p.owner()))
        .unwrap();
    drop(props);
    drop(p);

    let p = start(dir.path(), Some(Duration::ZERO), None);
    let props = open_props(&p, dir.path());
    let err =
        p.rt.block_on(props.fork_replay("try", None, DiffOptions::default(), Some(2), p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
    assert!(err.message.contains("outside retention"), "{err}");
    assert!(err.message.contains(&early.to_string()), "{err}");
}

#[test]
fn fork_create_refuses_a_point_the_log_no_longer_covers() {
    let dir = tempdir();
    let log_dir = dir.path().join("branches/main/log");
    let p = start(dir.path(), Some(Duration::ZERO), Some(4096));
    p.deploy("counter");
    for i in 0..80 {
        p.send(&format!("counter/k{}", i % 5), "increment", "");
    }
    let before = kronik_log::segment_starts(&log_dir).unwrap();
    assert!(before.len() > 3, "{before:?}");
    let _ = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    // With history 0 the snapshot is the window's base once a turn of a later
    // millisecond has put it behind the window; the next pass compacts.
    let hwm = p.node.store().db().time_hwm().unwrap();
    while p.node.store().db().time_hwm().unwrap() <= hwm {
        std::thread::sleep(Duration::from_millis(2));
        p.send("counter/tick", "increment", "");
    }
    let storage = p.node.storage_config().unwrap().clone();
    p.node.compact(&storage).unwrap();
    let after = kronik_log::segment_starts(&log_dir).unwrap();
    assert!(
        after[0] > 1,
        "compaction did not delete a segment: {after:?}"
    );
    drop(p);

    // A huge history makes the time window pass (cutoff 0). The refusal
    // is then the physical gap: the log no longer reaches LSN 1.
    let p = start(
        dir.path(),
        Some(Duration::from_millis(u64::MAX)),
        Some(4096),
    );
    let props = open_props(&p, dir.path());
    let err =
        p.rt.block_on(props.create_fork(Some("gone".into()), 1, false, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest, "{err}");
    assert!(err.message.contains("outside retention"), "{err}");
    assert!(
        !dir.path().join("branches/gone").exists(),
        "create wrote a fork the log does not cover"
    );
}

fn window_request() -> ProposeRequest {
    propose_request(vec![std::fs::read(guest("counter-step2")).unwrap()])
}

fn propose_window(p: &Proc, props: &Arc<Proposals>) -> kronik_fork::proposal::Proposal {
    p.rt.block_on(props.propose(window_request(), p.owner()))
        .unwrap()
        .0
}

/// The quickstart walk on a young node (v0.1 gap): the first deployment
/// sits alone in segment 1, with no turn time. A graceful stop (the
/// shutdown snapshot compacts) must not delete it as older than 7 days: the
/// next proposal replays the whole hour and a fork at LSN 3 is allowed.
#[test]
fn a_young_nodes_first_deployment_survives_its_first_restart() {
    let dir = tempdir();
    let log_dir = dir.path().join("branches/main/log");
    // Every batch in a segment of its own, like the walk's segment 1.
    let p = start(dir.path(), None, Some(1));
    p.deploy("counter");
    for i in 0..12 {
        p.send(&format!("counter/k{}", i % 3), "increment", "");
    }
    assert_eq!(kronik_log::segment_starts(&log_dir).unwrap()[0], 1);
    p.rt.block_on(p.node.shutdown_snapshot())
        .unwrap()
        .expect("a shutdown snapshot");
    drop(p);
    let p = start(dir.path(), None, Some(1));
    assert_eq!(
        kronik_log::segment_starts(&log_dir).unwrap()[0],
        1,
        "retention deleted the first deployment's segment"
    );
    let props = open_props(&p, dir.path());
    let prop = propose_window(&p, &props);
    assert_eq!(prop.summary["root_inputs"], 12, "{}", prop.summary);
    let warnings = props.warnings(&prop);
    assert!(warnings.is_empty(), "{warnings:?}");
    let (fork, _) =
        p.rt.block_on(props.create_fork(Some("at3".into()), 3, false, audit(), false, p.owner()))
            .unwrap();
    assert_eq!(fork.fork_lsn, 3);
}

/// When retention really cut a proposal's window, the proposal says so
/// (`warnings`, and `base.window_cut` in the diff) instead of silently
/// replaying less.
#[test]
fn a_window_cut_by_retention_is_reported() {
    let dir = tempdir();
    let log_dir = dir.path().join("branches/main/log");
    // A 2 s history: the turns before the 3 s pause fall out of it, the
    // proposal's 1 h window still asks for them.
    let p = start(dir.path(), Some(Duration::from_secs(2)), Some(1));
    p.deploy("counter");
    for i in 0..5 {
        p.send(&format!("counter/k{i}"), "increment", "");
    }
    // The window's base: once the pause has taken it out of the window,
    // every fork point in the window can start from it, and retention
    // deletes the log before it.
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let k5 = p.send("counter/k5", "increment", "");
    p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    assert!(
        kronik_log::segment_starts(&log_dir).unwrap()[0] > 1,
        "nothing was compacted"
    );
    p.send("counter/late", "increment", "");
    let props = open_props(&p, dir.path());
    let snap = k5.turn_id;
    // The fork starts at the oldest point inside the 2 s window: k5's turn,
    // the first one in it (the point before it is k4's state, outside).
    let expected_cut = (3_600_000, snap.lsn);
    // The cut is known before a turn is replayed: the proposal reports it
    // while it runs, not only once it is evaluated.
    let running =
        p.rt.block_on(props.propose_job(window_request(), false, p.owner()))
            .unwrap()
            .0;
    assert_eq!(running.status, "running");
    let cut = running
        .window_cut
        .clone()
        .expect("the cut is recorded while the proposal runs");
    assert_eq!((cut.window_ms, cut.kept_from_lsn), expected_cut);
    let prop = p.rt.block_on(props.wait(&running.id)).unwrap();
    assert_eq!(prop.summary["root_inputs"], 1, "{}", prop.summary);
    let cut = prop.window_cut.clone().expect("the cut is recorded");
    assert_eq!((cut.window_ms, cut.kept_from_lsn), expected_cut);
    let warnings = props.warnings(&prop);
    assert!(
        warnings.len() == 1 && warnings[0].contains("retention cut the window"),
        "{warnings:?}"
    );
    let diff = diff_json(&p, &props, &prop.id);
    assert_eq!(
        diff["base"]["window_cut"]["kept_from_lsn"], snap.lsn,
        "{}",
        diff["base"]
    );
    let md = String::from_utf8(p.rt.block_on(props.diff(&prop.id, true, false)).unwrap()).unwrap();
    assert!(md.contains("Window cut by retention"), "{md}");
}

/// A node with a short window, frequent snapshots and few kept, so the
/// window's base moves within seconds.
fn start_moving(dir: &Path) -> Proc {
    let mut storage = StorageConfig::new(dir.to_path_buf());
    storage.history = Duration::from_secs(3);
    storage.snapshot_interval = Duration::from_millis(400);
    storage.snapshots_kept = 2;
    Proc::open(
        dir,
        NodeConfig {
            concurrency: 8,
            storage: Some(storage),
            segment_max_bytes: Some(1),
            ..NodeConfig::default()
        },
    )
}

/// The history window is how far back forks and replay can go (the brief):
/// after retention has moved the window's base several times, a fork at the
/// oldest point still inside the window works (#66). Before, compaction
/// followed the newest snapshot and pruning kept only the newest
/// `snapshots_kept` and the oldest the log continued, so up to all but the
/// newest `snapshots_kept` intervals of the window were "outside retention".
#[test]
fn a_fork_at_the_old_edge_of_the_window_works_after_the_base_moved() {
    let dir = tempdir();
    let data = dir.path();
    let log_dir = data.join("branches/main/log");
    let p = start_moving(data);
    p.deploy("counter");
    let mut first_snapshot = None;
    // About 9 s of turns, a snapshot every 400 ms: three windows.
    for i in 0..72 {
        p.send(&format!("counter/k{}", i % 4), "increment", "");
        std::thread::sleep(Duration::from_millis(125));
        if i % 3 == 2 {
            let m = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
            first_snapshot.get_or_insert(m.lsn);
        }
    }
    let log_first = kronik_log::segment_starts(&log_dir).unwrap()[0];
    assert!(log_first > 1, "nothing was compacted");
    let snapshots: Vec<u64> = p.node.snapshots().unwrap().iter().map(|m| m.lsn).collect();
    assert!(
        !snapshots.contains(&first_snapshot.unwrap()),
        "the base never moved: {snapshots:?}"
    );
    let cutoff = p.node.retention_cutoff().unwrap().unwrap();
    let head = p.node.applied_lsn();
    let oldest = (log_first..=head)
        .find(|&lsn| {
            p.rt.block_on(p.node.logical_time_at(lsn))
                .unwrap()
                .is_some_and(|t| t >= cutoff)
        })
        .expect("a turn inside the window");
    let base = kronik_fork::pick_base(data, "main", oldest, false, None)
        .unwrap_or_else(|e| panic!("lsn {oldest} (log from {log_first}, {snapshots:?}): {e}"))
        .expect("a compacted log needs a base");
    assert!(base.lsn <= oldest);
    let props = open_props(&p, data);
    let (fork, _) =
        p.rt.block_on(props.create_fork(
            Some("edge".into()),
            oldest,
            false,
            audit(),
            false,
            p.owner(),
        ))
        .unwrap_or_else(|e| panic!("fork at {oldest}: {e}"));
    assert_eq!(fork.fork_lsn, oldest);
}

/// #2063: the erasure floor in the branch's `state.db` keeps a fork off a
/// snapshot from before an erasure. A floor that cannot be read stops the
/// fork with the read error. It is not "no erasure", and not the request's
/// fault: a promote does not mark the proposal stale. The node keeps its open
/// database while the file is moved away, so only a reader by path fails.
/// Without that file the floor is the newest snapshot's, as a follower's is
/// (#2123), so the snapshot's `state.db` is moved away too.
#[test]
fn an_unreadable_erasure_floor_stops_a_fork_without_making_it_stale() {
    let dir = tempdir();
    let data = dir.path();
    let p = start(data, None, None);
    p.deploy("counter");
    p.send("counter/a", "increment", "");
    let snapshot = p.rt.block_on(p.node.snapshot("manual", p.owner())).unwrap();
    p.send("counter/a", "increment", "");
    let head = p.node.applied_lsn();
    let base = kronik_fork::pick_base(data, "main", head, false, None).unwrap();
    assert_eq!(base.map(|b| b.lsn), Some(snapshot.lsn));
    let props = open_props(&p, data);
    let wasm = std::fs::read(guest("counter-step2")).unwrap();
    let (prop, _) =
        p.rt.block_on(props.propose(propose_request(vec![wasm]), p.owner()))
            .unwrap();
    let (newest, _) = kronik_sched::snapshots::list(data, "main").pop().unwrap();
    let moved = [
        (
            data.join("branches/main/state.db"),
            data.join("state.db.away"),
        ),
        (newest.join("state.db"), data.join("snapshot.db.away")),
    ];
    for (file, away) in &moved {
        std::fs::rename(file, away).unwrap();
    }
    let err = kronik_fork::pick_base(data, "main", head, false, None).unwrap_err();
    assert!(matches!(err, kronik_fork::BaseError::Store(_)), "{err}");
    let err =
        p.rt.block_on(props.promote(&prop.id, audit(), false, p.owner()))
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal, "{err}");
    assert_ne!(p.rt.block_on(props.get(&prop.id)).unwrap().status, "stale");
    for (file, away) in &moved {
        std::fs::rename(away, file).unwrap();
    }
}
