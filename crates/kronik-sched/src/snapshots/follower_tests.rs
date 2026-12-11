//! A cluster follower's copies of its leader's snapshots (M16): fetched,
//! adopted into a log whose segments roll elsewhere, and started from.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::test_support::{COUNTER, audit, env, run};
use kronik_core::ids::ActorRef;
use kronik_log::{EnvelopeReader, LogConfig, Position, Replica};

async fn start(dir: &Path) -> std::sync::Arc<Node> {
    let mut storage = StorageConfig::new(dir.to_path_buf());
    storage.history = Duration::ZERO;
    let config = crate::NodeConfig {
        concurrency: 8,
        storage: Some(storage),
        segment_max_bytes: Some(4096),
        ..Default::default()
    };
    crate::start_local(env(), dir, config).await.unwrap()
}

async fn increment(node: &Node, key: &str) {
    let message = pb::Message {
        name: "increment".into(),
        content_type: "text/plain".into(),
        body: Some(pb::Sealable::new_plain(None, Vec::new())),
        blobs: Vec::new(),
        retained_compensation_source: None,
    };
    let actor = ActorRef::parse(&format!("counter/{key}")).unwrap();
    let authority = node.local_operator_authority().unwrap();
    let r = node.send(actor, message, audit(), false, authority).await;
    assert!(r.unwrap().expect("a turn").committed());
}

/// Every record's place in the log of `data`.
async fn places(data: &Path) -> BTreeMap<Lsn, Position> {
    let mut out = BTreeMap::new();
    kronik_log::LogReader::new(env(), data.join("branches/main/log"), "main")
        .read(1, Lsn::MAX, |c| {
            out.insert(c.lsn, c.pos);
            Ok(())
        })
        .await
        .unwrap();
    out
}

/// A segment's start, last LSN and last logical time.
type Segment = (Lsn, Lsn, u64);

/// Where the state in `state.db` says the turns from `first` on are, and its
/// segments.
fn turns(state: &Path, first: Lsn) -> (BTreeMap<Lsn, Position>, Vec<Segment>) {
    let conn = rusqlite::Connection::open(state).unwrap();
    let mut st = conn
        .prepare("SELECT lsn, segment, offset FROM turn_index WHERE lsn >= ?1")
        .unwrap();
    let turns = st
        .query_map([first as i64], |r| {
            let pos = Position {
                segment: r.get::<_, i64>(1)? as Lsn,
                offset: r.get::<_, i64>(2)? as u64,
            };
            Ok((r.get::<_, i64>(0)? as Lsn, pos))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut st = conn
        .prepare("SELECT start, last_lsn, last_time_ms FROM segments ORDER BY start")
        .unwrap();
    let get = |r: &rusqlite::Row<'_>, i| r.get::<_, i64>(i).map(|v| v as u64);
    let segments = st
        .query_map([], |r| Ok((get(r, 0)?, get(r, 1)?, get(r, 2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (turns, segments)
}

/// Copies `from`'s snapshot at `lsn` the way a follower fetches it.
fn fetch(from: &Path, to: &Path, lsn: Lsn) {
    let (dir, manifest) = list(from, "main")
        .into_iter()
        .find(|(_, m)| m.lsn == lsn)
        .unwrap();
    let tmp = begin_fetch(to, "main").unwrap();
    for f in &manifest.files {
        let dest = tmp.join(&f.path);
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::copy(dir.join(&f.path), dest).unwrap();
    }
    finish_fetch(to, "main", &tmp, &manifest).unwrap();
}

#[test]
fn a_follower_starts_from_its_leaders_snapshot_in_its_own_segments() {
    let (leader, follower) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (leader, follower) = (leader.path(), follower.path());
    let (first, snapshot, hash, end) = run(async {
        let node = start(leader).await;
        let wasm = std::fs::read(COUNTER).unwrap();
        let owner = node.local_operator_authority().unwrap();
        node.deploy(&wasm, audit(), false, owner).await.unwrap();
        for i in 0..120 {
            increment(&node, &format!("k{}", i % 7)).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            if i == 40 || i == 90 {
                node.snapshot_configured("manual").await.unwrap();
            }
        }
        // Between the two snapshots retention stops at the older one.
        let storage = node.storage_config().unwrap();
        let first = node.log_first(storage).unwrap();
        let points = list(leader, "main");
        let snapshot = points.last().unwrap().1.lsn;
        assert!(first > 1 && first < snapshot, "{first} {snapshot}");
        let hash = node.store().state_hash().unwrap();
        (first, snapshot, hash, node.applied_lsn())
    });

    // The follower: the leader's entries from `first`, in longer segments.
    let log = follower.join("branches/main/log");
    let theirs = run(async {
        let mut cfg = LogConfig::new(log.clone(), "main");
        cfg.segment_max_bytes = 7000;
        let (mut replica, _) = Replica::open(&env(), cfg).await.unwrap();
        replica.reset(first).await.unwrap();
        let mut reader = EnvelopeReader::new(env(), leader.join("branches/main/log"));
        let mut copy = async |upto: Lsn| {
            while replica.next_lsn() <= upto {
                let next = replica.next_lsn();
                let (bytes, _) = reader.read(next, upto, 500, true).await.unwrap().unwrap();
                replica.append(next, bytes).await.unwrap();
            }
        };
        fetch(leader, follower, snapshot);
        assert_eq!(held(follower, "main"), [snapshot].into());
        // Not before it has the records: the snapshot waits.
        copy(snapshot - 1).await;
        adopt(&env(), follower, "main", snapshot - 1).await.unwrap();
        assert!(list(follower, "main").is_empty());
        let short = adopt(&env(), follower, "main", snapshot).await;
        assert!(short.unwrap_err().contains("the log ends at"));
        assert!(
            prepare_state(follower, "main").is_err(),
            "no usable snapshot"
        );
        assert_eq!(held(follower, "main"), [snapshot].into());
        copy(end).await;
        // One that cannot be used does not keep the next one out.
        let name = format!("{INCOMING}{}", dir_name(snapshot - 1));
        let broken = snapshots_dir(follower, "main").join(name);
        std::fs::create_dir(&broken).unwrap();
        std::fs::write(broken.join("state.db"), b"not a database").unwrap();
        std::fs::write(broken.join("manifest.json"), b"{}").unwrap();
        let e = adopt(&env(), follower, "main", end).await.unwrap_err();
        assert!(
            e.contains(&format!("at lsn {}: state.db", snapshot - 1)),
            "{e}"
        );
        assert_eq!(complete(follower, "main"), [snapshot].into());
        drop_held(follower, "main", &[snapshot].into()).unwrap();
        adopt(&env(), follower, "main", end).await.unwrap();
        places(follower).await
    });
    let theirs_by_leader = run(places(leader));
    assert_ne!(theirs, theirs_by_leader, "the segments roll elsewhere");
    let (dir, manifest) = list(follower, "main").pop().unwrap();
    assert_eq!((manifest.lsn, held(follower, "main").len()), (snapshot, 1));
    let state = manifest
        .files
        .iter()
        .find(|f| f.path == "state.db")
        .unwrap();
    let now = hash_file(&dir.join("state.db")).unwrap();
    assert_eq!((state.size, state.blake3.clone()), now);
    let starts = kronik_log::segment_starts(&log).unwrap();
    assert!(manifest.segments.iter().all(|s| {
        starts
            .iter()
            .any(|start| *s == kronik_log::segment_name(*start))
    }));
    let (index, segments) = turns(&dir.join("state.db"), 0);
    assert!(index.len() > 20);
    for (lsn, pos) in &index {
        assert_eq!(theirs[lsn], *pos, "lsn {lsn}");
    }
    let expected: Vec<(Lsn, Lsn)> = starts
        .iter()
        .zip(starts.iter().skip(1).chain([&Lsn::MAX]))
        .filter(|(start, _)| **start <= snapshot)
        .map(|(start, next)| (*start, (next - 1).min(snapshot)))
        .collect();
    let bounds: Vec<(Lsn, Lsn)> = segments.iter().map(|(s, l, _)| (*s, *l)).collect();
    assert_eq!(bounds, expected);
    assert!(segments.windows(2).all(|w| w[0].2 <= w[1].2 && w[0].2 > 0));

    // The shard's next leader: the same state, and retention goes on.
    for dir in ["code", "keys"] {
        std::fs::create_dir_all(follower.join(dir)).unwrap();
        for entry in std::fs::read_dir(leader.join(dir)).unwrap() {
            let from = entry.unwrap().path();
            let name = from.file_name().unwrap().to_owned();
            if name == "master.key" || dir == "code" {
                std::fs::copy(&from, follower.join(dir).join(name)).unwrap();
            }
        }
    }
    run(async {
        let node = start(follower).await;
        assert_eq!(node.store().state_hash().unwrap(), hash);
        for _ in 0..60 {
            increment(&node, "k1").await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        node.snapshot_configured("manual").await.unwrap();
        increment(&node, "k1").await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        increment(&node, "k1").await;
        let storage = node.storage_config().unwrap().clone();
        let later = node.compact(&storage).unwrap();
        assert!(later > first, "{later} {first}");
        let (index, _) = turns(&follower.join("branches/main/state.db"), later);
        let places = places(follower).await;
        assert!(index.iter().all(|(lsn, pos)| places[lsn] == *pos));
    });

    // What the leader no longer keeps goes; a snapshot from before the log's
    // first record is of no use.
    fetch(leader, follower, snapshot);
    drop_held(follower, "main", &BTreeSet::from([snapshot])).unwrap();
    assert_eq!(held(follower, "main"), [snapshot].into());
    run(async { adopt(&env(), follower, "main", Lsn::MAX).await }).unwrap();
    drop_held(follower, "main", &BTreeSet::new()).unwrap();
    assert!(held(follower, "main").is_empty());
}

#[test]
fn followers_copy_the_base_and_one_snapshot_a_step_after_it() {
    let (day, hour) = (86_400_000, 3_600_000);
    let point = |lsn: Lsn, logical_time_ms| SnapshotPoint {
        lsn,
        logical_time_ms,
    };
    // Nine daily snapshots, then hourly ones.
    let mut all: Vec<SnapshotPoint> = (1..=9).map(|d| point(d * 100, d * day)).collect();
    all.extend((1..=30).map(|h| point(900 + h, 9 * day + h * hour)));
    let now = 9 * day + 30 * hour;
    let plan = |all: &[SnapshotPoint], first, floor, held: &BTreeSet<Lsn>| {
        let plan = retention_plan(all, first, now - 7 * day, 48, day, floor);
        copied_snapshots(&window_snapshots(all, &plan, first, floor), held, day)
    };
    let none = BTreeSet::new();
    let days = BTreeSet::from([300, 400, 500, 600, 700, 800, 900, 924]);
    assert_eq!(plan(&all, 150, None, &none), days);
    // The next hour changes nothing; a day later there is one more.
    all.push(point(931, now + hour));
    assert_eq!(plan(&all, 150, None, &days), days);
    all.push(point(960, 12 * day));
    let more = plan(&all, 150, None, &days);
    assert_eq!(more, &days | &BTreeSet::from([960]));
    // After an erasure, only what came after it; none from before the log's
    // first record.
    assert_eq!(
        plan(&all, 150, Some(931), &days),
        BTreeSet::from([931, 960])
    );
    assert_eq!(
        plan(&all, 922, None, &days),
        BTreeSet::from([921, 924, 960])
    );
    assert_eq!(plan(&all[..1], 1, None, &none), BTreeSet::from([100]));
    assert!(plan(&[], 1, None, &none).is_empty());
}

/// With a short window the base is another snapshot each time one is taken:
/// a follower copies that one, or the chain's next, not all of it again.
#[test]
fn a_base_that_moves_each_hour_costs_one_copy_an_hour() {
    let hour = 3_600_000;
    let (history, step) = (24 * hour, 24 * hour / 7);
    let (mut all, mut held, mut copies) = (Vec::new(), BTreeSet::new(), 0);
    for h in 1..=200 {
        all.push(SnapshotPoint {
            lsn: h * 10,
            logical_time_ms: h * hour,
        });
        let cutoff = (h * hour).saturating_sub(history);
        let plan = retention_plan(&all, 1, cutoff, 48, step, None);
        all.retain(|s| plan.keep.contains(&s.lsn));
        let kept = window_snapshots(&all, &plan, 1, None);
        let wanted = copied_snapshots(&kept, &held, step);
        let missing = wanted.difference(&held).count();
        copies += missing;
        assert!(missing <= 2, "{missing} at hour {h}: {wanted:?}");
        assert!(copies <= h as usize, "{copies} by hour {h}");
        assert!(wanted.len() <= 2 * 7 + 2, "{wanted:?}");
        assert!(wanted.contains(&kept[0].lsn));
        let gaps = wanted.iter().zip(wanted.iter().skip(1));
        assert!(gaps.into_iter().all(|(a, b)| b - a <= 40), "{wanted:?}");
        held = wanted;
    }
}
