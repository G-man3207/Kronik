//! The retention plan (docs/design/m6-storage.md §2, §5): which snapshots
//! are kept, and the base every fork point in the history window starts
//! from. Simulates hourly snapshots over weeks of logical time.

use super::*;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// Hourly snapshots of a node with one LSN per minute, from hour 1 to
/// `hours`, pruned after each as `retain` does, with compaction moving the
/// log's start to the window's base. Returns the snapshots left, the log's
/// first LSN and the cutoff.
fn run(hours: u64, history: u64, kept: usize) -> (Vec<SnapshotPoint>, Lsn, u64) {
    let step = (history / 7).max(HOUR);
    let mut snaps: Vec<SnapshotPoint> = Vec::new();
    let mut log_first: Lsn = 1;
    let mut cutoff = 0;
    for h in 1..=hours {
        let now = h * HOUR;
        snaps.push(SnapshotPoint {
            lsn: h * 60,
            logical_time_ms: now,
        });
        cutoff = now.saturating_sub(history);
        let plan = retention_plan(&snaps, log_first, cutoff, kept, step, None);
        // Compaction: whole hours older than the window go, never past the
        // base's cut, so the base stays usable.
        if let Some(base) = plan.base {
            let window_start = cutoff / HOUR * 60;
            log_first = log_first.max((base + 1).min(window_start.max(1)));
        }
        snaps.retain(|s| plan.keep.contains(&s.lsn));
    }
    (snaps, log_first, cutoff)
}

/// The newest snapshot at or before `lsn` that the log continues: the
/// base `pick_base` gives a fork at `lsn`.
fn base_for(snaps: &[SnapshotPoint], log_first: Lsn, lsn: Lsn) -> Option<SnapshotPoint> {
    snaps
        .iter()
        .rev()
        .find(|s| s.lsn <= lsn && (log_first <= 1 || s.lsn + 1 >= log_first))
        .copied()
}

#[test]
fn every_point_in_the_window_has_a_base_as_the_window_moves() {
    let history = 7 * DAY;
    for hours in (7 * 24..21 * 24).step_by(5) {
        let (snaps, log_first, cutoff) = run(hours, history, 48);
        let oldest_in_window = (cutoff / 60_000).max(1);
        assert!(log_first <= oldest_in_window, "hour {hours}");
        if log_first <= 1 {
            continue;
        }
        let base = base_for(&snaps, log_first, oldest_in_window)
            .unwrap_or_else(|| panic!("hour {hours}: no base for the window's oldest point"));
        assert!(
            cutoff - base.logical_time_ms <= DAY + HOUR,
            "hour {hours}: base {} is too old for cutoff {cutoff}",
            base.logical_time_ms
        );
        assert!(log_first <= base.lsn + 1);
        // About 48 + 7 snapshots, not one per hour of the window.
        assert!(
            snaps.len() <= 48 + 9,
            "hour {hours}: {} snapshots",
            snaps.len()
        );
    }
}

#[test]
fn a_cursor_older_than_the_newest_kept_applies_at_most_a_step() {
    let history = 7 * DAY;
    let (snaps, log_first, cutoff) = run(15 * 24, history, 48);
    let now = 15 * DAY;
    for point_ms in (cutoff..now).step_by(HOUR as usize) {
        let lsn = point_ms / 60_000;
        let base = base_for(&snaps, log_first, lsn).expect("a base");
        let behind = point_ms - base.logical_time_ms;
        // The newest 48 hourly snapshots span the last 47 hours.
        let bound = if now - point_ms <= 47 * HOUR {
            HOUR
        } else {
            DAY + HOUR
        };
        assert!(
            behind <= bound,
            "a fork at {point_ms} starts {behind} ms back"
        );
    }
}

#[test]
fn no_base_is_chosen_before_a_snapshot_is_older_than_the_window() {
    // A young node: nothing is old enough, so compaction deletes nothing,
    // and the oldest snapshot is kept to become the base.
    let snaps: Vec<SnapshotPoint> = (1..=60)
        .map(|h| SnapshotPoint {
            lsn: h * 60,
            logical_time_ms: h * HOUR,
        })
        .collect();
    let plan = retention_plan(&snaps, 1, 0, 48, DAY, None);
    assert_eq!(plan.base, None);
    assert!(
        plan.keep.contains(&60),
        "the oldest is kept as the base to be"
    );
    assert_eq!(plan.keep.len(), 48 + 1);
}

#[test]
fn a_zero_window_bases_on_the_newest_snapshot_older_than_the_last_turn() {
    // history = 0 (tests): the window holds the fork points at the newest
    // turn's time. The newest snapshot holds a turn of that time, so the one
    // before it is the base; after one more turn the newest is older than
    // the window and becomes the base.
    let snaps: Vec<SnapshotPoint> = (1..=5)
        .map(|i| SnapshotPoint {
            lsn: i * 10,
            logical_time_ms: i * 1000,
        })
        .collect();
    let plan = retention_plan(&snaps, 25, 5000, 2, 3_600_000, None);
    assert_eq!(plan.base, Some(40));
    assert_eq!(plan.keep.iter().copied().collect::<Vec<_>>(), vec![40, 50]);
    let plan = retention_plan(&snaps, 25, 5001, 2, 3_600_000, None);
    assert_eq!(plan.base, Some(50));
}

/// The review's boundary case: turns share a millisecond, so the first
/// turn in the window can have exactly the cutoff's time. A fork there is
/// inside the window (only `t < cutoff` is outside), and a snapshot taken
/// after it, whose newest turn has that same time, cannot start it: it is
/// not the base, and compaction keeps the log from the older one.
#[test]
fn a_snapshot_at_the_cutoffs_own_millisecond_is_not_the_base() {
    let cutoff = 7 * DAY;
    let snaps = [
        SnapshotPoint {
            lsn: 100,
            logical_time_ms: cutoff - 1,
        },
        // The turns at lsn 101..=120 have the time `cutoff`: a fork at 110
        // is in the window and needs a snapshot at or before 110.
        SnapshotPoint {
            lsn: 120,
            logical_time_ms: cutoff,
        },
    ];
    let plan = retention_plan(&snaps, 1, cutoff, 1, DAY, None);
    assert_eq!(plan.base, Some(100));
    assert!(plan.keep.contains(&100));
    assert_eq!(base_for(&snaps, 101, 110).map(|s| s.lsn), Some(100));
}

#[test]
fn after_an_erasure_the_first_snapshot_after_it_is_the_base() {
    // The erasure at 300 deleted every snapshot before it; none after it
    // is older than the window yet.
    let snaps: Vec<SnapshotPoint> = (5..=8)
        .map(|h| SnapshotPoint {
            lsn: h * 60,
            logical_time_ms: h * HOUR,
        })
        .collect();
    let plan = retention_plan(&snaps, 100, HOUR, 2, DAY, Some(300));
    assert_eq!(plan.base, Some(300));
    assert!(plan.keep.contains(&300));
    assert_eq!(retention_plan(&snaps, 100, HOUR, 2, DAY, None).base, None);
}

#[test]
fn a_snapshot_the_log_no_longer_continues_is_never_the_base() {
    let snaps = [
        SnapshotPoint {
            lsn: 10,
            logical_time_ms: 1000,
        },
        SnapshotPoint {
            lsn: 50,
            logical_time_ms: 2000,
        },
    ];
    // The log starts at 40: 10 is useless, 50 is usable and old enough.
    let plan = retention_plan(&snaps, 40, 2500, 1, 10_000, None);
    assert_eq!(plan.base, Some(50));
    assert!(!plan.keep.contains(&10));
}

/// The newest `snapshots_kept` are snapshots retention may still use
/// (#1941): however many are kept, none the log no longer continues, and
/// none from before an erasure once one after it exists.
#[test]
fn the_newest_kept_skip_snapshots_behind_the_log_or_before_an_erasure() {
    let snaps = [10, 50, 100, 300, 360].map(|lsn| SnapshotPoint {
        lsn,
        logical_time_ms: lsn * 60_000,
    });
    let kept = |floor| {
        let plan = retention_plan(&snaps, 40, 0, 48, DAY, floor);
        plan.keep.into_iter().collect::<Vec<_>>()
    };
    assert_eq!(kept(None), [50, 100, 300, 360]);
    assert_eq!(kept(Some(300)), [300, 360]);
}

/// Until a snapshot after an erasure exists, those before it stay, as the
/// erasure's own job keeps them (m8-privacy §6.6): a start can still
/// install one and replay the erasure. One the log no longer continues
/// does not stay.
#[test]
fn snapshots_before_an_erasure_stay_until_one_after_it_exists() {
    let snaps = [10, 50, 100].map(|lsn| SnapshotPoint {
        lsn,
        logical_time_ms: lsn * 60_000,
    });
    let plan = retention_plan(&snaps, 40, 0, 48, DAY, Some(300));
    assert_eq!(plan.base, None);
    assert_eq!(plan.keep.into_iter().collect::<Vec<_>>(), [50, 100]);
}

/// A snapshot at `lsn` with a manifest and no files.
fn bare_snapshot(data: &Path, lsn: Lsn) -> PathBuf {
    let snapshot = snapshots_dir(data, "main").join(dir_name(lsn));
    std::fs::create_dir_all(&snapshot).unwrap();
    let manifest = Manifest {
        format: 1,
        id: format!("main-{lsn}"),
        branch: "main".into(),
        lsn,
        engine_version: "test".into(),
        created_wall_ms: 0,
        logical_time_ms: 0,
        segments: Vec::new(),
        files: Vec::new(),
        state_hash: String::new(),
        reason: "manual".into(),
        blobs: BlobTotals::default(),
    };
    std::fs::write(
        snapshot.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    snapshot
}

/// #2063: the erasure and rebase floors limit which snapshot a fork starts
/// from, and come from the branch's `state.db`. With a snapshot to limit, a
/// corrupt `state.db` is an error, never "no erasure" or "no rebase".
/// Without one they are not read: a member before its first start has no
/// `state.db` yet. A member without `state.db` reads them from its newest
/// snapshot's (#2123), and one that it cannot read is an error too.
#[test]
fn the_floors_of_an_unreadable_state_db_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let state = data.join("branches/main/state.db");
    std::fs::create_dir_all(state.parent().unwrap()).unwrap();
    let floors = || (erasure_floor(data, "main"), last_rebase_at(data, "main"));
    std::fs::write(&state, b"not a SQLite database").unwrap();
    assert!(matches!(floors(), (Ok(None), Ok(None))));
    let snapshot = bare_snapshot(data, 1);
    assert!(matches!(floors(), (Err(_), Err(_))), "corrupt");
    std::fs::remove_file(&state).unwrap();
    assert!(
        matches!(floors(), (Err(_), Err(_))),
        "missing in the snapshot too"
    );
    let sound = |path: &Path| {
        kronik_store::StateDb::open(rusqlite::Connection::open(path).unwrap()).unwrap();
    };
    sound(&snapshot.join("state.db"));
    assert!(matches!(floors(), (Ok(None), Ok(None))), "the snapshot's");
    std::fs::write(&state, b"not a SQLite database").unwrap();
    assert!(
        matches!(floors(), (Err(_), Err(_))),
        "corrupt beside a snapshot"
    );
    std::fs::remove_file(&state).unwrap();
    sound(&state);
    assert!(matches!(floors(), (Ok(None), Ok(None))), "sound");
}

/// #2123: a member without `state.db`, as a shard's follower is, has the
/// floors that a start from its newest snapshot would have: the snapshot's,
/// and a StateRebase switch in the log after it. An erasure in the log
/// after the newest snapshot rules out every snapshot, also one whose own
/// state names an earlier erasure. A member with `state.db` reads it alone.
/// Here the newest snapshot is at 2 and has its own erasure there; the log
/// after it has a switch at 3 and erasures at 5 and 6, in the next segment.
/// A segment after those that its writer is creating, with no more than
/// part of its header yet, holds no record (#2406).
#[test]
fn a_member_without_state_db_has_the_floors_of_its_snapshot_and_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let floors = || {
        (
            erasure_floor(data, "main").unwrap(),
            last_rebase_at(data, "main").unwrap(),
        )
    };
    bare_snapshot(data, 1);
    let snapshot = bare_snapshot(data, 2);
    let state = snapshot.join("state.db");
    kronik_store::StateDb::open(rusqlite::Connection::open(&state).unwrap()).unwrap();
    rusqlite::Connection::open(&state)
        .unwrap()
        .execute_batch(
            "INSERT INTO erasures (subject, key_version, lsn, epoch) VALUES ('user:0', 1, 2, 0);
             INSERT OR REPLACE INTO meta (k, v) VALUES ('rebase_lsn', 1), ('rebase_base', 0);",
        )
        .unwrap();
    let erasure = |subject: &str| {
        Record::Erasure(pb::Erasure {
            epoch: 1,
            subject: subject.into(),
            key_version: 1,
            ..Default::default()
        })
    };
    let switch = Record::StateRebase(pb::StateRebase {
        rebase_id: "r-000000000001".into(),
        part: Some(pb::state_rebase::Part::Switch(pb::RebaseSwitch {
            base_lsn: 1,
            deployment: Some(pb::Deployment {
                epoch: 2,
                cause: pb::DeploymentCause::Rollback as i32,
                ..Default::default()
            }),
            ..Default::default()
        })),
    });
    let marker = Record::SnapshotMarker(pb::SnapshotMarker::default());
    let log = data.join("branches/main/log");
    std::fs::create_dir_all(&log).unwrap();
    let segment = |first: Lsn, records: &[&Record]| {
        let mut image = kronik_log::segment_header("main", first);
        for (lsn, record) in (first..).zip(records) {
            kronik_log::encode_entry(lsn, record, &mut image);
        }
        std::fs::write(log.join(kronik_log::segment_name(first)), image).unwrap();
    };
    segment(1, &[&marker, &erasure("user:0"), &switch]);
    segment(4, &[&marker, &erasure("user:1"), &erasure("user:2")]);
    assert_eq!(floors(), (Some(5), Some((3, 1))));
    let created = log.join(kronik_log::segment_name(7));
    let header = kronik_log::segment_header("main", 7);
    for part in [&header[..0], &header[..9], &header[..]] {
        std::fs::write(&created, part).unwrap();
        assert_eq!(floors(), (Some(5), Some((3, 1))), "{} bytes", part.len());
    }
    std::fs::write(&created, b"KRNX").unwrap();
    assert!(erasure_floor(data, "main").is_err(), "not a header");
    std::fs::remove_file(&created).unwrap();
    segment(4, &[&marker]);
    assert_eq!(floors(), (Some(2), Some((3, 1))), "no erasure after it");
    segment(1, &[&marker, &erasure("user:0"), &marker]);
    assert_eq!(floors(), (Some(2), Some((1, 0))), "no switch after it");
    kronik_store::StateDb::open(
        rusqlite::Connection::open(data.join("branches/main/state.db")).unwrap(),
    )
    .unwrap();
    assert_eq!(floors(), (None, None), "the state.db of a leader");
}

/// #2406: a shard's leader whose node does not run lists the window that
/// its node would: from the base before the history window, which ends at
/// the high-water mark of its newest snapshot's state, and from the erasure
/// floor. Snapshots at 10, 20 and 30 of hours 1, 2 and 3, the high-water
/// mark at hour 3 and a history of 30 minutes: 20 is the base. An erasure
/// at 25 leaves 30 alone.
#[test]
fn a_window_at_rest_starts_at_the_base_and_the_erasure_floor() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    for (lsn, hour) in [(10, 1), (20, 2), (30, 3)] {
        let path = bare_snapshot(data, lsn).join("manifest.json");
        let mut manifest: Manifest =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        manifest.logical_time_ms = hour * HOUR;
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    }
    let state = snapshots_dir(data, "main")
        .join(dir_name(30))
        .join("state.db");
    kronik_store::StateDb::open(rusqlite::Connection::open(&state).unwrap()).unwrap();
    let sql = |q: &str| {
        rusqlite::Connection::open(&state)
            .unwrap()
            .execute_batch(q)
            .unwrap()
    };
    sql(&format!(
        "INSERT OR REPLACE INTO meta (k, v) VALUES ('time_hwm', {})",
        3 * HOUR
    ));
    let storage = StorageConfig {
        history: Duration::from_secs(30 * 60),
        ..StorageConfig::new(data.to_owned())
    };
    let window = || -> Vec<Lsn> {
        window_at_rest(&storage, "main")
            .unwrap()
            .iter()
            .map(|p| p.lsn)
            .collect()
    };
    assert_eq!(window(), [20, 30]);
    sql("INSERT INTO erasures (subject, key_version, lsn, epoch) VALUES ('user:0', 1, 25, 0)");
    assert_eq!(window(), [30]);
}
