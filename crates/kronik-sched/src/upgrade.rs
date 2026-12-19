//! Engine upgrades (docs/design/m6-storage.md §7): the report `kronik
//! upgrade check` writes, and the startup gate that turns a passing report
//! into an `EngineUpgrade` record. Every shard of a cluster has a report and
//! a gate of its own (ADR 0203).

use std::path::{Path, PathBuf};

use kronik_core::ids::Lsn;
use kronik_log::LogReader;
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA: &str = "kronik.upgrade-check/v1";

/// `DIR/upgrade/<to_engine>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpgradeReport {
    pub schema: String,
    pub from_engine: String,
    pub to_engine: String,
    /// The window asked for, in milliseconds of logical time.
    pub window_ms: u64,
    pub fork_lsn: Lsn,
    pub checked_through_lsn: Lsn,
    /// The shard whose history was replayed: 0 on a single node. A report
    /// allows the engine for this shard's log only (ADR 0203).
    #[serde(default)]
    pub shard: u32,
    /// [`record_hash`] of the record at `checked_through_lsn`: the log that
    /// was checked. The gate reads that record again, so a report of
    /// another log, or of entries this log has replaced since, allows
    /// nothing.
    #[serde(default)]
    pub checked_through_hash: String,
    pub root_inputs: u64,
    pub turns: u64,
    /// The identity replay's diff (`b3:<hex>`).
    pub diff_hash: String,
    /// Turns the diff could not verify because they met erased data: their
    /// recorded input, a state value they read, or an input or state that
    /// erased data shaped, and production turns missing below one (S-16,
    /// ADR 0109). They do not make `passed` false: the recorded outcome is
    /// the only truth there is, and the replay served it.
    #[serde(default)]
    pub unverifiable: u64,
    /// The diff found no verified difference.
    pub passed: bool,
    pub checked_wall_ms: u64,
}

impl UpgradeReport {
    pub fn path(data: &Path, to_engine: &str) -> PathBuf {
        data.join("upgrade").join(format!("{to_engine}.json"))
    }

    /// `upgrade/<to_engine>.json`: where [`UpgradeReport::path`] puts the
    /// report, relative to the data directory. This is the form the log may
    /// name it in: the log is append-only and exported, so it never carries
    /// the path of the machine it was written on.
    pub fn relative_path(to_engine: &str) -> String {
        format!("upgrade/{to_engine}.json")
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(self).unwrap_or_default();
        v.push(b'\n');
        v
    }

    /// Writes the report (and, for a failing check, nothing else: the
    /// caller writes the diff next to it).
    pub fn write(&self, data: &Path) -> std::io::Result<PathBuf> {
        let path = Self::path(data, &self.to_engine);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::durable::write_synced(&path, &self.to_bytes())?;
        Ok(path)
    }
}

/// The identity of a log record in a report (`b3:<hex>`): BLAKE3 of its kind
/// and its encoding.
pub fn record_hash(record: &Record) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[record.kind()]);
    hasher.update(&record.encode());
    format!("b3:{}", hasher.finalize().to_hex())
}

/// [`record_hash`] of the record at `lsn` of `reader`'s log, if the log
/// holds it.
pub async fn hash_at(reader: &LogReader, lsn: Lsn) -> Result<Option<String>, kronik_log::LogError> {
    let mut found = None;
    let read = reader.read(lsn, lsn, |c| {
        found = Some(record_hash(&c.record));
        Ok(())
    });
    read.await.map(|()| found)
}

/// The first `EngineUpgrade` after `lsn` in `reader`'s log.
async fn upgrade_after(reader: &LogReader, lsn: Lsn) -> Result<Option<Lsn>, kronik_log::LogError> {
    let mut found = None;
    let read = reader.read_while(lsn + 1, Lsn::MAX, |c| {
        if matches!(c.record, Record::EngineUpgrade(_)) {
            found = Some(c.lsn);
        }
        Ok(found.is_none())
    });
    read.await.map(|()| found)
}

/// What startup does about the engine version that last wrote the data.
pub(crate) enum Gate {
    /// The same engine (or a fresh data directory).
    Same,
    /// A different engine with a passing report: append this record.
    Upgrade(pb::EngineUpgrade),
    /// A different engine without one: refuse to start.
    Refuse(String),
}

/// `recorded` is the engine version of the newest turn (or upgrade) in
/// the state; `running` this binary's. `data` is the data directory of
/// `shard`, whose log `reader` reads.
pub(crate) async fn gate(
    data: &Path,
    recorded: Option<&str>,
    running: &str,
    epoch: u64,
    wall_ms: u64,
    shard: u32,
    reader: &LogReader,
) -> Gate {
    let (checked, record) = match decide(data, recorded, running, epoch, wall_ms, shard) {
        Decision::Same => return Gate::Same,
        Decision::Refuse(message) => return Gate::Refuse(message),
        Decision::Checked(checked, record) => (checked, record),
    };
    let again = format!("run {} again", command(data, shard));
    let at = record.checked_through_lsn;
    let found = match hash_at(reader, at).await {
        Ok(found) => found,
        Err(e) => {
            return Gate::Refuse(format!(
                "{} checked this log through lsn {at}, which cannot be read ({e}); {again}",
                UpgradeReport::path(data, running).display(),
            ));
        }
    };
    match found {
        Some(hash) if hash == checked => match upgrade_after(reader, at).await {
            Ok(None) => Gate::Upgrade(record),
            Ok(Some(lsn)) => Gate::Refuse(format!(
                "{} checked this log through lsn {at}, and the engine changed after \
                     that, at lsn {lsn}: a check allows one change of engines; {again}",
                UpgradeReport::path(data, running).display(),
            )),
            Err(e) => Gate::Refuse(format!(
                "{} checked this log through lsn {at}, and the log after it cannot be \
                     read ({e}); {again}",
                UpgradeReport::path(data, running).display(),
            )),
        },
        Some(_) => Gate::Refuse(format!(
            "{} checked another log than this one: the record at lsn {at} is not the one it \
             replayed through; {again}",
            UpgradeReport::path(data, running).display(),
        )),
        None => Gate::Refuse(format!(
            "{} checked a log through lsn {at}, which this log does not hold (retention \
             deleted it, or the report is of another log); {again}",
            UpgradeReport::path(data, running).display(),
        )),
    }
}

/// [`gate`] before it reads the log.
enum Decision {
    Same,
    Refuse(String),
    /// A passing report for the pair and the shard: its
    /// `checked_through_hash`, and the record it allows once the log is the
    /// one it checked.
    Checked(String, pb::EngineUpgrade),
}

/// The check that writes the report of `shard`, whose data directory is
/// `data`: a member's check writes one for each of its shards, and a shard
/// above 0 is in the member's `shards/<shard>`.
fn command(data: &Path, shard: u32) -> String {
    let member = match shard {
        0 => Some(data),
        _ => data.parent().and_then(Path::parent),
    };
    format!(
        "kronik upgrade check --window 6h --data-dir {}",
        member.unwrap_or(data).display()
    )
}

fn decide(
    data: &Path,
    recorded: Option<&str>,
    running: &str,
    epoch: u64,
    wall_ms: u64,
    shard: u32,
) -> Decision {
    let Some(from) = recorded.filter(|r| *r != running) else {
        return Decision::Same;
    };
    let command = command(data, shard);
    let path = UpgradeReport::path(data, running);
    let Ok(bytes) = std::fs::read(&path) else {
        let whose = match shard {
            0 => "the data was".to_owned(),
            shard => format!("shard {shard} was"),
        };
        return Decision::Refuse(format!(
            "{whose} last written by engine {from} and this binary is {running}; \
             check the upgrade first with this binary: {command}"
        ));
    };
    let report = match serde_json::from_slice::<UpgradeReport>(&bytes) {
        Ok(r) => r,
        Err(e) => {
            return Decision::Refuse(format!("{}: {e}; run {command} again", path.display()));
        }
    };
    if report.schema != REPORT_SCHEMA || report.from_engine != from || report.to_engine != running {
        return Decision::Refuse(format!(
            "{} checks {} -> {}, but the data is at {from}; run {command} again",
            path.display(),
            report.from_engine,
            report.to_engine
        ));
    }
    if report.shard != shard {
        return Decision::Refuse(format!(
            "{} is the check of shard {}, and this is shard {shard}: one shard's report \
             allows no other shard; run {command} again",
            path.display(),
            report.shard
        ));
    }
    if !report.passed {
        return Decision::Refuse(format!(
            "{} records a diverging identity replay (diff {}); the upgrade is not safe. \
             A turn that met erased data is unverifiable, not divergent, as of v0.5.0: run the \
             check again with this binary and read its count. If this report is from a v0.4.1 or \
             older binary it may name only the erasure; then make one new turn and run the \
             check with a window shorter than the time since the erasure - the check forks \
             from the root inputs, not from snapshots, so an erased request is replayed \
             again unless newer input and a shorter window put it behind the fork",
            path.display(),
            report.diff_hash
        ));
    }
    if report.checked_through_hash.is_empty() {
        return Decision::Refuse(format!(
            "{} does not name the log it checked; run {command} again",
            path.display()
        ));
    }
    let record = pb::EngineUpgrade {
        epoch,
        from_engine_version: from.to_owned(),
        to_engine_version: running.to_owned(),
        effective_lsn: 0,
        check_report_hash: blake3::hash(&bytes).as_bytes().to_vec(),
        checked_through_lsn: report.checked_through_lsn,
        audit: Some(pb::Audit {
            token_id: "system".into(),
            // Named relative to the data directory, not by `path`: that is
            // an absolute path of this machine, and this text is kept in
            // the log and in every audit export. The record's own
            // `check_report_hash` identifies the report's content.
            reason: format!(
                "engine upgrade checked by the upgrade report {}",
                UpgradeReport::relative_path(running)
            ),
            wall_time_ms: wall_ms,
        }),
    };
    Decision::Checked(report.checked_through_hash, record)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn report(from: &str, to: &str, passed: bool) -> UpgradeReport {
        UpgradeReport {
            schema: REPORT_SCHEMA.into(),
            from_engine: from.into(),
            to_engine: to.into(),
            window_ms: 6 * 3_600_000,
            fork_lsn: 10,
            checked_through_lsn: 99,
            shard: 0,
            checked_through_hash: "b3:11".into(),
            root_inputs: 5,
            turns: 7,
            diff_hash: "b3:00".into(),
            unverifiable: 0,
            passed,
            checked_wall_ms: 1,
        }
    }

    fn tempdir() -> tempfile::TempDir {
        // Unit tests have no CARGO_TARGET_TMPDIR: the workspace's target/.
        let tmp = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        tempfile::Builder::new().tempdir_in(tmp).unwrap()
    }

    fn refused(decision: Decision) -> String {
        match decision {
            Decision::Refuse(message) => message,
            _ => panic!("not refused"),
        }
    }

    #[test]
    fn the_gate_needs_a_passing_report_for_exactly_the_pair() {
        let dir = tempdir();
        let d = dir.path();
        assert!(matches!(decide(d, None, "new", 1, 0, 0), Decision::Same));
        assert!(matches!(
            decide(d, Some("new"), "new", 1, 0, 0),
            Decision::Same
        ));
        let m = refused(decide(d, Some("old"), "new", 1, 0, 0));
        assert!(m.contains("kronik upgrade check --window 6h"), "{m}");
        report("other", "new", true).write(d).unwrap();
        refused(decide(d, Some("old"), "new", 1, 0, 0));
        report("old", "new", false).write(d).unwrap();
        let m = refused(decide(d, Some("old"), "new", 1, 0, 0));
        assert!(m.contains("not safe"), "{m}");
        let path = report("old", "new", true).write(d).unwrap();
        let Decision::Checked(checked, u) = decide(d, Some("old"), "new", 3, 0, 0) else {
            panic!()
        };
        assert_eq!(checked, "b3:11");
        assert_eq!((u.epoch, u.checked_through_lsn), (3, 99));
        assert_eq!(
            u.check_report_hash,
            blake3::hash(&std::fs::read(path).unwrap())
                .as_bytes()
                .to_vec()
        );
    }

    /// #2001: the report of one shard allows no other, whatever directory it
    /// lies in, and a report that names no log allows nothing.
    #[test]
    fn a_report_allows_its_own_shard_and_log_only() {
        let dir = tempdir();
        let d = dir.path();
        report("old", "new", true).write(d).unwrap();
        let m = refused(decide(d, Some("old"), "new", 1, 0, 3));
        assert!(
            m.contains("is the check of shard 0, and this is shard 3"),
            "{m}"
        );
        let shard = d.join("shards/3");
        let m = refused(decide(&shard, Some("old"), "new", 1, 0, 3));
        let check = format!("--data-dir {}", d.display());
        assert!(
            m.starts_with("shard 3 was last written by engine old") && m.ends_with(&check),
            "{m}"
        );
        let mut third = report("old", "new", true);
        third.shard = 3;
        third.write(d).unwrap();
        assert!(matches!(
            decide(d, Some("old"), "new", 1, 0, 3),
            Decision::Checked(..)
        ));
        refused(decide(d, Some("old"), "new", 1, 0, 0));
        let mut unbound = serde_json::to_value(report("old", "new", true)).unwrap();
        let fields = unbound.as_object_mut().unwrap();
        fields.remove("shard");
        fields.remove("checked_through_hash");
        std::fs::write(
            UpgradeReport::path(d, "new"),
            serde_json::to_vec(&unbound).unwrap(),
        )
        .unwrap();
        let m = refused(decide(d, Some("old"), "new", 1, 0, 0));
        assert!(m.contains("does not name the log it checked"), "{m}");
    }

    #[test]
    fn a_records_hash_tells_its_kind_and_its_content() {
        let term = |term| {
            Record::ClusterTerm(pb::ClusterTerm {
                term,
                ..Default::default()
            })
        };
        assert_eq!(record_hash(&term(4)), record_hash(&term(4)));
        assert_ne!(record_hash(&term(4)), record_hash(&term(5)));
        let empty = Record::ClusterTerm(pb::ClusterTerm::default());
        let other = Record::ClusterConfig(pb::ClusterConfig::default());
        assert_eq!(empty.encode(), other.encode());
        assert_ne!(record_hash(&empty), record_hash(&other));
        assert!(record_hash(&empty).starts_with("b3:"));
    }

    #[test]
    fn the_upgrade_record_names_the_report_relative_to_the_data_directory() {
        let dir = tempdir();
        let d = dir.path();
        let path = report("old", "kronik-9.9.9+wasmtime-1.0.0", true)
            .write(d)
            .unwrap();
        let Decision::Checked(_, u) =
            decide(d, Some("old"), "kronik-9.9.9+wasmtime-1.0.0", 3, 0, 0)
        else {
            panic!()
        };
        let reason = u.audit.unwrap().reason;
        // The log keeps this text for good and exports it: no local path.
        assert_eq!(
            reason,
            "engine upgrade checked by the upgrade report \
             upgrade/kronik-9.9.9+wasmtime-1.0.0.json"
        );
        assert!(!reason.contains(d.to_str().unwrap()), "{reason}");
        assert!(
            !reason
                .split_whitespace()
                .any(|word| Path::new(word).is_absolute()),
            "{reason}"
        );
        assert_eq!(
            path.strip_prefix(d).unwrap(),
            Path::new(&UpgradeReport::relative_path("kronik-9.9.9+wasmtime-1.0.0"))
        );
    }
}
