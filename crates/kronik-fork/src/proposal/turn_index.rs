//! Where a fork's turns are on disk, so that a fork turn or its trace reads
//! only its own records (#1950).
//!
//! `log/turns.db` holds the position and causal root of every turn in the
//! fork's log. [`add_log`] extends it after each append that continues what
//! it holds; a new log removes the log's directory, and the index with it.
//! It answers only while the log's newest segment has the length it
//! recorded, so a log appended past it (a crash between the append and the
//! index, an append under way) is scanned, as before.
//!
//! `isolated.idx` holds the byte range of each tree's lines in
//! `isolated.jsonl`. [`write_isolated`] removes it before it replaces the
//! file and writes it after, so a crash between leaves none, and it answers
//! only for a file of the length it recorded.

use std::path::Path;

use kronik_core::env::{Env, OpenMode};
use kronik_core::error::ApiError;
use kronik_core::ids::Lsn;
use kronik_log::{Committed, LogReader, Position, segment_name};
use kronik_proto::Record;
use kronik_proto::log::v1 as pb;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use super::{ForkTree, internal, write_atomic};

/// The index of a fork's log, in the log's directory.
const LOG_INDEX: &str = "turns.db";
/// The isolated trees the diff names, under the fork's directory ...
const ISOLATED: &str = "isolated.jsonl";
/// ... and where each tree's lines are in it.
const ISOLATED_INDEX: &str = "isolated.idx";

/// `log_end` is the end of the log the rows describe: the LSN after its
/// last record, and the segment that holds that record with its length.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS turns (
        lsn INTEGER PRIMARY KEY,
        segment INTEGER NOT NULL,
        offset INTEGER NOT NULL,
        root TEXT
    );
    CREATE INDEX IF NOT EXISTS turns_root ON turns (root, lsn);
    CREATE TABLE IF NOT EXISTS log_end (
        id INTEGER PRIMARY KEY CHECK (id = 0),
        next_lsn INTEGER NOT NULL,
        segment INTEGER NOT NULL,
        len INTEGER NOT NULL
    );
";

#[derive(Debug, thiserror::Error)]
pub(super) enum IndexError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Sql(#[from] rusqlite::Error),
}

/// After an append to the fork log in `dir`, whose first LSN is
/// `first_lsn`: indexes the `appended` records when they continue what the
/// index holds, a new log's when they start at `first_lsn`. Otherwise the
/// index is left behind its log, and is not used.
pub(super) fn add_log(
    dir: &Path,
    first_lsn: Lsn,
    appended: &[Committed],
) -> Result<(), IndexError> {
    let (Some(first), Some(last)) = (appended.first(), appended.last()) else {
        return Ok(());
    };
    let len = std::fs::metadata(dir.join(segment_name(last.pos.segment)))?.len();
    let mut conn = Connection::open(dir.join(LOG_INDEX))?;
    conn.execute_batch(SCHEMA)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let next: Option<i64> = tx
        .query_row("SELECT next_lsn FROM log_end", [], |r| r.get(0))
        .optional()?;
    if next.map_or(first_lsn, |n| n as u64) != first.lsn {
        return Ok(());
    }
    {
        let mut insert =
            tx.prepare("INSERT INTO turns (lsn, segment, offset, root) VALUES (?1, ?2, ?3, ?4)")?;
        for c in appended {
            if let Record::TurnRecord(t) = &c.record {
                insert.execute(params![
                    c.lsn as i64,
                    c.pos.segment as i64,
                    c.pos.offset as i64,
                    t.causal_key.as_ref().map(|k| k.root.as_str()),
                ])?;
            }
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO log_end (id, next_lsn, segment, len) VALUES (0, ?1, ?2, ?3)",
        params![(last.lsn + 1) as i64, last.pos.segment as i64, len as i64],
    )?;
    tx.commit()?;
    Ok(())
}

/// The index of the fork log in `dir` when it holds every record of the
/// log: the newest segment has the length it recorded.
fn log_index(dir: &Path) -> Option<Connection> {
    let index =
        Connection::open_with_flags(dir.join(LOG_INDEX), OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let (segment, len) = index
        .query_row("SELECT segment, len FROM log_end", [], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64))
        })
        .ok()?;
    let now = std::fs::metadata(dir.join(segment_name(segment)))
        .ok()?
        .len();
    (now == len).then_some(index)
}

fn position(r: &rusqlite::Row<'_>) -> rusqlite::Result<Position> {
    Ok(Position {
        segment: r.get::<_, i64>(0)? as u64,
        offset: r.get::<_, i64>(1)? as u64,
    })
}

/// Turn `lsn` of the fork log in `dir`, read at its indexed position:
/// `None` when the index cannot answer, and the log is to be scanned.
pub(super) async fn turn(
    env: &Env,
    dir: &Path,
    fork: &str,
    lsn: Lsn,
) -> Option<Option<pb::TurnRecord>> {
    let at = log_index(dir)?
        .query_row(
            "SELECT segment, offset FROM turns WHERE lsn = ?1",
            [lsn as i64],
            position,
        )
        .optional()
        .ok()?;
    let Some(at) = at else {
        return Some(None);
    };
    let c = LogReader::new(env.clone(), dir.to_path_buf(), fork)
        .read_at(at)
        .await
        .ok()?;
    match c.record {
        Record::TurnRecord(t) if c.lsn == lsn => Some(Some(t)),
        _ => None,
    }
}

/// Turn `lsn` of the fork log in `dir` and its causal tree, the turns with
/// its causal root (the empty root for a turn without a causal key), read
/// at their indexed positions as a production trace reads them: the turn's
/// segment first, then the others in log order, each opened once. `None`
/// when the index cannot answer, or a record is not where it says.
pub(super) async fn tree(env: &Env, dir: &Path, fork: &str, lsn: Lsn) -> Option<Option<ForkTree>> {
    let (at, root, mut members) = {
        let index = log_index(dir)?;
        let found = index
            .query_row(
                "SELECT segment, offset, root FROM turns WHERE lsn = ?1",
                [lsn as i64],
                |r| Ok((position(r)?, r.get::<_, Option<String>>(2)?)),
            )
            .optional()
            .ok()?;
        let Some((at, root)) = found else {
            return Some(None);
        };
        let mut query = index
            .prepare("SELECT lsn, segment, offset FROM turns WHERE root = ?1 ORDER BY lsn")
            .ok()?;
        let members = query
            .query_map([root.as_deref().unwrap_or_default()], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    Position {
                        segment: r.get::<_, i64>(1)? as u64,
                        offset: r.get::<_, i64>(2)? as u64,
                    },
                ))
            })
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        (at, root, members)
    };
    let reader = LogReader::new(env.clone(), dir.to_path_buf(), fork);
    let mut log = reader.position_reader();
    let c = log.read(lsn, at).await.ok()?;
    let Record::TurnRecord(target) = c.record else {
        return None;
    };
    if c.lsn != lsn || target.causal_key.as_ref().map(|k| k.root.as_str()) != root.as_deref() {
        return None;
    }
    let root = root.unwrap_or_default();
    members.sort_by_key(|(_, p)| p.segment != at.segment);
    let mut turns = Vec::with_capacity(members.len());
    for (l, p) in members {
        let c = log.read(l, p).await.ok()?;
        match c.record {
            Record::TurnRecord(t)
                if c.lsn == l && t.causal_key.as_ref().is_some_and(|k| k.root == root) =>
            {
                turns.push((format!("{fork}:{l}"), l, t));
            }
            _ => return None,
        }
    }
    turns.sort_by_key(|(_, l, _)| *l);
    Some(Some(ForkTree { target, turns }))
}

/// One line of `isolated.jsonl`: an isolated turn of tree `root`.
pub(super) fn isolated_line(id: &str, root: Lsn, record: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let line = serde_json::json!({
        "id": id,
        "root_lsn": root,
        "record": base64::engine::general_purpose::STANDARD.encode(record),
    });
    let mut out = line.to_string().into_bytes();
    out.push(b'\n');
    out
}

/// `isolated.idx`: the length of the `isolated.jsonl` it describes, and
/// where each tree's lines are in it as (root, offset, length).
#[derive(Serialize, Deserialize)]
struct IsolatedIndex {
    len: u64,
    trees: Vec<(Lsn, u64, u64)>,
}

/// Replaces the fork's `isolated.jsonl` in `dir` with `trees`, each root's
/// lines in order, and then its index. The old index is removed, durably,
/// before the file changes.
pub(super) fn write_isolated(dir: &Path, trees: &[(Lsn, Vec<u8>)]) -> Result<(), ApiError> {
    let index_path = dir.join(ISOLATED_INDEX);
    match std::fs::remove_file(&index_path) {
        Ok(()) => std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(internal)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(internal(e)),
    }
    let mut out = Vec::new();
    let mut index = IsolatedIndex {
        len: 0,
        trees: Vec::with_capacity(trees.len()),
    };
    for (root, lines) in trees {
        index
            .trees
            .push((*root, out.len() as u64, lines.len() as u64));
        out.extend_from_slice(lines);
    }
    index.len = out.len() as u64;
    write_atomic(&dir.join(ISOLATED), &out)?;
    if let Err(e) = serde_json::to_vec(&index)
        .map_err(internal)
        .and_then(|bytes| write_atomic(&index_path, &bytes))
    {
        tracing::warn!(dir = %dir.display(), error = %e, "the isolated trees' index was not written; they are read whole");
    }
    Ok(())
}

/// The byte ranges of tree `root`'s lines in an `isolated.jsonl` of `len`
/// bytes in `dir`; `None` without an index of that file.
fn isolated_ranges(dir: &Path, root: Lsn, len: u64) -> Option<Vec<(u64, u64)>> {
    let index: IsolatedIndex =
        serde_json::from_slice(&std::fs::read(dir.join(ISOLATED_INDEX)).ok()?).ok()?;
    (index.len == len).then(|| {
        index
            .trees
            .iter()
            .filter(|(r, _, _)| *r == root)
            .map(|&(_, offset, n)| (offset, n))
            .collect()
    })
}

/// The lines of the fork's `isolated.jsonl` in `dir` that hold tree
/// `root`: only its own with an index of the file, else the whole file.
/// `None` when the file cannot be read.
pub(super) async fn isolated_lines(env: &Env, dir: &Path, root: Lsn) -> Option<String> {
    let file = env.fs.open(dir.join(ISOLATED), OpenMode::Read).await.ok()?;
    let len = file.len().await.ok()?;
    let ranges = isolated_ranges(dir, root, len).unwrap_or_else(|| vec![(0, len)]);
    let mut text = Vec::new();
    for (offset, n) in ranges {
        text.extend(file.read_at(offset, usize::try_from(n).ok()?).await.ok()?);
    }
    String::from_utf8(text).ok()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use kronik_core::env::test_fs::{FsCall, Then, hooked};
    use kronik_log::{Log, LogConfig, Position};
    use kronik_proto::Record;
    use kronik_sched::{NodeConfig, start_local};
    use prost::Message as _;

    use super::*;
    use crate::proposal::{Proposal, Proposals};

    const FORK: &str = "f";
    /// The fork point: the fork's log starts after it.
    const FORK_LSN: Lsn = 100;
    /// Records per append of a planted log, each append in a segment of its
    /// own.
    const PER_APPEND: usize = 500;
    /// The causal tree the tests read, near the newest turn: (turns before
    /// the newest, path). The root, two children of the root and a child of
    /// the second.
    const TREE: [(u64, &[u32]); 4] = [(9, &[]), (6, &[0]), (3, &[1]), (1, &[1, 0])];
    /// The tree's turn the tests ask for: the root's second child.
    const TARGET: u64 = 3;
    /// Isolated turns per tree of a planted `isolated.jsonl`.
    const PER_TREE: u64 = 4;

    /// Turn `lsn` of tree `root` at `path`, of the same size at every LSN,
    /// so forks of any length read the same bytes for the same tree.
    fn record(lsn: Lsn, root: &str, path: &[u32]) -> pb::TurnRecord {
        let actor = pb::ActorRef {
            kind: "counter".into(),
            key: "a".into(),
        };
        pb::TurnRecord {
            execution_id: format!("e{lsn:08}"),
            actor: Some(actor.clone()),
            causal_key: Some(pb::CausalKey {
                root: root.into(),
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
        }
    }

    /// Turn `lsn` of a log whose newest turn is `last`: in [`TREE`], or the
    /// root of a tree of its own.
    fn planted(lsn: Lsn, last: Lsn) -> pb::TurnRecord {
        match TREE.iter().find(|(back, _)| last - back == lsn) {
            Some((_, path)) => record(lsn, &"7".repeat(32), path),
            None => record(lsn, &format!("{lsn:032x}"), &[]),
        }
    }

    struct Site {
        props: Proposals,
        env: Env,
        /// The fork's directory.
        fork: PathBuf,
        /// The opens, lengths and reads of the fork's files.
        calls: Arc<Mutex<Vec<FsCall>>>,
        /// Where each record of the fork's log is.
        positions: BTreeMap<Lsn, Position>,
        /// The newest turn of the fork's log.
        last: Lsn,
        _data: tempfile::TempDir,
    }

    /// A node with a fork whose log holds `turns` turns after its leading
    /// record, written and indexed as `write_log` does, [`PER_APPEND`]
    /// records an append, and whose `isolated.jsonl` holds as many isolated
    /// turns in trees of [`PER_TREE`].
    async fn site(turns: u64) -> Site {
        let data = tempfile::tempdir().unwrap();
        let fork = data.path().join("branches").join(FORK);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut env = Env::real(tokio::runtime::Handle::current());
        env.fs = hooked(env.fs.clone(), {
            let calls = calls.clone();
            let fork = fork.clone();
            move |call| {
                if let FsCall::Open(path, _) | FsCall::Len(path) | FsCall::ReadAt { path, .. } =
                    call
                    && path.starts_with(&fork)
                {
                    calls.lock().unwrap().push(call.clone());
                }
                Then::Forward
            }
        });
        let node = start_local(env.clone(), data.path(), NodeConfig::default())
            .await
            .unwrap();
        let meta = Proposal {
            id: FORK.into(),
            fork: FORK.into(),
            status: "evaluated".into(),
            fork_lsn: FORK_LSN,
            plain_fork: true,
            ..Default::default()
        };
        std::fs::create_dir_all(&fork).unwrap();
        crate::write_atomic(
            &fork.join("proposal.json"),
            &serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        let mut site = Site {
            props: Proposals::open(node, data.path().to_path_buf()).unwrap(),
            env,
            fork,
            calls,
            positions: BTreeMap::new(),
            last: FORK_LSN + 1 + turns,
            _data: data,
        };
        let records: Vec<Record> = std::iter::once(Record::BranchCreated(pb::BranchCreated {
            branch: FORK.into(),
            parent_branch: "main".into(),
            fork_lsn: FORK_LSN,
            ..Default::default()
        }))
        .chain((FORK_LSN + 2..=site.last).map(|lsn| Record::TurnRecord(planted(lsn, site.last))))
        .collect();
        for chunk in records.chunks(PER_APPEND) {
            let written = site.append(chunk.to_vec()).await;
            add_log(&site.log(), FORK_LSN + 1, &written).unwrap();
        }
        write_isolated(&site.fork, &isolated_trees(1..=turns / PER_TREE)).unwrap();
        site
    }

    /// The isolated trees `roots`, [`PER_TREE`] turns each.
    fn isolated_trees(roots: std::ops::RangeInclusive<Lsn>) -> Vec<(Lsn, Vec<u8>)> {
        roots
            .map(|root| {
                let lines = (0..PER_TREE)
                    .flat_map(|n| isolated_line(&isolated_id(root, n), root, &isolated(root, n)))
                    .collect();
                (root, lines)
            })
            .collect()
    }

    fn isolated_id(root: Lsn, n: u64) -> String {
        format!("{FORK}:r{root}.{n}")
    }

    /// The record of isolated turn `n` of tree `root`, encoded.
    fn isolated(root: Lsn, n: u64) -> Vec<u8> {
        record(root * 1000 + n, &format!("{root:032x}"), &[]).encode_to_vec()
    }

    impl Site {
        fn take_calls(&self) -> Vec<FsCall> {
            std::mem::take(&mut *self.calls.lock().unwrap())
        }

        fn log(&self) -> PathBuf {
            self.fork.join("log")
        }

        /// Appends `records` to the fork's log as `write_log` does, in a
        /// segment of their own unless the log is new, and returns them with
        /// their positions. The index is left as it is.
        async fn append(&mut self, records: Vec<Record>) -> Vec<Committed> {
            let mut cfg = LogConfig::new(self.log(), FORK);
            cfg.first_lsn = FORK_LSN + 1;
            cfg.segment_max_bytes = 1;
            let (committed, mut appended) = tokio::sync::mpsc::unbounded_channel();
            let (fatal, _) = tokio::sync::oneshot::channel();
            let (log, _) = Log::open(&self.env, cfg, committed, fatal).await.unwrap();
            let count = records.len();
            log.append_all(records).await.unwrap();
            let mut written = Vec::new();
            while let Ok(c) = appended.try_recv() {
                written.push(c);
            }
            assert_eq!(written.len(), count);
            self.positions
                .extend(written.iter().map(|c| (c.lsn, c.pos)));
            written
        }

        /// The fork's segments that hold `lsns`.
        fn segments(&self, lsns: &[Lsn]) -> Vec<Lsn> {
            let mut out: Vec<Lsn> = lsns.iter().map(|l| self.positions[l].segment).collect();
            out.sort_unstable();
            out.dedup();
            out
        }

        /// The fork's trace of `lsn`: its turn and its tree's (lsn, record).
        async fn trace(&self, lsn: Lsn) -> Option<(pb::TurnRecord, Vec<(Lsn, pb::TurnRecord)>)> {
            let tree = self
                .props
                .fork_tree(&format!("{FORK}:{lsn}"))
                .await
                .unwrap()?;
            for (id, l, _) in &tree.turns {
                assert_eq!(id, &format!("{FORK}:{l}"));
            }
            Some((
                tree.target,
                tree.turns.into_iter().map(|(_, l, t)| (l, t)).collect(),
            ))
        }
    }

    /// The segment a call is on, by its file name.
    fn segment_of(path: &std::path::Path) -> Lsn {
        path.file_stem().unwrap().to_str().unwrap().parse().unwrap()
    }

    /// What a request did to the fork's files: (opened, lengths, reads,
    /// bytes read).
    fn summary(calls: &[FsCall]) -> (Vec<PathBuf>, usize, usize, usize) {
        let mut opened = Vec::new();
        let (mut lengths, mut reads, mut bytes) = (0, 0, 0);
        for c in calls {
            match c {
                FsCall::Open(path, _) => opened.push(path.clone()),
                FsCall::Len(_) => lengths += 1,
                FsCall::ReadAt { len, .. } => {
                    reads += 1;
                    bytes += len;
                }
                _ => {}
            }
        }
        (opened, lengths, reads, bytes)
    }

    /// A fork turn near the newest of 1,000 and of 10,000 opens its segment
    /// and reads its envelope and its body, at the position the index has.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fork_turn_reads_only_its_own_record_at_any_fork_length() {
        let mut seen = Vec::new();
        for turns in [1_000, 10_000] {
            let site = site(turns).await;
            let lsn = site.last - TARGET;
            site.take_calls();
            let turn = site.props.fork_turn(FORK, lsn).await.unwrap().unwrap();
            assert_eq!(turn, planted(lsn, site.last));
            let calls = site.take_calls();
            let (opened, lengths, reads, bytes) = summary(&calls);
            let opened: Vec<Lsn> = opened.iter().map(|p| segment_of(p)).collect();
            assert_eq!(opened, site.segments(&[lsn]), "{calls:?}");
            assert_eq!((lengths, reads), (1, 2), "{calls:?}");
            seen.push(bytes);
        }
        assert_eq!(seen[0], seen[1]);
    }

    /// The trace of a turn near the newest of 1,000 and of 10,000 turns
    /// reads its turn and the four turns of its tree, opening each segment
    /// they are in once: not every turn of the fork's log.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_trace_reads_only_its_tree_at_any_fork_length() {
        let mut seen = Vec::new();
        for turns in [1_000, 10_000] {
            let site = site(turns).await;
            let lsn = site.last - TARGET;
            let members: Vec<Lsn> = TREE.iter().map(|(back, _)| site.last - back).collect();
            site.take_calls();
            let (target, tree) = site.trace(lsn).await.unwrap();
            assert_eq!(target, planted(lsn, site.last));
            let want: Vec<(Lsn, pb::TurnRecord)> = members
                .iter()
                .map(|&l| (l, planted(l, site.last)))
                .collect();
            assert_eq!(tree, want);
            let calls = site.take_calls();
            let (opened, lengths, reads, bytes) = summary(&calls);
            let mut opened: Vec<Lsn> = opened.iter().map(|p| segment_of(p)).collect();
            opened.sort_unstable();
            assert_eq!(opened, site.segments(&members), "{calls:?}");
            assert_eq!(lengths, opened.len(), "{calls:?}");
            assert_eq!(reads, 2 * (1 + members.len()), "{calls:?}");
            seen.push((opened.len(), bytes));
        }
        assert_eq!(seen[0], seen[1]);
    }

    /// An isolated turn's tree among 250 and among 2,500 isolated trees, the
    /// newest of the 250, is read from its own lines of `isolated.jsonl`,
    /// not the whole file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_isolated_trace_reads_only_its_tree_at_any_fork_length() {
        let mut seen = Vec::new();
        for turns in [1_000, 10_000] {
            let site = site(turns).await;
            let root = 1_000 / PER_TREE - 1;
            site.take_calls();
            let tree = site
                .props
                .fork_tree(&isolated_id(root, 1))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(tree.target.encode_to_vec(), isolated(root, 1));
            let ids: Vec<&str> = tree.turns.iter().map(|(id, _, _)| id.as_str()).collect();
            let want: Vec<String> = (0..PER_TREE).map(|n| isolated_id(root, n)).collect();
            assert_eq!(ids, want);
            let calls = site.take_calls();
            let (opened, lengths, reads, bytes) = summary(&calls);
            assert_eq!(opened.len(), 1, "{calls:?}");
            assert!(opened[0].ends_with(ISOLATED), "{calls:?}");
            assert_eq!((lengths, reads), (1, 1), "{calls:?}");
            let lines: usize = (0..PER_TREE)
                .map(|n| isolated_line(&isolated_id(root, n), root, &isolated(root, n)).len())
                .sum();
            assert_eq!(bytes, lines, "{calls:?}");
            seen.push(bytes);
        }
        assert_eq!(seen[0], seen[1]);
    }

    /// The fork's leading record, an LSN past its log and one before it are
    /// not turns, with the index as without it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_record_that_is_not_a_turn_is_not_found() {
        let site = site(1_000).await;
        for lsn in [FORK_LSN + 1, site.last + 1, FORK_LSN] {
            assert_eq!(site.props.fork_turn(FORK, lsn).await.unwrap(), None);
            assert!(site.trace(lsn).await.is_none());
        }
        std::fs::remove_file(site.log().join(LOG_INDEX)).unwrap();
        for lsn in [FORK_LSN + 1, site.last + 1, FORK_LSN] {
            assert_eq!(site.props.fork_turn(FORK, lsn).await.unwrap(), None);
            assert!(site.trace(lsn).await.is_none());
        }
    }

    /// Turns appended after the index was last brought up to date, as by a
    /// crash between an append and its index, are found: the log is
    /// scanned until an append that continues the index catches it up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_log_appended_past_its_index_is_scanned() {
        let mut site = site(1_000).await;
        let lsn = site.last - TARGET;
        let (_, before) = site.trace(lsn).await.unwrap();
        let fifth = record(site.last + 1, &"7".repeat(32), &[0, 0]);
        let other = record(site.last + 2, &format!("{:032x}", site.last + 2), &[]);
        let missed = site
            .append(vec![
                Record::TurnRecord(fifth.clone()),
                Record::TurnRecord(other.clone()),
            ])
            .await;
        let mut want = before.clone();
        want.push((site.last + 1, fifth.clone()));
        site.take_calls();
        assert_eq!(site.trace(lsn).await.unwrap().1, want);
        assert_eq!(
            site.props.fork_turn(FORK, site.last + 2).await.unwrap(),
            Some(other.clone())
        );
        let opened: BTreeSet<Lsn> = summary(&site.take_calls())
            .0
            .iter()
            .map(|p| segment_of(p))
            .collect();
        let every_segment: BTreeSet<Lsn> = site.positions.values().map(|p| p.segment).collect();
        assert_eq!(opened, every_segment);

        add_log(&site.log(), FORK_LSN + 1, &missed).unwrap();
        site.take_calls();
        assert_eq!(site.trace(lsn).await.unwrap().1, want);
        let members: Vec<Lsn> = want.iter().map(|(l, _)| *l).collect();
        let (opened, _, reads, _) = summary(&site.take_calls());
        let mut opened: Vec<Lsn> = opened.iter().map(|p| segment_of(p)).collect();
        opened.sort_unstable();
        assert_eq!(opened, site.segments(&members));
        assert_eq!(reads, 2 * (1 + members.len()));
    }

    /// An append whose records do not follow the index's last is not
    /// indexed, and leaves the index unused: the records between are
    /// found by a scan.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_index_with_a_gap_is_not_used() {
        let mut site = site(1_000).await;
        let lsn = site.last - TARGET;
        let (_, mut want) = site.trace(lsn).await.unwrap();
        for (n, path) in [(1, [0, 0]), (2, [0, 1])] {
            let turn = record(site.last + n, &"7".repeat(32), &path);
            let written = site.append(vec![Record::TurnRecord(turn.clone())]).await;
            want.push((site.last + n, turn));
            if n == 2 {
                add_log(&site.log(), FORK_LSN + 1, &written).unwrap();
            }
        }
        assert_eq!(site.trace(lsn).await.unwrap().1, want);
        assert_eq!(
            site.props.fork_turn(FORK, site.last + 1).await.unwrap(),
            Some(want[want.len() - 2].1.clone())
        );
    }

    /// A new replay of the fork removes its log, and its index with it: the
    /// new log, of the same LSNs with every turn in one tree, is indexed
    /// from its first LSN, and read through it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_log_has_a_new_index() {
        let mut site = site(1_000).await;
        std::fs::remove_dir_all(site.log()).unwrap();
        site.positions.clear();
        let root = "8".repeat(32);
        let records: Vec<Record> = (FORK_LSN + 1..=FORK_LSN + 10)
            .map(|l| Record::TurnRecord(record(l, &root, &[(l - FORK_LSN) as u32])))
            .collect();
        let written = site.append(records).await;
        add_log(&site.log(), FORK_LSN + 1, &written).unwrap();
        let lsn = FORK_LSN + 4;
        site.take_calls();
        let (target, tree) = site.trace(lsn).await.unwrap();
        assert_eq!(target, record(lsn, &root, &[4]));
        assert_eq!(tree.len(), 10);
        assert_eq!(summary(&site.take_calls()).2, 2 * 11);
        assert_eq!(site.props.fork_turn(FORK, site.last).await.unwrap(), None);
    }

    /// An `isolated.jsonl` of other trees, replaced without its index, as by
    /// a crash before the index was written, or under the old index, is
    /// read whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_isolated_file_without_its_own_index_is_read_whole() {
        let site = site(1_000).await;
        let old = site.fork.join(ISOLATED_INDEX);
        let kept = std::fs::read(&old).unwrap();
        let lines: Vec<u8> = isolated_trees(1_001..=1_010)
            .into_iter()
            .flat_map(|(_, lines)| lines)
            .collect();
        std::fs::remove_file(&old).unwrap();
        crate::write_atomic(&site.fork.join(ISOLATED), &lines).unwrap();
        for index in [None, Some(&kept)] {
            if let Some(bytes) = index {
                std::fs::write(&old, bytes).unwrap();
            }
            site.take_calls();
            let tree = site
                .props
                .fork_tree(&isolated_id(1_005, 2))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(tree.target.encode_to_vec(), isolated(1_005, 2));
            assert_eq!(tree.turns.len(), PER_TREE as usize);
            assert_eq!(summary(&site.take_calls()).3, lines.len());
        }
        assert!(
            site.props
                .fork_tree(&isolated_id(1, 0))
                .await
                .unwrap()
                .is_none()
        );
    }
}
