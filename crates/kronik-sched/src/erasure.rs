//! What an erasure must not let through: plaintext of the subject that was
//! already in flight when its keys went (docs/design/m8-privacy.md §6.8,
//! ADR 0123).
//!
//! What is in flight: a request, a message or a call a turn sent, a re-run,
//! a mailbox row or a timer read back from `state.db`, and the turns that
//! run. Each carries where its values came from ([`Born`]): the node's
//! erasure generation for values it holds in memory, the LSN that recorded
//! them for values read back from the log or `state.db`. A value of a
//! subject erased after that point predates the erasure:
//!
//! - a queued input with one fails its turn with `SUBJECT_ERASED` before
//!   guest code runs (`Node::run_job`);
//! - a turn that runs across the erasure finishes, but every record it
//!   writes is sealed against its provenance (`Node::seal_born`): such a
//!   value becomes the erasure's tombstone, never plaintext sealed again
//!   under a key version newer than the erased ones.
//!
//! Sealing a turn's record and appending it take the node's erasure fence
//! shared; an erasure takes it exclusively from before its keys go until its
//! record is applied. So a turn's record is either in the log before the
//! `Erasure` record, sealed under the version it erases, or sealed knowing
//! of the erasure. Until the record is applied, what the node takes in
//! counts as born before the erasure ([`Marks::now`]): the rows are still
//! there while the commit is in progress. A commit that fails after the
//! keys are gone deletes those rows at once and stops the node; the mark
//! stays until the next start records the erasure.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound::{Excluded, Unbounded};

use kronik_core::ids::Lsn;
use kronik_proto::log::v1 as pb;

/// Where a queued input's values came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Born {
    /// Held in memory since the node's erasure generation was this.
    Gen(u64),
    /// Read back from the record at this LSN, or from a `state.db` row it
    /// wrote.
    Lsn(Lsn),
    /// Sent by another shard of the cluster, whose newest erasure then was
    /// of this configuration epoch (ADR 0181).
    Epoch(u64),
}

/// One subject's latest erasure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    /// Its generation in this process: 0 for an erasure recorded before the
    /// process started, 1 for one whose record the start still has to
    /// commit (`Node::recover_erasures`), from 2 on for this process's.
    generation: u64,
    /// Its `Erasure` record's LSN, `None` while its keys are gone but the
    /// record is not applied yet.
    lsn: Option<Lsn>,
    /// The configuration epoch its `Erasure` record made.
    epoch: u64,
    /// The last key version it erased: what its tombstones name.
    key_version: u32,
}

/// The erasures queued work may predate.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    /// A refused erase advances the clock but is not the newest mark.
    generation: u64,
    newest_generation: u64,
    /// High-water marks for values read back or sent by another shard.
    lsn: Lsn,
    epoch: u64,
    subjects: HashMap<String, Mark>,
    /// Only erasures a running turn can predate. Generation zero (records
    /// loaded at start) needs no index. Generation one (recovery) is the
    /// only one shared by several subjects; later generations are unique.
    recovered: HashSet<String>,
    by_generation: BTreeMap<u64, String>,
    /// Subjects still awaiting their record, grouped by generation.
    pending: BTreeMap<u64, HashSet<String>>,
}

impl Marks {
    /// At start: the recorded erasures and the last version the keystore
    /// erased for each subject. Only a missing or older record needs
    /// recovery (`Node::recover_erasures`).
    pub(crate) fn load(
        recorded: Vec<(String, u32, Lsn, u64)>,
        keystore: impl IntoIterator<Item = (String, u32)>,
    ) -> Marks {
        let mut marks = Marks {
            generation: 1,
            subjects: HashMap::with_capacity(recorded.len()),
            ..Default::default()
        };
        for (subject, key_version, lsn, epoch) in recorded {
            marks.lsn = marks.lsn.max(lsn);
            marks.epoch = marks.epoch.max(epoch);
            marks.subjects.insert(
                subject,
                Mark {
                    generation: 0,
                    lsn: Some(lsn),
                    epoch,
                    key_version,
                },
            );
        }
        for (subject, key_version) in keystore {
            if marks
                .subjects
                .get(&subject)
                .is_some_and(|m| m.key_version >= key_version)
            {
                continue;
            }
            marks.replace(
                subject,
                Some(Mark {
                    generation: 1,
                    lsn: None,
                    epoch: 0,
                    key_version,
                }),
            );
        }
        marks
    }

    /// What a value the node takes in now is born at: before every erasure
    /// whose record is not applied yet, whose subject's rows a turn could
    /// still read.
    pub(crate) fn now(&self) -> Born {
        Born::Gen(self.current_generation())
    }

    pub(crate) fn current_generation(&self) -> u64 {
        self.pending
            .first_key_value()
            .map_or(self.generation, |(&first, _)| first - 1)
    }

    /// Whether a value born then could predate any mark. Until a record
    /// is applied, even the newest log or shard input can predate it.
    pub(crate) fn any_after(&self, born: Born) -> bool {
        match born {
            Born::Gen(generation) => self.newest_generation > generation,
            Born::Lsn(lsn) => !self.pending.is_empty() || self.lsn > lsn,
            Born::Epoch(epoch) => !self.pending.is_empty() || self.epoch > epoch,
        }
    }

    /// Change the subject's generation and its index entries together,
    /// including when a second erasure of the same subject is undone.
    fn replace(&mut self, subject: String, next: Option<Mark>) -> Option<Mark> {
        let previous = self.subjects.remove(&subject);
        if let Some(mark) = previous {
            if mark.generation == 1 {
                self.recovered.remove(&subject);
            } else if mark.generation > 1 {
                self.by_generation.remove(&mark.generation);
            }
            if mark.lsn.is_none() {
                self.finish_pending(&subject, mark.generation);
            }
        }
        if let Some(mark) = next {
            if mark.generation == 1 {
                self.recovered.insert(subject.clone());
            } else if mark.generation > 1 {
                self.by_generation.insert(mark.generation, subject.clone());
            }
            if mark.lsn.is_none() {
                self.pending
                    .entry(mark.generation)
                    .or_default()
                    .insert(subject.clone());
            }
            self.subjects.insert(subject, mark);
        }
        self.newest_generation = self
            .by_generation
            .last_key_value()
            .map_or(u64::from(!self.recovered.is_empty()), |(&last, _)| last);
        previous
    }

    fn finish_pending(&mut self, subject: &str, generation: u64) {
        if let Some(group) = self.pending.get_mut(&generation) {
            group.remove(subject);
            if group.is_empty() {
                self.pending.remove(&generation);
            }
        }
    }

    /// An erasure of `subject` begins: its keys go next. Returns what to
    /// put back if they do not ([`Marks::undo`]).
    pub(crate) fn begin(&mut self, subject: &str) -> Undo {
        self.generation += 1;
        let previous = self.replace(
            subject.to_owned(),
            Some(Mark {
                generation: self.generation,
                lsn: None,
                epoch: 0,
                key_version: 0,
            }),
        );
        Undo {
            subject: subject.to_owned(),
            previous,
        }
    }

    /// The keystore did not erase: the subject is as it was.
    pub(crate) fn undo(&mut self, undo: Undo) {
        self.replace(undo.subject, undo.previous);
    }

    /// The keystore erased `subject` through `key_version`.
    pub(crate) fn keys_erased(&mut self, subject: &str, key_version: u32) {
        if let Some(mark) = self.subjects.get_mut(subject) {
            mark.key_version = key_version;
        }
    }

    /// The `Erasure` record of `subject` is applied at `lsn`; it made `epoch`.
    pub(crate) fn recorded(&mut self, subject: &str, key_version: u32, lsn: Lsn, epoch: u64) {
        let generation = self.subjects.get(subject).map_or(0, |m| m.generation);
        self.finish_pending(subject, generation);
        self.lsn = self.lsn.max(lsn);
        self.epoch = self.epoch.max(epoch);
        self.subjects.insert(
            subject.to_owned(),
            Mark {
                generation,
                lsn: Some(lsn),
                epoch,
                key_version,
            },
        );
    }

    /// The newest erasure's epoch: what a value sent to another shard, free
    /// of what predates these erasures, is stamped with ([`Born::Epoch`]).
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The key version of the erasure that a value of `subject` born at
    /// `born` predates, if any.
    pub(crate) fn predates(&self, subject: &str, born: Born) -> Option<u32> {
        let mark = self.subjects.get(subject)?;
        let before = match born {
            Born::Gen(generation) => mark.generation > generation,
            Born::Lsn(lsn) => mark.lsn.is_none_or(|erased| erased > lsn),
            Born::Epoch(epoch) => mark.lsn.is_none() || mark.epoch > epoch,
        };
        before.then_some(mark.key_version)
    }

    /// Whether a shard whose configuration epoch is `epoch` knows of every
    /// erasure of `subject`.
    pub(crate) fn known_at(&self, subject: &str, epoch: u64) -> bool {
        self.subjects
            .get(subject)
            .is_none_or(|m| m.lsn.is_some() && m.epoch <= epoch)
    }

    /// The last key version of `subject` whose keys are gone, if any: its
    /// blobs keyed with it or an older one are erased (M26 §9.3).
    pub(crate) fn erased_through(&self, subject: &str) -> Option<u32> {
        self.subjects
            .get(subject)
            .map(|m| m.key_version)
            .filter(|v| *v > 0)
    }

    /// Subjects whose keys are gone and whose `Erasure` record is not applied.
    pub(crate) fn unrecorded(&self) -> impl Iterator<Item = &String> {
        self.pending.values().flatten()
    }

    /// What a turn that began at `generation` may still hold in memory.
    pub(crate) fn erased_after(&self, generation: u64) -> impl Iterator<Item = &String> {
        let recovered = (generation == 0).then_some(&self.recovered);
        recovered.into_iter().flatten().chain(
            self.by_generation
                .range((Excluded(generation), Unbounded))
                .map(|(_, subject)| subject),
        )
    }

    /// Whether any value `visit` walks predates an erasure.
    pub(crate) fn any_predating(
        &self,
        born: Born,
        visit: impl FnOnce(&mut dyn FnMut(&mut pb::Sealable)),
    ) -> bool {
        if !self.any_after(born) {
            return false;
        }
        let mut found = false;
        visit(&mut |s: &mut pb::Sealable| {
            found |= s
                .subject
                .as_deref()
                .is_some_and(|subject| self.predates(subject, born).is_some());
        });
        found
    }

    /// The subjects of the values `visit` walks that predate their erasure.
    pub(crate) fn predating_subjects(
        &self,
        born: Born,
        visit: impl FnOnce(&mut dyn FnMut(&mut pb::Sealable)),
        into: &mut BTreeSet<String>,
    ) {
        if !self.any_after(born) {
            return;
        }
        visit(&mut |s: &mut pb::Sealable| {
            if let Some(subject) = s.subject.as_deref()
                && self.predates(subject, born).is_some()
                && matches!(s.value, Some(pb::sealable::Value::Plain(_)))
            {
                into.insert(subject.to_owned());
            }
        });
    }

    /// Replaces every value `visit` walks that predates its subject's
    /// erasure with that erasure's tombstone; returns how many it replaced.
    pub(crate) fn tombstone(
        &self,
        born: Born,
        visit: impl FnOnce(&mut dyn FnMut(&mut pb::Sealable)),
    ) -> usize {
        if !self.any_after(born) {
            return 0;
        }
        let mut n = 0;
        visit(&mut |s: &mut pb::Sealable| {
            let Some(version) = s
                .subject
                .as_deref()
                .and_then(|subject| self.predates(subject, born))
            else {
                return;
            };
            let tomb = pb::sealable::Value::Sealed(kronik_privacy::sealer::erased_value(version));
            if s.value.as_ref() != Some(&tomb) {
                s.value = Some(tomb);
                n += 1;
            }
        });
        n
    }

    /// [`Marks::tombstone`] over what a turn hands to its connections (M24):
    /// its frames' data and its closes' reasons.
    pub(crate) fn tombstone_connection_ops(
        &self,
        born: Born,
        ops: &mut [pb::ConnectionOp],
    ) -> usize {
        self.tombstone(born, |f| {
            kronik_proto::sealables::connection_ops_mut(ops, f);
        })
    }
}

/// What [`Marks::begin`] replaced.
pub(crate) struct Undo {
    subject: String,
    previous: Option<Mark>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(subject: &str) -> pb::Sealable {
        pb::Sealable::new_plain(Some(subject.into()), b"personal")
    }

    /// A value born before an erasure predates it; one born after its record
    /// was applied does not; one born while the record is pending does (the
    /// subject's rows are still there to be read); from the log, by the
    /// record's LSN, and while the record is pending every recorded value of
    /// the subject does.
    #[test]
    fn values_predate_the_erasures_after_they_were_born() {
        let mut marks = Marks::load(vec![("user:old".into(), 3, 50, 7)], vec![]);
        let before = marks.now();
        assert_eq!(marks.predates("user:old", before), None, "erased before");
        assert_eq!(marks.predates("user:old", Born::Lsn(49)), Some(3));
        assert_eq!(marks.predates("user:old", Born::Lsn(51)), None);
        marks.begin("user:1");
        let during = marks.now();
        marks.keys_erased("user:1", 2);
        assert_eq!(marks.predates("user:1", before), Some(2));
        assert_eq!(marks.predates("user:1", during), Some(2), "pending");
        assert_eq!(marks.predates("user:1", Born::Lsn(1_000)), Some(2));
        assert_eq!(
            marks
                .erased_after(marks.current_generation())
                .collect::<Vec<_>>(),
            [&"user:1".to_owned()]
        );
        marks.recorded("user:1", 2, 60, 8);
        let after = marks.now();
        assert_eq!(marks.predates("user:1", before), Some(2));
        assert_eq!(marks.predates("user:1", during), Some(2));
        assert_eq!(marks.predates("user:1", after), None);
        assert_eq!(marks.predates("user:1", Born::Lsn(59)), Some(2));
        assert_eq!(marks.predates("user:1", Born::Lsn(61)), None);
        assert_eq!(marks.predates("user:2", before), None);
        assert_eq!(marks.erased_after(marks.current_generation()).count(), 0);
    }

    /// An erasure whose record a stop kept from the log: everything the new
    /// process holds predates it until the start commits the record.
    #[test]
    fn an_unrecorded_erasure_is_pending_until_its_record_is_applied() {
        let mut marks = Marks::load(vec![], vec![("user:1".into(), 4)]);
        let early = marks.now();
        assert_eq!(marks.predates("user:1", early), Some(4));
        assert_eq!(marks.predates("user:1", Born::Lsn(u64::MAX)), Some(4));
        marks.recorded("user:1", 4, 70, 3);
        assert_eq!(marks.predates("user:1", marks.now()), None);
        assert_eq!(marks.predates("user:1", early), Some(4));
    }

    /// The keystore refused: the mark goes, and an earlier one comes back.
    #[test]
    fn an_erasure_that_did_not_happen_leaves_no_mark() {
        let mut marks = Marks::load(vec![("user:1".into(), 1, 10, 2)], vec![]);
        let undo = marks.begin("user:1");
        marks.undo(undo);
        assert_eq!(marks.predates("user:1", Born::Lsn(9)), Some(1));
        assert_eq!(marks.predates("user:1", marks.now()), None);
        let undo = marks.begin("user:2");
        marks.undo(undo);
        assert_eq!(marks.predates("user:2", Born::Gen(0)), None);
        assert_eq!(marks.now(), Born::Gen(3), "no erasure pending");
    }

    /// Compare the indexes with the per-subject rule, including the strict
    /// boundary at the mark and a pending mark newer than every LSN/epoch.
    fn check_indexes(marks: &Marks) {
        let pending: BTreeSet<_> = marks
            .subjects
            .iter()
            .filter(|(_, m)| m.lsn.is_none())
            .map(|(s, _)| s)
            .collect();
        assert_eq!(marks.unrecorded().collect::<BTreeSet<_>>(), pending);
        let now = pending
            .iter()
            .map(|s| marks.subjects[*s].generation - 1)
            .min()
            .unwrap_or(marks.generation);
        assert_eq!(marks.now(), Born::Gen(now));
        for n in (0..=12).chain([u64::MAX]) {
            for born in [Born::Gen(n), Born::Lsn(n), Born::Epoch(n)] {
                let expected: BTreeSet<_> = marks
                    .subjects
                    .keys()
                    .filter(|s| marks.predates(s, born).is_some())
                    .collect();
                assert_eq!(marks.any_after(born), !expected.is_empty(), "{born:?}");
                if let Born::Gen(generation) = born {
                    let actual: Vec<_> = marks.erased_after(generation).collect();
                    assert_eq!(actual.len(), expected.len());
                    assert_eq!(actual.into_iter().collect::<BTreeSet<_>>(), expected);
                }
            }
        }
    }

    #[test]
    fn indexes_follow_recovery_repeated_erasures_and_undo() {
        let mut marks = Marks::load(
            vec![("a".into(), 2, 4, 3), ("b".into(), 1, 2, 1)],
            [("a".into(), 1), ("b".into(), 2), ("c".into(), 1)],
        );
        assert_eq!(marks.now(), Born::Gen(0));
        assert_eq!(marks.erased_through("a"), Some(2));
        assert_eq!(marks.predates("b", Born::Epoch(u64::MAX)), Some(2));
        check_indexes(&marks);
        marks.recorded("b", 2, 5, 4);
        assert_eq!(marks.now(), Born::Gen(0), "c still awaits its record");
        check_indexes(&marks);
        marks.recorded("c", 1, 6, 5);
        let before = marks.now();
        let undo = marks.begin("b");
        check_indexes(&marks);
        marks.undo(undo);
        assert!(!marks.any_after(before), "a refused erase is not a mark");
        check_indexes(&marks);
        marks.begin("b");
        marks.keys_erased("b", 3);
        let undo = marks.begin("a");
        check_indexes(&marks);
        marks.recorded("b", 3, 8, 6);
        check_indexes(&marks);
        marks.undo(undo);
        check_indexes(&marks);
        let undo = marks.begin("b");
        check_indexes(&marks);
        marks.undo(undo);
        check_indexes(&marks);
    }

    /// Run with --release -- --nocapture for timings. Check the work, not
    /// a wall-clock limit: no historical subject enters either hot index,
    /// and a current turn does not even have to walk its values.
    #[test]
    #[allow(clippy::disallowed_methods)] // Wall time only reports the benchmark.
    fn birth_and_commit_with_100_000_loaded_marks() {
        use std::{hint::black_box, time::Instant};

        for count in [0, 50_000, 100_000] {
            let records = (0..count)
                .map(|i| (format!("user:{i}"), 1, i + 1, i + 1))
                .collect();
            let keys: Vec<_> = (0..count).rev().map(|i| (format!("user:{i}"), 1)).collect();
            let start = Instant::now();
            let marks = Marks::load(records, keys);
            let load = start.elapsed();
            assert_eq!(marks.subjects.len(), count as usize);
            assert!(marks.by_generation.is_empty());
            assert!(marks.recovered.is_empty());
            assert!(marks.pending.is_empty());
            assert_eq!(
                marks.tombstone(marks.now(), |_| panic!("visited current values")),
                0
            );
            let start = Instant::now();
            for _ in 0..100_000 {
                let born = black_box(&marks).now();
                assert!(!black_box(&marks).any_after(black_box(born)));
            }
            eprintln!(
                "{count} marks: load {load:?}, 100,000 births and checks {:?}",
                start.elapsed()
            );
        }
    }

    /// Tombstones replace only the predating values, and name the version.
    #[test]
    fn tombstones_replace_the_predating_values() {
        let mut marks = Marks::default();
        let born = marks.now();
        marks.begin("user:1");
        marks.keys_erased("user:1", 4);
        let mut values = [value("user:1"), value("user:2")];
        let n = marks.tombstone(born, |f| values.iter_mut().for_each(f));
        assert_eq!(n, 1);
        assert_eq!(
            values[0].value,
            Some(pb::sealable::Value::Sealed(
                kronik_privacy::sealer::erased_value(4)
            ))
        );
        assert_eq!(values[1], value("user:2"));
        let mut subjects = BTreeSet::new();
        let mut again = [value("user:1")];
        marks.predating_subjects(born, |f| again.iter_mut().for_each(f), &mut subjects);
        assert_eq!(subjects, ["user:1".to_owned()].into());
        assert!(marks.any_predating(born, |f| again.iter_mut().for_each(f)));
    }

    /// What a turn sends to its connections is tombstoned like the messages
    /// it sends: the data of its frames and the reasons of its closes, of a
    /// subject erased while it ran, and nothing else (M24, §6.8).
    #[test]
    fn tombstones_replace_the_predating_values_of_connection_operations() {
        let mut marks = Marks::default();
        let born = marks.now();
        marks.begin("user:1");
        marks.keys_erased("user:1", 4);
        let send = |subject: &str| pb::ConnectionOp {
            connections: vec!["c-1".into()],
            seqs: vec![0],
            op: Some(pb::connection_op::Op::Send(pb::Frame {
                kind: pb::frame::Kind::Text as i32,
                data: Some(value(subject)),
                ..Default::default()
            })),
            dropped: vec![],
        };
        let mut ops = [
            send("user:1"),
            send("user:2"),
            pb::ConnectionOp {
                connections: vec!["c-1".into()],
                seqs: vec![],
                op: Some(pb::connection_op::Op::Close(pb::ConnectionCloseRequest {
                    code: 4000,
                    reason: Some(value("user:1")),
                })),
                dropped: vec![],
            },
        ];
        assert_eq!(marks.tombstone_connection_ops(born, &mut ops), 2);
        let tomb = Some(pb::sealable::Value::Sealed(
            kronik_privacy::sealer::erased_value(4),
        ));
        let data = |op: &pb::ConnectionOp| match &op.op {
            Some(pb::connection_op::Op::Send(f)) => f.data.clone().unwrap(),
            Some(pb::connection_op::Op::Close(c)) => c.reason.clone().unwrap(),
            None => unreachable!(),
        };
        assert_eq!(data(&ops[0]).value, tomb);
        assert_eq!(data(&ops[1]), value("user:2"));
        assert_eq!(data(&ops[2]).value, tomb);
        // A turn born after the erasure's record keeps its values.
        marks.recorded("user:1", 4, 9, 3);
        let mut later = [send("user:1")];
        assert_eq!(marks.tombstone_connection_ops(marks.now(), &mut later), 0);
    }
}

#[cfg(test)]
#[path = "erasure/node_tests.rs"]
mod node_tests;
