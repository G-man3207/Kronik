//! Pending timers by due time (docs/design/m2-effects.md §7). The rows live
//! in `state.db`; the wheel only orders them and remembers which are firing.
//!
//! A timer is due at a logical time (ADR 0006). It fires when logical time
//! (`max(wall clock, high-water mark)`) reaches that time, or when the delay
//! that was left when the wheel took it has passed on the monotonic clock,
//! whichever comes first. A host clock that steps back holds logical time
//! still for the length of the step, but delays no timer (#40); one that
//! steps forward fires the timers logical time passes.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use kronik_core::ids::ActorRef;

pub(super) const TIMER_BATCH: usize = 64;

/// The present on both clocks the wheel reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Now {
    /// `max(wall clock, high-water mark)`: the logical time a turn starting
    /// now gets, but for its parent.
    pub logical_ms: u64,
    /// `Clock::monotonic`.
    pub monotonic: Duration,
}

#[derive(Default)]
pub(crate) struct Wheel {
    due: BTreeSet<(u64, ActorRef, u64)>,
    deadlines: BTreeSet<(Duration, u64, ActorRef, u64)>,
    elapsed: BTreeSet<(u64, ActorRef, u64)>,
    /// Each timer's due time and monotonic deadline.
    by_id: BTreeMap<(ActorRef, u64), (u64, Duration)>,
    firing: BTreeSet<(ActorRef, u64)>,
}

#[derive(Default)]
pub(crate) struct Overdue {
    by_actor: HashMap<ActorRef, VecDeque<(u64, u64)>>,
}

impl Wheel {
    /// Adds a timer due at logical time `due`. Its monotonic deadline is
    /// `now` plus the delay left: `due` less the logical time now.
    pub fn add(&mut self, actor: ActorRef, id: u64, due: u64, now: Now) {
        self.remove(&actor, id);
        let left = Duration::from_millis(due.saturating_sub(now.logical_ms));
        let deadline = now.monotonic.saturating_add(left);
        if !self.firing.contains(&(actor.clone(), id)) {
            self.index(actor.clone(), id, due, deadline);
        }
        self.by_id.insert((actor, id), (due, deadline));
    }

    fn index(&mut self, actor: ActorRef, id: u64, due: u64, deadline: Duration) {
        self.due.insert((due, actor.clone(), id));
        self.deadlines.insert((deadline, due, actor, id));
    }

    /// The due time of a timer still on the wheel, not one only firing.
    pub(crate) fn due(&self, actor: &ActorRef, id: u64) -> Option<u64> {
        self.by_id.get(&(actor.clone(), id)).map(|(due, _)| *due)
    }

    pub fn remove(&mut self, actor: &ActorRef, id: u64) {
        if let Some((due, deadline)) = self.by_id.remove(&(actor.clone(), id)) {
            self.due.remove(&(due, actor.clone(), id));
            if !self.deadlines.remove(&(deadline, due, actor.clone(), id)) {
                self.elapsed.remove(&(due, actor.clone(), id));
            }
        }
    }

    /// How long from `now` until the next timer is due, by either clock.
    /// An id already firing is a later schedule of that id, not this wait:
    /// [`Wheel::done`] wakes the loop when the taken fire finishes.
    pub fn next_wait(&self, now: Now) -> Option<Duration> {
        if !self.elapsed.is_empty() {
            return Some(Duration::ZERO);
        }
        let logical = self
            .due
            .first()
            .map(|(due, _, _)| Duration::from_millis(due.saturating_sub(now.logical_ms)));
        let monotonic = self
            .deadlines
            .first()
            .map(|(deadline, ..)| deadline.saturating_sub(now.monotonic));
        logical.into_iter().chain(monotonic).min()
    }

    /// One batch of work in due order. After a clock step, elapsed deadlines
    /// can be in a different order. Stage them by due time before taking any
    /// of them; `next_wait` stays zero while there is more work.
    pub fn take_due(&mut self, now: Now) -> Vec<(ActorRef, u64, u64)> {
        let mut out = Vec::new();
        for _ in 0..TIMER_BATCH {
            let next =
                if let Some(timer) = self.due.first().filter(|(due, ..)| *due <= now.logical_ms) {
                    timer
                } else if self
                    .deadlines
                    .first()
                    .is_some_and(|(at, ..)| *at <= now.monotonic)
                {
                    if let Some((_, due, actor, id)) = self.deadlines.pop_first() {
                        self.elapsed.insert((due, actor, id));
                    }
                    continue;
                } else if let Some(timer) = self.elapsed.first() {
                    timer
                } else {
                    break;
                };
            let (due, actor, id) = next.clone();
            self.take(&actor, id);
            out.push((actor, id, due));
        }
        out
    }

    fn take(&mut self, actor: &ActorRef, id: u64) -> bool {
        if !self.firing.insert((actor.clone(), id)) {
            return false;
        }
        self.remove(actor, id);
        true
    }

    /// Pending deadlines in each receiver's queue order, for mailbox recovery.
    pub fn overdue(&self, by: u64) -> Overdue {
        let mut overdue = Overdue::default();
        for (due, actor, id) in self.due.iter().take_while(|(due, _, _)| *due <= by) {
            overdue
                .by_actor
                .entry(actor.clone())
                .or_default()
                .push_back((*due, *id));
        }
        overdue
    }

    /// Takes only this receiver's timers still due by the message's release.
    pub fn take_due_by(
        &mut self,
        overdue: &mut Overdue,
        actor: &ActorRef,
        by: u64,
    ) -> Vec<(ActorRef, u64, u64)> {
        let mut out = Vec::new();
        if let Some(timers) = overdue.by_actor.get_mut(actor) {
            while let Some((due, id)) = timers.pop_front_if(|(due, _)| *due <= by) {
                if self.due(actor, id) == Some(due) && self.take(actor, id) {
                    out.push((actor.clone(), id, due));
                }
            }
        }
        out
    }

    /// The timer's turn finished (or was skipped). True when a later
    /// schedule of the same id is still on the wheel.
    pub fn done(&mut self, actor: &ActorRef, id: u64) -> bool {
        let key = (actor.clone(), id);
        if self.firing.remove(&key)
            && let Some(&(due, deadline)) = self.by_id.get(&key)
        {
            self.index(key.0, id, due, deadline);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(logical_ms: u64, monotonic_ms: u64) -> Now {
        Now {
            logical_ms,
            monotonic: Duration::from_millis(monotonic_ms),
        }
    }

    #[test]
    fn orders_by_due_time() {
        let a = ActorRef::parse("t/a").unwrap();
        let mut w = Wheel::default();
        let now = at(0, 0);
        w.add(a.clone(), 1, 30, now);
        w.add(a.clone(), 2, 10, now);
        w.add(a.clone(), 3, 20, now);
        w.remove(&a, 3);
        assert_eq!(w.next_wait(now), Some(Duration::from_millis(10)));
        assert_eq!(w.take_due(at(25, 25)), vec![(a.clone(), 2, 10)]);
        assert_eq!(w.next_wait(at(25, 25)), Some(Duration::from_millis(5)));
        w.done(&a, 2);
        assert!(w.take_due(at(29, 29)).is_empty());
    }

    /// #40: after the host clock steps back, logical time holds still at
    /// the high-water mark, but timers fire after the delay they had left,
    /// counted on the monotonic clock: those added before the step and
    /// those added during it.
    #[test]
    fn a_clock_step_back_delays_no_timer() {
        let a = ActorRef::parse("t/a").unwrap();
        let mut w = Wheel::default();
        w.add(a.clone(), 1, 101_000, at(100_000, 0));
        // The wall clock steps back 5 minutes: logical time holds still at
        // the high-water mark (100 000) while the monotonic clock goes on.
        w.add(a.clone(), 2, 101_000, at(100_000, 200));
        assert_eq!(
            w.next_wait(at(100_000, 500)),
            Some(Duration::from_millis(500))
        );
        assert!(w.take_due(at(100_000, 999)).is_empty());
        assert_eq!(
            w.take_due(at(100_000, 1_000)),
            vec![(a.clone(), 1, 101_000)]
        );
        assert_eq!(
            w.next_wait(at(100_000, 1_000)),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            w.take_due(at(100_000, 1_200)),
            vec![(a.clone(), 2, 101_000)]
        );
        // A step forward fires what logical time passes, at once.
        w.add(a.clone(), 3, 200_000, at(100_000, 2_000));
        assert_eq!(
            w.take_due(at(200_000, 2_001)),
            vec![(a.clone(), 3, 200_000)]
        );
        assert_eq!(w.next_wait(at(200_000, 2_001)), None);
    }

    /// Timers due by either clock come out in order of due time, once.
    #[test]
    fn both_clocks_give_one_ordered_batch() {
        let a = ActorRef::parse("t/a").unwrap();
        let b = ActorRef::parse("t/b").unwrap();
        let mut w = Wheel::default();
        // Due at 50, deadline 50 ms: at (55, 40) due by logical time only.
        w.add(a.clone(), 1, 50, at(0, 0));
        // Due at 60, deadline 30 ms: at (55, 40) due by its deadline only.
        w.add(b.clone(), 2, 60, at(30, 0));
        assert_eq!(
            w.take_due(at(55, 40)),
            vec![(a.clone(), 1, 50), (b.clone(), 2, 60)]
        );
        assert!(w.take_due(at(1_000, 10_000)).is_empty());
    }

    #[test]
    fn batches_order_elapsed_deadlines_even_when_the_earliest_due_expires_last() {
        let a = ActorRef::parse("t/a").unwrap();
        let mut w = Wheel::default();
        let count = 2 * TIMER_BATCH as u64 + 1;
        for id in 1..=count {
            w.add(a.clone(), id, 2 * count + id, at(2 * id, 0));
        }
        let now = at(2 * count, 2 * count);
        assert!(w.take_due(now).is_empty());
        assert_eq!(w.elapsed.len(), TIMER_BATCH);
        let mut fired = Vec::new();
        while w.next_wait(now) == Some(Duration::ZERO) {
            let batch = w.take_due(now);
            assert!(batch.len() <= TIMER_BATCH);
            fired.extend(batch.into_iter().map(|(_, id, _)| id));
        }
        assert_eq!(fired, (1..=count).collect::<Vec<_>>());
        assert_eq!(w.next_wait(now), None);
    }

    /// #228: a schedule after take keeps its due until the taken fire is done.
    #[test]
    fn a_reschedule_after_take_keeps_the_new_due() {
        let a = ActorRef::parse("t/a").unwrap();
        let mut w = Wheel::default();
        w.add(a.clone(), 7, 10, at(0, 0));
        assert_eq!(w.take_due(at(10, 10)), vec![(a.clone(), 7, 10)]);
        w.add(a.clone(), 7, 50, at(10, 10));
        assert!(w.take_due(at(50, 50)).is_empty());
        assert_eq!(w.next_wait(at(50, 50)), None);
        assert!(w.done(&a, 7));
        assert_eq!(w.take_due(at(50, 50)), vec![(a.clone(), 7, 50)]);
    }

    /// #1429: by due time alone, in order, each id once.
    #[test]
    fn take_due_by_takes_only_what_was_due_then() {
        let a = ActorRef::parse("t/a").unwrap();
        let mut w = Wheel::default();
        w.add(a.clone(), 1, 50, at(100, 0));
        w.add(a.clone(), 2, 20, at(100, 0));
        w.add(a.clone(), 3, 500, at(100, 0));
        let b = ActorRef::parse("t/b").unwrap();
        w.add(b.clone(), 1, 20, at(100, 0));
        w.add(a.clone(), 4, 30, at(100, 0));
        let mut overdue = w.overdue(100);
        w.add(a.clone(), 4, 600, at(100, 0));
        assert!(w.take_due_by(&mut overdue, &a, 10).is_empty());
        assert_eq!(
            w.take_due_by(&mut overdue, &a, 50),
            vec![(a.clone(), 2, 20), (a.clone(), 1, 50)]
        );
        assert!(w.take_due_by(&mut overdue, &a, 500).is_empty());
        // The rest is the timer loop's.
        assert_eq!(w.take_due(at(100, 0)), vec![(b, 1, 20)]);
        assert_eq!(w.due(&a, 3), Some(500));
        assert_eq!(w.due(&a, 4), Some(600));
    }

    /// Cancel while the fire is queued leaves nothing for a later take.
    #[test]
    fn cancel_while_firing_leaves_nothing_due() {
        let a = ActorRef::parse("t/a").unwrap();
        let mut w = Wheel::default();
        w.add(a.clone(), 7, 10, at(0, 0));
        w.take_due(at(10, 10));
        w.remove(&a, 7);
        assert!(!w.done(&a, 7));
        assert!(w.take_due(at(1_000, 1_000)).is_empty());
    }
}
