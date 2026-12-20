//! Logical time (I15).
//!
//! A turn's `now-ms` is `max(wall clock, high-water mark, parent time)`. The
//! high-water mark is the largest logical time handed out so far; at startup
//! it is the largest logical time in the log plus 1 ms. So time never goes
//! backwards when the host clock does, survives restarts, and a receiver
//! never runs earlier than the message or timer that started it. Within one
//! run several turns may share a millisecond (strictly increasing time would
//! drift ahead of the wall clock above 1000 turns per second).

use std::sync::atomic::{AtomicU64, Ordering};

use crate::env::Clock;

pub struct LogicalClock {
    hwm: AtomicU64,
}

impl LogicalClock {
    /// `recovered_max` is the largest logical time found in the log (0 for an
    /// empty log).
    pub fn new(recovered_max: u64) -> LogicalClock {
        LogicalClock {
            hwm: AtomicU64::new(if recovered_max == 0 {
                0
            } else {
                recovered_max + 1
            }),
        }
    }

    /// The logical time for a new turn whose triggering message or timer
    /// carries `parent` (0 for root inputs).
    pub fn next(&self, clock: &dyn Clock, parent: u64) -> u64 {
        let t = clock.wall_ms().max(parent);
        // `fetch_max` returns the previous mark. The larger of that and `t`
        // is the value now stored, including a higher mark a concurrent
        // caller stored first.
        self.hwm.fetch_max(t, Ordering::SeqCst).max(t)
    }

    /// The largest time handed out so far.
    pub fn high_water(&self) -> u64 {
        self.hwm.load(Ordering::SeqCst)
    }
}

/// The proleptic Gregorian date `(year, month, day)` of a day count since
/// 1970-01-01 (Howard Hinnant's `civil_from_days`, for non-negative days).
pub fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A fixed-width field of ASCII digits. `str::parse` alone also takes a
/// sign, so `+1` or `-1` would pass as a month, an hour or an offset.
fn digits(field: Option<&str>) -> Option<i64> {
    let f = field?;
    if f.bytes().all(|c| c.is_ascii_digit()) {
        f.parse().ok()
    } else {
        None
    }
}

/// `2026-10-25T10:00:00Z`, with optional fraction and `±hh:mm` offset, as
/// Unix milliseconds. Second 60 is a leap second, valid only as the last
/// second of a month in UTC. Unix time has none, so it reads as the
/// millisecond before it ends, as the `time` crate reads contract literals.
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| digits(s.get(r));
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    let leap_year = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let month_days = match mo {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=12).contains(&mo) || !(1..=month_days).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    let mut ms = 0i64;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits: String = frac.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return None;
        }
        let padded = format!("{digits:0<3}");
        ms = padded[..3].parse().ok()?;
        rest = &frac[digits.len()..];
    }
    let offset_min = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes() {
                [b'+', _, _, b':', _, _] => 1,
                [b'-', _, _, b':', _, _] => -1,
                _ => return None,
            };
            let (oh, om) = (digits(rest.get(1..3))?, digits(rest.get(4..6))?);
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh * 60 + om)
        }
    };
    let leap = se == 60;
    let (se, ms) = if leap { (59, 999) } else { (se, ms) };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset_min * 60;
    let t = u64::try_from(secs * 1000 + ms).ok()?;
    if leap && (t % 86_400_000 != 86_399_999 || civil_from_days(t / 86_400_000 + 1).2 != 1) {
        return None;
    }
    Some(t)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::env::BoxFuture;

    struct Fixed(AtomicU64);
    impl Clock for Fixed {
        fn wall_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
        fn sleep(&self, _d: Duration) -> BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    #[test]
    fn clock_jump_back_never_lowers_time() {
        let c = Fixed(AtomicU64::new(1_000));
        let lc = LogicalClock::new(0);
        assert_eq!(lc.next(&c, 0), 1_000);
        c.0.store(500, Ordering::SeqCst);
        assert_eq!(lc.next(&c, 0), 1_000);
        assert_eq!(lc.next(&c, 2_000), 2_000);
        assert_eq!(lc.next(&c, 0), 2_000);
        // After a restart with a clock behind the log.
        let lc = LogicalClock::new(2_000);
        assert_eq!(lc.next(&c, 0), 2_001);
    }

    /// ADR 0006's formula, which the maintainers ratified on 2026-12-05 in
    /// place of the brief's (#1097): the high-water mark gains 1 ms only when
    /// a process starts or becomes a shard's leader, not on every turn. Turns
    /// may share a millisecond, so `now-ms` does not run ahead of the wall
    /// clock under load. Under the brief's formula the last of these 1 000
    /// turns would run 999 ms ahead of it.
    #[test]
    fn only_a_restart_adds_a_millisecond() {
        let c = Fixed(AtomicU64::new(1_000));
        let lc = LogicalClock::new(0);
        for turn in 0..1_000 {
            assert_eq!(
                lc.next(&c, 0),
                1_000,
                "turn {turn} ran ahead of the wall clock"
            );
        }
        assert_eq!(LogicalClock::new(1_000).next(&c, 0), 1_001);
    }

    /// Overlapping assignments must observe one maximum. `fetch_max` returns
    /// the previous mark, so each caller still receives max(wall, mark, parent)
    /// and a later read never sits below a time already handed out.
    ///
    /// The clock is the unit under test and has no `Env`. Real threads are
    /// what races the atomic high-water mark (ADR 0004).
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn concurrent_assignments_stay_at_the_maximum() {
        use std::sync::Arc;

        let clock = Arc::new(Fixed(AtomicU64::new(1_000)));
        let lc = Arc::new(LogicalClock::new(0));
        let parents = [0_u64, 1_500, 2_500, 800];
        let mut threads = Vec::new();
        for parent in parents {
            let clock = Arc::clone(&clock);
            let lc = Arc::clone(&lc);
            threads.push(std::thread::spawn(move || {
                let mut seen = 0;
                for _ in 0..64 {
                    let t = lc.next(clock.as_ref(), parent);
                    assert!(t >= seen, "logical time went backwards");
                    assert!(t >= parent);
                    assert!(t >= 1_000);
                    seen = t;
                }
                seen
            }));
        }
        let mut peak = 0;
        for thread in threads {
            peak = peak.max(thread.join().expect("clock thread"));
        }
        assert_eq!(peak, 2_500);
        assert_eq!(lc.high_water(), 2_500);
        clock.0.store(100, Ordering::SeqCst);
        assert_eq!(lc.next(clock.as_ref(), 0), 2_500);
        assert_eq!(lc.high_water(), 2_500);
    }

    #[test]
    fn civil_dates_cover_leap_years_and_centuries() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(1), (1970, 1, 2));
        assert_eq!(civil_from_days(59), (1970, 3, 1));
        assert_eq!(civil_from_days(789), (1972, 2, 29));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(47_482), (2100, 1, 1));
        assert_eq!(civil_from_days(47_541), (2100, 3, 1));
        assert_eq!(civil_from_days(2_932_896), (9999, 12, 31));
    }

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339("2023-11-14T22:13:20Z"),
            Some(1_700_000_000_000)
        );
        assert_eq!(
            parse_rfc3339("2023-11-14T23:13:20.5+01:00"),
            Some(1_700_000_000_500)
        );
        // OpenBao's KV v2 times have nanoseconds (Go's RFC3339Nano).
        assert_eq!(
            parse_rfc3339("2023-11-14T22:13:20.945319214Z"),
            Some(1_700_000_000_945)
        );
        assert_eq!(parse_rfc3339("2023-11-14 22:13:20Z"), None);
        assert_eq!(parse_rfc3339("yesterday"), None);
        // An offset is at most 23:59, so no offset overflows the arithmetic.
        assert_eq!(parse_rfc3339("2023-11-14T22:13:20+24:00"), None);
        assert_eq!(parse_rfc3339("2023-11-14T22:13:20-00:60"), None);
        assert_eq!(
            parse_rfc3339("2023-11-14T22:13:20+153722867280912931:00"),
            None
        );
    }

    /// Impossible dates once normalized into the next month (#2060).
    #[test]
    fn rfc3339_days_follow_the_month_and_leap_year() {
        for s in [
            "2026-02-30T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-09-31T00:00:00Z",
            "2026-11-31T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-01-32T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339(s), None, "{s}");
        }
        assert_eq!(
            parse_rfc3339("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000)
        );
        assert_eq!(parse_rfc3339("2000-02-29T00:00:00Z"), Some(951_782_400_000));
        assert_eq!(
            parse_rfc3339("2026-01-31T00:00:00Z"),
            Some(1_769_817_600_000)
        );
    }

    /// Second 60 only where a leap second can be, the last second of a month
    /// in UTC, and it reads as that second's last millisecond (#2060). RFC
    /// 3339's own example has a local offset; 23:59:60 at `+01:00` is 22:59:60
    /// in UTC.
    #[test]
    fn rfc3339_leap_second_only_at_the_end_of_a_utc_month() {
        let last_ms = parse_rfc3339("2016-12-31T23:59:59.999Z");
        assert_eq!(parse_rfc3339("2016-12-31T23:59:60Z"), last_ms);
        assert_eq!(parse_rfc3339("2016-12-31T23:59:60.5Z"), last_ms);
        assert_eq!(
            parse_rfc3339("1990-12-31T15:59:60-08:00"),
            parse_rfc3339("1990-12-31T23:59:59.999Z")
        );
        assert_eq!(
            parse_rfc3339("2015-06-30T23:59:60Z"),
            parse_rfc3339("2015-06-30T23:59:59.999Z")
        );
        for s in [
            "2026-01-01T12:00:60Z",
            "2026-06-15T23:59:60Z",
            "2026-06-30T23:58:60Z",
            "2016-12-31T23:59:60+01:00",
            "1969-12-31T23:59:60Z",
            "2026-01-01T00:00:61Z",
        ] {
            assert_eq!(parse_rfc3339(s), None, "{s}");
        }
    }

    /// Each field is its exact number of digits, without a sign (#2060).
    #[test]
    fn rfc3339_fields_are_unsigned_fixed_width_digits() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00+00:00"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00-00:00"), Some(0));
        for s in [
            "2026-01-01T00:00:00+0:00",
            "2026-01-01T00:00:00+0:0",
            "2026-01-01T00:00:00+00:0",
            "2026-01-01T00:00:00+000:00",
            "2026-01-01T00:00:00+00:000",
            "2026-01-01T00:00:00+0000",
            "2026-01-01T00:00:00++1:00",
            "2026-01-01T00:00:00+-1:00",
            "2026-01-01T00:00:00+00:+1",
            "2026-01-01T00:00:00+",
            "2026-+1-01T00:00:00Z",
            "2026-01-+1T00:00:00Z",
            "2026-01-01T-1:00:00Z",
            "2026-01-01T00:+1:00Z",
            "2026-01-01T00:00:-1Z",
            "+026-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339(s), None, "{s}");
        }
    }
}
