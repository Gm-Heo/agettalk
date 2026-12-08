//! Schedule time math (P4a, design `docs/design/ai-talk-orchestration.md` §11.2 and §11.4,
//! SEC-SCHED-02/03/04/05/10). Pure functions: no I/O and no clock reads. Every instant is a UTC
//! millisecond value the caller passes in.
//!
//! Rules:
//! - `Interval` is a UTC duration from an anchor: occurrence `n` is due at
//!   `anchor + n * every` (`n >= 0`, so the anchor itself is occurrence 0). Key: `n`.
//! - `Daily` and `Weekly` follow the wall clock of an IANA time zone. A local time that does not
//!   exist on that day (DST gap) runs shifted forward by the gap (New York 02:30 -> 03:30). A local
//!   time that happens twice (DST fold) runs once, at the earlier instant. Key:
//!   `YYYY-MM-DDTHH:MM@tz` from the *intended* local date and time, so a shifted run keeps the
//!   key of the day it belongs to.
//! - `Once` runs at one UTC instant. Key: `once`.
//! - Time zones come only from jiff's bundled database (`tzdb-bundle-always`), never from the
//!   host's zoneinfo, so the same input gives the same output on every machine. A name must match
//!   the database spelling exactly (no case folding, no guessing, SEC-SCHED-17).
//! - Every bad input is an error, never a guess: callers must not fire anything on `Err`.
//!
//! The scheduler (not this module) stores `nextDueUtc`, the original rule, the tz and
//! [`tzdb_version`]; when the stored version differs it recomputes from the rule.

use std::collections::VecDeque;
use std::sync::OnceLock;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::{AmbiguousOffset, TimeZone, TimeZoneDatabase};

// ---------------------------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------------------------

/// Shortest interval (15 minutes, design §11.4 "한도").
pub const MIN_INTERVAL_SEC: u64 = 15 * 60;
/// Longest interval (7 days; same bound as the MCP `schedule_task` argument check).
pub const MAX_INTERVAL_SEC: u64 = 7 * 24 * 60 * 60;
/// Upper bound for [`missed_occurrences`]' `cap`.
pub const MAX_MISSED_CAP: usize = 1000;
/// Upper bound for the number of run lines [`describe_in_korean`] renders.
pub const MAX_DESCRIBE_RUNS: usize = 10;
/// Latest accepted instant: 9999-12-31T23:59:59.999Z. Earliest: the Unix epoch.
pub const MAX_UTC_MS: i64 = 253_402_300_799_999;
/// Occurrence key of a `Once` rule.
pub const ONCE_KEY: &str = "once";

/// Retries happen only for failures before the instruction was written (design §11.4).
pub const MAX_RETRIES: usize = 3;
/// Default backoff: 1, 5, 15 minutes.
pub const DEFAULT_RETRY_BACKOFF_SEC: [u64; 3] = [60, 300, 900];

/// monitor limits (SEC-SCHED-10).
pub const MONITOR_MIN_INTERVAL_SEC: u64 = 5 * 60;
pub const MONITOR_MAX_DURATION_SEC: u64 = 7 * 24 * 60 * 60;
pub const MONITOR_MAX_COUNT: u32 = 200;

/// Wall clock vs monotonic clock disagreement that triggers a recompute (design §11.4).
pub const CLOCK_DRIFT_THRESHOLD_MS: u64 = 2 * 60 * 1000;

/// How many local days a daily/weekly search looks at before giving up. A week plus the day
/// before plus slack for zones that skipped a whole calendar day.
const SEARCH_DAYS: usize = 16;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    #[error("interval shorter than 15 minutes")]
    IntervalTooShort,
    #[error("interval longer than 7 days")]
    IntervalTooLong,
    #[error("unknown time zone")]
    UnknownTimeZone,
    #[error("local time must be HH:MM")]
    BadLocalTime,
    #[error("weekly rule without weekdays")]
    NoWeekdays,
    #[error("weekday listed twice")]
    DuplicateWeekday,
    #[error("time outside the supported range")]
    OutOfRange,
}

impl ScheduleError {
    /// Wire error code (docs/PROTOCOL.md §13.3).
    pub fn code(self) -> &'static str {
        "schedule.invalid"
    }
}

// ---------------------------------------------------------------------------------------------
// Rule types
// ---------------------------------------------------------------------------------------------

/// A wall-clock time, minute precision. Built only through [`LocalTime::parse`] or
/// [`LocalTime::new`], so it is always valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalTime {
    hour: u8,
    minute: u8,
}

impl LocalTime {
    pub fn new(hour: u8, minute: u8) -> Result<Self, ScheduleError> {
        if hour < 24 && minute < 60 {
            Ok(Self { hour, minute })
        } else {
            Err(ScheduleError::BadLocalTime)
        }
    }

    /// Exactly `HH:MM` (two ASCII digits each). `3:00`, `03:00:00`, `24:00` are refused.
    pub fn parse(s: &str) -> Result<Self, ScheduleError> {
        let b = s.as_bytes();
        if b.len() != 5 || b[2] != b':' || !b[..2].iter().chain(&b[3..]).all(u8::is_ascii_digit) {
            return Err(ScheduleError::BadLocalTime);
        }
        Self::new(
            (b[0] - b'0') * 10 + (b[1] - b'0'),
            (b[3] - b'0') * 10 + (b[4] - b'0'),
        )
    }

    pub fn hour(self) -> u8 {
        self.hour
    }

    pub fn minute(self) -> u8 {
        self.minute
    }
}

impl std::fmt::Display for LocalTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];

    /// 0 = Monday ... 6 = Sunday.
    fn index(self) -> u8 {
        self as u8
    }

    fn from_jiff(w: jiff::civil::Weekday) -> Self {
        // to_monday_zero_offset is 0..=6.
        Self::ALL[usize::from(w.to_monday_zero_offset().clamp(0, 6) as u8)]
    }

    pub fn korean(self) -> &'static str {
        match self {
            Weekday::Mon => "월",
            Weekday::Tue => "화",
            Weekday::Wed => "수",
            Weekday::Thu => "목",
            Weekday::Fri => "금",
            Weekday::Sat => "토",
            Weekday::Sun => "일",
        }
    }
}

/// A non-empty set of weekdays without duplicates. Built only through [`WeekdaySet::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WeekdaySet(u8);

impl WeekdaySet {
    pub fn new(days: &[Weekday]) -> Result<Self, ScheduleError> {
        if days.is_empty() {
            return Err(ScheduleError::NoWeekdays);
        }
        let mut bits = 0u8;
        for d in days {
            let bit = 1u8 << d.index();
            if bits & bit != 0 {
                return Err(ScheduleError::DuplicateWeekday);
            }
            bits |= bit;
        }
        Ok(Self(bits))
    }

    pub fn contains(self, d: Weekday) -> bool {
        self.0 & (1u8 << d.index()) != 0
    }

    /// Monday first.
    pub fn days(self) -> Vec<Weekday> {
        Weekday::ALL
            .into_iter()
            .filter(|d| self.contains(*d))
            .collect()
    }

    fn valid(self) -> bool {
        self.0 != 0 && self.0 < 0x80
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recurrence {
    Once {
        at_utc_ms: i64,
    },
    Interval {
        every_sec: u64,
        anchor_utc_ms: i64,
    },
    Daily {
        local_time: LocalTime,
        tz: String,
    },
    Weekly {
        weekdays: WeekdaySet,
        local_time: LocalTime,
        tz: String,
    },
}

impl Recurrence {
    /// Checks every field. [`next_due`] and friends call this first, so a rule that fails here
    /// never yields an occurrence.
    pub fn validate(&self) -> Result<(), ScheduleError> {
        match self {
            Recurrence::Once { at_utc_ms } => check_ms(*at_utc_ms),
            Recurrence::Interval {
                every_sec,
                anchor_utc_ms,
            } => {
                if *every_sec < MIN_INTERVAL_SEC {
                    return Err(ScheduleError::IntervalTooShort);
                }
                if *every_sec > MAX_INTERVAL_SEC {
                    return Err(ScheduleError::IntervalTooLong);
                }
                check_ms(*anchor_utc_ms)
            }
            Recurrence::Daily { local_time, tz } => {
                LocalTime::new(local_time.hour, local_time.minute)?;
                resolve_tz(tz).map(|_| ())
            }
            Recurrence::Weekly {
                weekdays,
                local_time,
                tz,
            } => {
                if !weekdays.valid() {
                    return Err(ScheduleError::NoWeekdays);
                }
                LocalTime::new(local_time.hour, local_time.minute)?;
                resolve_tz(tz).map(|_| ())
            }
        }
    }
}

/// One occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    /// When it runs (after DST adjustment).
    pub due_utc_ms: i64,
    /// The intended wall-clock time `YYYY-MM-DDTHH:MM` in the rule's tz (daily/weekly only). In a
    /// DST gap this is the local time that did not exist, not the shifted one.
    pub nominal_local: Option<String>,
    /// Stable id of this occurrence (store cursor, history UNIQUE key).
    pub occurrence_key: String,
    /// The stored tzdb marker differs from [`tzdb_version`] and the rule depends on a time zone.
    /// The value here is already computed with the current data; the caller records the new
    /// marker and may tell the owner.
    pub tzdb_changed: bool,
}

/// The marker of the time zone data this build uses. Store it next to `nextDueUtc`.
///
/// `jiff-tzdb-<IANA release>+sha256:<32 hex>`: the release `jiff_tzdb::VERSION` names (the same
/// `jiff-tzdb` crate jiff's `tzdb-bundle-always` reads; the workspace pins both) and the SHA-256
/// of every bundled zone (names in sorted order, each name and its TZif bytes length-prefixed).
/// So a database change is seen even when the release name stays (a repackaged or patched
/// `jiff-tzdb`), and the marker never depends on the host's zoneinfo. Computed once per process.
pub fn tzdb_version() -> &'static str {
    static MARKER: OnceLock<String> = OnceLock::new();
    MARKER.get_or_init(|| {
        tzdb_marker_of(jiff_tzdb::VERSION, jiff_tzdb::available(), |n| {
            jiff_tzdb::get(n).map(|(_, data)| data)
        })
    })
}

/// [`tzdb_version`] over any zone list (tests feed a changed database through this).
fn tzdb_marker_of<'a>(
    release: &str,
    names: impl Iterator<Item = &'a str>,
    data_of: impl Fn(&str) -> Option<&'a [u8]>,
) -> String {
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    names.dedup();
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut lp = |b: &[u8]| {
        ctx.update(&u64::try_from(b.len()).unwrap_or(u64::MAX).to_be_bytes());
        ctx.update(b);
    };
    lp(b"agettalk-tzdb-marker-v1");
    for n in names {
        lp(n.as_bytes());
        // A listed name without data hashes as empty (never seen with the bundled crate).
        lp(data_of(n).unwrap_or_default());
    }
    let digest = ctx.finish();
    let hex: String = digest.as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("jiff-tzdb-{release}+sha256:{hex}")
}

// ---------------------------------------------------------------------------------------------
// Time zone lookup
// ---------------------------------------------------------------------------------------------

fn bundled_db() -> &'static TimeZoneDatabase {
    static DB: OnceLock<TimeZoneDatabase> = OnceLock::new();
    DB.get_or_init(TimeZoneDatabase::bundled)
}

/// Exact IANA name from the bundled database. Refuses unknown names, other spellings
/// (`asia/seoul`) and `Etc/Unknown`.
fn resolve_tz(name: &str) -> Result<TimeZone, ScheduleError> {
    if name.is_empty() || name.len() > 64 {
        return Err(ScheduleError::UnknownTimeZone);
    }
    let tz = bundled_db()
        .get(name)
        .map_err(|_| ScheduleError::UnknownTimeZone)?;
    if tz.is_unknown() || tz.iana_name() != Some(name) {
        return Err(ScheduleError::UnknownTimeZone);
    }
    Ok(tz)
}

/// Is `name` an IANA time zone this build knows (exact spelling)?
pub fn is_known_tz(name: &str) -> bool {
    resolve_tz(name).is_ok()
}

fn check_ms(ms: i64) -> Result<(), ScheduleError> {
    if (0..=MAX_UTC_MS).contains(&ms) {
        Ok(())
    } else {
        Err(ScheduleError::OutOfRange)
    }
}

fn ts(ms: i64) -> Result<Timestamp, ScheduleError> {
    check_ms(ms)?;
    Timestamp::from_millisecond(ms).map_err(|_| ScheduleError::OutOfRange)
}

// ---------------------------------------------------------------------------------------------
// Occurrence search
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shift {
    Exact,
    /// The local time did not exist; ran later by the gap.
    Gap,
    /// The local time happened twice; ran at the earlier one.
    Fold,
}

#[derive(Debug, Clone, Copy)]
struct WallOcc {
    due_ms: i64,
    date: Date,
    shift: Shift,
}

/// First daily/weekly occurrence strictly after `after_ms`.
fn next_wall(
    tz: &TimeZone,
    local_time: LocalTime,
    weekdays: Option<WeekdaySet>,
    after_ms: i64,
) -> Result<Option<WallOcc>, ScheduleError> {
    let start = tz.to_datetime(ts(after_ms)?).date();
    let mut d = start.yesterday().map_err(|_| ScheduleError::OutOfRange)?;
    for _ in 0..SEARCH_DAYS {
        if weekdays.is_none_or(|w| w.contains(Weekday::from_jiff(d.weekday()))) {
            let dt = d.at(local_time.hour as i8, local_time.minute as i8, 0, 0);
            let amb = tz.to_ambiguous_timestamp(dt);
            let shift = match amb.offset() {
                AmbiguousOffset::Gap { .. } => Shift::Gap,
                AmbiguousOffset::Fold { .. } => Shift::Fold,
                _ => Shift::Exact,
            };
            // Compatible: in a gap the offset before the gap (moves forward by the gap), in a
            // fold the earlier instant. Exactly the rule of design §11.2.
            let due = amb.compatible().map_err(|_| ScheduleError::OutOfRange)?;
            let due_ms = due.as_millisecond();
            if due_ms > after_ms {
                check_ms(due_ms)?;
                return Ok(Some(WallOcc {
                    due_ms,
                    date: d,
                    shift,
                }));
            }
        }
        d = d.tomorrow().map_err(|_| ScheduleError::OutOfRange)?;
    }
    Err(ScheduleError::OutOfRange)
}

fn nominal(date: Date, t: LocalTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{}",
        date.year(),
        date.month(),
        date.day(),
        t
    )
}

fn wall_due(occ: WallOcc, t: LocalTime, tz: &str, tzdb_changed: bool) -> Due {
    let nominal = nominal(occ.date, t);
    Due {
        due_utc_ms: occ.due_ms,
        occurrence_key: format!("{nominal}@{tz}"),
        nominal_local: Some(nominal),
        tzdb_changed,
    }
}

/// Index of the first interval occurrence strictly after `after_ms`.
fn interval_index_after(every_ms: i64, anchor: i64, after_ms: i64) -> i64 {
    if after_ms < anchor {
        0
    } else {
        (after_ms - anchor) / every_ms + 1
    }
}

fn interval_due(every_ms: i64, anchor: i64, n: i64) -> Result<Due, ScheduleError> {
    let due = n
        .checked_mul(every_ms)
        .and_then(|x| x.checked_add(anchor))
        .ok_or(ScheduleError::OutOfRange)?;
    check_ms(due)?;
    Ok(Due {
        due_utc_ms: due,
        nominal_local: None,
        occurrence_key: n.to_string(),
        tzdb_changed: false,
    })
}

fn every_ms(every_sec: u64) -> i64 {
    // validate() bounds every_sec to 7 days, far below i64::MAX / 1000.
    (every_sec as i64) * 1000
}

/// The first occurrence strictly after `after_utc_ms`, or `None` when the rule has no more
/// (a past `Once`). `stored_tzdb_version` is the marker saved with the schedule; it only sets
/// [`Due::tzdb_changed`], the result always uses the current data.
pub fn next_due(
    rule: &Recurrence,
    after_utc_ms: i64,
    stored_tzdb_version: &str,
) -> Result<Option<Due>, ScheduleError> {
    rule.validate()?;
    check_ms(after_utc_ms)?;
    let changed = stored_tzdb_version != tzdb_version();
    match rule {
        Recurrence::Once { at_utc_ms } => Ok((*at_utc_ms > after_utc_ms).then(|| Due {
            due_utc_ms: *at_utc_ms,
            nominal_local: None,
            occurrence_key: ONCE_KEY.to_owned(),
            tzdb_changed: false,
        })),
        Recurrence::Interval {
            every_sec,
            anchor_utc_ms,
        } => {
            let every = every_ms(*every_sec);
            let n = interval_index_after(every, *anchor_utc_ms, after_utc_ms);
            interval_due(every, *anchor_utc_ms, n).map(Some)
        }
        Recurrence::Daily { local_time, tz } => {
            let zone = resolve_tz(tz)?;
            Ok(next_wall(&zone, *local_time, None, after_utc_ms)?
                .map(|o| wall_due(o, *local_time, tz, changed)))
        }
        Recurrence::Weekly {
            weekdays,
            local_time,
            tz,
        } => {
            let zone = resolve_tz(tz)?;
            Ok(
                next_wall(&zone, *local_time, Some(*weekdays), after_utc_ms)?
                    .map(|o| wall_due(o, *local_time, tz, changed)),
            )
        }
    }
}

/// Occurrences with `last_fired_utc_ms < due <= now_utc_ms`, oldest first. When there are more
/// than `cap` (clamped to [`MAX_MISSED_CAP`]), only the **latest** `cap` are returned, so
/// `once_on_return` always sees the true latest one. `last_fired_utc_ms` is the store cursor:
/// everything at or before it was already handled (for a schedule that never fired, the
/// approval time).
pub fn missed_occurrences(
    rule: &Recurrence,
    last_fired_utc_ms: i64,
    now_utc_ms: i64,
    cap: usize,
    stored_tzdb_version: &str,
) -> Result<Vec<Due>, ScheduleError> {
    rule.validate()?;
    check_ms(last_fired_utc_ms)?;
    check_ms(now_utc_ms)?;
    let cap = cap.min(MAX_MISSED_CAP);
    if cap == 0 || now_utc_ms <= last_fired_utc_ms {
        return Ok(Vec::new());
    }
    match rule {
        Recurrence::Once { at_utc_ms } => {
            if *at_utc_ms > last_fired_utc_ms && *at_utc_ms <= now_utc_ms {
                Ok(next_due(rule, last_fired_utc_ms, stored_tzdb_version)?
                    .into_iter()
                    .collect())
            } else {
                Ok(Vec::new())
            }
        }
        Recurrence::Interval {
            every_sec,
            anchor_utc_ms,
        } => {
            let every = every_ms(*every_sec);
            let anchor = *anchor_utc_ms;
            if now_utc_ms < anchor {
                return Ok(Vec::new());
            }
            let first = interval_index_after(every, anchor, last_fired_utc_ms);
            let last = (now_utc_ms - anchor) / every;
            if last < first {
                return Ok(Vec::new());
            }
            // cap <= 1000, so the cast and the subtraction are safe.
            let from = first.max(last - (cap as i64) + 1);
            (from..=last)
                .map(|n| interval_due(every, anchor, n))
                .collect()
        }
        Recurrence::Daily { .. } | Recurrence::Weekly { .. } => {
            // Each local date yields at most one occurrence, so `cap + 2` days (daily) or weeks
            // (weekly) before `now` hold at least `cap` of them; earlier ones would be dropped
            // anyway. This bounds the work for a schedule that was off for years.
            let span_days = if matches!(rule, Recurrence::Daily { .. }) {
                1
            } else {
                7
            };
            let window = (cap as i64 + 2) * span_days * DAY_MS;
            let mut cursor = last_fired_utc_ms.max(now_utc_ms.saturating_sub(window));
            let mut out: VecDeque<Due> = VecDeque::new();
            while let Some(due) = next_due(rule, cursor, stored_tzdb_version)? {
                if due.due_utc_ms > now_utc_ms {
                    break;
                }
                cursor = due.due_utc_ms;
                out.push_back(due);
                if out.len() > cap {
                    out.pop_front();
                }
            }
            Ok(out.into())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Korean card text (plain, deterministic, no AI)
// ---------------------------------------------------------------------------------------------

fn date_label(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}({})",
        date.year(),
        date.month(),
        date.day(),
        Weekday::from_jiff(date.weekday()).korean()
    )
}

/// `2025-03-09(일) 03:30 America/New_York`: the real local time of an instant.
fn instant_label(zone: &TimeZone, tz_name: &str, ms: i64) -> Result<String, ScheduleError> {
    let dt = zone.to_datetime(ts(ms)?);
    Ok(format!(
        "{} {:02}:{:02} {}",
        date_label(dt.date()),
        dt.hour(),
        dt.minute(),
        tz_name
    ))
}

fn duration_korean(sec: u64) -> String {
    let (d, h, m, s) = (sec / 86_400, sec / 3600 % 24, sec / 60 % 60, sec % 60);
    let mut parts = Vec::new();
    if d > 0 {
        parts.push(format!("{d}일"));
    }
    if h > 0 {
        parts.push(format!("{h}시간"));
    }
    if m > 0 {
        parts.push(format!("{m}분"));
    }
    if s > 0 {
        parts.push(format!("{s}초"));
    }
    parts.join(" ")
}

/// Card text: line 0 is the rule in plain Korean, then up to `next_n` (at most
/// [`MAX_DESCRIBE_RUNS`]) lines `다음 실행 i: <local date/time> <tz>` strictly after `after_utc_ms`,
/// or one line `다음 실행 없음`. Daily/weekly are shown in the rule's own tz (that is the clock they
/// follow); `display_tz` is used for `Once` and `Interval`, which have none. A DST-shifted or
/// folded run says so on its line.
pub fn describe_in_korean(
    rule: &Recurrence,
    display_tz: &str,
    next_n: usize,
    after_utc_ms: i64,
) -> Result<Vec<String>, ScheduleError> {
    rule.validate()?;
    check_ms(after_utc_ms)?;
    let display = resolve_tz(display_tz)?;
    let next_n = next_n.min(MAX_DESCRIBE_RUNS);
    let mut lines = Vec::with_capacity(next_n + 1);
    let mut runs = Vec::new();

    match rule {
        Recurrence::Once { at_utc_ms } => {
            lines.push(format!(
                "한 번: {}",
                instant_label(&display, display_tz, *at_utc_ms)?
            ));
            if *at_utc_ms > after_utc_ms && next_n > 0 {
                runs.push(instant_label(&display, display_tz, *at_utc_ms)?);
            }
        }
        Recurrence::Interval {
            every_sec,
            anchor_utc_ms,
        } => {
            lines.push(format!(
                "{}마다 (기준 {})",
                duration_korean(*every_sec),
                instant_label(&display, display_tz, *anchor_utc_ms)?
            ));
            let mut cursor = after_utc_ms;
            for _ in 0..next_n {
                let Some(due) = next_due(rule, cursor, tzdb_version())? else {
                    break;
                };
                runs.push(instant_label(&display, display_tz, due.due_utc_ms)?);
                cursor = due.due_utc_ms;
            }
        }
        Recurrence::Daily { local_time, tz } | Recurrence::Weekly { local_time, tz, .. } => {
            let weekdays = match rule {
                Recurrence::Weekly { weekdays, .. } => Some(*weekdays),
                _ => None,
            };
            lines.push(match weekdays {
                None => format!("매일 {local_time} ({tz})"),
                Some(w) => {
                    let names: Vec<&str> = w.days().into_iter().map(Weekday::korean).collect();
                    format!("매주 {} {local_time} ({tz})", names.join("·"))
                }
            });
            let zone = resolve_tz(tz)?;
            let mut cursor = after_utc_ms;
            for _ in 0..next_n {
                let Some(occ) = next_wall(&zone, *local_time, weekdays, cursor)? else {
                    break;
                };
                let mut line = instant_label(&zone, tz, occ.due_ms)?;
                let actual = zone.to_datetime(ts(occ.due_ms)?);
                match occ.shift {
                    Shift::Gap => line.push_str(&format!(
                        " ({local_time}은 이 날 없는 시각이라 {:02}:{:02}에 실행)",
                        actual.hour(),
                        actual.minute()
                    )),
                    Shift::Fold => line.push_str(&format!(
                        " ({local_time}이 두 번 있는 날이라 앞의 {local_time}에 한 번만 실행)"
                    )),
                    Shift::Exact => {}
                }
                runs.push(line);
                cursor = occ.due_ms;
            }
        }
    }

    if runs.is_empty() {
        if next_n > 0 {
            lines.push("다음 실행 없음".to_owned());
        }
    } else {
        for (i, r) in runs.into_iter().enumerate() {
            lines.push(format!("다음 실행 {}: {r}", i + 1));
        }
    }
    Ok(lines)
}

// ---------------------------------------------------------------------------------------------
// Policies (design §11.4)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverlapPolicy {
    #[default]
    Skip,
    /// At most one waiting run.
    Queue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Run,
    Skip,
    Queue,
    /// `queue` policy but the one queue slot is taken: this occurrence is dropped and recorded.
    DropQueueFull,
}

/// What to do with a due occurrence. `running`: a run of this schedule is active; `queued`:
/// runs of this schedule already waiting. A waiting run counts as busy even when nothing is
/// running (it goes first).
pub fn overlap_decision(policy: OverlapPolicy, running: bool, queued: usize) -> Decision {
    if !running && queued == 0 {
        return Decision::Run;
    }
    match policy {
        OverlapPolicy::Skip => Decision::Skip,
        OverlapPolicy::Queue if queued == 0 => Decision::Queue,
        OverlapPolicy::Queue => Decision::DropQueueFull,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissedPolicy {
    #[default]
    Skip,
    /// Run only the latest missed occurrence once the Bridge is back.
    OnceOnReturn,
}

/// The one missed occurrence to run, if any. `missed` is oldest first
/// ([`missed_occurrences`]). The rest are recorded as skipped by the caller.
pub fn apply_missed(policy: MissedPolicy, missed: Vec<Due>) -> Option<Due> {
    match policy {
        MissedPolicy::Skip => None,
        MissedPolicy::OnceOnReturn => missed.into_iter().next_back(),
    }
}

/// The delay before retry 1, 2, ... (seconds): at most `min(max, MAX_RETRIES)` entries; a short
/// `backoffs_sec` repeats its last value. Empty backoffs mean no retry (fail closed).
pub fn retry_delays(max: usize, backoffs_sec: &[u64]) -> Vec<u64> {
    let Some(&last) = backoffs_sec.last() else {
        return Vec::new();
    };
    (0..max.min(MAX_RETRIES))
        .map(|i| backoffs_sec.get(i).copied().unwrap_or(last))
        .collect()
}

/// Why an attempt failed. Only the first four happen before the instruction reached the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptFailure {
    StartFailed,
    IdentityCheckFailed,
    LaneBusy,
    LockTimeout,
    /// The instruction was written; the run may have done work. Never retried.
    InputWritten,
    /// Not known whether the instruction was written. Never retried.
    Unknown,
}

impl AttemptFailure {
    pub fn before_input(self) -> bool {
        matches!(
            self,
            AttemptFailure::StartFailed
                | AttemptFailure::IdentityCheckFailed
                | AttemptFailure::LaneBusy
                | AttemptFailure::LockTimeout
        )
    }
}

/// Delay before the next retry, or `None` (no retry). `retries_done` counts retries already
/// made (0 after the first failure); `delays` comes from [`retry_delays`].
pub fn retry_after(failure: AttemptFailure, retries_done: usize, delays: &[u64]) -> Option<u64> {
    if !failure.before_input() {
        return None;
    }
    delays.get(retries_done).copied()
}

/// monitor schedule limits: interval at least 5 minutes, duration 1 s to 7 days, count 1 to 200.
pub fn monitor_limits_ok(min_interval_sec: u64, max_duration_sec: u64, max_count: u32) -> bool {
    min_interval_sec >= MONITOR_MIN_INTERVAL_SEC
        && (1..=MONITOR_MAX_DURATION_SEC).contains(&max_duration_sec)
        && (1..=MONITOR_MAX_COUNT).contains(&max_count)
}

/// Between two ticks the wall clock moved `wall_ms_delta` and the monotonic clock
/// `mono_ms_delta`. More than 2 minutes apart: the wall clock jumped, recompute and record.
pub fn clock_drift(wall_ms_delta: i64, mono_ms_delta: i64) -> bool {
    wall_ms_delta.abs_diff(mono_ms_delta) > CLOCK_DRIFT_THRESHOLD_MS
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// UTC milliseconds of a civil UTC time (days_from_civil, independent of jiff).
    fn utc(y: i64, m: i64, d: i64, h: i64, mi: i64) -> i64 {
        let y2 = if m <= 2 { y - 1 } else { y };
        let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
        let yoe = y2 - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        (days * 86_400 + h * 3600 + mi * 60) * 1000
    }

    /// UTC milliseconds of a local time with a UTC offset in minutes.
    fn local(y: i64, m: i64, d: i64, h: i64, mi: i64, offset_min: i64) -> i64 {
        utc(y, m, d, h, mi) - offset_min * 60_000
    }

    fn lt(s: &str) -> LocalTime {
        LocalTime::parse(s).unwrap()
    }

    fn daily(t: &str, tz: &str) -> Recurrence {
        Recurrence::Daily {
            local_time: lt(t),
            tz: tz.to_owned(),
        }
    }

    fn weekly(days: &[Weekday], t: &str, tz: &str) -> Recurrence {
        Recurrence::Weekly {
            weekdays: WeekdaySet::new(days).unwrap(),
            local_time: lt(t),
            tz: tz.to_owned(),
        }
    }

    fn next(rule: &Recurrence, after: i64) -> Due {
        next_due(rule, after, tzdb_version()).unwrap().unwrap()
    }

    /// The `count` occurrences strictly after `after`.
    fn series(rule: &Recurrence, after: i64, count: usize) -> Vec<Due> {
        let mut out = Vec::new();
        let mut cursor = after;
        for _ in 0..count {
            let d = next(rule, cursor);
            cursor = d.due_utc_ms;
            out.push(d);
        }
        out
    }

    #[test]
    fn utc_helper_is_right() {
        assert_eq!(utc(1970, 1, 1, 0, 0), 0);
        assert_eq!(utc(2000, 3, 1, 0, 0), 951_868_800_000);
    }

    // ---- validation ----

    #[test]
    fn local_time_is_exact_hh_mm() {
        assert_eq!(lt("00:00"), LocalTime::new(0, 0).unwrap());
        assert_eq!(lt("23:59").to_string(), "23:59");
        for bad in [
            "3:00", "03:0", "24:00", "12:60", "03:00:00", "03-00", " 03:00", "", "ab:cd",
        ] {
            assert_eq!(
                LocalTime::parse(bad),
                Err(ScheduleError::BadLocalTime),
                "{bad}"
            );
        }
    }

    #[test]
    fn weekdays_non_empty_and_unique() {
        assert_eq!(WeekdaySet::new(&[]), Err(ScheduleError::NoWeekdays));
        assert_eq!(
            WeekdaySet::new(&[Weekday::Mon, Weekday::Mon]),
            Err(ScheduleError::DuplicateWeekday)
        );
        let w = WeekdaySet::new(&[Weekday::Fri, Weekday::Mon]).unwrap();
        assert_eq!(w.days(), vec![Weekday::Mon, Weekday::Fri]);
    }

    #[test]
    fn interval_bounds() {
        let r = |every_sec| Recurrence::Interval {
            every_sec,
            anchor_utc_ms: 0,
        };
        assert_eq!(r(899).validate(), Err(ScheduleError::IntervalTooShort));
        assert_eq!(r(0).validate(), Err(ScheduleError::IntervalTooShort));
        assert_eq!(r(900).validate(), Ok(()));
        assert_eq!(r(MAX_INTERVAL_SEC).validate(), Ok(()));
        assert_eq!(
            r(MAX_INTERVAL_SEC + 1).validate(),
            Err(ScheduleError::IntervalTooLong)
        );
    }

    #[test]
    fn unknown_tz_refused() {
        for bad in [
            "Mars/Olympus",
            "",
            "asia/seoul",
            "ASIA/SEOUL",
            "Etc/Unknown",
            "Asia/Seoul ",
            "+09:00",
            "KST",
        ] {
            assert_eq!(
                daily("03:00", bad).validate(),
                Err(ScheduleError::UnknownTimeZone),
                "{bad:?}"
            );
            assert_eq!(
                next_due(&daily("03:00", bad), 0, tzdb_version()),
                Err(ScheduleError::UnknownTimeZone)
            );
        }
        assert!(is_known_tz("Asia/Seoul"));
        assert!(is_known_tz("America/New_York"));
        assert!(is_known_tz("Australia/Lord_Howe"));
        assert!(is_known_tz("UTC"));
        assert_eq!(
            describe_in_korean(&Recurrence::Once { at_utc_ms: 0 }, "Nowhere/City", 3, 0),
            Err(ScheduleError::UnknownTimeZone)
        );
    }

    #[test]
    fn out_of_range_refused() {
        let r = daily("03:00", "Asia/Seoul");
        assert_eq!(
            next_due(&r, -1, tzdb_version()),
            Err(ScheduleError::OutOfRange)
        );
        assert_eq!(
            next_due(&r, MAX_UTC_MS + 1, tzdb_version()),
            Err(ScheduleError::OutOfRange)
        );
        assert_eq!(
            Recurrence::Once { at_utc_ms: -5 }.validate(),
            Err(ScheduleError::OutOfRange)
        );
        assert_eq!(ScheduleError::OutOfRange.code(), "schedule.invalid");
    }

    // ---- SEC-SCHED-02 DST vectors ----

    #[test]
    fn sec_sched_02_dst_new_york() {
        let tz = "America/New_York";
        // Spring forward 2025-03-09 02:00 EST -> 03:00 EDT. Daily 02:30.
        let r = daily("02:30", tz);
        let s = series(&r, utc(2025, 3, 7, 12, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 3, 8, 2, 30, -300));
        // 02:30 does not exist: runs at 03:30 EDT (= 02:30 EST).
        assert_eq!(s[1].due_utc_ms, local(2025, 3, 9, 3, 30, -240));
        assert_eq!(s[1].due_utc_ms, utc(2025, 3, 9, 7, 30));
        assert_eq!(s[1].occurrence_key, "2025-03-09T02:30@America/New_York");
        assert_eq!(s[1].nominal_local.as_deref(), Some("2025-03-09T02:30"));
        assert_eq!(s[2].due_utc_ms, local(2025, 3, 10, 2, 30, -240));

        // Fall back 2025-11-02 02:00 EDT -> 01:00 EST. Daily 01:30 runs once, at the EDT one.
        let r = daily("01:30", tz);
        let s = series(&r, utc(2025, 11, 1, 0, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 11, 1, 1, 30, -240));
        assert_eq!(s[1].due_utc_ms, local(2025, 11, 2, 1, 30, -240));
        assert_eq!(s[1].occurrence_key, "2025-11-02T01:30@America/New_York");
        // The second 01:30 (EST, 06:30Z) is never an occurrence: next is the following day.
        assert_eq!(s[2].due_utc_ms, local(2025, 11, 3, 1, 30, -300));
        assert_eq!(s[2].occurrence_key, "2025-11-03T01:30@America/New_York");
        let after_first = next(&r, local(2025, 11, 2, 1, 30, -240));
        assert_eq!(after_first.due_utc_ms, local(2025, 11, 3, 1, 30, -300));
        // Asking from inside the repeated hour does not produce the second 01:30 either.
        let inside = next(&r, local(2025, 11, 2, 1, 45, -240));
        assert_eq!(inside.occurrence_key, "2025-11-03T01:30@America/New_York");
    }

    #[test]
    fn sec_sched_02_dst_berlin() {
        let tz = "Europe/Berlin";
        // 2025-03-30 02:00 CET -> 03:00 CEST. Daily 02:30.
        let r = daily("02:30", tz);
        let s = series(&r, utc(2025, 3, 28, 12, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 3, 29, 2, 30, 60));
        assert_eq!(s[1].due_utc_ms, local(2025, 3, 30, 3, 30, 120));
        assert_eq!(s[1].due_utc_ms, utc(2025, 3, 30, 1, 30));
        assert_eq!(s[1].occurrence_key, "2025-03-30T02:30@Europe/Berlin");
        assert_eq!(s[2].due_utc_ms, local(2025, 3, 31, 2, 30, 120));

        // 2025-10-26 03:00 CEST -> 02:00 CET. 02:30 repeats; the CEST one runs, once.
        let s = series(&r, utc(2025, 10, 24, 12, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 10, 25, 2, 30, 120));
        assert_eq!(s[1].due_utc_ms, local(2025, 10, 26, 2, 30, 120));
        assert_eq!(s[1].due_utc_ms, utc(2025, 10, 26, 0, 30));
        assert_eq!(s[1].occurrence_key, "2025-10-26T02:30@Europe/Berlin");
        assert_eq!(s[2].due_utc_ms, local(2025, 10, 27, 2, 30, 60));
        assert_eq!(s[2].occurrence_key, "2025-10-27T02:30@Europe/Berlin");
    }

    #[test]
    fn sec_sched_02_dst_lord_howe_half_hour() {
        let tz = "Australia/Lord_Howe";
        // Standard +10:30, DST +11:00 with a 30-minute shift.
        // 2025-10-05 02:00 -> 02:30. Daily 02:15 runs at 02:45 (+11).
        let r = daily("02:15", tz);
        let s = series(&r, utc(2025, 10, 3, 0, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 10, 4, 2, 15, 630));
        assert_eq!(s[1].due_utc_ms, local(2025, 10, 5, 2, 45, 660));
        assert_eq!(s[1].due_utc_ms, utc(2025, 10, 4, 15, 45));
        assert_eq!(s[1].occurrence_key, "2025-10-05T02:15@Australia/Lord_Howe");
        assert_eq!(s[2].due_utc_ms, local(2025, 10, 6, 2, 15, 660));

        // 2025-04-06 02:00 (+11) -> 01:30 (+10:30). 01:45 repeats; the +11 one runs, once.
        let r = daily("01:45", tz);
        let s = series(&r, utc(2025, 4, 4, 0, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 4, 5, 1, 45, 660));
        assert_eq!(s[1].due_utc_ms, local(2025, 4, 6, 1, 45, 660));
        assert_eq!(s[1].due_utc_ms, utc(2025, 4, 5, 14, 45));
        assert_eq!(s[1].occurrence_key, "2025-04-06T01:45@Australia/Lord_Howe");
        // Not the later 01:45 (+10:30 = 15:15Z on 04-05).
        assert_eq!(s[2].due_utc_ms, local(2025, 4, 7, 1, 45, 630));
        assert_eq!(s[2].due_utc_ms, utc(2025, 4, 6, 15, 15));
    }

    #[test]
    fn weekly_across_dst() {
        // Sundays 02:30 New York: the 03-09 one falls in the gap.
        let r = weekly(&[Weekday::Sun], "02:30", "America/New_York");
        let s = series(&r, utc(2025, 3, 1, 0, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 3, 2, 2, 30, -300));
        assert_eq!(s[1].due_utc_ms, local(2025, 3, 9, 3, 30, -240));
        assert_eq!(s[1].occurrence_key, "2025-03-09T02:30@America/New_York");
        assert_eq!(s[2].due_utc_ms, local(2025, 3, 16, 2, 30, -240));

        // Mon/Wed/Fri 09:30 Berlin across 2025-03-30.
        let r = weekly(
            &[Weekday::Fri, Weekday::Mon, Weekday::Wed],
            "09:30",
            "Europe/Berlin",
        );
        let s = series(&r, utc(2025, 3, 27, 0, 0), 3);
        assert_eq!(s[0].due_utc_ms, local(2025, 3, 28, 9, 30, 60));
        assert_eq!(s[0].occurrence_key, "2025-03-28T09:30@Europe/Berlin");
        assert_eq!(s[1].due_utc_ms, local(2025, 3, 31, 9, 30, 120));
        assert_eq!(s[2].due_utc_ms, local(2025, 4, 2, 9, 30, 120));
        assert_eq!(s[1].due_utc_ms - s[0].due_utc_ms, 3 * DAY_MS - 3_600_000);
    }

    #[test]
    fn leap_day() {
        let r = daily("12:00", "Asia/Seoul");
        let d = next(&r, local(2024, 2, 28, 12, 0, 540));
        assert_eq!(d.due_utc_ms, local(2024, 2, 29, 12, 0, 540));
        assert_eq!(d.occurrence_key, "2024-02-29T12:00@Asia/Seoul");
        assert_eq!(
            next(&r, d.due_utc_ms).occurrence_key,
            "2024-03-01T12:00@Asia/Seoul"
        );
        // 2024-02-29 is a Thursday.
        let w = weekly(&[Weekday::Thu], "12:00", "Asia/Seoul");
        assert_eq!(
            next(&w, utc(2024, 2, 25, 0, 0)).occurrence_key,
            "2024-02-29T12:00@Asia/Seoul"
        );
        // 2025 has no Feb 29.
        let d = next(&r, local(2025, 2, 28, 12, 0, 540));
        assert_eq!(d.occurrence_key, "2025-03-01T12:00@Asia/Seoul");
    }

    #[test]
    fn year_end() {
        let r = daily("23:30", "Asia/Seoul");
        let d = next(&r, local(2025, 12, 31, 23, 30, 540));
        assert_eq!(d.due_utc_ms, local(2026, 1, 1, 23, 30, 540));
        assert_eq!(d.occurrence_key, "2026-01-01T23:30@Asia/Seoul");
        // Local date differs from the UTC date: 00:10 New York on Jan 1 is 05:10Z.
        let r = daily("00:10", "America/New_York");
        let d = next(&r, utc(2025, 12, 31, 6, 0));
        assert_eq!(d.due_utc_ms, utc(2026, 1, 1, 5, 10));
        assert_eq!(d.occurrence_key, "2026-01-01T00:10@America/New_York");
    }

    #[test]
    fn seoul_has_no_dst() {
        let r = daily("03:00", "Asia/Seoul");
        let s = series(&r, utc(2025, 1, 1, 0, 0), 365);
        assert_eq!(s[0].due_utc_ms, local(2025, 1, 2, 3, 0, 540));
        for w in s.windows(2) {
            assert_eq!(w[1].due_utc_ms - w[0].due_utc_ms, DAY_MS);
        }
    }

    #[test]
    fn exact_due_is_not_repeated() {
        // `after` equal to a due instant yields the next one (strictly after).
        let r = daily("03:00", "Asia/Seoul");
        let at = local(2025, 5, 5, 3, 0, 540);
        assert_eq!(next(&r, at - 1).due_utc_ms, at);
        assert_eq!(next(&r, at).due_utc_ms, at + DAY_MS);
    }

    // ---- interval and once ----

    #[test]
    fn interval_anchor_math() {
        let anchor = utc(2025, 1, 1, 0, 0);
        let every = 900_000;
        let r = Recurrence::Interval {
            every_sec: 900,
            anchor_utc_ms: anchor,
        };
        let d = next(&r, anchor - 1);
        assert_eq!((d.due_utc_ms, d.occurrence_key.as_str()), (anchor, "0"));
        assert_eq!(next(&r, 0).occurrence_key, "0");
        let d = next(&r, anchor);
        assert_eq!(
            (d.due_utc_ms, d.occurrence_key.as_str()),
            (anchor + every, "1")
        );
        let d = next(&r, anchor + 5 * every + 1);
        assert_eq!(
            (d.due_utc_ms, d.occurrence_key.as_str()),
            (anchor + 6 * every, "6")
        );
        let d = next(&r, anchor + 6 * every - 1);
        assert_eq!(d.occurrence_key, "6");
        // UTC duration: the DST change in New York does not move it.
        let a = utc(2025, 3, 9, 6, 0);
        let r = Recurrence::Interval {
            every_sec: 3600,
            anchor_utc_ms: a,
        };
        assert_eq!(next(&r, a + 2 * 3_600_000).due_utc_ms, a + 3 * 3_600_000);
        assert!(!next(&r, a).tzdb_changed);
        assert!(!next_due(&r, a, "old").unwrap().unwrap().tzdb_changed);
    }

    #[test]
    fn once_runs_once() {
        let at = utc(2025, 6, 1, 0, 0);
        let r = Recurrence::Once { at_utc_ms: at };
        let d = next(&r, at - 1);
        assert_eq!((d.due_utc_ms, d.occurrence_key.as_str()), (at, ONCE_KEY));
        assert_eq!(next_due(&r, at, tzdb_version()), Ok(None));
        assert_eq!(next_due(&r, at + 1, tzdb_version()), Ok(None));
    }

    // ---- keys ----

    #[test]
    fn monotonic_and_unique_keys() {
        let r = daily("02:30", "America/New_York");
        let s = series(&r, utc(2024, 12, 31, 12, 0), 400);
        let mut seen = std::collections::BTreeSet::new();
        for w in s.windows(2) {
            assert!(w[1].due_utc_ms > w[0].due_utc_ms);
        }
        for d in &s {
            assert!(
                seen.insert(d.occurrence_key.clone()),
                "duplicate {}",
                d.occurrence_key
            );
        }
        assert_eq!(s[0].occurrence_key, "2025-01-01T02:30@America/New_York");
        assert_eq!(s[399].occurrence_key, "2026-02-04T02:30@America/New_York");
    }

    #[test]
    fn occurrence_key_stable() {
        let r = daily("02:30", "America/New_York");
        let target = "2025-03-09T02:30@America/New_York";
        // Same occurrence from different starting points and with a different stored marker.
        for after in [
            utc(2025, 3, 8, 8, 0),
            utc(2025, 3, 9, 0, 0),
            utc(2025, 3, 9, 7, 29),
        ] {
            assert_eq!(next(&r, after).occurrence_key, target);
            let d = next_due(&r, after, "some-older-marker").unwrap().unwrap();
            assert_eq!(d.occurrence_key, target);
            assert!(d.tzdb_changed);
        }
        // Equal rules give equal keys.
        assert_eq!(
            next(&daily("02:30", "America/New_York"), utc(2025, 3, 9, 0, 0)),
            next(&r, utc(2025, 3, 9, 0, 0))
        );
        assert!(!next(&r, 0).tzdb_changed);
    }

    /// The tzdb marker names the bundled release and hashes the data: a changed zone (same
    /// release name), an added zone or another release each give another marker; the listing
    /// order does not matter. Stable within a process.
    #[test]
    fn tzdb_marker_tracks_the_bundled_data() {
        let m = tzdb_version();
        assert!(
            m.starts_with(&format!("jiff-tzdb-{}+sha256:", jiff_tzdb::VERSION)),
            "{m}"
        );
        assert_eq!(
            m.len(),
            format!("jiff-tzdb-{}+sha256:", jiff_tzdb::VERSION).len() + 32
        );
        assert_eq!(tzdb_version(), m);
        let base = tzdb_marker_of(jiff_tzdb::VERSION, jiff_tzdb::available(), |n| {
            jiff_tzdb::get(n).map(|(_, d)| d)
        });
        assert_eq!(base, m);
        // Order of the listing does not matter.
        let mut rev: Vec<&str> = jiff_tzdb::available().collect();
        rev.reverse();
        let reordered = tzdb_marker_of(jiff_tzdb::VERSION, rev.into_iter(), |n| {
            jiff_tzdb::get(n).map(|(_, d)| d)
        });
        assert_eq!(reordered, m);
        // One zone's data changed, release name unchanged.
        let changed = tzdb_marker_of(jiff_tzdb::VERSION, jiff_tzdb::available(), |n| {
            if n == "Europe/Berlin" {
                Some(b"TZif-patched".as_slice())
            } else {
                jiff_tzdb::get(n).map(|(_, d)| d)
            }
        });
        assert_ne!(changed, m);
        // A zone added.
        let added = tzdb_marker_of(
            jiff_tzdb::VERSION,
            jiff_tzdb::available().chain(std::iter::once("Mars/Olympus_Mons")),
            |n| {
                jiff_tzdb::get(n)
                    .map(|(_, d)| d)
                    .or(Some(b"TZif".as_slice()))
            },
        );
        assert_ne!(added, m);
        // Another release name.
        let other = tzdb_marker_of("1999z", jiff_tzdb::available(), |n| {
            jiff_tzdb::get(n).map(|(_, d)| d)
        });
        assert_ne!(other, m);
    }

    // ---- SEC-SCHED-03 missed runs ----

    #[test]
    fn sec_sched_03_missed_enumeration() {
        let r = daily("03:00", "Asia/Seoul");
        let last = local(2025, 1, 1, 3, 0, 540);
        let now = local(2025, 1, 5, 4, 0, 540);
        let m = missed_occurrences(&r, last, now, 100, tzdb_version()).unwrap();
        let keys: Vec<&str> = m.iter().map(|d| d.occurrence_key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "2025-01-02T03:00@Asia/Seoul",
                "2025-01-03T03:00@Asia/Seoul",
                "2025-01-04T03:00@Asia/Seoul",
                "2025-01-05T03:00@Asia/Seoul",
            ]
        );
        // Cap keeps the latest ones.
        let m = missed_occurrences(&r, last, now, 2, tzdb_version()).unwrap();
        let keys: Vec<&str> = m.iter().map(|d| d.occurrence_key.as_str()).collect();
        assert_eq!(
            keys,
            ["2025-01-04T03:00@Asia/Seoul", "2025-01-05T03:00@Asia/Seoul"]
        );
        // `now` exactly at a due instant includes it.
        let m = missed_occurrences(&r, last, local(2025, 1, 2, 3, 0, 540), 10, tzdb_version());
        assert_eq!(m.unwrap().len(), 1);
        // Nothing missed, cap 0, now before last.
        assert!(
            missed_occurrences(&r, last, last + 1000, 10, tzdb_version())
                .unwrap()
                .is_empty()
        );
        assert!(
            missed_occurrences(&r, last, now, 0, tzdb_version())
                .unwrap()
                .is_empty()
        );
        assert!(
            missed_occurrences(&r, now, last, 10, tzdb_version())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn sec_sched_03_missed_skip_default() {
        assert_eq!(MissedPolicy::default(), MissedPolicy::Skip);
        let r = daily("03:00", "Asia/Seoul");
        let m = missed_occurrences(
            &r,
            local(2025, 1, 1, 3, 0, 540),
            local(2025, 1, 5, 4, 0, 540),
            MAX_MISSED_CAP,
            tzdb_version(),
        )
        .unwrap();
        assert_eq!(m.len(), 4);
        assert_eq!(apply_missed(MissedPolicy::Skip, m), None);
    }

    #[test]
    fn sec_sched_03_once_on_return_latest_only() {
        let r = weekly(&[Weekday::Mon, Weekday::Thu], "08:00", "Europe/Berlin");
        let m = missed_occurrences(
            &r,
            utc(2025, 3, 1, 0, 0),
            utc(2025, 4, 1, 0, 0),
            MAX_MISSED_CAP,
            tzdb_version(),
        )
        .unwrap();
        // Mondays 3,10,17,24,31 and Thursdays 6,13,20,27 of March 2025.
        assert_eq!(m.len(), 9);
        let latest = apply_missed(MissedPolicy::OnceOnReturn, m).unwrap();
        assert_eq!(latest.occurrence_key, "2025-03-31T08:00@Europe/Berlin");
        assert_eq!(latest.due_utc_ms, local(2025, 3, 31, 8, 0, 120));
        assert_eq!(apply_missed(MissedPolicy::OnceOnReturn, Vec::new()), None);
    }

    #[test]
    fn missed_interval_and_cap() {
        let a = utc(2025, 1, 1, 0, 0);
        let every = 900_000;
        let r = Recurrence::Interval {
            every_sec: 900,
            anchor_utc_ms: a,
        };
        let m = missed_occurrences(&r, a + 2 * every, a + 10 * every + 5, 100, tzdb_version());
        let keys: Vec<String> = m.unwrap().into_iter().map(|d| d.occurrence_key).collect();
        assert_eq!(keys, ["3", "4", "5", "6", "7", "8", "9", "10"]);
        // Off for 1000 days: 96,000 missed; the cap (clamped to 1000) keeps the latest 1000.
        let now = a + 1000 * DAY_MS + 1;
        let m = missed_occurrences(&r, a, now, 5000, tzdb_version()).unwrap();
        assert_eq!(m.len(), MAX_MISSED_CAP);
        assert_eq!(m.last().unwrap().occurrence_key, "96000");
        assert_eq!(m[0].occurrence_key, "95001");
        // Daily off for years: bounded work, latest kept.
        let r = daily("03:00", "Asia/Seoul");
        let m = missed_occurrences(&r, 0, local(2025, 6, 1, 12, 0, 540), 3, tzdb_version());
        let keys: Vec<String> = m.unwrap().into_iter().map(|d| d.occurrence_key).collect();
        assert_eq!(
            keys,
            [
                "2025-05-30T03:00@Asia/Seoul",
                "2025-05-31T03:00@Asia/Seoul",
                "2025-06-01T03:00@Asia/Seoul",
            ]
        );
        // Once.
        let r = Recurrence::Once { at_utc_ms: a };
        assert_eq!(
            missed_occurrences(&r, 0, a, 10, tzdb_version())
                .unwrap()
                .len(),
            1
        );
        assert!(
            missed_occurrences(&r, a, a + 1, 10, tzdb_version())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn missed_across_fall_back_is_once() {
        // 01:30 New York on 2025-11-02 happens twice in wall time but is one occurrence.
        let r = daily("01:30", "America/New_York");
        let m = missed_occurrences(
            &r,
            utc(2025, 11, 1, 12, 0),
            utc(2025, 11, 2, 12, 0),
            10,
            tzdb_version(),
        )
        .unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].due_utc_ms, local(2025, 11, 2, 1, 30, -240));
    }

    #[test]
    fn sec_sched_03_clock_drift_recompute() {
        assert!(!clock_drift(30_000, 30_000));
        assert!(!clock_drift(150_000, 30_000));
        assert!(clock_drift(150_001, 30_000));
        assert!(clock_drift(-3_600_000, 30_000));
        assert!(clock_drift(i64::MIN, i64::MAX));
    }

    // ---- SEC-SCHED-04 overlap ----

    #[test]
    fn sec_sched_04_overlap_skip() {
        assert_eq!(OverlapPolicy::default(), OverlapPolicy::Skip);
        assert_eq!(
            overlap_decision(OverlapPolicy::Skip, false, 0),
            Decision::Run
        );
        assert_eq!(
            overlap_decision(OverlapPolicy::Skip, true, 0),
            Decision::Skip
        );
        assert_eq!(
            overlap_decision(OverlapPolicy::Skip, false, 1),
            Decision::Skip
        );
    }

    #[test]
    fn sec_sched_04_overlap_queue_max_one() {
        assert_eq!(
            overlap_decision(OverlapPolicy::Queue, false, 0),
            Decision::Run
        );
        assert_eq!(
            overlap_decision(OverlapPolicy::Queue, true, 0),
            Decision::Queue
        );
        assert_eq!(
            overlap_decision(OverlapPolicy::Queue, true, 1),
            Decision::DropQueueFull
        );
        assert_eq!(
            overlap_decision(OverlapPolicy::Queue, false, 1),
            Decision::DropQueueFull
        );
        assert_eq!(
            overlap_decision(OverlapPolicy::Queue, true, 7),
            Decision::DropQueueFull
        );
    }

    // ---- SEC-SCHED-05 retry ----

    #[test]
    fn sec_sched_05_backoff_schedule() {
        assert_eq!(
            retry_delays(3, &DEFAULT_RETRY_BACKOFF_SEC),
            vec![60, 300, 900]
        );
        assert_eq!(
            retry_delays(10, &DEFAULT_RETRY_BACKOFF_SEC),
            vec![60, 300, 900]
        );
        assert_eq!(retry_delays(2, &DEFAULT_RETRY_BACKOFF_SEC), vec![60, 300]);
        assert_eq!(
            retry_delays(0, &DEFAULT_RETRY_BACKOFF_SEC),
            Vec::<u64>::new()
        );
        assert_eq!(retry_delays(3, &[30]), vec![30, 30, 30]);
        assert_eq!(retry_delays(3, &[]), Vec::<u64>::new());
    }

    #[test]
    fn sec_sched_05_retry_only_unwritten() {
        let d = retry_delays(3, &DEFAULT_RETRY_BACKOFF_SEC);
        for f in [
            AttemptFailure::StartFailed,
            AttemptFailure::IdentityCheckFailed,
            AttemptFailure::LaneBusy,
            AttemptFailure::LockTimeout,
        ] {
            assert_eq!(retry_after(f, 0, &d), Some(60));
            assert_eq!(retry_after(f, 1, &d), Some(300));
            assert_eq!(retry_after(f, 2, &d), Some(900));
            assert_eq!(retry_after(f, 3, &d), None);
        }
    }

    #[test]
    fn sec_sched_05_written_never_retried() {
        let d = retry_delays(3, &DEFAULT_RETRY_BACKOFF_SEC);
        for f in [AttemptFailure::InputWritten, AttemptFailure::Unknown] {
            assert!(!f.before_input());
            assert_eq!(retry_after(f, 0, &d), None);
        }
    }

    // ---- SEC-SCHED-10 monitor ----

    #[test]
    fn sec_sched_10_monitor_limits() {
        assert!(monitor_limits_ok(300, 7 * 86_400, 200));
        assert!(!monitor_limits_ok(299, 3600, 10));
        assert!(!monitor_limits_ok(300, 7 * 86_400 + 1, 10));
        assert!(!monitor_limits_ok(300, 3600, 201));
        assert!(!monitor_limits_ok(300, 0, 10));
        assert!(!monitor_limits_ok(300, 3600, 0));
    }

    // ---- Korean card text ----

    #[test]
    fn describe_daily_spring_forward() {
        let r = daily("02:30", "America/New_York");
        let lines = describe_in_korean(&r, "Asia/Seoul", 3, utc(2025, 3, 7, 12, 0)).unwrap();
        assert_eq!(
            lines,
            [
                "매일 02:30 (America/New_York)",
                "다음 실행 1: 2025-03-08(토) 02:30 America/New_York",
                "다음 실행 2: 2025-03-09(일) 03:30 America/New_York (02:30은 이 날 없는 시각이라 03:30에 실행)",
                "다음 실행 3: 2025-03-10(월) 02:30 America/New_York",
            ]
        );
    }

    #[test]
    fn describe_daily_fall_back() {
        let r = daily("01:30", "America/New_York");
        let lines = describe_in_korean(&r, "America/New_York", 2, utc(2025, 11, 1, 12, 0)).unwrap();
        assert_eq!(
            lines,
            [
                "매일 01:30 (America/New_York)",
                "다음 실행 1: 2025-11-02(일) 01:30 America/New_York (01:30이 두 번 있는 날이라 앞의 01:30에 한 번만 실행)",
                "다음 실행 2: 2025-11-03(월) 01:30 America/New_York",
            ]
        );
    }

    #[test]
    fn describe_weekly() {
        let r = weekly(
            &[Weekday::Fri, Weekday::Wed, Weekday::Mon],
            "09:30",
            "Europe/Berlin",
        );
        let lines = describe_in_korean(&r, "Asia/Seoul", 3, utc(2025, 3, 27, 0, 0)).unwrap();
        assert_eq!(
            lines,
            [
                "매주 월·수·금 09:30 (Europe/Berlin)",
                "다음 실행 1: 2025-03-28(금) 09:30 Europe/Berlin",
                "다음 실행 2: 2025-03-31(월) 09:30 Europe/Berlin",
                "다음 실행 3: 2025-04-02(수) 09:30 Europe/Berlin",
            ]
        );
    }

    #[test]
    fn describe_interval_and_once() {
        let a = utc(2025, 1, 1, 0, 0);
        let r = Recurrence::Interval {
            every_sec: 5400,
            anchor_utc_ms: a,
        };
        let lines = describe_in_korean(&r, "Asia/Seoul", 3, a).unwrap();
        assert_eq!(
            lines,
            [
                "1시간 30분마다 (기준 2025-01-01(수) 09:00 Asia/Seoul)",
                "다음 실행 1: 2025-01-01(수) 10:30 Asia/Seoul",
                "다음 실행 2: 2025-01-01(수) 12:00 Asia/Seoul",
                "다음 실행 3: 2025-01-01(수) 13:30 Asia/Seoul",
            ]
        );
        let r = Recurrence::Interval {
            every_sec: 900,
            anchor_utc_ms: a,
        };
        assert_eq!(
            describe_in_korean(&r, "UTC", 0, a).unwrap(),
            ["15분마다 (기준 2025-01-01(수) 00:00 UTC)"]
        );
        let r = Recurrence::Interval {
            every_sec: 2 * 86_400 + 60,
            anchor_utc_ms: a,
        };
        assert!(describe_in_korean(&r, "UTC", 0, a).unwrap()[0].starts_with("2일 1분마다 "));

        let at = utc(2025, 6, 1, 0, 0);
        let r = Recurrence::Once { at_utc_ms: at };
        assert_eq!(
            describe_in_korean(&r, "Asia/Seoul", 3, at - 1).unwrap(),
            [
                "한 번: 2025-06-01(일) 09:00 Asia/Seoul",
                "다음 실행 1: 2025-06-01(일) 09:00 Asia/Seoul",
            ]
        );
        assert_eq!(
            describe_in_korean(&r, "Asia/Seoul", 3, at).unwrap(),
            ["한 번: 2025-06-01(일) 09:00 Asia/Seoul", "다음 실행 없음"]
        );
    }

    #[test]
    fn describe_caps_run_lines() {
        let r = daily("03:00", "Asia/Seoul");
        let lines = describe_in_korean(&r, "Asia/Seoul", 50, 0).unwrap();
        assert_eq!(lines.len(), 1 + MAX_DESCRIBE_RUNS);
    }
}
