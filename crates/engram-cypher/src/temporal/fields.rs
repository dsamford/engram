//! A date and a time of day from their fields: what a map
//! (`date({year: 2026, month: 2, day: 30})`), a truncation's third argument
//! and a text (`date('2026-02-30')`) build one from. One place says which
//! days a month has, so all three refuse the same days.
//!
//! A FIELD THAT IS GIVEN is one the calendar or the clock has, or the
//! statement is refused: no month 13, no 30 February, no hour 24, and none
//! of them carried into the field above it. A field taken from a base
//! (`{date: d, month: 2}` with `d` 31 January) is shortened to the month
//! instead: 28 February. The year is taken first, then the month, then the
//! day, each on the date the ones before it gave.
//!
//! The ranges are Neo4j's, measured with constants (ledger L-2273), two of
//! them wider than a calendar: a quarter's day is 1 to 92 in every quarter
//! and a week 1 to 53 in every year, and one past the quarter's or the
//! year's own end is counted on.

use std::collections::BTreeMap;

use super::{civil_from_days, days_from_civil};
use crate::value::Value;

/// The years a date has, either way.
const MAX_YEAR: i64 = 999_999_999;

/// The days a year has: 365 or 366.
fn year_length(y: i64) -> i64 {
    days_from_civil(y + 1, 1, 1) - days_from_civil(y, 1, 1)
}

/// The days month `m` (1 to 12) of year `y` has: 28 to 31.
fn month_length(y: i64, m: u32) -> u32 {
    match m {
        4 | 6 | 9 | 11 => 30,
        2 if year_length(y) == 366 => 29,
        2 => 28,
        _ => 31,
    }
}

/// The Monday an ISO week-year begins at: that of the week 4 January is in.
fn first_monday(y: i64) -> i64 {
    monday_of(days_from_civil(y, 1, 4))
}

/// The Monday of the week `day` is in.
fn monday_of(day: i64) -> i64 {
    day - (day + 3).rem_euclid(7)
}

/// The ISO week-year `day` is in: the year of its week's Thursday.
fn week_year_of(day: i64) -> i64 {
    civil_from_days(monday_of(day) + 3).0
}

/// Whether a date may be in year `y`. Asked before any arithmetic on it.
pub(super) fn is_a_year(y: i64) -> bool {
    (-MAX_YEAR..=MAX_YEAR).contains(&y)
}

/// The date a year, a month and a day name; `None` where the calendar has no
/// such date.
pub(super) fn calendar_date(y: i64, m: u32, d: u32) -> Option<i64> {
    let there = is_a_year(y) && (1..=12).contains(&m) && d >= 1 && d <= month_length(y, m);
    there.then(|| days_from_civil(y, m, d))
}

/// The date the `n`th day of a year is; `None` where the year has no such
/// day.
pub(super) fn ordinal_date(y: i64, n: i64) -> Option<i64> {
    let there = is_a_year(y) && n >= 1 && n <= year_length(y);
    there.then(|| days_from_civil(y, 1, 1) + n - 1)
}

/// The date a week's day is, as a text writes one (`2026-W53-1`); `None`
/// where the year has no such week.
pub(super) fn week_date(y: i64, week: u32, day_of_week: u32) -> Option<i64> {
    if !is_a_year(y) || !(1..=53).contains(&week) || !(1..=7).contains(&day_of_week) {
        return None;
    }
    let monday = first_monday(y) + i64::from(week - 1) * 7;
    (week_year_of(monday) == y).then(|| monday + i64::from(day_of_week - 1))
}

/// The refusal of field `name`, which is `v` where it may be `least` to
/// `most`.
fn refused(name: &str, v: i64, least: i64, most: i64) -> String {
    format!("`{name}` is {v}, out of a temporal's bounds: it is {least} to {most}")
}

/// `v`, where it is within a field's range.
fn within(name: &str, v: i64, least: i64, most: i64) -> Result<i64, String> {
    if (least..=most).contains(&v) { Ok(v) } else { Err(refused(name, v, least, most)) }
}

/// The date fields of a map: `None` for one it does not give, or gives as
/// null.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DateFields {
    pub(crate) year: Option<i64>,
    pub(crate) quarter: Option<i64>,
    pub(crate) day_of_quarter: Option<i64>,
    pub(crate) month: Option<i64>,
    pub(crate) day: Option<i64>,
    pub(crate) week: Option<i64>,
    pub(crate) day_of_week: Option<i64>,
    pub(crate) ordinal_day: Option<i64>,
}

impl DateFields {
    /// The date these fields give, those not given taken from `base` (a day
    /// from 1970-01-01), or from 1 January 1970 where there is none. The
    /// fields of one kind decide: a quarter's, else a month's, else a
    /// week's, else the day of the year.
    pub(crate) fn date_over(&self, base: Option<i64>) -> Result<i64, String> {
        let (base_year, base_month, base_day) = base.map_or((1970, 1, 1), civil_from_days);
        let year = match self.year {
            Some(y) => within("year", y, -MAX_YEAR, MAX_YEAR)?,
            None => base_year,
        };
        // The base's day in the year asked for: 29 February in a year that
        // has none is the 28th.
        let base_day = base_day.min(month_length(year, base_month));

        if self.quarter.is_some() || self.day_of_quarter.is_some() {
            let quarter = match self.quarter {
                Some(q) => within("quarter", q, 1, 4)? as u32,
                None => (base_month - 1) / 3 + 1,
            };
            let first_month = (quarter - 1) * 3 + 1;
            return Ok(match self.day_of_quarter {
                Some(n) => days_from_civil(year, first_month, 1) + within("dayOfQuarter", n, 1, 92)? - 1,
                // The month as far into the quarter as the base's is into its
                // own.
                None => {
                    let month = first_month + (base_month - 1) % 3;
                    days_from_civil(year, month, base_day.min(month_length(year, month)))
                }
            });
        }

        if self.month.is_some() || self.day.is_some() {
            let month = match self.month {
                Some(m) => within("month", m, 1, 12)? as u32,
                None => base_month,
            };
            let length = month_length(year, month);
            let day = match self.day {
                Some(d) => within("day", d, 1, i64::from(length))? as u32,
                None => base_day.min(length),
            };
            return Ok(days_from_civil(year, month, day));
        }

        if self.week.is_some() || self.day_of_week.is_some() {
            let day_of_week = match self.day_of_week {
                Some(d) => within("dayOfWeek", d, 1, 7)?,
                None => base.map_or(1, |b| (b + 3).rem_euclid(7) + 1),
            };
            let monday = match (self.week, base) {
                // A year beside a week is the week's year, and one not given
                // is the week-year the base is in: week 2 beside 1816-12-31
                // is 1817's.
                (Some(w), _) => {
                    let of = self.year.unwrap_or_else(|| base.map_or(base_year, week_year_of));
                    first_monday(of) + (within("week", w, 1, 53)? - 1) * 7
                }
                (None, Some(_)) => monday_of(days_from_civil(year, base_month, base_day)),
                (None, None) => first_monday(year),
            };
            return Ok(monday + day_of_week - 1);
        }

        if let Some(n) = self.ordinal_day {
            return ordinal_date(year, n).ok_or_else(|| refused("ordinalDay", n, 1, year_length(year)));
        }
        Ok(days_from_civil(year, base_month, base_day))
    }
}

/// The time fields of a map: `None` for one it does not give, or gives as
/// null.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TimeFields {
    pub(crate) hour: Option<i64>,
    pub(crate) minute: Option<i64>,
    pub(crate) second: Option<i64>,
    pub(crate) millisecond: Option<i64>,
    pub(crate) microsecond: Option<i64>,
    pub(crate) nanosecond: Option<i64>,
}

impl TimeFields {
    /// The time of day these fields give, in nanoseconds from midnight, those
    /// not given taken from `base`, a time of day too.
    ///
    /// The three below a second are one field: any of them given replaces the
    /// base's whole fraction of a second, and each counts within the one
    /// above it that is given too (a nanosecond is to 999,999,999 alone, to
    /// 999,999 beside a millisecond and to 999 beside a microsecond).
    pub(crate) fn time_over(&self, base: i64) -> Result<i64, String> {
        const SECOND: i64 = 1_000_000_000;
        let hour = within("hour", self.hour.unwrap_or(base / (3_600 * SECOND)), 0, 23)?;
        let minute = within("minute", self.minute.unwrap_or(base / (60 * SECOND) % 60), 0, 59)?;
        let second = within("second", self.second.unwrap_or(base / SECOND % 60), 0, 59)?;
        let fraction = match (self.millisecond, self.microsecond, self.nanosecond) {
            (None, None, None) => base % SECOND,
            (ms, us, ns) => {
                let most_us = if ms.is_some() { 999 } else { 999_999 };
                let most_ns = match (us, ms) {
                    (Some(_), _) => 999,
                    (None, Some(_)) => 999_999,
                    (None, None) => 999_999_999,
                };
                within("millisecond", ms.unwrap_or(0), 0, 999)? * 1_000_000
                    + within("microsecond", us.unwrap_or(0), 0, most_us)? * 1_000
                    + within("nanosecond", ns.unwrap_or(0), 0, most_ns)?
            }
        };
        Ok((hour * 3_600 + minute * 60 + second) * SECOND + fraction)
    }
}

/// What a truncation to `unit` keeps of a second beside the finer fields its
/// map `given` sets: truncated to the millisecond, `{nanosecond: 2}` sets the
/// nanosecond and keeps the millisecond of `nanos` (a time's nanoseconds,
/// truncated). Written into the map as fields of their own, so that each
/// finer field counts within a microsecond, as it does beside one. A map that
/// gives the millisecond itself keeps nothing.
pub(crate) fn keep_the_truncated_fraction(unit: &str, nanos: i64, given: &mut BTreeMap<String, Value>) {
    let gives = |key: &str| given.get(key).is_some_and(|v| !matches!(v, Value::Null));
    let (us, ns) = (gives("microsecond"), gives("nanosecond"));
    let keeps = match unit {
        "millisecond" => us || ns,
        "microsecond" => ns && !us,
        _ => false,
    };
    if !keeps || gives("millisecond") {
        return;
    }
    given.insert("millisecond".to_string(), Value::Int(nanos / 1_000_000 % 1_000));
    if !us {
        given.insert("microsecond".to_string(), Value::Int(nanos / 1_000 % 1_000));
    }
}
