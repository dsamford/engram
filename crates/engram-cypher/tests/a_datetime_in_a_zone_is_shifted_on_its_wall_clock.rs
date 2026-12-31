//! A datetime in a named zone keeps the zone's own offset when a duration is
//! added or taken away, and when it is truncated.
//!
//! THE LAW is Neo4j's, whose datetimes are `java.time.ZonedDateTime`.
//! `DurationValue.addTo` (neo4j, release/5.26.0) adds the months, then the
//! days, then the seconds, then the nanoseconds, each by `ZonedDateTime.plus`.
//! The class's documentation (Java SE 21) says of its two time-lines, verbatim:
//! "For Gaps, the general strategy is that if the local date-time falls in the
//! middle of a Gap, then the resulting zoned date-time will have a local
//! date-time shifted forwards by the length of the Gap, resulting in a
//! date-time in the later offset, typically "summer" time." And: "For Overlaps,
//! the general strategy is that if the local date-time falls in the middle of
//! an Overlap, then the previous offset will be retained."
//!
//! Of `plus(long, TemporalUnit)`, verbatim (OpenJDK, jdk-21-ga): "Date units
//! operate on the local time-line. The period is first added to the local
//! date-time, then converted back to a zoned date-time using the zone ID. The
//! conversion uses `ofLocal(LocalDateTime, ZoneId, ZoneOffset)` with the offset
//! before the addition." And: "Time units operate on the instant time-line."
//! Of `truncatedTo`: "This operates on the local time-line, truncating the
//! underlying local date-time. This is then converted back to a
//! `ZonedDateTime`, using the zone ID to obtain the offset. When converting
//! back to `ZonedDateTime`, if the local date-time is in an overlap, then the
//! offset will be retained if possible, otherwise the earlier offset will be
//! used. If in a gap, the local date-time will be adjusted forward by the
//! length of the gap."
//!
//! Neo4j was not asked these: no line here is measured.
//!
//! ONE LINE DIFFERS from Neo4j on purpose, marked below: its
//! `datetime.truncate` reads the wall clock in the zone with no offset
//! preferred, so in the hour a zone has twice the later one is moved back an
//! hour. `ZonedDateTime.truncatedTo` keeps the offset, and so does this.

use engram_cypher::{Scope, Value, eval, parse_expression};

fn text(src: &str) -> String {
    let e = parse_expression(&format!("toString({src})")).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    match eval(&e, &Scope::default()) {
        Ok(Value::Str(s)) => s.to_string(),
        other => panic!("{src}: {other:?}"),
    }
}

fn all(cases: &[(&str, &str)]) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|(src, want)| {
            let got = text(src);
            (got != *want).then(|| format!("{src} is {got}, not {want}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Months, weeks and days over both changes of a year, in Paris, in New York
/// and south of the equator: the wall clock stays, the offset is the day's.
#[test]
fn a_date_unit_keeps_the_wall_clock() {
    all(&[
        ("datetime('2026-01-15T12:00:00[Europe/Paris]') + duration('P6M')", "2026-07-15T12:00:00+02:00[Europe/Paris]"),
        ("datetime('2026-07-15T12:00:00[Europe/Paris]') + duration('P6M')", "2027-01-15T12:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-07-15T12:00:00[Europe/Paris]') - duration('P6M')", "2026-01-15T12:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-03-28T12:00:00[Europe/Paris]') + duration('P1D')", "2026-03-29T12:00:00+02:00[Europe/Paris]"),
        ("datetime('2026-03-29T12:00:00[Europe/Paris]') - duration('P1D')", "2026-03-28T12:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-10-24T12:00:00[Europe/Paris]') + duration('P1D')", "2026-10-25T12:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-10-22T12:00:00[Europe/Paris]') + duration('P1W')", "2026-10-29T12:00:00+01:00[Europe/Paris]"),
        ("duration('P1Y6M') + datetime('2026-01-31T12:00:00[Europe/Paris]')", "2027-07-31T12:00:00+02:00[Europe/Paris]"),
        ("datetime('2026-03-07T12:00:00[America/New_York]') + duration('P1D')", "2026-03-08T12:00:00-04:00[America/New_York]"),
        ("datetime('2026-10-31T12:00:00[America/New_York]') + duration('P1D')", "2026-11-01T12:00:00-05:00[America/New_York]"),
        ("datetime('2026-01-15T12:00:00[America/New_York]') + duration('P6M')", "2026-07-15T12:00:00-04:00[America/New_York]"),
        ("datetime('2026-04-04T12:00:00[Australia/Sydney]') + duration('P1D')", "2026-04-05T12:00:00+10:00[Australia/Sydney]"),
        ("datetime('2026-10-03T12:00:00[Australia/Sydney]') + duration('P1D')", "2026-10-04T12:00:00+11:00[Australia/Sydney]"),
        ("datetime('2026-01-15T12:00:00[Australia/Sydney]') + duration('P6M')", "2026-07-15T12:00:00+10:00[Australia/Sydney]"),
        // No zone, no change; nor in a zone whose offset stands.
        ("datetime('2026-01-15T12:00:00+01:00') + duration('P6M')", "2026-07-15T12:00:00+01:00"),
        ("datetime('2026-01-15T12:00:00[Asia/Kolkata]') + duration('P6M')", "2026-07-15T12:00:00+05:30[Asia/Kolkata]"),
        ("localdatetime('2026-01-15T12:00:00') + duration('P6M')", "2026-07-15T12:00:00"),
    ]);
}

/// Hours pass on the instant: a day's change of clocks moves the wall clock.
#[test]
fn a_time_unit_keeps_the_time_that_passed() {
    all(&[
        ("datetime('2026-03-28T12:00:00[Europe/Paris]') + duration('PT24H')", "2026-03-29T13:00:00+02:00[Europe/Paris]"),
        ("datetime('2026-10-24T12:00:00[Europe/Paris]') + duration('PT24H')", "2026-10-25T11:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-03-29T01:59:59[Europe/Paris]') + duration('PT1S')", "2026-03-29T03:00:00+02:00[Europe/Paris]"),
        ("datetime('2026-03-29T01:59:59.5[Europe/Paris]') + duration('PT0.5S')", "2026-03-29T03:00:00+02:00[Europe/Paris]"),
        // The day and then the hours: on the 29th 01:30 at +01:00, an hour on.
        ("datetime('2026-03-28T01:30:00[Europe/Paris]') + duration('P1DT1H')", "2026-03-29T03:30:00+02:00[Europe/Paris]"),
        // The months and then the days: the 31st of March is no day of April.
        ("datetime('2026-03-31T12:00:00[Europe/Paris]') + duration('P1M1D')", "2026-05-01T12:00:00+02:00[Europe/Paris]"),
    ]);
}

/// A day that ends on a wall clock the zone skips is later by what was
/// skipped; on one it has twice, it keeps the offset it had.
#[test]
fn a_day_added_onto_a_change_of_clocks() {
    let second = "datetime({epochSeconds: 1792891800, timezone: 'Europe/Paris'})";
    all(&[
        ("datetime('2026-03-28T02:30:00[Europe/Paris]') + duration('P1D')", "2026-03-29T03:30:00+02:00[Europe/Paris]"),
        ("datetime('2026-03-07T02:30:00[America/New_York]') + duration('P1D')", "2026-03-08T03:30:00-04:00[America/New_York]"),
        // By the days and by the months; from there the day goes on.
        ("datetime('2026-02-28T02:30:00[Europe/Paris]') + duration('P1M1D')", "2026-03-29T03:30:00+02:00[Europe/Paris]"),
        ("datetime('2026-01-29T02:30:00[Europe/Paris]') + duration('P2M1D')", "2026-03-30T03:30:00+02:00[Europe/Paris]"),
        ("datetime('2026-10-24T02:30:00[Europe/Paris]') + duration('P1D')", "2026-10-25T02:30:00+02:00[Europe/Paris]"),
        ("datetime('2026-10-26T02:30:00[Europe/Paris]') - duration('P1D')", "2026-10-25T02:30:00+01:00[Europe/Paris]"),
        // Neither its hour nor its offset moves where nothing is added.
        (&format!("{second} + duration('P0D')"), "2026-10-25T02:30:00+01:00[Europe/Paris]"),
        (&format!("{second} + duration('PT0S')"), "2026-10-25T02:30:00+01:00[Europe/Paris]"),
        (&format!("{second} + duration('PT1H')"), "2026-10-25T03:30:00+01:00[Europe/Paris]"),
        (&format!("{second} - duration('PT1H')"), "2026-10-25T02:30:00+02:00[Europe/Paris]"),
        // Half an hour is skipped there, and a midnight here.
        ("datetime('2026-10-03T02:15:00[Australia/Lord_Howe]') + duration('P1D')", "2026-10-04T02:45:00+11:00[Australia/Lord_Howe]"),
        ("datetime('2026-03-07T00:30:00[America/Havana]') + duration('P1D')", "2026-03-08T01:30:00-04:00[America/Havana]"),
    ]);
}

#[test]
fn a_datetime_is_truncated_on_its_wall_clock() {
    let second = "datetime({epochSeconds: 1792891800, timezone: 'Europe/Paris'})";
    all(&[
        ("datetime.truncate('year', datetime('2026-07-01T12:00:00[Europe/Paris]'))", "2026-01-01T00:00:00+01:00[Europe/Paris]"),
        ("datetime.truncate('quarter', datetime('2026-06-01T12:00:00[America/New_York]'))", "2026-04-01T00:00:00-04:00[America/New_York]"),
        ("datetime.truncate('month', datetime('2026-03-30T12:00:00[Europe/Paris]'))", "2026-03-01T00:00:00+01:00[Europe/Paris]"),
        ("datetime.truncate('week', datetime('2026-10-25T12:00:00[Europe/Paris]'))", "2026-10-19T00:00:00+02:00[Europe/Paris]"),
        ("datetime.truncate('day', datetime('2026-10-25T12:00:00[Europe/Paris]'))", "2026-10-25T00:00:00+02:00[Europe/Paris]"),
        ("datetime.truncate('day', datetime('2026-07-01T12:00:00+05:00'))", "2026-07-01T00:00:00+05:00"),
        ("localdatetime.truncate('year', datetime('2026-07-01T12:00:00[Europe/Paris]'))", "2026-01-01T00:00:00"),
        // That midnight is skipped.
        ("datetime.truncate('day', datetime('2026-03-08T12:00:00[America/Havana]'))", "2026-03-08T01:00:00-04:00[America/Havana]"),
        // NOT Neo4j's, by its source: +02:00 there, an hour before the value's hour.
        (&format!("datetime.truncate('hour', {second})"), "2026-10-25T02:00:00+01:00[Europe/Paris]"),
        (&format!("datetime.truncate('day', {second})"), "2026-10-25T00:00:00+02:00[Europe/Paris]"),
    ]);
}

/// A day added and taken away again is where it began, unless it met a wall
/// clock that isn't there; and an hour always is.
#[test]
fn what_is_added_can_be_taken_away() {
    for zone in ["Europe/Paris", "America/New_York", "Australia/Sydney", "Australia/Lord_Howe", "UTC"] {
        for day in 0..366_i64 {
            let at = format!("datetime({{epochSeconds: {}, timezone: '{zone}'}})", 1_767_258_000 + day * 86_400);
            let was = text(&at);
            assert_eq!(text(&format!("{at} + duration('PT1H') - duration('PT1H')")), was, "{at}");
            assert_eq!(text(&format!("{at} + duration('P1D') - duration('P1D')")), was, "{at}");
            // At noon and a day on, the wall clock is the same but for the date.
            let on = text(&format!("{at} + duration('P1D')"));
            assert_eq!(on[10..19], was[10..19], "{at}: {was} and a day is {on}");
        }
    }
}
