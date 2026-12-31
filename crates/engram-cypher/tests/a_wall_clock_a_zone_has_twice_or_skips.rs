//! A wall clock in a named zone that the zone has twice, or skips.
//!
//! THE LAW is `java.time.ZonedDateTime.ofLocal` (Java SE 21), which Neo4j's
//! datetimes are built by (`DateTimeValue`, release/5.26.0), verbatim: "In the
//! case of an overlap, where clocks are set back, there are two valid offsets.
//! If the preferred offset is one of the valid offsets then it is used.
//! Otherwise the earlier valid offset is used, typically corresponding to
//! "summer"." And: "In the case of a gap, where clocks jump forward, there is
//! no valid offset. Instead, the local date-time is adjusted to be later by the
//! length of the gap." Neo4j was not asked: no line here is measured.
//!
//! ONE LINE DIFFERS from Neo4j on purpose, marked below: a datetime built from
//! another keeps its instant in the hour that comes twice. Neo4j reads the wall
//! clock again with no offset preferred, and moves the later one back an hour.

use engram_cypher::{Scope, Value, eval, parse_expression};

fn asked(src: &str) -> Value {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    eval(&e, &Scope::default()).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn text(src: &str) -> String {
    match asked(&format!("toString({src})")) {
        Value::Str(s) => s.to_string(),
        other => panic!("{src}: {other:?}"),
    }
}

/// Zones on both sides of UTC, one that changes by half an hour, and one that
/// changes at midnight.
const WALLS: &[(&str, &str, &str)] = &[
    ("2026-10-25T01:59:59", "Europe/Paris", "2026-10-25T01:59:59+02:00[Europe/Paris]"),
    ("2026-10-25T02:00:00", "Europe/Paris", "2026-10-25T02:00:00+02:00[Europe/Paris]"),
    ("2026-10-25T02:30:00", "Europe/Paris", "2026-10-25T02:30:00+02:00[Europe/Paris]"),
    ("2026-10-25T03:00:00", "Europe/Paris", "2026-10-25T03:00:00+01:00[Europe/Paris]"),
    ("2026-03-29T01:59:59", "Europe/Paris", "2026-03-29T01:59:59+01:00[Europe/Paris]"),
    ("2026-03-29T02:00:00", "Europe/Paris", "2026-03-29T03:00:00+02:00[Europe/Paris]"),
    ("2026-03-29T02:30:00", "Europe/Paris", "2026-03-29T03:30:00+02:00[Europe/Paris]"),
    ("2026-03-29T03:00:00", "Europe/Paris", "2026-03-29T03:00:00+02:00[Europe/Paris]"),
    ("2026-11-01T01:30:00", "America/New_York", "2026-11-01T01:30:00-04:00[America/New_York]"),
    ("2026-11-01T02:00:00", "America/New_York", "2026-11-01T02:00:00-05:00[America/New_York]"),
    ("2026-03-08T02:30:00", "America/New_York", "2026-03-08T03:30:00-04:00[America/New_York]"),
    ("2026-04-05T02:30:00", "Australia/Sydney", "2026-04-05T02:30:00+11:00[Australia/Sydney]"),
    ("2026-10-04T02:30:00", "Australia/Sydney", "2026-10-04T03:30:00+11:00[Australia/Sydney]"),
    ("2026-10-04T02:15:00", "Australia/Lord_Howe", "2026-10-04T02:45:00+11:00[Australia/Lord_Howe]"),
    ("2026-04-05T01:45:00", "Australia/Lord_Howe", "2026-04-05T01:45:00+11:00[Australia/Lord_Howe]"),
    ("2026-03-08T00:30:00", "America/Havana", "2026-03-08T01:30:00-04:00[America/Havana]"),
    // A whole day that an island skipped.
    ("2011-12-30T12:00:00", "Pacific/Apia", "2011-12-31T12:00:00+14:00[Pacific/Apia]"),
];

#[test]
fn a_wall_clock_is_read_alike_from_text_from_a_map_and_from_a_local_one() {
    let mut wrong = Vec::new();
    for (wall, zone, want) in WALLS {
        for q in [
            format!("datetime('{wall}[{zone}]')"),
            format!("datetime({{datetime: localdatetime('{wall}'), timezone: '{zone}'}})"),
            format!("datetime({{date: date('{}'), time: localtime('{}'), timezone: '{zone}'}})", &wall[..10], &wall[11..]),
        ] {
            let got = text(&q);
            if got != *want {
                wrong.push(format!("{q} is {got}, not {want}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The wall clock is what a value WITHOUT a zone keeps, there or not.
#[test]
fn a_local_value_is_never_moved() {
    for (q, want) in [
        ("localdatetime('2026-03-29T02:30:00')", "2026-03-29T02:30:00"),
        ("localdatetime({datetime: datetime('2026-03-29T12:30:00[Europe/Paris]'), hour: 2})", "2026-03-29T02:30:00"),
        ("datetime({datetime: datetime('2026-03-29T12:30:00[Europe/Paris]'), hour: 2})", "2026-03-29T03:30:00+02:00[Europe/Paris]"),
    ] {
        assert_eq!(text(q), want, "{q}");
    }
}

/// The later of the two is written with its offset, and stays it.
#[test]
fn the_later_of_two_keeps_its_offset() {
    let later = "datetime('2026-10-25T02:30:00+01:00[Europe/Paris]')";
    assert_eq!(asked(&format!("{later}.epochSeconds")), Value::Int(1_792_891_800));
    for q in [
        later.to_string(),
        // NOT Neo4j's, by its source: +02:00 there.
        format!("datetime({later})"),
        format!("datetime({{datetime: {later}}})"),
        format!("datetime({{datetime: {later}, timezone: 'Europe/Paris'}})"),
    ] {
        assert_eq!(text(&q), "2026-10-25T02:30:00+01:00[Europe/Paris]", "{q}");
    }
    // Another hour is asked again.
    assert_eq!(text(&format!("datetime({{datetime: {later}, hour: 1}})")), "2026-10-25T01:30:00+02:00[Europe/Paris]");
}

/// What is between two values, one of them local, is by the same rule.
#[test]
fn a_duration_to_a_local_value_reads_it_by_the_same_rule() {
    for (local, hours) in [("2026-10-25T02:30:00", 1), ("2026-10-25T03:30:00", 3), ("2026-10-25T01:30:00", 0)] {
        let q = format!("duration.inSeconds(datetime('2026-10-25T01:30:00[Europe/Paris]'), localdatetime('{local}')).seconds");
        assert_eq!(asked(&q), Value::Int(hours * 3_600), "{q}");
    }
    let q = "duration.inSeconds(datetime('2026-03-29T01:30:00[Europe/Paris]'), localdatetime('2026-03-29T02:30:00')).seconds";
    assert_eq!(asked(q), Value::Int(3_600), "{q}");
}
