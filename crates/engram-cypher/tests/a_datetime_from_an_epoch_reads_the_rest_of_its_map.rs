//! A datetime built from an epoch honours the rest of its map (ledger
//! L-2272).
//!
//! `datetime({epochSeconds: 1767258000, timezone: 'Europe/Paris'})`
//! answered "2026-01-01T09:00:00Z": a map with an epoch was handed to the
//! no-argument form with the epoch as its clock, and every other key was
//! dropped: the timezone, and the fraction of a second.
//!
//! EVERY LINE marked MEASURED is Neo4j 5.26.27's answer to the same
//! expression, by constants on a production server, 2026-11-11.

use engram_cypher::{Scope, Value, eval, parse_expression};

fn asked(src: &str) -> Result<Value, String> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    eval(&e, &Scope::default()).map_err(|e| e.to_string())
}

fn text(src: &str) -> String {
    match asked(&format!("toString({src})")) {
        Ok(Value::Str(s)) => s.to_string(),
        other => panic!("{src}: {other:?}"),
    }
}

/// MEASURED: `toString(datetime({epochSeconds: .., timezone: ..}))`. An
/// instant just before and just at a spring transition, inside an autumn
/// fold on both sides of it, a zone of a half hour and one of a half-hour
/// summer shift, a fixed spelling, the local mean time before a zone had a
/// standard, and a year the table reaches by its rule.
const IN_A_ZONE: &[(&str, i64, &str)] = &[
    ("Europe/Paris", 1_767_258_000, "2026-01-01T10:00:00+01:00[Europe/Paris]"),
    ("Europe/Paris", 1_782_896_400, "2026-07-01T11:00:00+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_774_745_999, "2026-03-29T01:59:59+01:00[Europe/Paris]"),
    ("Europe/Paris", 1_774_746_000, "2026-03-29T03:00:00+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_774_747_800, "2026-03-29T03:30:00+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_888_200, "2026-10-25T02:30:00+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_889_999, "2026-10-25T02:59:59+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_890_000, "2026-10-25T02:00:00+01:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_891_800, "2026-10-25T02:30:00+01:00[Europe/Paris]"),
    ("America/New_York", 1_772_953_199, "2026-03-08T01:59:59-05:00[America/New_York]"),
    ("America/New_York", 1_772_953_200, "2026-03-08T03:00:00-04:00[America/New_York]"),
    ("America/New_York", 1_793_511_000, "2026-11-01T01:30:00-04:00[America/New_York]"),
    ("America/New_York", 1_793_514_600, "2026-11-01T01:30:00-05:00[America/New_York]"),
    ("Asia/Kolkata", 1_767_258_000, "2026-01-01T14:30:00+05:30[Asia/Kolkata]"),
    ("Australia/Lord_Howe", 1_767_258_000, "2026-01-01T20:00:00+11:00[Australia/Lord_Howe]"),
    ("Australia/Lord_Howe", 1_782_896_400, "2026-07-01T19:30:00+10:30[Australia/Lord_Howe]"),
    ("UTC", 1_767_258_000, "2026-01-01T09:00:00Z[UTC]"),
    ("Etc/GMT+5", 1_767_258_000, "2026-01-01T04:00:00-05:00[Etc/GMT+5]"),
    ("Europe/Paris", -2_208_988_800, "1900-01-01T00:09:21+00:09:21[Europe/Paris]"),
    ("Europe/Paris", 7_273_756_800, "2200-07-01T02:00:00+02:00[Europe/Paris]"),
];

#[test]
fn an_epoch_in_a_zone_is_read_at_the_zones_wall_clock() {
    for (zone, seconds, want) in IN_A_ZONE {
        assert_eq!(text(&format!("datetime({{epochSeconds: {seconds}, timezone: '{zone}'}})")), *want, "{zone} at {seconds}");
        // The instant is the epoch, whatever the zone.
        assert_eq!(
            asked(&format!("datetime({{epochSeconds: {seconds}, timezone: '{zone}'}}).epochSeconds")),
            Ok(Value::Int(*seconds)),
            "{zone} at {seconds}"
        );
        assert_eq!(
            text(&format!("datetime({{epochMillis: {seconds}000, timezone: '{zone}'}})")),
            *want,
            "{zone} at {seconds}, by milliseconds"
        );
    }
}

/// MEASURED: the fraction beside an epoch, an offset for a timezone, and
/// the instants before 1970.
#[test]
fn the_fraction_and_an_offset_are_read_as_neo4j_measured() {
    for (src, want) in [
        ("datetime({epochSeconds: 1767258000})", "2026-01-01T09:00:00Z"),
        ("datetime({epochMillis: 1767258000000})", "2026-01-01T09:00:00Z"),
        ("datetime({epochMillis: 1767258000123})", "2026-01-01T09:00:00.123Z"),
        ("datetime({epochSeconds: 1767258000, nanosecond: 5})", "2026-01-01T09:00:00.000000005Z"),
        // The fraction given replaces the milliseconds of the epoch.
        ("datetime({epochMillis: 1767258000123, nanosecond: 5})", "2026-01-01T09:00:00.000000005Z"),
        ("datetime({epochMillis: 1767258000123, nanosecond: 999999999})", "2026-01-01T09:00:00.999999999Z"),
        ("datetime({epochSeconds: 1767258000, millisecond: 5})", "2026-01-01T09:00:00.005Z"),
        ("datetime({epochMillis: 1767258000123, timezone: 'America/New_York'})", "2026-01-01T04:00:00.123-05:00[America/New_York]"),
        ("datetime({epochSeconds: 1767258000, timezone: '+05:30'})", "2026-01-01T14:30:00+05:30"),
        // An id in another spelling is the table's (measured, both).
        ("datetime({epochSeconds: 1767258000, timezone: 'America/New York'})", "2026-01-01T04:00:00-05:00[America/New_York]"),
        ("datetime({epochSeconds: 1767258000, timezone: 'europe/paris'})", "2026-01-01T10:00:00+01:00[Europe/Paris]"),
        ("datetime({epochSeconds: 1767258000, nanosecond: 5, timezone: 'Europe/Paris'})", "2026-01-01T10:00:00.000000005+01:00[Europe/Paris]"),
        ("datetime({epochSeconds: -1})", "1969-12-31T23:59:59Z"),
        ("datetime({epochMillis: -1})", "1969-12-31T23:59:59.999Z"),
    ] {
        assert_eq!(text(src), want, "{src}");
    }
}

/// MEASURED: refused by Neo4j ("epochMillis cannot be selected together
/// with epochSeconds", "Cannot construct date time from: Double", "from:
/// NO_VALUE", "Not supported: epochSeconds").
#[test]
fn what_neo4j_refuses_of_an_epoch_is_refused() {
    for src in [
        "datetime({epochSeconds: 1767258000, epochMillis: 5})",
        "datetime({epochSeconds: 1767258000.5})",
        "datetime({epochSeconds: null})",
        "datetime({epochMillis: '1767258000000'})",
        "localdatetime({epochSeconds: 1767258000})",
        "date({epochSeconds: 1767258000})",
        "date({epochMillis: 1767258000000})",
        "time({epochSeconds: 1767258000})",
        "localtime({epochMillis: 1767258000000})",
    ] {
        assert!(asked(src).is_err(), "{src} is refused: {:?}", asked(src));
    }
    assert!(asked("datetime({epochSeconds: 1, epochMillis: 5})").unwrap_err().contains("cannot be selected together"));
}

/// Held here where Neo4j could not be asked by a constant, or answers
/// otherwise: a fraction out of its unit, an offset out of range, a zone
/// that is none, and an instant past the years a date has (which Neo4j
/// builds, as a date that is not the instant's).
#[test]
fn the_rest_is_held_to_the_same_rules() {
    for src in [
        "datetime({epochSeconds: 0, nanosecond: 1000000000})",
        "datetime({epochSeconds: 0, nanosecond: -1})",
        "datetime({epochSeconds: 0, millisecond: 1000})",
        "datetime({epochSeconds: 0, millisecond: 999, nanosecond: 999999999})",
        "datetime({epochSeconds: 0, nanosecond: 1.5})",
        "datetime({epochSeconds: 0, timezone: '+19:00'})",
        "datetime({epochSeconds: 0, timezone: 'Nowhere/City'})",
        "datetime({epochSeconds: 0, timezone: 5})",
        "datetime({epochSeconds: 31556889864403200})",
        "datetime({epochSeconds: 9223372036854775807})",
    ] {
        assert!(asked(src).is_err(), "{src} is refused: {:?}", asked(src));
    }
    // The last instants a date has, by each epoch.
    assert_eq!(asked("datetime({epochSeconds: 31556889832780799}).year"), Ok(Value::Int(999_999_999)));
    assert_eq!(text("datetime({epochMillis: 9223372036854775807})"), "292278994-08-17T07:12:55.807Z");
    assert_eq!(text("datetime({epochMillis: 9223372036854775807, timezone: '+18:00'})"), "292278994-08-18T01:12:55.807+18:00");
    assert_eq!(text("datetime({epochSeconds: 0, millisecond: 1, microsecond: 2, nanosecond: 3})"), "1970-01-01T00:00:00.001002003Z");
}

/// THE DIFFERENCE KEPT. Neo4j lets a calendar or clock field beside an
/// epoch override part of the instant: MEASURED, `datetime({epochSeconds:
/// 1767258000, year: 2000})` is "2000-01-01T09:00:00Z" there. Here the
/// epoch is the whole instant, and such a key is refused by name.
#[test]
fn a_calendar_field_beside_an_epoch_is_refused_by_name() {
    for key in ["year", "month", "day", "hour", "minute", "second", "week", "ordinalDay", "quarter"] {
        let said = asked(&format!("datetime({{epochSeconds: 1767258000, {key}: 1}})")).expect_err(key);
        assert!(said.contains(&format!("`{key}`")) && said.contains("beside an epoch"), "{key}: {said}");
    }
}
