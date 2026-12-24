//! A UTC offset is held to the range a clock has (ledger L-2270): hours to
//! 18, minutes and seconds under 60, the whole within 18:00 either way.
//!
//! The parser read two digits each for hours, minutes and seconds and
//! checked none: `+19:00` and `+24:00` were read, `+01:60` became `+02:00`,
//! and `+99:99` was read and written back as `+100:39`.
//!
//! The lines marked MEASURED are Neo4j 5.26.27's, by constant expressions
//! on a production server, 2026-11-11. One difference is kept and pinned:
//! an offset that carries seconds is read here from text, where Neo4j's
//! text parser refuses it though Neo4j holds one given as a map's
//! `timezone`.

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

/// MEASURED: read by Neo4j, and written back as it writes them.
#[test]
fn offsets_in_range_are_read_and_written_as_neo4j_measured() {
    for (src, want) in [
        ("datetime('2026-01-01T10:30:00+18:00')", "2026-01-01T10:30:00+18:00"),
        ("datetime('2026-01-01T10:30:00-18:00')", "2026-01-01T10:30:00-18:00"),
        ("datetime('2026-01-01T10:30:00+0100')", "2026-01-01T10:30:00+01:00"),
        ("datetime('2026-01-01T10:30:00+01')", "2026-01-01T10:30:00+01:00"),
        ("time('10:30+0100')", "10:30:00+01:00"),
        ("datetime({year: 2026, month: 1, day: 1, timezone: '+01:00:30'})", "2026-01-01T00:00:00+01:00:30"),
    ] {
        assert_eq!(text(src), want, "{src}");
    }
}

/// MEASURED: refused by Neo4j ("Zone offset not in valid range", "hours
/// not in valid range", "minutes not in valid range", "Invalid value for
/// TimeZone"). Each was read here.
#[test]
fn offsets_out_of_range_are_refused_as_neo4j_refuses_them() {
    for src in [
        "datetime('2026-01-01T10:30:00+18:01')",
        "datetime('2026-01-01T10:30:00+19:00')",
        "datetime('2026-01-01T10:30:00+01:60')",
        "datetime('2026-01-01T10:30:00+24:00')",
        "datetime({year: 2026, month: 1, day: 1, timezone: '+19:00'})",
        "datetime({year: 2026, month: 1, day: 1, timezone: '+01:60'})",
        "datetime({year: 2026, month: 1, day: 1, timezone: '+18:00:01'})",
    ] {
        assert!(asked(src).is_err(), "{src} is refused: {:?}", asked(src));
    }
    // A map's offset out of range is refused AS an offset: the zone lookup
    // would answer that it needs tzdata.
    let said = asked("datetime({year: 2026, month: 1, day: 1, timezone: '+19:00'})").expect_err("refused");
    assert!(said.contains("-18:00 to +18:00") && !said.contains("tzdata"), "{said}");
}

/// The same rule where Neo4j could not be asked by a constant, or refuses
/// on other grounds: the negative side, the seconds, a time's offset, and
/// the two the old parser turned into another offset.
#[test]
fn the_rule_holds_on_every_side() {
    for src in [
        "datetime('2026-01-01T10:30:00-18:01')",
        "datetime('2026-01-01T10:30:00-19:00')",
        "datetime('2026-01-01T10:30:00+99:99')",
        "datetime('2026-01-01T10:30:00+01:00:60')",
        "datetime('2026-01-01T10:30:00+18:00:01')",
        "datetime('2026-01-01T10:30:00-18:00:01')",
        "datetime('2026-01-01T10:30:00+1900')",
        "time('10:30:00+18:01')",
        "time('10:30:00+01:60')",
        "time('10:30:00-19')",
        "datetime({year: 2026, month: 1, day: 1, timezone: '-18:01'})",
    ] {
        assert!(asked(src).is_err(), "{src} is refused: {:?}", asked(src));
    }
    // The ends themselves, and what lies inside them, are read.
    for (src, seconds) in [
        ("datetime('2026-01-01T10:30:00+18:00')", 64_800),
        ("datetime('2026-01-01T10:30:00-18:00')", -64_800),
        ("datetime('2026-01-01T10:30:00+17:59:59')", 64_799),
        ("datetime('2026-01-01T10:30:00-17:59:59')", -64_799),
        ("datetime('2026-01-01T10:30:00+00:00')", 0),
        ("datetime('2026-01-01T10:30:00Z')", 0),
        ("datetime('2026-01-01T10:30:00+05:45')", 20_700),
        ("datetime({year: 2026, month: 1, day: 1, timezone: '-18:00'})", -64_800),
    ] {
        match asked(src) {
            Ok(Value::DateTime { offset_seconds, .. }) => assert_eq!(offset_seconds, seconds, "{src}"),
            other => panic!("{src}: {other:?}"),
        }
    }
}

/// THE DIFFERENCE KEPT: an offset that carries seconds is read from text
/// here, and written back whole. Neo4j's text parser refuses it ("Text
/// cannot be parsed to a DateTime"); given as a map's `timezone` Neo4j
/// reads it and writes the same text.
#[test]
fn an_offset_with_seconds_is_read_from_text() {
    for (src, want) in [
        ("datetime('2026-01-01T10:30:00+01:00:30')", "2026-01-01T10:30:00+01:00:30"),
        ("datetime('2026-01-01T10:30:00+010030')", "2026-01-01T10:30:00+01:00:30"),
        ("time('10:30:00-00:00:30')", "10:30:00-00:00:30"),
    ] {
        assert_eq!(text(src), want, "{src}");
    }
    // The instant is the offset's, seconds and all; the two are one instant
    // and, under two offsets, two values (ledger L-2254).
    assert_eq!(
        asked("datetime('2026-01-01T10:30:00+01:00:30').epochSeconds = datetime('2026-01-01T09:29:30Z').epochSeconds")
            .unwrap(),
        Value::Bool(true),
        "the instant is the offset's, seconds and all"
    );
    assert_eq!(
        asked("datetime('2026-01-01T10:30:00+01:00:30') = datetime('2026-01-01T09:29:30Z')").unwrap(),
        Value::Bool(false),
        "one instant under two offsets is two values"
    );
}
