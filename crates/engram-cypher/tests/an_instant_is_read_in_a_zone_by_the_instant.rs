//! An instant converted to a named zone has the zone's offset AT THE INSTANT,
//! near a change of clocks too. It was read as a wall clock of the zone, which
//! is out by the offset: for hours beside each change, and for a zone far from
//! UTC most of a day, the offset was the other one's, and with it the hour and
//! at midnight the date.
//!
//! The first cases' answers are Neo4j 5.26.27's to the same instants, measured
//! 2026-11-11 (`a_datetime_from_an_epoch_reads_the_rest_of_its_map`, whose road
//! was right); the conversion keeps the instant (`withZoneSameInstant`).

use engram_cypher::{Scope, Value, eval, parse_expression};

fn asked(src: &str, now_ms: Option<i64>) -> Value {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let scope = Scope { now_ms, ..Scope::default() };
    eval(&e, &scope).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn text(src: &str) -> String {
    match asked(&format!("toString({src})"), None) {
        Value::Str(s) => s.to_string(),
        other => panic!("{src}: {other:?}"),
    }
}

const NEAR_A_CHANGE: &[(&str, i64, &str)] = &[
    ("Europe/Paris", 1_774_745_999, "2026-03-29T01:59:59+01:00[Europe/Paris]"),
    ("Europe/Paris", 1_774_746_000, "2026-03-29T03:00:00+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_889_999, "2026-10-25T02:59:59+02:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_890_000, "2026-10-25T02:00:00+01:00[Europe/Paris]"),
    ("Europe/Paris", 1_792_891_800, "2026-10-25T02:30:00+01:00[Europe/Paris]"),
    ("America/New_York", 1_772_953_199, "2026-03-08T01:59:59-05:00[America/New_York]"),
    ("America/New_York", 1_772_953_200, "2026-03-08T03:00:00-04:00[America/New_York]"),
    ("America/New_York", 1_793_511_000, "2026-11-01T01:30:00-04:00[America/New_York]"),
    ("America/New_York", 1_793_514_600, "2026-11-01T01:30:00-05:00[America/New_York]"),
    // Four hours before the change: not measured, the same rule.
    ("America/New_York", 1_772_944_200, "2026-03-07T23:30:00-05:00[America/New_York]"),
];

#[test]
fn a_datetime_converted_near_a_change_of_clocks() {
    for (zone, at, want) in NEAR_A_CHANGE {
        for from in ["", ", timezone: '+05:00'", ", timezone: 'Asia/Tokyo'"] {
            let q = format!("datetime({{datetime: datetime({{epochSeconds: {at}{from}}}), timezone: '{zone}'}})");
            assert_eq!(text(&q), *want, "{q}");
            assert_eq!(asked(&format!("{q}.epochSeconds"), None), Value::Int(*at), "{q}");
        }
    }
}

/// Each hour of a year, in zones on both sides of UTC: a conversion and the
/// same instant from its epoch are one value.
#[test]
fn every_hour_of_a_year_converts_as_its_epoch_does() {
    for zone in ["Europe/Paris", "America/New_York", "Australia/Sydney", "Australia/Lord_Howe", "Pacific/Auckland", "Asia/Kolkata"] {
        for hour in 0..8_760_i64 {
            let at = 1_767_225_600 + hour * 3_600;
            let q = format!(
                "datetime({{datetime: datetime({{epochSeconds: {at}}}), timezone: '{zone}'}}) = datetime({{epochSeconds: {at}, timezone: '{zone}'}})"
            );
            assert_eq!(asked(&q, None), Value::Bool(true), "{q}");
        }
    }
}

/// Now, in a zone, of each type: 2026-03-08T04:30Z is the evening before in
/// New York, an hour of the day before its clocks change.
#[test]
fn now_in_a_zone_is_at_the_instant() {
    let now = Some(1_772_944_200_000);
    for (src, want) in [
        ("toString(datetime({timezone: 'America/New_York'}))", "2026-03-07T23:30:00-05:00[America/New_York]"),
        ("toString(date({timezone: 'America/New_York'}))", "2026-03-07"),
        ("toString(localdatetime({timezone: 'America/New_York'}))", "2026-03-07T23:30:00"),
        ("toString(localtime({timezone: 'America/New_York'}))", "23:30:00"),
        ("toString(time({timezone: 'America/New_York'}))", "23:30:00-05:00"),
    ] {
        assert_eq!(asked(src, now), Value::Str(want.into()), "{src}");
    }
}
