//! One function holds a temporal's bounds, `temporal::check` (ledger
//! L-2271): the Bolt decoder calls it for every temporal a client's
//! structure makes, and every built-in's answer passes it.
//!
//! The bounds are Neo4j 5.26.27's where it has them, measured with constant
//! expressions on a production server, 2026-11-11: a date within the years
//! -999999999 to 999999999, the nanoseconds of a second under a billion, an
//! offset within 18:00, and a duration whose whole fits 64 bits with a month
//! counted as 2,629,746 seconds and a day as 86,400.

use engram_cypher::temporal::{
    AVG_SECONDS_PER_MONTH, MAX_EPOCH_DAY, MAX_OFFSET_SECONDS, MIN_EPOCH_DAY, NANOS_PER_DAY, check, days_from_civil, duration_of,
};
use engram_cypher::{Scope, Value, eval, parse_expression};

fn asked(src: &str) -> Result<Value, String> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    eval(&e, &Scope::default()).map_err(|e| e.to_string())
}

fn refused(v: &Value) -> &'static str {
    check(v).expect_err("out of bounds").field
}

fn datetime(epoch_seconds: i64, nanos: u32, offset_seconds: i32, zone: Option<&str>) -> Value {
    Value::DateTime {
        epoch_seconds,
        nanos,
        offset_seconds,
        zone: zone.map(str::to_string),
    }
}

fn duration(months: i64, days: i64, seconds: i64, nanos: i32) -> Value {
    Value::Duration {
        months,
        days,
        seconds,
        nanos,
    }
}

/// The constants are the engine's own calendar's: the first and the last
/// day of the years a date has.
#[test]
fn the_days_a_date_has_are_the_calendars() {
    assert_eq!(days_from_civil(-999_999_999, 1, 1), MIN_EPOCH_DAY);
    assert_eq!(days_from_civil(999_999_999, 12, 31), MAX_EPOCH_DAY);
    assert_eq!(MAX_OFFSET_SECONDS, 64_800);
    assert_eq!(NANOS_PER_DAY, 86_400_000_000_000);
}

/// Every kind, at each of its bounds and one past it, naming the field.
#[test]
fn every_kind_is_in_bounds_at_its_ends_and_out_one_past_them() {
    let (first, last) = (MIN_EPOCH_DAY * 86_400, MAX_EPOCH_DAY * 86_400 + 86_399);
    for v in [
        Value::Date(MIN_EPOCH_DAY),
        Value::Date(MAX_EPOCH_DAY),
        Value::LocalTime(0),
        Value::LocalTime(NANOS_PER_DAY - 1),
        Value::Time { nanos: 0, offset_seconds: -64_800 },
        Value::Time { nanos: NANOS_PER_DAY - 1, offset_seconds: 64_800 },
        Value::LocalDateTime { epoch_seconds: first, nanos: 0 },
        Value::LocalDateTime { epoch_seconds: last, nanos: 999_999_999 },
        datetime(first, 0, 0, None),
        datetime(last, 999_999_999, 0, None),
        // The local date and time are what is held: the instant itself may
        // be an offset past them.
        datetime(last + 64_800, 0, -64_800, None),
        datetime(first - 64_800, 0, 64_800, None),
        datetime(0, 0, 3600, Some("Europe/Paris")),
        duration(0, 0, i64::MAX, 999_999_999),
        duration(0, 0, i64::MIN, 0),
        duration(3_507_324_295_523, 0, 0, 0),
        duration(-3_507_324_295_523, 0, 0, 0),
        duration(0, 106_751_991_167_300, 0, 0),
        duration(0, -106_751_991_167_300, 0, 0),
        // Anything that is no temporal is in bounds.
        Value::Int(i64::MAX),
        Value::Null,
    ] {
        assert_eq!(check(&v), Ok(()), "{v:?}");
    }
    for (v, field) in [
        (Value::Date(MIN_EPOCH_DAY - 1), "days"),
        (Value::Date(MAX_EPOCH_DAY + 1), "days"),
        (Value::Date(i64::MAX), "days"),
        (Value::Date(i64::MIN), "days"),
        (Value::LocalTime(-1), "nanoseconds"),
        (Value::LocalTime(NANOS_PER_DAY), "nanoseconds"),
        (Value::LocalTime(i64::MAX), "nanoseconds"),
        (Value::Time { nanos: -1, offset_seconds: 0 }, "nanoseconds"),
        (Value::Time { nanos: NANOS_PER_DAY, offset_seconds: 0 }, "nanoseconds"),
        (Value::Time { nanos: 0, offset_seconds: 64_801 }, "tz_offset_seconds"),
        (Value::Time { nanos: 0, offset_seconds: -64_801 }, "tz_offset_seconds"),
        (Value::Time { nanos: 0, offset_seconds: i32::MIN }, "tz_offset_seconds"),
        (Value::LocalDateTime { epoch_seconds: first - 1, nanos: 0 }, "seconds"),
        (Value::LocalDateTime { epoch_seconds: last + 1, nanos: 0 }, "seconds"),
        (Value::LocalDateTime { epoch_seconds: 0, nanos: 1_000_000_000 }, "nanoseconds"),
        (Value::LocalDateTime { epoch_seconds: 0, nanos: u32::MAX }, "nanoseconds"),
        (datetime(last + 1, 0, 0, None), "seconds"),
        (datetime(first - 1, 0, 0, None), "seconds"),
        (datetime(i64::MAX, 0, 0, None), "seconds"),
        (datetime(i64::MAX, 0, 64_800, None), "seconds"),
        (datetime(i64::MIN, 0, -64_800, None), "seconds"),
        (datetime(0, 1_000_000_000, 0, None), "nanoseconds"),
        (datetime(0, 0, 64_801, None), "tz_offset_seconds"),
        (datetime(0, 0, i32::MAX, None), "tz_offset_seconds"),
        (datetime(0, 0, i32::MIN, None), "tz_offset_seconds"),
        (datetime(0, 0, 0, Some("")), "tz_id"),
        (duration(0, 0, 0, 1_000_000_000), "nanoseconds"),
        (duration(0, 0, 0, -1), "nanoseconds"),
        (duration(3_507_324_295_524, 0, 0, 0), "months"),
        (duration(i64::MAX, 0, 0, 0), "months"),
        (duration(i64::MIN, 0, 0, 0), "months"),
        (duration(0, 106_751_991_167_301, 0, 0), "days"),
        (duration(0, i64::MIN, 0, 0), "days"),
        (duration(3_507_324_295_523, 0, 2_000_000, 0), "seconds"),
        (duration(0, 106_751_991_167_300, 86_399, 0), "seconds"),
    ] {
        assert_eq!(refused(&v), field, "{v:?}");
    }
    assert_eq!(AVG_SECONDS_PER_MONTH, 2_629_746);
}

/// A duration's nanoseconds are carried into its seconds, as Neo4j carries
/// them. MEASURED, by constructor: `{nanoseconds: 5000000000}` is "PT5S",
/// `{nanoseconds: -1500000000}` is "PT-1.5S", `{seconds: 3, nanoseconds:
/// -1}` is "PT2.999999999S".
#[test]
fn a_durations_nanoseconds_are_carried_as_neo4j_carries_them() {
    let text = |v: &Value| match v {
        Value::Duration { months, days, seconds, nanos } => engram_cypher::temporal::format_duration(*months, *days, *seconds, *nanos),
        other => panic!("{other:?}"),
    };
    for (fields, want, written) in [
        ((0, 0, 0, 5_000_000_000), duration(0, 0, 5, 0), "PT5S"),
        ((0, 0, 0, -1_500_000_000), duration(0, 0, -2, 500_000_000), "PT-1.5S"),
        ((0, 0, 3, -1), duration(0, 0, 2, 999_999_999), "PT2.999999999S"),
        ((14, 3, 1, 5_000_000_000), duration(14, 3, 6, 0), "P1Y2M3DT6S"),
        ((0, 0, 0, -1), duration(0, 0, -1, 999_999_999), "PT-0.000000001S"),
        ((0, 0, i64::MAX, 999_999_999), duration(0, 0, i64::MAX, 999_999_999), "PT2562047788015215H30M7.999999999S"),
    ] {
        let (months, days, seconds, nanos) = fields;
        let v = duration_of(months, days, seconds, nanos).unwrap_or_else(|e| panic!("{fields:?}: {e}"));
        assert_eq!(v, want, "{fields:?}");
        assert_eq!(text(&v), written, "{fields:?}");
    }
    // MEASURED: refused by Neo4j ("Invalid value for duration, will cause
    // overflow"): the carry itself, and each product.
    for (fields, field) in [
        ((0, 0, i64::MAX, 1_000_000_000), "seconds"),
        ((0, 0, i64::MIN, -1), "seconds"),
        ((i64::MAX, 0, 0, 0), "months"),
        ((3_507_324_295_524, 0, -9_999_999, 0), "months"),
        ((0, i64::MAX, 0, 0), "days"),
        ((0, -106_751_991_167_301, 0, 0), "days"),
    ] {
        let (months, days, seconds, nanos) = fields;
        assert_eq!(duration_of(months, days, seconds, nanos).expect_err("refused").field, field, "{fields:?}");
    }
}

/// EVERY BUILT-IN'S ANSWER IS HELD TO THE SAME BOUNDS. MEASURED: each of
/// these is refused by Neo4j ("Invalid value for Year (valid values
/// -999999999 - 999999999)", "Invalid value for HourOfDay", "Invalid value
/// for duration, will cause overflow"). Each was answered here.
#[test]
fn a_constructor_hands_out_nothing_out_of_bounds() {
    for src in [
        "date({year: 1000000000, month: 1, day: 1})",
        "date({year: -1000000000, month: 12, day: 31})",
        "localdatetime({year: 1000000000, month: 1, day: 1})",
        "datetime({year: 1000000000, month: 1, day: 1, timezone: 'Z'})",
        "localtime({hour: 24})",
        "localtime({hour: -1})",
        "time({hour: 24, timezone: 'Z'})",
        "duration({months: 9223372036854775807})",
        "duration({months: 3507324295524})",
        "duration({days: 9223372036854775807})",
        "duration({days: 106751991167301})",
        "duration({days: 106751991167300, seconds: 86399})",
    ] {
        let said = asked(src).expect_err(src);
        assert!(said.contains("out of a temporal's bounds"), "{src}: {said}");
    }
    // MEASURED: read by Neo4j, and here.
    for (src, want) in [
        ("date({year: 999999999, month: 12, day: 31}).year", Value::Int(999_999_999)),
        ("date({year: -999999999, month: 1, day: 1}).year", Value::Int(-999_999_999)),
        ("toString(localtime({hour: 23, minute: 59, second: 59, nanosecond: 999999999}))", Value::Str("23:59:59.999999999".into())),
        ("toString(duration({months: 3507324295523}))", Value::Str("P292277024626Y11M".into())),
        ("toString(duration({days: 106751991167300}))", Value::Str("P106751991167300D".into())),
        ("toString(duration({seconds: 9223372036854775807, nanoseconds: 999999999}))", Value::Str("PT2562047788015215H30M7.999999999S".into())),
        ("toString(duration({nanoseconds: 5000000000}))", Value::Str("PT5S".into())),
    ] {
        assert_eq!(asked(src), Ok(want), "{src}");
    }
}

/// An accessor at a bound answers or refuses by name; it does not overflow.
/// MEASURED: `.epochMillis` of a date-time past what milliseconds hold is
/// "long overflow" in Neo4j, and a duration's whole in a smaller unit wraps
/// there (the milliseconds of 9223372036854775807 seconds are -1000).
#[test]
fn an_accessor_at_a_bound_does_not_overflow() {
    let said = asked("datetime({year: 292278994, month: 8, day: 17, hour: 7, minute: 12, second: 56, timezone: 'Z'}).epochMillis")
        .expect_err("past 64 bits of milliseconds");
    assert!(said.contains("epochMillis"), "{said}");
    assert_eq!(
        asked("datetime({year: 292278994, month: 8, day: 17, hour: 7, minute: 12, second: 55, timezone: 'Z'}).epochMillis"),
        Ok(Value::Int(9_223_372_036_854_775_000))
    );
    assert_eq!(asked("duration({seconds: 9223372036854775807}).milliseconds"), Ok(Value::Int(-1000)));
    assert_eq!(asked("duration({seconds: 9223372036854775807}).nanoseconds"), Ok(Value::Int(-1_000_000_000)));
    assert_eq!(asked("duration({seconds: 9223372036854775807}).microseconds"), Ok(Value::Int(-1_000_000)));
}

/// A DURATION HAS ONE FORM, however it is built: its nanoseconds carried
/// into its seconds. `duration.inSeconds` and a map with a fractional
/// component cut a negative span toward zero instead, a second form of the
/// same duration, and equality compares a duration's fields. MEASURED on
/// Neo4j: `duration.inSeconds(datetime('2026-01-01T00:00:01.142Z'),
/// datetime('2026-01-01T00:00:00Z'))` is "PT-1.142S", its `.seconds` -2,
/// its `.nanosecondsOfSecond` 858000000, and it equals
/// `duration({seconds: -1, nanoseconds: -142000000})`.
#[test]
fn a_duration_has_one_form_however_it_is_built() {
    let half = duration(0, 0, -2, 500_000_000);
    for (src, want) in [
        ("duration('PT-1.5S')", half.clone()),
        ("duration('-PT1.5S')", half.clone()),
        ("duration({seconds: -1, milliseconds: -500})", half.clone()),
        ("duration({nanoseconds: -1500000000})", half.clone()),
        ("duration({seconds: -1.5})", half.clone()),
        ("duration({seconds: 1, nanoseconds: 500000000}) * -1", half.clone()),
        ("duration({seconds: 1}) - duration({seconds: 2, nanoseconds: 500000000})", half.clone()),
        ("duration('PT1S') + duration('PT-2.5S')", half.clone()),
        ("duration.inSeconds(localtime('12:00:01.5'), localtime('12:00:00'))", half),
        ("duration({minutes: -0.5})", duration(0, 0, -30, 0)),
        ("duration({seconds: 0.9999999996})", duration(0, 0, 1, 0)),
        ("duration({seconds: -0.9999999996})", duration(0, 0, -1, 0)),
        (
            "duration.inSeconds(datetime('2026-01-01T00:00:01.142Z'), datetime('2026-01-01T00:00:00Z'))",
            duration(0, 0, -2, 858_000_000),
        ),
        (
            "duration.between(datetime('2026-01-01T00:00:01.142Z'), datetime('2026-01-01T00:00:00Z'))",
            duration(0, 0, -2, 858_000_000),
        ),
    ] {
        let got = asked(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        assert_eq!(got, want, "{src}");
        assert_eq!(check(&got), Ok(()), "{src}");
    }
    let in_seconds = "duration.inSeconds(datetime('2026-01-01T00:00:01.142Z'), datetime('2026-01-01T00:00:00Z'))";
    for (src, want) in [
        (format!("{in_seconds} = duration({{seconds: -1, nanoseconds: -142000000}})"), Value::Bool(true)),
        (format!("toString({in_seconds})"), Value::Str("PT-1.142S".into())),
        (format!("{in_seconds}.seconds"), Value::Int(-2)),
        (format!("{in_seconds}.nanosecondsOfSecond"), Value::Int(858_000_000)),
    ] {
        assert_eq!(asked(&src), Ok(want), "{src}");
    }
}

/// A ZONE'S ID IS HELD IN THE TABLE'S SPELLING, by text and by a map.
/// MEASURED on Neo4j: an id is read without regard to case and a space as
/// an underscore, the value holds the table's spelling, and an alias is an
/// id of its own.
#[test]
fn a_zone_id_is_held_in_the_tables_spelling() {
    let text = |src: &str| match asked(&format!("toString({src})")) {
        Ok(Value::Str(s)) => s.to_string(),
        other => panic!("{src}: {other:?}"),
    };
    for (src, want) in [
        ("datetime('2026-01-01T10:00:00[europe/paris]')", "2026-01-01T10:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-01-01T10:00:00[EUROPE/PARIS]')", "2026-01-01T10:00:00+01:00[Europe/Paris]"),
        ("datetime('2026-01-01T10:00:00[Asia/Calcutta]')", "2026-01-01T10:00:00+05:30[Asia/Calcutta]"),
        ("datetime({year: 2026, month: 1, day: 1, hour: 4, timezone: 'america/new york'})", "2026-01-01T04:00:00-05:00[America/New_York]"),
        ("datetime({year: 2026, month: 1, day: 1, hour: 9, timezone: 'utc'})", "2026-01-01T09:00:00Z[UTC]"),
        ("datetime({year: 2026, month: 1, day: 1, hour: 9, timezone: 'GMT'})", "2026-01-01T09:00:00Z[GMT]"),
        ("datetime({year: 2026, month: 1, day: 1, hour: 9, timezone: 'Etc/UTC'})", "2026-01-01T09:00:00Z[Etc/UTC]"),
        ("datetime({year: 2026, month: 1, day: 1, hour: 9, timezone: 'zulu'})", "2026-01-01T09:00:00Z[Zulu]"),
        ("datetime({year: 2026, month: 1, day: 1, hour: 9, timezone: 'Z'})", "2026-01-01T09:00:00Z"),
    ] {
        assert_eq!(text(src), want, "{src}");
    }
    assert_eq!(asked("datetime('2026-01-01T10:00:00[europe/paris]').timezone"), Ok(Value::Str("Europe/Paris".into())));
    // Two spellings of one zone are one value.
    assert_eq!(
        asked("datetime('2026-01-01T10:00:00[europe/paris]')"),
        asked("datetime('2026-01-01T10:00:00[Europe/Paris]')")
    );
    use engram_cypher::eval::zone_spelling;
    for (id, spelled) in [
        ("Europe/Paris", Some("Europe/Paris")),
        ("europe/paris", Some("Europe/Paris")),
        ("AMERICA/NEW YORK", Some("America/New_York")),
        ("asia/calcutta", Some("Asia/Calcutta")),
        ("utc", Some("UTC")),
        ("z", Some("Z")),
        ("Nowhere/City", None),
        ("", None),
        ("../../etc/localtime", None),
        ("Europe/Paris ", None),
        ("+01:00", None),
    ] {
        assert_eq!(zone_spelling(id), spelled, "{id:?}");
    }
    // A text longer than any id of the table is no zone, whatever it holds:
    // answered on its length, before it is folded.
    assert_eq!(zone_spelling(&"Europe/Paris".repeat(100_000)), None);
    assert_eq!(zone_spelling(&format!("europe/paris{}", " ".repeat(64))), None);
}

/// THE DIFFERENCES KEPT, both ways. MEASURED: of the 598 ids of the table
/// compiled in here, Neo4j 5.26.27 reads all but seven (`EST`, `MST`,
/// `HST`, `ROC`, `Factory`, `GMT+0`, `GMT-0`), which are read here; and it
/// reads ids java.time makes of an offset (`UTC+01:00`, `UT+01:00`) and
/// its own `SystemV/` family, which the table does not hold and are
/// refused here.
#[test]
fn the_ids_one_engine_reads_and_the_other_does_not() {
    for id in ["EST", "MST", "HST", "ROC", "Factory", "GMT+0", "GMT-0"] {
        let src = format!("datetime({{year: 2026, month: 1, day: 1, timezone: '{id}'}}).timezone");
        assert_eq!(asked(&src), Ok(Value::Str(id.into())), "{id} is read here");
    }
    for id in ["UTC+01:00", "UT+01:00", "SystemV/EST5", "GMT+1", "Etc/GMT-15"] {
        let src = format!("datetime({{year: 2026, month: 1, day: 1, timezone: '{id}'}})");
        assert!(asked(&src).is_err(), "{id} is refused here: {:?}", asked(&src));
    }
}
