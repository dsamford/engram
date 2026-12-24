//! A temporal at either end of its bounds is written, sought, sorted and
//! read without a fault, and a zone datetime stored with offset 0 reads at
//! its zone's wall clock (ledger L-2271).
//!
//! Before the bounds were held, a value past them (which a Bolt client
//! could send) overflowed the arithmetic of `toString`, of an accessor or
//! of an addition: a panic in a debug build, and text no parser reads in a
//! release one. `engram_cypher::temporal::check` now refuses those at the
//! wire and at every constructor. This file drives what is LEFT, every
//! kind at each end of its bounds, through its text, every accessor, an
//! index key and a sort, in whatever build the tests run in: none
//! overflows, each answers or refuses by name.

use std::collections::BTreeMap;

use engram_cypher::temporal::{MAX_EPOCH_DAY, MIN_EPOCH_DAY, NANOS_PER_DAY, check};
use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn ask(g: &Graph, src: &str, params: &[(&str, Value)]) -> Result<Rows, String> {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    run_stmt(g, &q, params).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn rows(g: &Graph, src: &str, params: &[(&str, Value)]) -> Rows {
    ask(g, src, params).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

const FIRST: i64 = MIN_EPOCH_DAY * 86_400;
const LAST: i64 = MAX_EPOCH_DAY * 86_400 + 86_399;

fn datetime(epoch_seconds: i64, nanos: u32, offset_seconds: i32, zone: Option<&str>) -> Value {
    Value::DateTime {
        epoch_seconds,
        nanos,
        offset_seconds,
        zone: zone.map(str::to_string),
    }
}

/// Every kind at each end of its bounds: the two sides the wire and the
/// constructors let through.
fn at_the_bounds() -> Vec<(&'static str, Value)> {
    vec![
        ("the first date", Value::Date(MIN_EPOCH_DAY)),
        ("the last date", Value::Date(MAX_EPOCH_DAY)),
        ("midnight", Value::LocalTime(0)),
        ("the last nanosecond of a day", Value::LocalTime(NANOS_PER_DAY - 1)),
        ("midnight at -18:00", Value::Time { nanos: 0, offset_seconds: -64_800 }),
        ("the last nanosecond at +18:00", Value::Time { nanos: NANOS_PER_DAY - 1, offset_seconds: 64_800 }),
        ("the first local second", Value::LocalDateTime { epoch_seconds: FIRST, nanos: 0 }),
        ("the last local nanosecond", Value::LocalDateTime { epoch_seconds: LAST, nanos: 999_999_999 }),
        ("the first second at UTC", datetime(FIRST, 0, 0, None)),
        ("the last nanosecond at UTC", datetime(LAST, 999_999_999, 0, None)),
        ("the first second at +18:00", datetime(FIRST - 64_800, 0, 64_800, None)),
        ("the last second at -18:00", datetime(LAST + 64_800, 0, -64_800, None)),
        ("the most seconds a duration holds", Value::Duration { months: 0, days: 0, seconds: i64::MAX, nanos: 999_999_999 }),
        ("the fewest seconds a duration holds", Value::Duration { months: 0, days: 0, seconds: i64::MIN, nanos: 0 }),
        ("the most months a duration holds", Value::Duration { months: 3_507_324_295_523, days: 0, seconds: 0, nanos: 0 }),
        ("the fewest months a duration holds", Value::Duration { months: -3_507_324_295_523, days: 0, seconds: 0, nanos: 0 }),
        ("the most days a duration holds", Value::Duration { months: 0, days: 106_751_991_167_300, seconds: 0, nanos: 0 }),
        ("the fewest days a duration holds", Value::Duration { months: 0, days: -106_751_991_167_300, seconds: 0, nanos: 0 }),
    ]
}

/// Every component a temporal of any kind may be asked for.
const COMPONENTS: [&str; 44] = [
    "year", "quarter", "month", "week", "weekYear", "dayOfQuarter", "quarterDay", "day", "ordinalDay", "dayOfWeek", "weekDay",
    "hour", "minute", "second", "millisecond", "microsecond", "nanosecond", "timezone", "offset", "offsetMinutes", "offsetSeconds",
    "epochSeconds", "epochMillis", "years", "quarters", "quartersOfYear", "months", "monthsOfQuarter", "monthsOfYear", "weeks", "days",
    "daysOfWeek", "hours", "minutesOfHour", "minutes", "seconds", "secondsOfMinute", "milliseconds", "millisecondsOfSecond",
    "microseconds", "microsecondsOfSecond", "nanoseconds", "nanosecondsOfSecond", "hoursOfDay",
];

#[test]
fn every_kind_at_each_end_of_its_bounds_is_written_sought_sorted_and_read() {
    for declared in [true, false] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        if declared {
            rows(&g, "CREATE INDEX t_v IF NOT EXISTS FOR (n:T) ON (n.v)", &[]);
        }
        for (k, (what, v)) in at_the_bounds().into_iter().enumerate() {
            assert_eq!(check(&v), Ok(()), "the premise: {what} is in bounds");
            let k = Value::Int(k as i64);
            // Its text, alone and beside a string.
            let text = rows(&g, "RETURN toString($p) AS s, 'at ' + toString($p) AS c", &[("p", v.clone())]);
            assert!(matches!(&text[0][0], Value::Str(s) if !s.is_empty()), "{what}: {text:?}");
            // Every component: an answer, or a refusal by name. Never a fault.
            let mut answered = 0;
            for component in COMPONENTS {
                if ask(&g, &format!("RETURN $p.{component}"), &[("p", v.clone())]).is_ok() {
                    answered += 1;
                }
            }
            assert!(answered >= 4, "{what}: {answered} components answered");
            // Written, found by an equality (an index key where one is
            // declared), and read back as it was written.
            rows(&g, "CREATE (:T {k: $k, v: $p})", &[("k", k.clone()), ("p", v.clone())]);
            assert_eq!(
                rows(&g, "MATCH (n:T {v: $p}) RETURN n.k", &[("p", v.clone())]),
                [vec![k.clone()]],
                "{what} sought by its value (declared index: {declared})"
            );
            assert_eq!(
                rows(&g, "MATCH (n:T) WHERE n.k = $k RETURN n.v, toString(n.v) = toString($p)", &[("k", k), ("p", v.clone())]),
                [vec![v, Value::Bool(true)]],
                "{what} read back (declared index: {declared})"
            );
        }
        // Sorted, folded and compared, all of them together.
        let n = at_the_bounds().len() as i64;
        for q in [
            "MATCH (n:T) RETURN n.k ORDER BY n.v, n.k",
            "MATCH (n:T) RETURN n.k ORDER BY n.v DESC, n.k LIMIT 5",
            "MATCH (n:T) RETURN toString(min(n.v)) AS lo, toString(max(n.v)) AS hi, count(DISTINCT n.v) AS d",
            "MATCH (a:T), (b:T) WHERE a.v < b.v OR a.v = b.v RETURN count(*) AS pairs",
            "MATCH (n:T) RETURN collect(toString(n.v)) AS all",
        ] {
            let got = rows(&g, q, &[]);
            assert!(!got.is_empty(), "{q}");
        }
        assert_eq!(rows(&g, "MATCH (n:T) RETURN count(n)", &[]), [vec![Value::Int(n)]]);
    }
}

/// THE ZONE IS THE TRUTH. A zone datetime a client sent before the decoder
/// resolved its zone was stored with offset 0 beside the zone's id. Read
/// from the store, a value that carries a zone's id takes its offset from
/// the zone at its instant, so that one reads right with no rewrite: the
/// text is Neo4j's for that instant in that zone (measured). A zone the
/// bundled table does not know keeps the offset stored beside it.
#[test]
fn a_zone_datetime_stored_with_offset_zero_reads_at_its_zones_wall_clock() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // As it was stored: 2026-01-01T09:00:00Z, the zone's id, offset 0. A
    // parameter given to the library is not the wire: it is taken as it is.
    for (k, utc, zone, stored) in [
        (1, 1_767_258_000, "Europe/Paris", 0),
        (2, 1_782_896_400, "Europe/Paris", 0),
        (3, 1_793_514_600, "America/New_York", 0),
        (4, 1_767_258_000, "Mars/Olympus_Mons", 7200),
    ] {
        rows(&g, "CREATE (:Z {k: $k, at: $p})", &[("k", Value::Int(k)), ("p", datetime(utc, 0, stored, Some(zone)))]);
    }
    let read = rows(&g, "MATCH (z:Z) RETURN z.k, toString(z.at), z.at.hour, z.at.offset, z.at.epochSeconds ORDER BY z.k", &[]);
    let line = |k: i64, text: &str, hour: i64, offset: &str, utc: i64| {
        vec![Value::Int(k), Value::Str(text.into()), Value::Int(hour), Value::Str(offset.into()), Value::Int(utc)]
    };
    assert_eq!(
        read,
        [
            line(1, "2026-01-01T10:00:00+01:00[Europe/Paris]", 10, "+01:00", 1_767_258_000),
            line(2, "2026-07-01T11:00:00+02:00[Europe/Paris]", 11, "+02:00", 1_782_896_400),
            line(3, "2026-11-01T01:30:00-05:00[America/New_York]", 1, "-05:00", 1_793_514_600),
            line(4, "2026-01-01T11:00:00+02:00[Mars/Olympus_Mons]", 11, "+02:00", 1_767_258_000),
        ]
    );
    // The instant never moved; and the value read is its zone's, which `=`
    // and a join compare by every field (ledger L-2254): equal to the same
    // instant in the same zone, and to nothing at another offset or with no
    // zone's name.
    assert_eq!(
        rows(&g, "MATCH (z:Z) WHERE z.at.epochSeconds = datetime('2026-01-01T09:00:00Z').epochSeconds RETURN z.k ORDER BY z.k", &[]),
        [vec![Value::Int(1)], vec![Value::Int(4)]]
    );
    assert_eq!(
        rows(&g, "MATCH (z:Z) WHERE z.at = datetime('2026-01-01T10:00:00[Europe/Paris]') RETURN z.k ORDER BY z.k", &[]),
        [vec![Value::Int(1)]]
    );
    assert_eq!(
        rows(&g, "MATCH (z:Z) WHERE z.at = datetime('2026-01-01T09:00:00Z') OR z.at = datetime('2026-01-01T10:00:00+01:00') RETURN count(z)", &[]),
        [vec![Value::Int(0)]]
    );
    assert_eq!(
        rows(&g, "UNWIND [datetime('2026-01-01T10:00:00[Europe/Paris]'), datetime('2026-07-01T11:00:00[Europe/Paris]'), datetime('2026-01-01T10:00:00+01:00')] AS x MATCH (z:Z) WHERE z.at = x RETURN z.k ORDER BY z.k", &[]),
        [vec![Value::Int(1)], vec![Value::Int(2)]]
    );
}

/// A zone's id stored as it was written reads in the table's spelling: two
/// spellings of one zone, stored before the id was held to the table's,
/// are one zone to DISTINCT and to a grouping key.
#[test]
fn a_zone_id_stored_as_it_was_written_reads_in_the_tables_spelling() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for (k, zone) in [(1, "europe/paris"), (2, "Europe/Paris"), (3, "EUROPE/PARIS")] {
        rows(&g, "CREATE (:Z {k: $k, at: $p})", &[("k", Value::Int(k)), ("p", datetime(1_767_258_000, 0, 0, Some(zone)))]);
    }
    assert_eq!(
        rows(&g, "MATCH (z:Z) RETURN DISTINCT toString(z.at) AS t, z.at.timezone AS zone", &[]),
        [vec![Value::Str("2026-01-01T10:00:00+01:00[Europe/Paris]".into()), Value::Str("Europe/Paris".into())]]
    );
    assert_eq!(rows(&g, "MATCH (z:Z) RETURN count(DISTINCT z.at) AS zones", &[]), [vec![Value::Int(1)]]);
}
