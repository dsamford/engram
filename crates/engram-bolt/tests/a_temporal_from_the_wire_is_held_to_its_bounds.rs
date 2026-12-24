//! A temporal a client sends is held to the bounds a calendar and a clock
//! have, and a zone id is resolved (ledger L-2271).
//!
//! The decoder cast a structure's integers into a temporal's fields and
//! checked none: an offset of any size, nanoseconds that wrapped, a time of
//! day of two days, a date past any year. And a DATETIME carrying a zone id
//! was decoded with offset 0 beside the zone's name, so it read back at the
//! UTC wall clock.
//!
//! EVERY STRUCTURE A CLIENT MAY SEND AS A TEMPORAL, each field and its
//! bound:
//!
//! | structure | fields | bounds |
//! |---|---|---|
//! | Date 0x44 | days | the years -999999999 to 999999999 |
//! | Time 0x54 | nanoseconds, tz_offset_seconds | 0 to a day less one; within 18:00 |
//! | LocalTime 0x74 | nanoseconds | 0 to a day less one |
//! | DateTime 0x49 | seconds, nanoseconds, tz_offset_seconds | the local date and time within a date's years; 0 to 999999999; within 18:00 |
//! | DateTime 0x69 | seconds, nanoseconds, tz_id | as 0x49; an id that names a zone |
//! | LocalDateTime 0x64 | seconds, nanoseconds | as 0x49 |
//! | Duration 0x45 | months, days, seconds, nanoseconds | the whole fits 64 bits; nanoseconds any count, carried |
//!
//! The legacy DateTime forms (0x46, 0x66) are no value here at all: this
//! server offers Bolt 5.0 and later, where they do not exist, and they are
//! refused as any structure with no value is (`NotAParameter`).
//!
//! The zone lines are Neo4j 5.26.27's text for the same instant in the same
//! zone, measured with constants on a production server, 2026-11-11.

use engram_bolt::packstream::{Decoder, Pack, PackError, decode_client_value, encode_value};
use engram_cypher::temporal::{MAX_EPOCH_DAY, MIN_EPOCH_DAY, NANOS_PER_DAY};
use engram_cypher::{Scope, Value, eval, parse_expression};

const DATE: u8 = 0x44;
const TIME: u8 = 0x54;
const LOCAL_TIME: u8 = 0x74;
const DATETIME: u8 = 0x49;
const DATETIME_ZONE: u8 = 0x69;
const LOCAL_DATETIME: u8 = 0x64;
const DURATION: u8 = 0x45;

/// A field: an integer, or a zone's id.
#[derive(Clone, Copy)]
enum F {
    I(i64),
    Z(&'static str),
}

fn sent(tag: u8, fields: &[F]) -> Result<Value, PackError> {
    let fields = fields
        .iter()
        .map(|f| match f {
            F::I(i) => Pack::Value(Value::Int(*i)),
            F::Z(z) => Pack::Value(Value::Str((*z).into())),
        })
        .collect();
    decode_client_value(Pack::Struct { tag, fields })
}

fn read(tag: u8, fields: &[F]) -> Value {
    sent(tag, fields).unwrap_or_else(|e| panic!("0x{tag:02X}: refused: {e}"))
}

/// Refused as out of bounds, naming the structure and the field.
fn refused(tag: u8, fields: &[F], field: &str) {
    match sent(tag, fields) {
        Err(PackError::OutOfBounds { tag: t, field: f, detail }) => {
            assert_eq!((t, f), (tag, field), "0x{tag:02X}: {detail}");
            let said = PackError::OutOfBounds { tag: t, field: f, detail }.to_string();
            assert!(said.contains(&format!("`{field}`")) && said.contains(&format!("0x{tag:02X}")), "{said}");
        }
        other => panic!("0x{tag:02X}, expecting `{field}` refused: {other:?}"),
    }
}

const FIRST: i64 = MIN_EPOCH_DAY * 86_400;
const LAST: i64 = MAX_EPOCH_DAY * 86_400 + 86_399;
const BEYOND: i64 = 1 << 40;

#[test]
fn every_field_is_read_at_its_bounds_and_refused_one_past_them() {
    use F::I;
    // Date.
    assert_eq!(read(DATE, &[I(MAX_EPOCH_DAY)]), Value::Date(MAX_EPOCH_DAY));
    assert_eq!(read(DATE, &[I(MIN_EPOCH_DAY)]), Value::Date(MIN_EPOCH_DAY));
    for days in [MAX_EPOCH_DAY + 1, MIN_EPOCH_DAY - 1, i64::MAX, i64::MIN] {
        refused(DATE, &[I(days)], "days");
    }
    // Time and LocalTime.
    assert_eq!(read(TIME, &[I(0), I(-64_800)]), Value::Time { nanos: 0, offset_seconds: -64_800 });
    assert_eq!(read(TIME, &[I(NANOS_PER_DAY - 1), I(64_800)]), Value::Time { nanos: NANOS_PER_DAY - 1, offset_seconds: 64_800 });
    assert_eq!(read(LOCAL_TIME, &[I(NANOS_PER_DAY - 1)]), Value::LocalTime(NANOS_PER_DAY - 1));
    for nanos in [-1, NANOS_PER_DAY, 2 * NANOS_PER_DAY, i64::MAX, i64::MIN] {
        refused(TIME, &[I(nanos), I(0)], "nanoseconds");
        refused(LOCAL_TIME, &[I(nanos)], "nanoseconds");
    }
    for offset in [64_801, -64_801, 360_000, i64::from(i32::MAX), i64::from(i32::MIN), BEYOND, -BEYOND, i64::MAX] {
        refused(TIME, &[I(0), I(offset)], "tz_offset_seconds");
        refused(DATETIME, &[I(0), I(0), I(offset)], "tz_offset_seconds");
    }
    // DateTime with an offset, and LocalDateTime.
    for (seconds, nanos, offset) in [(LAST, 999_999_999, 0), (FIRST, 0, 0), (LAST + 64_800, 0, -64_800), (FIRST - 64_800, 0, 64_800)] {
        assert_eq!(
            read(DATETIME, &[I(seconds), I(nanos), I(offset)]),
            Value::DateTime { epoch_seconds: seconds, nanos: nanos as u32, offset_seconds: offset as i32, zone: None }
        );
    }
    assert_eq!(read(LOCAL_DATETIME, &[I(LAST), I(999_999_999)]), Value::LocalDateTime { epoch_seconds: LAST, nanos: 999_999_999 });
    assert_eq!(read(LOCAL_DATETIME, &[I(FIRST), I(0)]), Value::LocalDateTime { epoch_seconds: FIRST, nanos: 0 });
    for seconds in [LAST + 1, FIRST - 1, i64::MAX, i64::MIN] {
        refused(DATETIME, &[I(seconds), I(0), I(0)], "seconds");
        refused(LOCAL_DATETIME, &[I(seconds), I(0)], "seconds");
        refused(DATETIME_ZONE, &[I(seconds), I(0), F::Z("Europe/Paris")], "seconds");
    }
    refused(DATETIME, &[I(i64::MAX), I(0), I(64_800)], "seconds");
    refused(DATETIME, &[I(i64::MIN), I(0), I(-64_800)], "seconds");
    for nanos in [1_000_000_000, -1, i64::from(u32::MAX), BEYOND, i64::MIN] {
        refused(DATETIME, &[I(0), I(nanos), I(0)], "nanoseconds");
        refused(LOCAL_DATETIME, &[I(0), I(nanos)], "nanoseconds");
        refused(DATETIME_ZONE, &[I(0), I(nanos), F::Z("UTC")], "nanoseconds");
    }
    // Duration: the whole fits 64 bits, each product and each sum.
    for fields in [
        [I(3_507_324_295_523), I(0), I(0), I(0)],
        [I(0), I(106_751_991_167_300), I(0), I(0)],
        [I(0), I(0), I(i64::MAX), I(999_999_999)],
        [I(0), I(0), I(i64::MIN), I(0)],
    ] {
        read(DURATION, &fields);
    }
    refused(DURATION, &[I(3_507_324_295_524), I(0), I(0), I(0)], "months");
    refused(DURATION, &[I(i64::MAX), I(0), I(0), I(0)], "months");
    refused(DURATION, &[I(0), I(106_751_991_167_301), I(0), I(0)], "days");
    refused(DURATION, &[I(0), I(i64::MIN), I(0), I(0)], "days");
    refused(DURATION, &[I(0), I(106_751_991_167_300), I(86_399), I(0)], "seconds");
    refused(DURATION, &[I(0), I(0), I(i64::MAX), I(1_000_000_000)], "seconds");
}

/// A duration's nanoseconds are the 64 bits the wire carries, carried into
/// its seconds: cast to 32 bits, 5,000,000,000 was 705,032,704. MEASURED,
/// the same durations by Neo4j's constructor: "PT5S", "PT-1.5S",
/// "PT2.999999999S".
#[test]
fn a_durations_nanoseconds_are_carried_into_its_seconds() {
    use F::I;
    for (fields, want, written) in [
        ([I(0), I(0), I(0), I(5_000_000_000)], (0, 0, 5, 0), "PT5S"),
        ([I(0), I(0), I(0), I(-1_500_000_000)], (0, 0, -2, 500_000_000), "PT-1.5S"),
        ([I(0), I(0), I(3), I(-1)], (0, 0, 2, 999_999_999), "PT2.999999999S"),
        ([I(14), I(3), I(1), I(5_000_000_000)], (14, 3, 6, 0), "P1Y2M3DT6S"),
    ] {
        let (months, days, seconds, nanos) = want;
        let v = read(DURATION, &fields);
        assert_eq!(v, Value::Duration { months, days, seconds, nanos }, "{written}");
        assert_eq!(engram_cypher::temporal::format_duration(months, days, seconds, nanos), written);
    }
}

/// The value read through the engine: `toString($p)`.
fn written(v: &Value) -> String {
    let mut params = std::collections::BTreeMap::new();
    params.insert("p".to_string(), v.clone());
    let vars = Default::default();
    let scope = Scope::over(&params, &vars, Some(0), None);
    match engram_cypher::eval::eval_with(&parse_expression("toString($p)").unwrap(), &scope, None) {
        Ok(Value::Str(s)) => s.to_string(),
        other => panic!("{other:?}"),
    }
}

/// MEASURED: `toString(datetime({epochSeconds: .., timezone: ..}))` on
/// Neo4j, for each instant and zone. An instant just before and just at a
/// spring transition, inside an autumn fold on both sides of it, a zone of
/// a half hour, one of a half-hour summer shift, a fixed spelling, the
/// local mean time before a zone had a standard, and a year the table
/// reaches by its rule.
const ZONES: &[(&str, i64, &str)] = &[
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
fn a_zone_id_is_resolved_at_its_instant_as_neo4j_measured() {
    for (zone, utc, text) in ZONES {
        let v = read(DATETIME_ZONE, &[F::I(*utc), F::I(0), F::Z(zone)]);
        match &v {
            Value::DateTime { epoch_seconds, zone: z, .. } => {
                assert_eq!(epoch_seconds, utc, "{zone}: the instant is the wire's");
                assert_eq!(z.as_deref(), Some(*zone));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(written(&v), *text, "{zone} at {utc}");
        // And it is the value the engine's own constructor builds from that text.
        let built = eval(&parse_expression(&format!("datetime('{text}')")).unwrap(), &Scope::default());
        assert_eq!(built.as_ref(), Ok(&v), "{text} by the constructor");
    }
}

/// An id written as an offset is an offset; an id that names no zone is
/// refused, as Neo4j refuses one ("Invalid value for TimeZone"); and what
/// the FAILURE shows of the id is the characters an id is made of.
#[test]
fn an_id_that_is_an_offset_is_one_and_an_id_that_names_no_zone_is_refused() {
    let utc = 1_767_258_000;
    for (id, offset) in [("+01:00", 3600), ("-05:30", -19_800), ("Z", 0), ("+18:00", 64_800)] {
        assert_eq!(
            read(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z(id)]),
            Value::DateTime { epoch_seconds: utc, nanos: 0, offset_seconds: offset, zone: None },
            "{id}"
        );
    }
    for id in ["Nowhere/City", "", "europe/paris ", "../../etc/passwd", "+19:00", "Europe/Paris\nEurope/Paris"] {
        refused(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z(id)], "tz_id");
    }
    let said = sent(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z("No\nwhere\u{1b}[31m/<City>")]).expect_err("refused").to_string();
    assert!(said.contains("`No?where??31m/?City?`"), "{said}");
    let long = sent(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")])
        .expect_err("refused")
        .to_string();
    assert!(long.len() < 220 && long.contains(&"x".repeat(64)) && !long.contains(&"x".repeat(65)), "the id is cut at 64: {long}");
}

/// A MALFORMED structure is not this unit's: a wrong field count or a
/// field of the wrong kind is `BadStructure`, as before, which a server
/// answers by closing the connection. A legacy DateTime is no value.
#[test]
fn a_malformed_structure_is_still_a_bad_structure() {
    use F::I;
    for (tag, fields) in [
        (DATE, vec![I(1), I(2)]),
        (DATE, vec![]),
        (DATE, vec![F::Z("2026-01-01")]),
        (TIME, vec![I(0)]),
        (DATETIME_ZONE, vec![I(0), I(0), I(0)]),
        (DURATION, vec![I(0), I(0), I(0)]),
    ] {
        assert!(matches!(sent(tag, &fields), Err(PackError::BadStructure { .. })), "0x{tag:02X} {}", fields.len());
    }
    for tag in [0x46, 0x66] {
        assert!(matches!(sent(tag, &[I(0), I(0), I(0)]), Err(PackError::NotAParameter { .. })), "legacy 0x{tag:02X}");
    }
}

/// THE ENCODER EMITS NOTHING THESE BOUNDS REFUSE: every kind at its bounds
/// is encoded, read back as a client's value, and is the same value. And a
/// temporal inside a list or a map of a message is held like a bare one.
#[test]
fn every_kind_at_its_bounds_goes_out_and_comes_back_the_same() {
    for v in [
        Value::Date(MIN_EPOCH_DAY),
        Value::Date(MAX_EPOCH_DAY),
        Value::LocalTime(0),
        Value::LocalTime(NANOS_PER_DAY - 1),
        Value::Time { nanos: 0, offset_seconds: -64_800 },
        Value::Time { nanos: NANOS_PER_DAY - 1, offset_seconds: 64_800 },
        Value::LocalDateTime { epoch_seconds: FIRST, nanos: 0 },
        Value::LocalDateTime { epoch_seconds: LAST, nanos: 999_999_999 },
        Value::DateTime { epoch_seconds: FIRST - 64_800, nanos: 0, offset_seconds: 64_800, zone: None },
        Value::DateTime { epoch_seconds: LAST + 64_800, nanos: 999_999_999, offset_seconds: -64_800, zone: None },
        Value::DateTime { epoch_seconds: 1_767_258_000, nanos: 5, offset_seconds: 3600, zone: Some("Europe/Paris".into()) },
        Value::DateTime { epoch_seconds: 1_782_896_400, nanos: 0, offset_seconds: 37_800, zone: Some("Australia/Lord_Howe".into()) },
        Value::Duration { months: 3_507_324_295_523, days: 0, seconds: 0, nanos: 0 },
        Value::Duration { months: 0, days: -106_751_991_167_300, seconds: 0, nanos: 0 },
        Value::Duration { months: 0, days: 0, seconds: i64::MAX, nanos: 999_999_999 },
        Value::Duration { months: 0, days: 0, seconds: i64::MIN, nanos: 0 },
    ] {
        let mut bytes = Vec::new();
        encode_value(&v, &mut bytes).unwrap_or_else(|e| panic!("{v:?}: {e}"));
        let back = Decoder::new(&bytes).decode().and_then(decode_client_value);
        assert_eq!(back.as_ref(), Ok(&v), "{v:?}");
        // Inside a list, read as a message's field is read.
        let mut list = vec![0x91];
        list.extend_from_slice(&bytes);
        assert!(Decoder::client_input(&list).decode().is_ok(), "{v:?} in a list");
    }
    // Out of bounds inside a list and inside a map: refused where it sits.
    let mut days = Vec::new();
    encode_value(&Value::Int(MAX_EPOCH_DAY + 1), &mut days).unwrap();
    let mut date = vec![0xB1, DATE];
    date.extend_from_slice(&days);
    let mut list = vec![0x91];
    list.extend_from_slice(&date);
    let mut map = vec![0xA1, 0x81, b'k'];
    map.extend_from_slice(&list);
    for (what, bytes) in [("a list", list), ("a map", map)] {
        assert!(
            matches!(Decoder::client_input(&bytes).decode(), Err(PackError::OutOfBounds { tag: DATE, field: "days", .. })),
            "a date past its years inside {what}"
        );
    }
}

/// A ZONE'S ID FROM THE WIRE IS HELD IN THE TABLE'S SPELLING. MEASURED on
/// Neo4j by its constructor: an id is read without regard to case and a
/// space as an underscore, and the value holds the table's spelling.
#[test]
fn a_zone_id_from_the_wire_is_held_in_the_tables_spelling() {
    let utc = 1_767_258_000;
    for (id, held, text) in [
        ("europe/paris", Some("Europe/Paris"), "2026-01-01T10:00:00+01:00[Europe/Paris]"),
        ("EUROPE/PARIS", Some("Europe/Paris"), "2026-01-01T10:00:00+01:00[Europe/Paris]"),
        ("America/New York", Some("America/New_York"), "2026-01-01T04:00:00-05:00[America/New_York]"),
        ("Asia/Calcutta", Some("Asia/Calcutta"), "2026-01-01T14:30:00+05:30[Asia/Calcutta]"),
        ("utc", Some("UTC"), "2026-01-01T09:00:00Z[UTC]"),
        ("zulu", Some("Zulu"), "2026-01-01T09:00:00Z[Zulu]"),
        ("z", None, "2026-01-01T09:00:00Z"),
    ] {
        let v = read(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z(id)]);
        match &v {
            Value::DateTime { zone, .. } => assert_eq!(zone.as_deref(), held, "{id}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(written(&v), text, "{id}");
    }
    // Two spellings of one zone are one value.
    assert_eq!(
        read(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z("europe/paris")]),
        read(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z("Europe/Paris")])
    );
    // An id of a megabyte names no zone: refused on its length, and its
    // refusal quotes sixty-four characters of it, not the megabyte.
    let long: &'static str = Box::leak("Europe/Paris".repeat(87_382).into_boxed_str());
    assert!(long.len() > 1 << 20);
    refused(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z(long)], "tz_id");
    match sent(DATETIME_ZONE, &[F::I(utc), F::I(0), F::Z(long)]) {
        Err(e) => assert!(e.to_string().len() < 400, "the refusal is {} bytes", e.to_string().len()),
        Ok(v) => panic!("{v:?}"),
    }
}
