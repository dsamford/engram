//! A date no calendar has, and a time no clock has, is refused wherever a
//! statement builds one: from a map, from a truncation's third argument and
//! from a text (ledger L-2273). Each was carried into the field above it:
//! `date({year: 2026, month: 2, day: 30})` and `date('2026-02-30')` were
//! 2 March.
//!
//! The two tables marked MEASURED are Neo4j 5.26.27's answers to the same
//! expressions, by constants on a server. The texts were not
//! measured: a text is held to the calendar as `java.time` holds one.

use engram_cypher::temporal::parse_date;
use engram_cypher::{Scope, Value, eval, parse_expression};

fn asked(src: &str) -> Result<Value, String> {
    let e = parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    eval(&e, &Scope::default()).map_err(|e| e.to_string())
}

/// MEASURED: what these are, by `toString`.
const ANSWERED: &[(&str, &str)] = &[
    ("date({year: 2026, month: 12, day: 31})", "2026-12-31"),
    ("date({year: 2024, month: 2, day: 29})", "2024-02-29"),
    ("date({year: 2026, month: 3})", "2026-03-01"),
    ("date({year: 0, month: 1, day: 1})", "0000-01-01"),
    ("date({year: -1, month: 1, day: 1})", "-0001-01-01"),
    ("date({year: 2026, quarter: 1, dayOfQuarter: 1})", "2026-01-01"),
    ("date({year: 2026, quarter: 4, dayOfQuarter: 92})", "2026-12-31"),
    ("date({year: 2026, quarter: 1, dayOfQuarter: 91})", "2026-04-01"),
    ("date({year: 2026, quarter: 1, dayOfQuarter: 92})", "2026-04-02"),
    ("date({year: 2026, quarter: 2})", "2026-04-01"),
    ("date({year: 2026, week: 1, dayOfWeek: 1})", "2025-12-29"),
    ("date({year: 2026, week: 53, dayOfWeek: 7})", "2027-01-03"),
    ("date({year: 2025, week: 53, dayOfWeek: 1})", "2025-12-29"),
    ("date({year: 2026, week: 10})", "2026-03-02"),
    ("date({year: 2026, ordinalDay: 1})", "2026-01-01"),
    ("date({year: 2026, ordinalDay: 365})", "2026-12-31"),
    ("date({year: 2024, ordinalDay: 366})", "2024-12-31"),
    ("localtime({hour: 23, minute: 59, second: 59})", "23:59:59"),
    ("localtime({hour: 10, minute: 30, second: 5, millisecond: 999})", "10:30:05.999"),
    ("localtime({hour: 10, minute: 30, second: 5, microsecond: 999999})", "10:30:05.999999"),
    ("localtime({hour: 10, minute: 30, second: 5, nanosecond: 999999999})", "10:30:05.999999999"),
    ("localtime({hour: 10, minute: 30, second: 5, millisecond: 1, microsecond: 999})", "10:30:05.001999"),
    ("localtime({hour: 10, minute: 30, second: 5, millisecond: 1, nanosecond: 999999})", "10:30:05.001999999"),
    ("localtime({hour: 10, minute: 30, second: 5, microsecond: 1, nanosecond: 999})", "10:30:05.000001999"),
    ("localtime({hour: 10, minute: 30, second: 5, millisecond: 1, microsecond: 2, nanosecond: 3})", "10:30:05.001002003"),
    ("date({date: date('2026-03-10'), day: 5})", "2026-03-05"),
    ("date({date: date('2026-03-10'), month: 2})", "2026-02-10"),
    ("date({date: date('2026-01-31'), month: 2})", "2026-02-28"),
    ("date({date: date('2024-02-29'), year: 2025})", "2025-02-28"),
    ("date({date: date('2026-03-10'), dayOfWeek: 2})", "2026-03-10"),
    ("date({date: date('2026-03-10'), week: 2})", "2026-01-06"),
    ("date({date: date('2026-03-10'), dayOfQuarter: 5})", "2026-01-05"),
    ("date({date: date('2026-03-10'), quarter: 2})", "2026-06-10"),
    ("date({date: date('2026-03-31'), quarter: 2})", "2026-06-30"),
    ("date({date: date('2026-03-10'), ordinalDay: 5})", "2026-01-05"),
    ("date({date: date('2026-03-10')})", "2026-03-10"),
    ("date({date: localdatetime('2026-03-10T10:00:00')})", "2026-03-10"),
    ("date({year: 2026})", "2026-01-01"),
    ("date({year: -999999999, month: 1, day: 1})", "-999999999-01-01"),
    ("date({year: 2026, week: 53})", "2026-12-28"),
    ("date({year: 2020, week: 53, dayOfWeek: 7})", "2021-01-03"),
    ("localtime({time: localtime('10:30:05.123456789'), second: 9})", "10:30:09.123456789"),
    ("localtime({time: localtime('10:30:05.123456789'), millisecond: 7})", "10:30:05.007"),
    ("localtime({time: localtime('10:30:05.123456789'), microsecond: 7})", "10:30:05.000007"),
    ("localtime({time: localtime('10:30:05.123456789'), nanosecond: 7})", "10:30:05.000000007"),
    ("localtime({time: localtime('10:30:05.123456789'), nanosecond: 1000000})", "10:30:05.001"),
    ("localtime({time: time('10:30:05+01:00')})", "10:30:05"),
    ("localtime({time: datetime('2026-03-10T10:30:05+01:00')})", "10:30:05"),
    ("time({time: time('10:30:05+01:00'), hour: 3})", "03:30:05+01:00"),
    ("time({hour: 10})", "10:00:00Z"),
    ("localtime({hour: 10})", "10:00:00"),
    ("localtime({hour: 10, minute: 5, second: 5, millisecond: 5, microsecond: 5, nanosecond: 5})", "10:05:05.005005005"),
    ("localdatetime({year: 2026})", "2026-01-01T00:00:00"),
    ("localdatetime({date: date('2026-03-10'), time: localtime('10:30:05')})", "2026-03-10T10:30:05"),
    ("localdatetime({date: date('2026-03-10')})", "2026-03-10T00:00:00"),
    ("localdatetime({date: date('2026-03-10'), hour: 7})", "2026-03-10T07:00:00"),
    ("localdatetime({datetime: localdatetime('2026-03-10T10:30:05'), day: 31})", "2026-03-31T10:30:05"),
    ("localdatetime({datetime: localdatetime('2026-03-31T10:30:05'), month: 4})", "2026-04-30T10:30:05"),
    ("datetime({date: date('2026-03-10'), time: time('10:30:05+01:00')})", "2026-03-10T10:30:05+01:00"),
    ("datetime({date: date('2026-03-10'), time: localtime('10:30:05')})", "2026-03-10T10:30:05Z"),
    ("date.truncate('month', date('2026-03-10'), {day: 5})", "2026-03-05"),
    ("date.truncate('month', date('2026-03-10'), {month: 2})", "2026-02-01"),
    ("date.truncate('year', date('2026-03-10'), {dayOfWeek: 2})", "2025-12-30"),
    ("date.truncate('week', date('2026-03-10'), {dayOfWeek: 2})", "2026-03-10"),
    ("localtime.truncate('hour', localtime('10:30:05'), {nanosecond: 2})", "10:00:00.000000002"),
    ("localtime.truncate('hour', localtime('10:30:05'), {second: 2})", "10:00:02"),
    ("localdatetime({year: 2026, week: 2, dayOfWeek: 3, hour: 10})", "2026-01-07T10:00:00"),
    ("localdatetime({year: 2026, quarter: 2, dayOfQuarter: 3, hour: 10})", "2026-04-03T10:00:00"),
    ("localdatetime({year: 2026, ordinalDay: 5, hour: 10})", "2026-01-05T10:00:00"),
    ("localdatetime({year: 2026, month: 3, day: 10, hour: 10})", "2026-03-10T10:00:00"),
    ("localdatetime({year: 2026, month: 3, day: 10})", "2026-03-10T00:00:00"),
    ("localdatetime({year: 2026, month: 3})", "2026-03-01T00:00:00"),
    ("localdatetime({year: 2026, week: 2})", "2026-01-05T00:00:00"),
    ("localdatetime({year: 2026, quarter: 2})", "2026-04-01T00:00:00"),
    ("localdatetime({year: 2026, month: 3, day: 10, hour: 10, minute: 5, second: 6, nanosecond: 7})", "2026-03-10T10:05:06.000000007"),
    ("date({date: date('2026-03-31'), month: 2, day: 28})", "2026-02-28"),
    ("date({date: date('2026-03-10'), quarter: 2, dayOfQuarter: 91})", "2026-06-30"),
    ("date({date: date('2026-03-10'), quarter: 2, dayOfQuarter: 92})", "2026-07-01"),
    ("date({date: date('2026-03-10'), quarter: 1, dayOfQuarter: 92})", "2026-04-02"),
    ("date({date: date('2026-05-31'), quarter: 1})", "2026-02-28"),
    ("date({date: date('2026-05-31'), quarter: 3})", "2026-08-31"),
    ("date({date: date('2026-12-31'), week: 1})", "2026-01-01"),
    ("date({date: date('2026-12-31'), year: 2027, week: 1})", "2027-01-07"),
    ("date({date: date('2026-12-31'), year: 2027})", "2027-12-31"),
    ("date({date: date('2026-12-31'), year: 2027, dayOfWeek: 1})", "2027-12-27"),
    ("date({date: date('2026-12-31'), year: 2027, ordinalDay: 1})", "2027-01-01"),
    ("date({date: date('2024-12-31'), year: 2025, dayOfQuarter: 1})", "2025-10-01"),
    ("date({date: date('2026-03-10'), week: 53})", "2026-12-29"),
    ("date({date: date('2020-12-31'), week: 53})", "2020-12-31"),
    ("date({date: datetime('2026-03-10T23:30:00-05:00')})", "2026-03-10"),
    ("localtime({time: localtime('10:30:05.123456789'), millisecond: 7, nanosecond: 9})", "10:30:05.007000009"),
    ("localtime({time: localtime('10:30:05.123456789'), microsecond: 7, nanosecond: 9})", "10:30:05.000007009"),
    ("localtime({time: localtime('10:30:05.123456789'), millisecond: 7, microsecond: 8})", "10:30:05.007008"),
    ("localtime({time: localtime('10:30:05.123456789'), second: 9, nanosecond: 4})", "10:30:09.000000004"),
    ("localtime({time: localtime('10:30:05.123456789'), minute: 9})", "10:09:05.123456789"),
    ("localtime({time: localtime('10:30:05.123456789'), hour: 9})", "09:30:05.123456789"),
    ("localtime({time: localtime('10:30:05.123456789'), nanosecond: 999999999})", "10:30:05.999999999"),
    ("localtime.truncate('millisecond', localtime('10:30:05.645876123'), {nanosecond: 2})", "10:30:05.645000002"),
    ("localtime.truncate('millisecond', localtime('10:30:05.645876123'), {microsecond: 2})", "10:30:05.645002"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {millisecond: 2})", "10:30:05.002"),
    ("localtime.truncate('microsecond', localtime('10:30:05.645876123'), {millisecond: 2})", "10:30:05.002"),
    ("localtime.truncate('microsecond', localtime('10:30:05.645876123'), {nanosecond: 2})", "10:30:05.645876002"),
    ("localtime.truncate('minute', localtime('10:30:05.645876123'), {hour: 3})", "03:30:00"),
    ("localtime.truncate('hour', localtime('10:30:05.645876123'), {minute: 3, nanosecond: 4})", "10:03:00.000000004"),
    ("datetime({datetime: datetime('2026-03-10T10:30:05+01:00'), hour: 3})", "2026-03-10T03:30:05+01:00"),
    ("datetime({datetime: datetime('2026-03-31T10:30:05+01:00'), month: 2})", "2026-02-28T10:30:05+01:00"),
    ("datetime({date: date('2026-03-10'), hour: 3})", "2026-03-10T03:00:00Z"),
    ("datetime({year: 2026, month: 3, day: 10, time: time('10:30:05+01:00')})", "2026-03-10T10:30:05+01:00"),
    ("datetime({date: date('2026-03-10'), time: time('10:30:05+01:00'), second: 9})", "2026-03-10T10:30:09+01:00"),
    ("datetime({date: date('2026-03-10'), time: time('10:30:05+01:00'), day: 11})", "2026-03-11T10:30:05+01:00"),
    ("localtime.truncate('millisecond', localtime('10:30:05.645876123'), {nanosecond: 999})", "10:30:05.645000999"),
    ("localtime.truncate('millisecond', localtime('10:30:05.645876123'), {microsecond: 999})", "10:30:05.645999"),
    ("localtime.truncate('millisecond', localtime('10:30:05.645876123'), {microsecond: 3, nanosecond: 4})", "10:30:05.645003004"),
    ("localtime.truncate('millisecond', localtime('10:30:05.645876123'), {millisecond: 3})", "10:30:05.003"),
    ("localtime.truncate('microsecond', localtime('10:30:05.645876123'), {microsecond: 5})", "10:30:05.000005"),
    ("localtime.truncate('microsecond', localtime('10:30:05.645876123'), {microsecond: 1000})", "10:30:05.001"),
    ("localtime.truncate('microsecond', localtime('10:30:05.645876123'), {nanosecond: 999})", "10:30:05.645876999"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {nanosecond: 5})", "10:30:05.000000005"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {nanosecond: 999999999})", "10:30:05.999999999"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {microsecond: 5})", "10:30:05.000005"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {microsecond: 999999})", "10:30:05.999999"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {millisecond: 5, nanosecond: 999999})", "10:30:05.005999999"),
    ("localtime.truncate('second', localtime('10:30:05.645876123'), {millisecond: 5, microsecond: 6, nanosecond: 7})", "10:30:05.005006007"),
    ("localtime.truncate('minute', localtime('10:30:05.645876123'), {nanosecond: 5})", "10:30:00.000000005"),
    ("localtime.truncate('hour', localtime('10:30:05.645876123'), {hour: 3})", "03:00:00"),
    ("localtime.truncate('day', localtime('10:30:05.645876123'), {hour: 3})", "03:00:00"),
    ("datetime.truncate('millisecond', datetime('2026-03-10T10:30:05.645876123+01:00'), {nanosecond: 2})", "2026-03-10T10:30:05.645000002+01:00"),
    ("datetime.truncate('month', datetime('2026-03-10T10:30:05.645876123+01:00'), {day: 31, hour: 3})", "2026-03-31T03:00:00+01:00"),
    ("datetime.truncate('quarter', datetime('2026-05-10T10:30:05+01:00'), {day: 5})", "2026-04-05T00:00:00+01:00"),
    ("datetime.truncate('quarter', datetime('2026-05-10T10:30:05+01:00'), {dayOfQuarter: 5})", "2026-04-05T00:00:00+01:00"),
    ("datetime.truncate('week', datetime('2026-05-10T10:30:05+01:00'), {day: 5})", "2026-05-05T00:00:00+01:00"),
    ("datetime.truncate('weekYear', datetime('2026-05-10T10:30:05+01:00'), {day: 5})", "2025-12-05T00:00:00+01:00"),
    ("datetime.truncate('weekYear', datetime('2026-05-10T10:30:05+01:00'), {dayOfWeek: 5})", "2026-01-02T00:00:00+01:00"),
    ("datetime.truncate('decade', datetime('2026-05-10T10:30:05+01:00'), {year: 2029})", "2029-01-01T00:00:00+01:00"),
    ("date.truncate('quarter', date('2026-05-31'), {month: 2})", "2026-02-01"),
    ("date.truncate('year', date('2026-05-31'), {quarter: 2})", "2026-04-01"),
    ("date.truncate('year', date('2026-05-31'), {week: 2})", "2026-01-08"),
    ("date.truncate('month', date('2026-05-31'), {week: 2})", "2026-01-09"),
    ("date.truncate('month', date('2026-05-31'), {dayOfQuarter: 2})", "2026-04-02"),
    ("date.truncate('month', date('2026-05-31'), {ordinalDay: 2})", "2026-01-02"),
    ("date.truncate('month', date('2026-05-31'), {year: 2000})", "2000-05-01"),
    ("date.truncate('day', date('2026-05-31'), {month: 2})", "2026-02-28"),
    ("localdatetime({time: localtime('10:30:05'), year: 2026, month: 3, day: 10})", "2026-03-10T10:30:05"),
    ("localdatetime({date: date('2026-03-10'), time: time('10:30:05+01:00')})", "2026-03-10T10:30:05"),
    ("datetime({date: date('2026-03-10')})", "2026-03-10T00:00:00Z"),
    ("datetime({date: localdatetime('2026-03-10T10:30:05'), time: localdatetime('2026-07-01T11:31:06')})", "2026-03-10T11:31:06Z"),
    ("date({date: date('2025-06-10'), week: 53})", "2025-12-30"),
    ("date({date: date('2025-06-10'), week: 53, dayOfWeek: 7})", "2026-01-04"),
    ("date({date: date('2020-12-31'), year: 2021})", "2021-12-31"),
    ("date({date: date('2020-12-31'), year: 2021, week: 53})", "2022-01-06"),
    ("date({year: -999999999, week: 1, dayOfWeek: 1})", "-999999999-01-01"),
];

/// MEASURED: refused by Neo4j, for a field or a day out of its range.
const REFUSED: &[&str] = &[
    "date({year: 2026, month: 0, day: 1})",
    "date({year: 2026, month: 13, day: 1})",
    "date({year: 2026, month: -1, day: 1})",
    "date({year: 2026, month: 1, day: 0})",
    "date({year: 2026, month: 1, day: 32})",
    "date({year: 2026, month: 4, day: 31})",
    "date({year: 2026, month: 2, day: 29})",
    "date({year: 2026, quarter: 5, dayOfQuarter: 1})",
    "date({year: 2026, quarter: 0, dayOfQuarter: 1})",
    "date({year: 2026, quarter: 1, dayOfQuarter: 0})",
    "date({year: 2026, week: 54, dayOfWeek: 1})",
    "date({year: 2026, week: 0, dayOfWeek: 1})",
    "date({year: 2026, week: 1, dayOfWeek: 0})",
    "date({year: 2026, week: 1, dayOfWeek: 8})",
    "date({year: 2026, ordinalDay: 366})",
    "date({year: 2026, ordinalDay: 0})",
    "date({year: 2026, ordinalDay: 367})",
    "localtime({hour: 24})",
    "localtime({hour: -1})",
    "localtime({hour: 10, minute: 60})",
    "localtime({hour: 10, minute: -1})",
    "localtime({hour: 10, minute: 30, second: 60})",
    "localtime({hour: 10, minute: 30, second: -1})",
    "localtime({hour: 10, minute: 30, second: 5, millisecond: 1000})",
    "localtime({hour: 10, minute: 30, second: 5, millisecond: -1})",
    "localtime({hour: 10, minute: 30, second: 5, microsecond: 1000000})",
    "localtime({hour: 10, minute: 30, second: 5, nanosecond: 1000000000})",
    "localtime({hour: 10, minute: 30, second: 5, millisecond: 1, microsecond: 1000})",
    "localtime({hour: 10, minute: 30, second: 5, millisecond: 1, nanosecond: 1000000})",
    "localtime({hour: 10, minute: 30, second: 5, microsecond: 1, nanosecond: 1000})",
    "datetime({year: 2026, month: 13, day: 1})",
    "datetime({year: 2026, month: 1, day: 1, hour: 24})",
    "localdatetime({year: 2026, month: 2, day: 30})",
    "date({date: date('2026-03-10'), day: 32})",
    "date({date: date('2026-03-10'), month: 13})",
    "date({date: date('2026-03-10'), dayOfWeek: 8})",
    "date({date: date('2026-03-10'), week: 54})",
    "date({date: date('2026-03-10'), dayOfQuarter: 93})",
    "date({date: date('2026-03-10'), quarter: 5})",
    "date({date: date('2026-03-10'), ordinalDay: 366})",
    "date({date: date('2026-03-10'), year: 1000000000})",
    "date({year: 1000000000})",
    "date({year: -1000000000})",
    "localtime({time: localtime('10:30:05.123456789'), minute: 61})",
    "localtime({time: localtime('10:30:05.123456789'), hour: 24})",
    "localtime({time: localtime('10:30:05.123456789'), millisecond: 1000})",
    "date.truncate('month', date('2026-03-10'), {day: 32})",
    "date.truncate('month', date('2026-02-10'), {day: 30})",
    "date.truncate('week', date('2026-03-10'), {dayOfWeek: 8})",
    "localtime.truncate('hour', localtime('10:30:05'), {minute: 61})",
    "datetime.truncate('day', datetime('2026-03-10T10:30:05+01:00'), {hour: 24})",
    "date({date: date('2026-03-10'), month: 2, day: 30})",
    "localtime({time: localtime('10:30:05.123456789'), nanosecond: 1000000000})",
    "localtime({time: localtime('10:30:05.123456789'), millisecond: 7, nanosecond: 1000000})",
    "localtime.truncate('microsecond', localtime('10:30:05.645876123'), {nanosecond: 1000})",
    "localtime.truncate('millisecond', localtime('10:30:05.645876123'), {nanosecond: 1000000})",
    "localtime.truncate('millisecond', localtime('10:30:05.645876123'), {nanosecond: 999999})",
    "localtime.truncate('millisecond', localtime('10:30:05.645876123'), {nanosecond: 1000})",
    "localtime.truncate('millisecond', localtime('10:30:05.645876123'), {microsecond: 1000})",
    "localtime.truncate('second', localtime('10:30:05.645876123'), {nanosecond: 1000000000})",
    "localtime.truncate('second', localtime('10:30:05.645876123'), {microsecond: 1000000})",
    "localtime.truncate('second', localtime('10:30:05.645876123'), {millisecond: 5, nanosecond: 1000000})",
    "localtime.truncate('minute', localtime('10:30:05.645876123'), {second: 61})",
    "datetime.truncate('month', datetime('2026-02-10T10:30:05+01:00'), {day: 31})",
    "datetime.truncate('year', datetime('2026-05-10T10:30:05+01:00'), {ordinalDay: 366})",
    "date({year: 999999999, ordinalDay: 366})",
];

#[test]
fn a_map_of_fields_the_calendar_has_is_what_neo4j_makes_of_it() {
    for (src, want) in ANSWERED {
        assert_eq!(asked(&format!("toString({src})")), Ok(Value::Str((*want).into())), "a date from fields: {src}");
    }
}

#[test]
fn a_field_the_calendar_has_not_is_refused_and_not_carried() {
    for src in REFUSED {
        match asked(src) {
            Err(said) => assert!(said.contains("out of a temporal's bounds"), "{src}: {said}"),
            Ok(v) => panic!("a field out of its range was carried: {src} answered {v:?}"),
        }
    }
}

/// A text names a day the calendar has, or it is no date: in each of the
/// forms a date is written in, and as the date part of a datetime.
#[test]
fn a_text_of_a_day_the_calendar_has_not_is_no_date() {
    for text in [
        "2026-02-29",
        "2026-02-30",
        "20260230",
        "2026-04-31",
        "2026-00-10",
        "2026-13-01",
        "2026-01-00",
        "2026-01-32",
        "1900-02-29",
        "2026-366",
        "2026366",
        "2026-000",
        "2025-W53-1",
        "2025W53",
        "2026-W00-1",
        "2026-W54-1",
        "2026-W10-8",
        "1000000000-01-01",
        "999999999999999999-01-01",
    ] {
        assert_eq!(parse_date(text), None, "a text was read as a day the calendar has not: {text}");
        for src in [format!("date('{text}')"), format!("datetime('{text}T10:00:00Z')"), format!("localdatetime('{text}')")] {
            assert!(asked(&src).is_err(), "a text was read as a day the calendar has not: {src}");
        }
    }
    for (text, want) in [
        ("2024-02-29", "2024-02-29"),
        ("2000-02-29", "2000-02-29"),
        ("20240229", "2024-02-29"),
        ("2026-04-30", "2026-04-30"),
        ("2026-365", "2026-12-31"),
        ("2024-366", "2024-12-31"),
        ("2026-W53-7", "2027-01-03"),
        ("2025-W52-7", "2025-12-28"),
        ("2026-W01-1", "2025-12-29"),
        ("2026-02", "2026-02-01"),
        ("2026", "2026-01-01"),
    ] {
        assert_eq!(asked(&format!("toString(date('{text}'))")), Ok(Value::Str(want.into())), "date('{text}')");
    }
}

/// Every day of twelve years, by its month and by its number in the year,
/// and no day beside them.
#[test]
fn every_day_of_the_calendar_is_a_date_and_no_other_is() {
    for year in 2019..=2030_i64 {
        let mut day_of_year = 0;
        for month in 1..=12_u32 {
            for day in 0..=32_u32 {
                let text = format!("{year}-{month:02}-{day:02}");
                let by_text = parse_date(&text);
                let by_fields = asked(&format!("date({{year: {year}, month: {month}, day: {day}}})"));
                match by_text {
                    Some(days) => {
                        day_of_year += 1;
                        assert_eq!(by_fields, Ok(Value::Date(days)), "{text}");
                        assert_eq!(parse_date(&format!("{year}-{day_of_year:03}")), Some(days), "{text} is day {day_of_year}");
                    }
                    None => assert!(by_fields.is_err(), "{text}: {by_fields:?}"),
                }
            }
        }
        let leap = year % 4 == 0;
        assert_eq!(day_of_year, if leap { 366 } else { 365 }, "the days of {year}");
    }
}
