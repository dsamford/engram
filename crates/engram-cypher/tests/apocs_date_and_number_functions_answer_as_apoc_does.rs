//! `apoc.date.format`, `apoc.date.parse` and `apoc.number.format`: by the rules of `java.text.SimpleDateFormat` and
//! `java.text.DecimalFormat`, which APOC 5.26 hands its arguments to. APOC's own test cases are among these.

use std::collections::BTreeMap;

use engram_cypher::{EvalError, Scope, Value, VarMap, eval, parse_expression};

/// 2026-12-28, for a year of two digits.
const NOW: i64 = 1798416000000;

fn run(src: &str) -> Result<Value, EvalError> {
    run_at(NOW, src)
}

fn run_at(now: i64, src: &str) -> Result<Value, EvalError> {
    let params = BTreeMap::new();
    let vars = VarMap::new();
    let scope = Scope::over(&params, &vars, Some(now), None);
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &scope)
}

fn answers(cases: &[(&str, Value)]) {
    for (src, want) in cases {
        assert_eq!(run(src).as_ref(), Ok(want), "`{src}`");
    }
}

fn s(text: &str) -> Value {
    Value::Str(text.into())
}

#[test]
fn a_time_is_written_by_a_format() {
    let of = |format: &str| format!("apoc.date.format(1772719629045, 'ms', \"{format}\")");
    for (format, want) in [
        ("yyyy-MM-dd HH:mm:ss", "2026-03-05 14:07:09"),
        ("yy y M/d H:m:s S", "26 2026 3/5 14:7:9 45"),
        ("EEE, d MMM yyyy", "Thu, 5 Mar 2026"),
        ("EEEE d MMMM", "Thursday 5 March"),
        ("hh:mm a, K, k, u, D, DDD", "02:07 PM, 2, 14, 4, 64, 064"),
        ("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", "2026-03-05T14:07:09.045Z"),
        ("h 'o''clock' G", "2 o'clock AD"),
        ("z Z X XXX", "UTC +0000 Z Z"),
    ] {
        assert_eq!(run(&of(format)), Ok(s(want)), "`{format}`");
    }
    answers(&[
        ("apoc.date.format(0)", s("1970-01-01 00:00:00")),
        ("apoc.date.format(0, 's', '')", s("1970-01-01 00:00:00")),
        ("apoc.date.format(-1, 's')", s("1969-12-31 23:59:59")),
        ("apoc.date.format(1, 'd')", s("1970-01-02 00:00:00")),
        ("apoc.date.format(null, 's')", Value::Null),
        // In a zone, on either side of its change of clocks.
        ("apoc.date.format(0, 's', 'HH:mm Z XXX', 'Europe/Paris')", s("01:00 +0100 +01:00")),
        ("apoc.date.format(1782864000, 's', 'HH:mm X', 'Europe/Paris')", s("02:00 +02")),
        ("apoc.date.format(0, 's', 'HH:mm z', 'GMT-03:30')", s("20:30 GMT-03:30")),
        ("apoc.date.format(-62185708800, 's', 'yyyy G')", s("0002 BC")),
    ]);
}

#[test]
fn a_text_is_read_by_a_format() {
    let int = Value::Int;
    answers(&[
        ("apoc.date.parse('2026-03-05 14:07:09')", int(1772719629000)),
        ("apoc.date.parse('2026-03-05 14:07:09', 's')", int(1772719629)),
        ("apoc.date.parse('2026-03-05 14:07:09', 'd')", int(20517)),
        ("apoc.date.parse('01/02/1970 00:00:00', 's', 'MM/dd/yyyy HH:mm:ss')", int(86_400)),
        ("apoc.date.parse('1969-12-31 23:59:59', 's')", int(-1)),
        // Toward zero.
        ("apoc.date.parse('1969-12-31 12:00:00', 'd')", int(0)),
        ("apoc.date.parse(null, 's')", Value::Null),
        ("apoc.date.parse(' ', 's')", Value::Null),
        ("apoc.date.parse('20260305', 'd', 'yyyyMMdd')", int(20517)),
        ("apoc.date.parse('5 March 2026', 'd', 'd MMM yyyy')", int(20517)),
        ("apoc.date.parse('Thu, 5 mar 2026', 'd', 'EEE, d MMMM yyyy')", int(20517)),
        ("apoc.date.parse('12:30 AM', 'm', 'hh:mm a')", int(30)),
        ("apoc.date.parse('12:30 PM', 'm', 'hh:mm a')", int(750)),
        ("apoc.date.parse('64 2026', 'd', 'D yyyy')", int(20517)),
        // What stands after the format is passed over, and a field past its end goes on into the next.
        ("apoc.date.parse('1970-01-01 00:00:01 and more', 's')", int(1)),
        ("apoc.date.parse('1970-13-01', 'd', 'yyyy-MM-dd')", int(365)),
        // Two digits of a year are of the hundred years that began eighty before now.
        ("apoc.date.parse('01.01.46', 'd', 'dd.MM.yy')", int(27759)),
        ("apoc.date.parse('01.01.47', 'd', 'dd.MM.yy')", int(-8401)),
        ("apoc.date.parse('01.01.45', 'd', 'dd.MM.yy')", int(27394)),
        // They begin on this very day of 1946. The day before is of 2046, and so is half an hour before it in UTC.
        ("apoc.date.parse('28.12.46', 'd', 'dd.MM.yy')", int(-8405)),
        ("apoc.date.parse('27.12.46', 'd', 'dd.MM.yy')", int(28119)),
        ("apoc.date.parse('28.12.46 00:30 +0100', 'd', 'dd.MM.yy HH:mm Z')", int(28119)),
        // A zone, of the call or of the text.
        ("apoc.date.parse('2026-07-01 02:00:00', 's', '', 'Europe/Paris')", int(1782864000)),
        ("apoc.date.parse('1970-01-01 05:30 +0530', 's', 'yyyy-MM-dd HH:mm Z')", int(0)),
        ("apoc.date.parse('1970-01-01 01:00+01:00', 's', 'yyyy-MM-dd HH:mmXXX')", int(0)),
        ("apoc.date.parse('1970-01-01 00:00 GMT', 's', 'yyyy-MM-dd HH:mm z', 'Asia/Tokyo')", int(0)),
        // The hour Paris has twice on 2026-10-25 is the later one, and the one it skips on 2026-03-29 goes on.
        ("apoc.date.parse('2026-10-25 02:30:00', 's', '', 'Europe/Paris')", int(1792891800)),
        ("apoc.date.parse('2026-03-29 02:30:00', 's', '', 'Europe/Paris')", int(1774747800)),
    ]);
}

/// 1900 has no 29 February: eighty years before that day of 1980 is the 28th.
#[test]
fn a_hundred_years_begin_on_a_day_there_is() {
    let leap_day = 320_630_400_000;
    for (text, want) in [("28.02.00", -25509), ("27.02.00", 11014)] {
        let src = format!("apoc.date.parse('{text}', 'd', 'dd.MM.yy')");
        assert_eq!(run_at(leap_day, &src), Ok(Value::Int(want)), "`{src}`");
    }
}

/// EIGHTEEN DIGITS IN ANY FIELD, each alone and below nothing, are read or refused, and never counted past what a count
/// can hold.
#[test]
fn a_field_of_eighteen_digits_is_out_of_bounds_or_read() {
    let many = "9".repeat(18);
    for letter in ["y", "M", "L", "d", "D", "H", "k", "K", "h", "m", "s", "S", "u"] {
        for sign in ["", "-"] {
            let src = format!("apoc.date.parse('{sign}{many}', 'd', '{letter}')");
            match run(&src) {
                Err(e) => assert!(e.to_string().contains("out of its bounds"), "`{src}`: {e}"),
                // Milliseconds are the one field that many of are a time; a day of the week is read and passed over.
                Ok(v) => assert!(matches!(letter, "S" | "u"), "`{src}` answered {v:?}"),
            }
        }
    }
    // Months that carry far, and within the bound.
    assert_eq!(run("apoc.date.parse('12001', 'd', 'M')"), run("apoc.date.parse('2970', 'd', 'y')"));
}

#[test]
fn a_number_is_written_by_a_pattern() {
    answers(&[
        ("apoc.number.format(12345)", s("12,345")),
        ("apoc.number.format('aaa')", Value::Null),
        ("apoc.number.format(null)", Value::Null),
        ("apoc.number.format(12345, '', 'it')", s("12.345")),
        ("apoc.number.format(12345, '', 'apoc')", Value::Null),
        ("apoc.number.format(12345, '#,##0.00;(#,##0.00)')", s("12,345.00")),
        ("apoc.number.format(-12345, '#,##0.00;(#,##0.00)')", s("(12,345.00)")),
        ("apoc.number.format(12345, '#,##0.00;(#,##0.00)', 'it')", s("12.345,00")),
        ("apoc.number.format(12345.67)", s("12,345.67")),
        ("apoc.number.format(12345.67, '', 'it')", s("12.345,67")),
        ("apoc.number.format(-0.5)", s("-0.5")),
        ("apoc.number.format(0)", s("0")),
        // To the even neighbour where the value is a half to the bit, and by its exact value where it is not.
        ("apoc.number.format(0.125, '0.00')", s("0.12")),
        ("apoc.number.format(0.375, '0.00')", s("0.38")),
        ("apoc.number.format(2.5, '0')", s("2")),
        ("apoc.number.format(0.15, '0.0')", s("0.1")),
        ("apoc.number.format(999.9996)", s("1,000")),
        ("apoc.number.format(0.5, '#.00')", s(".50")),
        ("apoc.number.format(0.5, '#.##')", s("0.5")),
        ("apoc.number.format(7, '000')", s("007")),
        ("apoc.number.format(1234567, '#')", s("1234567")),
        ("apoc.number.format(0.256, '0.0%')", s("25.6%")),
        ("apoc.number.format(5, \"'#'0 'pcs'\")", s("#5 pcs")),
        ("apoc.number.format(1e23, '#,##0')", s("100,000,000,000,000,000,000,000")),
        ("apoc.number.format(-9223372036854775807 - 1)", s("-9,223,372,036,854,775,808")),
        ("apoc.number.format(0.0 / 0.0)", s("NaN")),
    ]);
}

#[test]
fn what_is_not_known_here_is_refused_by_name_and_no_value_is_told() {
    for (src, says) in [
        ("apoc.date.format(-1, 'wrong')", "one of the units"),
        ("apoc.date.format(-1, 's', 'aaaa-bb-cc')", "no letter `b`"),
        ("apoc.date.format(0, 's', 'MM/dd/yyyy HH:mm:ss/neo4j')", "no letter `n`"),
        ("apoc.date.format(0, 's', 'YYYY-ww')", "no `Y`"),
        ("apoc.date.format(0, 's', 'HH z', 'Europe/Paris')", "no names of time zones"),
        ("apoc.date.format(0, 's', 'HH', 'Mars/Base')", "does not know that time zone"),
        ("apoc.date.format(0, 's', \"HH 'open\")", "quotes are closed"),
        ("apoc.date.format('0')", "takes an integer"),
        ("apoc.date.parse('secret', 's')", "not in its format"),
        ("apoc.date.parse('12/12/1945 12:12:12', 's', 'MM/dd/yyyy HH:mm:ss/neo4j')", "no letter `n`"),
        ("apoc.date.parse('99999999999-01-01 00:00:00')", "out of its bounds"),
        ("apoc.number.format(1, '0.##E0')", "no exponent"),
        ("apoc.number.format(1, '0.0.0')", "a pattern such as"),
        ("apoc.number.format(1, '', 'fr')", "these languages"),
    ] {
        match run(src) {
            Err(e) => assert!(e.to_string().contains(says) && !e.to_string().contains("secret"), "`{src}`: {e}"),
            Ok(v) => panic!("`{src}` answered {v:?}"),
        }
    }
}
