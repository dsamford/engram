//! `toString` and `toStringOrNull` write a temporal the way Neo4j does
//! (ledger L-2260): a time of day always has its seconds, a fraction has no
//! trailing zero. And the constructors read back what was written, and the
//! shorter form that was written before.
//!
//! Every answer here was measured on Neo4j 5.26.27 with constant
//! expressions, 2026-11-11.
//!
//! The openCypher TCK's rendering of a result value (`temporal_to_string`:
//! `12:31` with no seconds, a fraction in groups of three) is another
//! writer and is unchanged; the last test holds the two apart.

use engram_cypher::{Scope, Value, eval, parse_expression, temporal_to_string};

fn v(src: &str) -> Value {
    eval(&parse_expression(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}")), &Scope::default())
        .unwrap_or_else(|e| panic!("eval `{src}`: {e}"))
}

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

/// A temporal as Cypher source, and what Neo4j answered for `toString` of
/// it.
const MEASURED: &[(&str, &str)] = &[
    ("datetime('2026-01-01T00:00:00Z')", "2026-01-01T00:00:00Z"),
    ("datetime('2026-01-01T10:30:00Z')", "2026-01-01T10:30:00Z"),
    ("datetime('2026-01-01T10:30:15Z')", "2026-01-01T10:30:15Z"),
    ("datetime('2026-01-01T10:30:15.5Z')", "2026-01-01T10:30:15.5Z"),
    ("datetime('2026-01-01T10:30:15.123Z')", "2026-01-01T10:30:15.123Z"),
    ("datetime('2026-01-01T10:30:15.123456Z')", "2026-01-01T10:30:15.123456Z"),
    ("datetime('2026-01-01T10:30:15.123456789Z')", "2026-01-01T10:30:15.123456789Z"),
    ("datetime('2026-01-01T10:30:00.000000001Z')", "2026-01-01T10:30:00.000000001Z"),
    ("datetime('2026-01-01T10:30:00+01:00')", "2026-01-01T10:30:00+01:00"),
    ("datetime('2026-01-01T10:30:00-05:30')", "2026-01-01T10:30:00-05:30"),
    ("datetime('2026-01-01T10:30:00[Europe/Paris]')", "2026-01-01T10:30:00+01:00[Europe/Paris]"),
    ("datetime('2026-07-01T10:30:15[America/New_York]')", "2026-07-01T10:30:15-04:00[America/New_York]"),
    ("localdatetime('2026-01-01T00:00:00')", "2026-01-01T00:00:00"),
    ("localdatetime('2026-01-01T10:30:15.25')", "2026-01-01T10:30:15.25"),
    ("date('2026-01-01')", "2026-01-01"),
    ("date('0099-12-31')", "0099-12-31"),
    ("time('10:30:00Z')", "10:30:00Z"),
    ("time('10:30:15+01:00')", "10:30:15+01:00"),
    ("time('00:00:00.5-08:00')", "00:00:00.5-08:00"),
    ("localtime('10:30:00')", "10:30:00"),
    ("localtime('00:00:00')", "00:00:00"),
    ("localtime('23:59:59.999999999')", "23:59:59.999999999"),
    ("duration('P1D')", "P1D"),
    ("duration('PT24H')", "PT24H"),
    ("duration('P1M2DT3H4M5.5S')", "P1M2DT3H4M5.5S"),
    ("duration('PT0S')", "PT0S"),
    ("duration('P1Y2M')", "P1Y2M"),
    ("duration('PT90M')", "PT1H30M"),
    ("duration('-P1D')", "P-1D"),
    ("duration('PT0.000000001S')", "PT0.000000001S"),
    ("datetime.truncate('day', datetime('2026-03-04T10:30:15Z'))", "2026-03-04T00:00:00Z"),
    ("datetime.truncate('hour', datetime('2026-03-04T10:30:15Z'))", "2026-03-04T10:00:00Z"),
    // The second battery: a fraction of every length, and the short forms
    // read and written out in full.
    ("localtime('10:30:15.120')", "10:30:15.12"),
    ("localtime('10:30:15.100200')", "10:30:15.1002"),
    ("localtime('10:30:15.000001')", "10:30:15.000001"),
    ("localtime('10:30:15.1')", "10:30:15.1"),
    ("localtime('10:30:15.12')", "10:30:15.12"),
    ("localtime('10:30:15.1234')", "10:30:15.1234"),
    ("localtime('10:30:15.12345')", "10:30:15.12345"),
    ("localtime('10:30:15.1234567')", "10:30:15.1234567"),
    ("localtime('10:30:15.12345678')", "10:30:15.12345678"),
    ("time('10:30:15.120+01:00')", "10:30:15.12+01:00"),
    ("datetime('2026-01-01T10:30:15.120Z')", "2026-01-01T10:30:15.12Z"),
    ("datetime('2026-01-01T10:30:15.100Z')", "2026-01-01T10:30:15.1Z"),
    ("localdatetime('2026-01-01T10:30:15.000000100')", "2026-01-01T10:30:15.0000001"),
    ("localtime('10:30')", "10:30:00"),
    ("time('10:30+01:00')", "10:30:00+01:00"),
    ("datetime('2026-01-01T10:30Z')", "2026-01-01T10:30:00Z"),
    ("datetime('2026-01-01T10Z')", "2026-01-01T10:00:00Z"),
    ("localdatetime('2026-01-01T10:30')", "2026-01-01T10:30:00"),
    ("time('10:30:00-00:00')", "10:30:00Z"),
    ("datetime({epochMillis: 1767225600120})", "2026-01-01T00:00:00.12Z"),
    ("datetime({epochSeconds: 1767225600})", "2026-01-01T00:00:00Z"),
    ("datetime('2026-01-01T00:00:00Z') + duration('PT0.5S')", "2026-01-01T00:00:00.5Z"),
    ("date('2026-01-01') + duration('P1D')", "2026-01-02"),
];

#[test]
fn to_string_writes_a_temporal_as_neo4j_does() {
    for (temporal, text) in MEASURED {
        assert_eq!(v(&format!("toString({temporal})")), s(text), "toString({temporal})");
    }
}

/// `toStringOrNull` has a text for every temporal, the one `toString`
/// writes: Neo4j answered the four measured here, where this answered null.
#[test]
fn to_string_or_null_writes_a_temporal_too() {
    for (temporal, text) in MEASURED {
        assert_eq!(v(&format!("toStringOrNull({temporal})")), s(text), "toStringOrNull({temporal})");
    }
    assert_eq!(v("toStringOrNull(date('2026-01-01'))"), s("2026-01-01"));
    assert_eq!(v("toStringOrNull(datetime('2026-01-01T00:00:00Z'))"), s("2026-01-01T00:00:00Z"));
    assert_eq!(v("toStringOrNull(localtime('10:30:00'))"), s("10:30:00"));
    assert_eq!(v("toStringOrNull(duration('P1D'))"), s("P1D"));
    // And null is still for what no text is written of.
    assert_eq!(v("toStringOrNull([1, 2])"), Value::Null);
    assert_eq!(v("toStringOrNull(null)"), Value::Null);
}

/// THE ROUND TRIP: a temporal's constructor reads back what `toString`
/// wrote, as the same value and as the same text: with a zone's name, with
/// an offset alone, with no offset, and at a fraction of no digit, one,
/// three, six and nine.
#[test]
fn the_constructors_read_back_what_was_written() {
    let fractions = ["", ".5", ".123", ".123456", ".123456789"];
    for f in fractions {
        for (ctor, written) in [
            ("datetime", format!("2026-01-01T10:30:15{f}Z")),
            ("datetime", format!("2026-01-01T10:30:15{f}+01:00")),
            ("datetime", format!("2026-01-01T10:30:15{f}-05:30")),
            ("datetime", format!("2026-01-01T10:30:15{f}+01:00[Europe/Paris]")),
            ("datetime", format!("2026-07-01T10:30:15{f}-04:00[America/New_York]")),
            ("localdatetime", format!("2026-01-01T10:30:15{f}")),
            ("time", format!("10:30:15{f}Z")),
            ("time", format!("10:30:15{f}+01:00")),
            ("localtime", format!("10:30:15{f}")),
        ] {
            let d = format!("{ctor}('{written}')");
            assert_eq!(v(&format!("toString({d})")), s(&written), "{d}");
            assert_eq!(v(&format!("{ctor}(toString({d})) = {d}")), Value::Bool(true), "{d} read back");
            assert_eq!(v(&format!("toString({ctor}(toString({d})))")), s(&written), "{d} written again");
        }
    }
    for d in ["date('2026-01-01')", "duration('P1M2DT3H4M5.5S')"] {
        let ctor = d.split('(').next().expect("a constructor");
        assert_eq!(v(&format!("{ctor}(toString({d})) = {d}")), Value::Bool(true), "{d}");
    }
}

/// BOTH FORMS ARE READ. A store written until now holds the short form in
/// any string a write built with `toString`: no seconds field where it was
/// zero, a fraction in groups of three. Each reads as the value the full
/// form reads as, and is written back in full.
#[test]
fn the_short_form_written_before_still_reads() {
    for (ctor, short, full) in [
        ("datetime", "2026-01-01T00:00Z", "2026-01-01T00:00:00Z"),
        ("datetime", "2026-01-01T10:30+01:00", "2026-01-01T10:30:00+01:00"),
        ("datetime", "2026-01-01T10:30+01:00[Europe/Paris]", "2026-01-01T10:30:00+01:00[Europe/Paris]"),
        ("datetime", "2026-01-01T10:30:15.500Z", "2026-01-01T10:30:15.5Z"),
        ("datetime", "2026-01-01T10:30:15.123400Z", "2026-01-01T10:30:15.1234Z"),
        ("localdatetime", "2026-01-01T00:00", "2026-01-01T00:00:00"),
        ("localdatetime", "2026-01-01T10:30:15.250", "2026-01-01T10:30:15.25"),
        ("time", "10:30Z", "10:30:00Z"),
        ("time", "00:00:00.500-08:00", "00:00:00.5-08:00"),
        ("localtime", "10:30", "10:30:00"),
        ("localtime", "10:30:15.120", "10:30:15.12"),
    ] {
        assert_eq!(v(&format!("{ctor}('{short}') = {ctor}('{full}')")), Value::Bool(true), "{short} against {full}");
        assert_eq!(v(&format!("toString({ctor}('{short}'))")), s(full), "{short} written in full");
    }
}

/// TWO WRITERS. The TCK's rendering of a result value keeps its canonical
/// form, which the features expect; `toString` does not share it.
#[test]
fn the_tcks_rendering_is_another_writer_and_is_unchanged() {
    for (temporal, rendered, text) in [
        ("datetime('2026-01-01T00:00:00Z')", "2026-01-01T00:00Z", "2026-01-01T00:00:00Z"),
        ("localtime('12:31')", "12:31", "12:31:00"),
        ("localtime('10:30:15.5')", "10:30:15.500", "10:30:15.5"),
        ("time('12:31:14.645876123+01:00')", "12:31:14.645876123+01:00", "12:31:14.645876123+01:00"),
        ("date('1984-10-11')", "1984-10-11", "1984-10-11"),
    ] {
        assert_eq!(temporal_to_string(&v(temporal)), rendered, "{temporal} rendered");
        assert_eq!(v(&format!("toString({temporal})")), s(text), "toString({temporal})");
    }
}
