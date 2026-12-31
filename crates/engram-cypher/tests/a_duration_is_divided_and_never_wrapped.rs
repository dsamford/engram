//! A duration divided by a number is each of its parts divided, and one no
//! part can hold is refused, as an integer's overflow is. A division was a
//! multiplication by `1.0 / k`, which for 49 and many others falls just short,
//! and sums past i64 wrapped.

use engram_cypher::{EvalError, Scope, Value, eval, parse_expression};

fn answer(src: &str) -> Result<Value, EvalError> {
    eval(
        &parse_expression(src).unwrap_or_else(|e| panic!("`{src}`: {e}")),
        &Scope::default(),
    )
}

fn same(src: &str, want: &str) {
    let text = |s: &str| answer(&format!("toString({s})")).unwrap_or_else(|e| panic!("`{s}`: {e}"));
    assert_eq!(text(src), text(want), "`{src}`");
}

#[test]
fn k_of_a_part_divided_by_k_is_one_of_it() {
    for k in 1..=2_000 {
        for part in ["months", "days", "seconds"] {
            same(
                &format!("duration({{{part}: {k}}}) / {k}"),
                &format!("duration({{{part}: 1}})"),
            );
            same(
                &format!("duration({{{part}: {k}}}) / {k}.0"),
                &format!("duration({{{part}: 1}})"),
            );
        }
    }
}

#[test]
fn a_part_that_does_not_divide_spills_as_a_fraction_does() {
    same("duration('P1M') / 2", "duration({months: 0.5})");
    same("duration('P1D') / 2", "duration('PT12H')");
    same("duration('P3DT1H') / 2", "duration('P1DT12H30M')");
    same("duration('PT1S') / 4", "duration('PT0.25S')");
    same("duration('P-1D') / 2", "duration('PT-12H')");
    same("duration('P2M4DT6S') / -2", "duration('P-1M-2DT-3S')");
}

/// The most a duration holds of each part, by itself (`temporal::check`).
const MONTHS: i64 = 3_507_324_295_523;
const DAYS: i64 = 106_751_991_167_300;
const SECONDS: i64 = i64::MAX;

fn overflows(src: &str) {
    let got = answer(src);
    assert!(
        matches!(got, Err(EvalError::Overflow(_))),
        "`{src}`: {got:?}"
    );
}

#[test]
fn what_no_duration_holds_is_refused() {
    for (part, most) in [("months", MONTHS), ("days", DAYS), ("seconds", SECONDS)] {
        let held = format!("duration({{{part}: {most}}})");
        let one = format!("duration({{{part}: 1}})");
        overflows(&format!("{held} + {one}"));
        overflows(&format!(
            "duration({{{part}: -{most}}}) - duration({{{part}: 2}})"
        ));
        overflows(&format!("{held} * 2"));
        overflows(&format!("2 * {held}"));
        overflows(&format!("{held} * 1.5"));
        overflows(&format!("{held} * 9223372036854775807"));
        // The most there is, reached and not passed.
        same(
            &format!("duration({{{part}: {}}}) + {one}", most - 1),
            &held,
        );
        same(&format!("{held} - {one} + {one}"), &held);
    }
    // Each part fits, and the whole does not.
    overflows(&format!(
        "duration({{months: {MONTHS}}}) + duration({{days: {DAYS}}})"
    ));
    overflows(&format!(
        "duration({{seconds: {SECONDS}, nanoseconds: 999999999}}) + duration({{nanoseconds: 1}})"
    ));
    overflows("duration('P1D') / 0.0");
    overflows("duration('PT0S') / 0.0");
    // Nanoseconds times any integer are carried, not wrapped.
    same(
        "duration({nanoseconds: 999999999}) * 1000000000000",
        "duration({seconds: 999999999000})",
    );
}

/// A map or a text of more than a duration holds is refused, however far past
/// it is: twelve months to the year wrapped a great number of years to a small
/// one of months.
#[test]
fn one_built_of_too_much_is_refused() {
    let most = i64::MAX;
    for src in [
        format!("duration({{years: {most}}})"),
        // 12 times this is 2^64 + 8: eight months.
        "duration({years: 1537228672809129302})".to_string(),
        format!("duration({{quarters: {most}}})"),
        format!("duration({{weeks: {most}}})"),
        format!("duration({{hours: {most}}})"),
        format!("duration({{minutes: {most}}})"),
        format!("duration({{seconds: {most}, milliseconds: 1000}})"),
        "duration({seconds: 1e30})".to_string(),
        "duration({years: 1e30})".to_string(),
        format!("duration('P{most}Y')"),
        "duration('P1537228672809129302Y')".to_string(),
        format!("duration('P{most}W')"),
        format!("duration('P{most}M1M')"),
        format!("duration('PT{most}H')"),
        format!("duration('-PT{most}M')"),
    ] {
        let got = answer(&src);
        assert!(got.is_err(), "`{src}`: {got:?}");
    }
    same(
        "duration({milliseconds: 9223372036854775807})",
        "duration({seconds: 9223372036854775, milliseconds: 807})",
    );
}

/// AN INSTANT MOVED PAST THE CALENDAR IS REFUSED, and a time of day goes round
/// the clock by however much it is moved.
#[test]
fn an_instant_is_moved_within_the_calendar_and_a_clock_goes_round() {
    let longest = [
        format!("duration({{months: {MONTHS}}})"),
        format!("duration({{days: {DAYS}}})"),
        format!("duration({{seconds: {SECONDS}}})"),
    ];
    for instant in [
        "date('2026-01-31')",
        "localdatetime('2026-01-31T10:00:00')",
        "datetime('2026-01-31T10:00:00Z')",
        "datetime('2026-01-31T10:00:00+14:00')",
    ] {
        for by in &longest {
            overflows(&format!("{instant} + {by}"));
            overflows(&format!("{by} + {instant}"));
            overflows(&format!("{instant} - {by}"));
        }
    }
    overflows(
        "date('2026-01-01') - duration({seconds: -9223372036854775807, nanoseconds: -1000000000})",
    );
    same(
        "date('+999999999-12-30') + duration('P1D')",
        "date('+999999999-12-31')",
    );
    overflows("date('+999999999-12-31') + duration('P1D')");
    overflows("date('-999999999-01-01') - duration('P1D')");
    for seconds in [
        86_400i64,
        9_223_372_037,
        10_000_000_000,
        1_000_000_000_000,
        i64::MAX,
    ] {
        for (sign, moved) in [
            ("+", (43_200 + i128::from(seconds)).rem_euclid(86_400)),
            ("-", (43_200 - i128::from(seconds)).rem_euclid(86_400)),
        ] {
            for (time, zone) in [("localtime", ""), ("time", "+02:00")] {
                let at = format!(
                    "{:02}:{:02}:{:02}",
                    moved / 3600,
                    moved / 60 % 60,
                    moved % 60
                );
                same(
                    &format!("{time}('12:00:00{zone}') {sign} duration({{seconds: {seconds}}})"),
                    &format!("{time}('{at}{zone}')"),
                );
            }
        }
    }
}
