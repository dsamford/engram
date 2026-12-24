//! `percentileDisc` and `percentileCont` answer as Neo4j answers them
//! (ledger L-2266).
//!
//! `percentileDisc` answered one place late wherever fraction x n is whole:
//! over 1..10 the median was 6 where Neo4j answers 5, and the 90th
//! percentile 10 where it answers 9. `percentileCont` answered a float at
//! an exact rank where Neo4j answers the stored value in its own kind (an
//! integer over integers), and between two elements differed from it in the
//! last digit (1.07 for 1.0699999999999998).
//!
//! EVERY TABLE BELOW IS NEO4J 5.26.27's ANSWER, measured with constant
//! expressions on a production server on 2026-11-11 and written here by the
//! unit's script from the measurement itself; nothing in them is derived.
//! Neo4j computes in doubles, and the tables pin that: over 1..100 the
//! fraction 0.07 answers 8 and 0.29 answers 29, because 0.07 x 100 is a hair
//! past 7 and 0.29 x 100 a hair short of 29.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Rows = Vec<Vec<Value>>;

fn ask(g: &Graph, src: &str) -> Result<Rows, String> {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &q, BTreeMap::new()).map(|r| r.rows).map_err(|e| format!("{e:?}"))
}

fn rows(g: &Graph, src: &str) -> Rows {
    ask(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn empty() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

/// The fractions measured: the ends, the usual ones, and four whose product
/// with 100 is not the whole number it is in the reals (0.07, 0.28, 0.29,
/// 0.55 to 0.58).
const FRACTIONS: [&str; 23] = ["0.0", "0.07", "0.1", "0.14", "0.2", "0.25", "0.28", "0.29", "0.3", "0.4", "0.5", "0.55", "0.56", "0.57", "0.58", "0.6", "0.7", "0.75", "0.8", "0.9", "0.95", "0.99", "1.0"];

/// `percentileDisc` over 1..n at each fraction.
const DISC: &[(i64, [i64; 23])] = &[
    (1, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
    (2, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]),
    (3, [1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3]),
    (4, [1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4]),
    (5, [1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5]),
    (7, [1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 6, 6, 7, 7, 7, 7]),
    (10, [1, 1, 1, 2, 2, 3, 3, 3, 3, 4, 5, 6, 6, 6, 6, 6, 7, 8, 8, 9, 10, 10, 10]),
    (20, [1, 2, 2, 3, 4, 5, 6, 6, 6, 8, 10, 11, 12, 12, 12, 12, 14, 15, 16, 18, 19, 20, 20]),
    (100, [1, 8, 10, 15, 20, 25, 29, 29, 30, 40, 50, 56, 57, 57, 58, 60, 70, 75, 80, 90, 95, 99, 100]),
];

/// `percentileCont` over 1..n at each fraction: its text, and its kind (I an
/// integer, F a float) by `valueType`.
const CONT: &[(i64, [&str; 23], &str)] = &[
    (
        1,
        ["1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1"],
        "IIIIIIIIIIIIIIIIIIIIIII",
    ),
    (
        2,
        ["1", "1.0699999999999998", "1.1", "1.1400000000000001", "1.2000000000000002", "1.25", "1.28", "1.29", "1.2999999999999998", "1.4", "1.5", "1.55", "1.56", "1.5699999999999998", "1.58", "1.6", "1.7", "1.75", "1.8", "1.9", "1.95", "1.99", "2"],
        "IFFFFFFFFFFFFFFFFFFFFFI",
    ),
    (
        3,
        ["1", "1.1400000000000001", "1.2000000000000002", "1.28", "1.4", "1.5", "1.56", "1.58", "1.6", "1.8", "2", "2.1", "2.12", "2.1399999999999997", "2.16", "2.2", "2.4", "2.5", "2.6", "2.8000000000000003", "2.9", "2.98", "3"],
        "IFFFFFFFFFIFFFFFFFFFFFI",
    ),
    (
        4,
        ["1", "1.21", "1.3", "1.42", "1.6", "1.75", "1.84", "1.8699999999999999", "1.9", "2.2", "2.5", "2.6500000000000004", "2.68", "2.71", "2.7399999999999998", "2.8", "3.0999999999999996", "3.25", "3.4000000000000004", "3.7", "3.8499999999999996", "3.9699999999999998", "4"],
        "IFFFFFFFFFFFFFFFFFFFFFI",
    ),
    (
        5,
        ["1", "1.28", "1.4", "1.56", "1.8", "2", "2.12", "2.16", "2.2", "2.6", "3", "3.2", "3.24", "3.28", "3.32", "3.4", "3.8", "4", "4.2", "4.6", "4.8", "4.96", "5"],
        "IFFFFIFFFFIFFFFFFIFFFFI",
    ),
    (
        10,
        ["1", "1.6300000000000001", "1.9", "2.2600000000000002", "2.8000000000000003", "3.25", "3.5200000000000005", "3.61", "3.6999999999999997", "4.6", "5.5", "5.95", "6.040000000000001", "6.13", "6.22", "6.3999999999999995", "7.3", "7.75", "8.2", "9.1", "9.549999999999999", "9.91", "10"],
        "IFFFFFFFFFFFFFFFFFFFFFI",
    ),
];

/// One statement of 23 columns: `function(x, fraction)` for each fraction,
/// over `source`.
fn each_fraction(source: &str, of: &str) -> String {
    let columns: Vec<String> = FRACTIONS.iter().enumerate().map(|(i, f)| of.replace("{F}", f) + &format!(" AS c{i}")).collect();
    format!("{source} RETURN {}", columns.join(", "))
}

#[test]
fn percentile_disc_ranks_as_neo4j_measured() {
    let g = empty();
    for (n, want) in DISC {
        let got = rows(&g, &each_fraction(&format!("UNWIND range(1, {n}) AS x"), "percentileDisc(x, {F})"));
        let want: Vec<Value> = want.iter().map(|v| Value::Int(*v)).collect();
        assert_eq!(got, [want], "percentileDisc over 1..{n} at {FRACTIONS:?}");
    }
}

#[test]
fn percentile_cont_answers_and_its_kind_are_as_neo4j_measured() {
    let g = empty();
    for (n, text, kinds) in CONT {
        let source = format!("UNWIND range(1, {n}) AS x");
        let got = rows(&g, &each_fraction(&source, "toString(percentileCont(x, {F}))"));
        let want: Vec<Value> = text.iter().map(|t| Value::Str((*t).into())).collect();
        assert_eq!(got, [want], "percentileCont over 1..{n} at {FRACTIONS:?}");
        let got = rows(&g, &each_fraction(&source, "percentileCont(x, {F})"));
        let kind: String = got[0]
            .iter()
            .map(|v| match v {
                Value::Int(_) => 'I',
                Value::Float(_) => 'F',
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(&kind, kinds, "the kinds of percentileCont over 1..{n} at {FRACTIONS:?}");
    }
}

/// Floats, and integers beside floats: nine fractions, in this order.
#[test]
fn floats_and_mixed_numbers_answer_as_neo4j_measured() {
    let g = empty();
    let fractions = ["0.0", "0.25", "0.33", "0.37", "0.5", "0.61", "0.75", "0.9", "1.0"];
    let texts = |source: &str, function: &str| -> Vec<String> {
        fractions
            .iter()
            .map(|f| match &rows(&g, &format!("{source} RETURN toString({function}(x, {f}))"))[0][0] {
                Value::Str(s) => s.to_string(),
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let kinds = |source: &str, function: &str| -> String {
        fractions
            .iter()
            .map(|f| match &rows(&g, &format!("{source} RETURN {function}(x, {f})"))[0][0] {
                Value::Int(_) => 'I',
                Value::Float(_) => 'F',
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let floats = "UNWIND [0.1, 0.7, 2.3, 11.9] AS x";
    assert_eq!(texts(floats, "percentileCont"), ["0.1", "0.5499999999999999", "0.694", "0.8759999999999997", "1.5", "2.028", "4.7", "9.020000000000001", "11.9"]);
    assert_eq!(texts(floats, "percentileDisc"), ["0.1", "0.1", "0.7", "0.7", "0.7", "2.3", "2.3", "11.9", "11.9"]);
    let mixed = "UNWIND [1, 2.5, 4, 8, 16.5] AS x";
    assert_eq!(texts(mixed, "percentileCont"), ["1", "2.5", "2.98", "3.2199999999999998", "4", "5.76", "8", "13.100000000000001", "16.5"]);
    assert_eq!(kinds(mixed, "percentileCont"), "IFFFIFIFF");
    assert_eq!(texts(mixed, "percentileDisc"), ["1", "2.5", "2.5", "2.5", "4", "8", "8", "16.5", "16.5"]);
    assert_eq!(kinds(mixed, "percentileDisc"), "IFFFIIIFF");
}

/// The single measured lines: rows out of order, no rows, nulls among the
/// rows, integers past 2^53 (sorted as doubles: 2^53 + 1 ties 2^53 and
/// stays before it), an integer for a fraction, DISTINCT, and groups.
#[test]
fn the_other_measured_lines() {
    let g = empty();
    for (statement, want) in [
        (
            "UNWIND [3, 1, 2] AS x RETURN percentileCont(x, 0.0) AS a, percentileCont(x, 0.5) AS b, percentileCont(x, 1.0) AS c, percentileDisc(x, 0.0) AS d, percentileDisc(x, 0.5) AS e, percentileDisc(x, 1.0) AS f",
            "[[Int(1), Int(2), Int(3), Int(1), Int(2), Int(3)]]",
        ),
        ("UNWIND [] AS x RETURN percentileDisc(x, 0.5) AS d, percentileCont(x, 0.5) AS c", "[[Null, Null]]"),
        (
            "UNWIND [null, 3, null, 1] AS x RETURN percentileDisc(x, 0.5) AS d, toString(percentileCont(x, 0.5)) AS c, percentileDisc(x, 1.0) AS top",
            r#"[[Int(1), Str("2.0"), Int(3)]]"#,
        ),
        (
            "UNWIND [9007199254740993, 9007199254740992, 9007199254740995] AS x RETURN toString(percentileDisc(x, 0.5)) AS d, toString(percentileCont(x, 0.5)) AS c, toString(percentileCont(x, 0.25)) AS q",
            r#"[[Str("9007199254740992"), Str("9007199254740992"), Str("9.007199254740992E15")]]"#,
        ),
        ("UNWIND [1, 2, 3] AS x RETURN percentileDisc(x, 1) AS top, percentileDisc(x, 0) AS bottom, percentileCont(x, 1) AS c", "[[Int(3), Int(1), Int(3)]]"),
        (
            "UNWIND [1, 2, 3, 4] AS x RETURN percentileDisc(x, 0.5) AS d, percentileDisc(DISTINCT x, 0.5) AS dd, percentileCont(x, 0.5) AS c",
            "[[Int(2), Int(2), Float(2.5)]]",
        ),
        (
            "UNWIND [1, 1, 1, 4] AS x RETURN percentileDisc(DISTINCT x, 0.5) AS dd, percentileCont(DISTINCT x, 0.5) AS cd, percentileDisc(x, 0.5) AS d",
            "[[Int(1), Float(2.5), Int(1)]]",
        ),
        (
            "UNWIND [1, 2, 3, 4] AS x RETURN x % 2 AS g, percentileDisc(x, 0.5) AS d, percentileCont(x, 0.5) AS c ORDER BY g",
            "[[Int(0), Int(2), Float(3.0)], [Int(1), Int(1), Float(2.0)]]",
        ),
    ] {
        assert_eq!(format!("{:?}", rows(&g, statement)), want, "{statement}");
    }
    // Refused by Neo4j, and here: a fraction outside 0 to 1, and a value
    // that is no number.
    for statement in [
        "UNWIND [1, 2, 3] AS x RETURN percentileDisc(x, 1.5) AS d",
        "UNWIND [1, 2, 3] AS x RETURN percentileCont(x, -0.1) AS d",
        "UNWIND [1, 'a', 3] AS x RETURN percentileDisc(x, 0.5) AS d",
    ] {
        assert!(ask(&g, statement).is_err(), "{statement} is refused");
    }
}

/// KNOWN GAP (ledger L-2269), pinned so that its fix turns this test over.
/// Neo4j answers a fraction that is a grouping key or an outer variable,
/// taking the first row's of each group: the first statement answers [1, 2]
/// there and the second 2. Here both are refused: the fraction is evaluated
/// with no row in scope.
#[test]
fn known_gap_a_fraction_read_from_the_row_is_refused() {
    let g = empty();
    for statement in [
        "UNWIND [0.0, 0.5] AS p UNWIND range(1, 4) AS x WITH p, percentileDisc(x, p) AS d ORDER BY p RETURN collect(d) AS ds",
        "UNWIND [1, 2, 3] AS x WITH 0.5 AS p, x RETURN percentileDisc(x, p) AS d",
    ] {
        let refused = ask(&g, statement).expect_err("a fraction read from the row is answered: turn this pin over (L-2269)");
        assert!(refused.contains("UnknownVar"), "{statement}: refused another way: {refused}");
    }
}

/// The same ranks over stored members, grouped, with the columnar scans and
/// without: each size's median and 90th percentile from the tables.
#[test]
fn stored_members_grouped_answer_from_the_same_tables() {
    let (half, ninety) = (FRACTIONS.iter().position(|f| *f == "0.5").unwrap(), FRACTIONS.iter().position(|f| *f == "0.9").unwrap());
    for columnar in [true, false] {
        let g = empty();
        for (n, _) in DISC {
            rows(&g, &format!("UNWIND range(1, {n}) AS i CREATE (:S {{n: {n}, v: i}})"));
        }
        g.set_columnar_scans(columnar);
        let got = rows(&g, "MATCH (s:S) RETURN s.n AS n, percentileDisc(s.v, 0.5) AS half, percentileDisc(s.v, 0.9) AS ninety ORDER BY n");
        let want: Rows = DISC.iter().map(|(n, t)| vec![Value::Int(*n), Value::Int(t[half]), Value::Int(t[ninety])]).collect();
        assert_eq!(got, want, "percentileDisc grouped by size (columnar scans: {columnar})");
        let got = rows(&g, "MATCH (s:S) WHERE s.n IN [1, 2, 3, 4, 5, 10] RETURN s.n AS n, toString(percentileCont(s.v, 0.5)) AS half, toString(percentileCont(s.v, 0.9)) AS ninety ORDER BY n");
        let want: Rows = CONT.iter().map(|(n, t, _)| vec![Value::Int(*n), Value::Str(t[half].into()), Value::Str(t[ninety].into())]).collect();
        assert_eq!(got, want, "percentileCont grouped by size (columnar scans: {columnar})");
        let got = rows(&g, "MATCH (s:S {n: 10}) RETURN percentileDisc(s.v, 0.5) AS half, percentileCont(s.v, 1.0) AS top, percentileCont(s.v, 0.5) AS between");
        assert_eq!(format!("{got:?}"), "[[Int(5), Int(10), Float(5.5)]]", "one size, ungrouped (columnar scans: {columnar})");
    }
}
