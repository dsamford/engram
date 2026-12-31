//! `sum()` and `avg()` over durations: each part added by itself, the mean
//! divided as `/` divides a duration. The answer is the same on one thread and
//! on the workers, over stored values and over values made by the statement,
//! and a number among durations is refused wherever it stands.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

fn run(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("`{src}`: {e}"));
    run_query(g, &q, BTreeMap::new())
        .map(|r| r.rows)
        .map_err(|e| e.to_string())
}

/// `src` on one thread and on four workers: one answer, or one refusal.
fn both(g: &Graph, src: &str) -> Result<Vec<Vec<Value>>, String> {
    g.set_exec(None);
    let serial = run(g, src);
    g.set_exec(Some(Arc::new(TestExec(4))));
    g.set_parallel_min_rows(2);
    let workers = run(g, src);
    g.set_exec(None);
    assert_eq!(workers, serial, "the workers' answer to `{src}`");
    serial
}

fn same(g: &Graph, src: &str, want: &str) {
    assert_eq!(both(g, src), run(g, want), "`{src}`");
    assert!(run(g, want).is_ok(), "`{want}`");
}

/// Twelve trips of three kinds, `took` a duration on nine of them, and
/// `odd` a duration on all but the last, which holds a number.
fn trips() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "UNWIND range(1, 12) AS i \
         CREATE (t:Trip {i: i, kind: i % 3, odd: CASE WHEN i < 12 THEN duration({days: i}) ELSE i END}) \
         SET t.took = CASE WHEN i % 4 = 0 THEN null ELSE duration({months: i, minutes: 50, nanoseconds: 600000000}) END",
    )
    .expect("the trips");
    let _ = g.warm();
    g
}

#[test]
fn the_parts_are_added_each_by_itself() {
    let g = trips();
    for (list, sum, avg) in [
        (
            "['P1M', 'P40D', 'PT25H']",
            "P1M40DT25H",
            "duration('P1M40DT25H') / 3",
        ),
        ("['PT0.6S', 'PT0.6S']", "PT1.2S", "duration('PT0.6S')"),
        ("['P1D', 'P-1D']", "PT0S", "duration('PT0S')"),
        (
            "['P2Y3M4DT5H6M7.89S']",
            "P2Y3M4DT5H6M7.89S",
            "duration('P2Y3M4DT5H6M7.89S')",
        ),
        ("['P49M', 'P0M']", "P49M", "duration('P49M') / 2"),
    ] {
        same(
            &g,
            &format!("UNWIND {list} AS s WITH duration(s) AS d RETURN sum(d) AS s, avg(d) AS a"),
            &format!("RETURN duration('{sum}') AS s, {avg} AS a"),
        );
    }
    // Forty-nine of one duration have it for their mean, to the last part.
    same(
        &g,
        "UNWIND range(1, 49) AS i RETURN avg(duration('P1M1DT1S')) AS a",
        "RETURN duration('P1M1DT1S') AS a",
    );
}

/// Every road folds through one accumulator (`SiteAcc`) or, for values already
/// gathered, `fold_aggregate_values`: no lane sums a stored column by itself.
/// Without the lead the statement is the columnar aggregate's; with it, the
/// columnar stage's, whose workers each fold a share.
#[test]
fn stored_ones_are_folded_alike_on_every_road() {
    let g = trips();
    let took = "duration({months: 54, minutes: 450, nanoseconds: 5400000000})";
    for lead in ["", "WITH 1 AS one "] {
        same(
            &g,
            &format!(
                "{lead}MATCH (t:Trip) RETURN sum(t.took) AS s, avg(t.took) AS a, count(t.took) AS n"
            ),
            &format!("RETURN {took} AS s, {took} / 9 AS a, 9 AS n"),
        );
        same(
            &g,
            &format!("{lead}MATCH (t:Trip) WITH sum(t.took) AS s, count(*) AS n RETURN s, n"),
            &format!("RETURN {took} AS s, 12 AS n"),
        );
        // By group, beside sums of numbers, and paged by another key.
        same(
            &g,
            &format!(
                "{lead}MATCH (t:Trip) WITH t.kind AS k, sum(t.took) AS s, sum(t.i) AS n RETURN k, s.months AS m, n ORDER BY k"
            ),
            "UNWIND [[0, 18, 30], [1, 18, 22], [2, 18, 26]] AS p RETURN p[0] AS k, p[1] AS m, p[2] AS n",
        );
        same(
            &g,
            &format!(
                "{lead}MATCH (t:Trip) WITH t.kind AS k, sum(t.took) AS s RETURN k, s.months AS m ORDER BY k DESC LIMIT 1"
            ),
            "RETURN 2 AS k, 18 AS m",
        );
        // One of each, however often it comes.
        same(
            &g,
            &format!(
                "{lead}MATCH (t:Trip) WITH duration({{days: t.i % 2 + 1}}) AS d RETURN sum(DISTINCT d) AS s, avg(DISTINCT d) AS a"
            ),
            "RETURN duration('P3D') AS s, duration('P1DT12H') AS a",
        );
    }
    // Two OPTIONAL MATCHes side by side, each aggregated by itself.
    same(
        &g,
        "MATCH (a:Trip {i: 1}) OPTIONAL MATCH (b:Trip {kind: 1}) OPTIONAL MATCH (c:Trip {kind: 2}) \
         RETURN sum(DISTINCT b.took) AS b, avg(DISTINCT c.took) AS c, sum(DISTINCT c.i) AS n",
        "MATCH (b:Trip {kind: 1}) WITH sum(b.took) AS b MATCH (c:Trip {kind: 2}) RETURN b, avg(c.took) AS c, sum(c.i) AS n",
    );
}

/// Of none there is the 0 a sum always was, and no mean.
#[test]
fn of_none_there_is_zero_and_null() {
    let g = trips();
    same(
        &g,
        "MATCH (t:Nowhere) RETURN sum(t.took) AS s, avg(t.took) AS a",
        "RETURN 0 AS s, null AS a",
    );
    same(
        &g,
        "MATCH (t:Trip {i: 4}) RETURN sum(t.took) AS s, avg(t.took) AS a",
        "RETURN 0 AS s, null AS a",
    );
}

#[test]
fn a_number_among_them_is_refused_wherever_it_stands() {
    let g = trips();
    for name in ["sum", "avg"] {
        for distinct in ["", "DISTINCT "] {
            for list in [
                "[duration('P1D'), 1]",
                "[1, duration('P1D')]",
                "[0, duration('P1D')]",
                "[0.0, duration('P1D')]",
                "[null, duration('P1D'), null, 0]",
            ] {
                let src = format!("UNWIND {list} AS d RETURN {name}({distinct}d) AS s");
                let words = both(&g, &src).expect_err(&src);
                assert!(
                    words.contains(&format!("{name}() over")) && words.contains("duration"),
                    "`{src}`: {words}"
                );
            }
            for lead in ["", "WITH 1 AS one "] {
                let src =
                    format!("{lead}MATCH (t:Trip) WITH {name}({distinct}t.odd) AS s RETURN s");
                let words = both(&g, &src).expect_err(&src);
                assert!(words.contains("duration"), "`{src}`: {words}");
            }
        }
        let src =
            format!("UNWIND [duration('P1D'), date('2026-01-01')] AS d RETURN {name}(d) AS s");
        both(&g, &src).expect_err(&src);
    }
}

/// A total no duration holds is refused, as an integer's is. The most days one
/// holds are those whose seconds 64 bits hold: a duration of more is refused
/// where it is made, before there is a sum.
#[test]
fn a_total_past_the_greatest_is_refused() {
    const MOST_DAYS: i64 = i64::MAX / 86_400;
    let g = trips();
    for name in ["sum", "avg"] {
        let src = format!("UNWIND [{MOST_DAYS}, 1] AS n RETURN {name}(duration({{days: n}})) AS s");
        let words = both(&g, &src).expect_err(&src);
        assert!(words.to_lowercase().contains("overflow"), "{words}");
    }
    same(
        &g,
        &format!("UNWIND [{}, 1] AS n RETURN sum(duration({{days: n}})) AS s", MOST_DAYS - 1),
        &format!("RETURN duration({{days: {MOST_DAYS}}}) AS s"),
    );
}
