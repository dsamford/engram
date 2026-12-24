//! A stage folds the statement's concluding aggregating RETURN over its
//! rows, as it folds an aggregating WITH (ledger L-2322).
//!
//! An application's by-date story ranking ends `RETURN collect(s.chestnutBark) AS
//! ids` after its ordered, paged WITH; the stage took each of its 17,100 rows
//! into the general projector as a `Row`, 21 ms of its 35 against Neo4j's
//! 24.6.
//!
//! Held here: the ranking, a grouped RETURN ordered and paged, an unaliased
//! item, an empty stage and a RETURN DISTINCT each answer what the general
//! path answers (a non-aggregating `WITH` placed between the stage and the
//! RETURN, which nothing fuses), columns included; the folds are counted
//! where they apply and not where they do not.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const FOLDED: &str = "interp.columnar stage folded the statement's concluding aggregating RETURN";

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 2,000 stories, one in ten stale.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (:Brook {chestnutBark: 's-' + toString(i), \
         status: CASE WHEN i % 10 = 0 THEN 'stale' WHEN i % 3 = 0 THEN 'developing' ELSE 'active' END, \
         acornHue: '2026-11-' + toString(10 + i % 3) + 'T' + CASE WHEN i % 24 < 10 THEN '0' ELSE '' END + toString(i % 24) + ':00:00Z'})",
    );
    g
}

const HEAD: &str = "MATCH (s:Brook) WHERE s.status IN ['active', 'developing'] AND true";

/// Each statement against the general path's answer: the same statement
/// with `WITH *` before its RETURN, which no fold takes.
#[test]
fn a_concluding_aggregating_return_is_folded_and_answers_as_the_general_path() {
    let g = estate();
    for (with, ret, folded) in [
        (
            "WITH s, 0.0 AS score ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT toInteger(25000)",
            "RETURN collect(s.chestnutBark) AS ids",
            1,
        ),
        (
            "WITH s.status AS st, s.chestnutBark AS x ORDER BY x DESC LIMIT 700",
            "RETURN st, count(*) AS n, min(x) AS lo, max(x) AS hi ORDER BY n DESC, st LIMIT 1",
            1,
        ),
        ("WITH s.chestnutBark AS x ORDER BY x LIMIT 30", "RETURN count(x), min(x)", 1),
        // An aggregate inside an expression is not one the fold takes.
        ("WITH s.chestnutBark AS x ORDER BY x LIMIT 30", "RETURN count(x), collect(x)[0]", 0),
        ("WITH s.chestnutBark AS x ORDER BY x SKIP 5000 LIMIT 30", "RETURN count(x) AS n, collect(x) AS xs", 1),
        ("WITH s.status AS st ORDER BY st LIMIT 900", "RETURN DISTINCT count(st) AS n", 0),
    ] {
        let src = format!("{HEAD} {with} {ret}");
        let general = format!("{HEAD} {with} WITH * {ret}");
        let (want, gc) = counted(&g, &general);
        let (got, c) = counted(&g, &src);
        assert_eq!(count(&gc, FOLDED), 0, "{general}");
        assert_eq!(got.columns, want.columns, "{src}");
        assert_eq!(got.rows, want.rows, "{src}");
        assert_eq!(count(&c, FOLDED), folded, "{src}: {c:#?}");
    }
}

/// THE RANKING'S ANSWER: every active or developing story, newest first,
/// ties by id.
#[test]
fn the_ranking_is_newest_first() {
    let g = estate();
    let (got, _) = counted(
        &g,
        &format!("{HEAD} WITH s, 0.0 AS score ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT 3 RETURN collect(s.chestnutBark) AS ids"),
    );
    assert_eq!(got.columns, vec!["ids".to_string()]);
    // The newest are day 12 at 23:00, i ≡ 23 (mod 24), all active; the
    // first three of them by id as strings.
    let ids = vec![Value::Str("s-1007".into()), Value::Str("s-1031".into()), Value::Str("s-1055".into())];
    assert_eq!(got.rows, vec![vec![Value::List(ids.into())]]);
}
