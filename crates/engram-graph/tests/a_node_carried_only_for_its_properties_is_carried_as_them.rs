//! A node a WITH carries only for the properties its RETURN reads is carried
//! as them (ledger L-2320).
//!
//! An application's by-date story ranking, `WITH s, 0.0 AS score ORDER BY
//! s.acornHue DESC, s.chestnutBark ASC LIMIT .. RETURN collect(s.chestnutBark)
//! AS ids`, carried 17,100 surviving stories as nodes for the RETURN to read
//! one property of each: 53.5 ms against Neo4j's 24.6.
//!
//! Held here: the by-date and relevance rankings and a RETURN reading several
//! properties answer what the same statement answers with the node also used
//! whole (`count(s)`, which declines the rewrite), rewritten and with no
//! survivor hydrated as a node; a null carry reads null; and the shapes the
//! rewrite must leave alone are left alone and answer as before.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CARRIED: &str = "interp.a node a WITH carried only for its properties was carried as them";
const HYDRATED: &str = "interp.columnar stage hydrated a bare node for a survivor";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 2,000 stories, one in ten stale, one in nine without an urgency score.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (s:Brook {chestnutBark: 's-' + toString(i), \
         status: CASE WHEN i % 10 = 0 THEN 'stale' WHEN i % 3 = 0 THEN 'developing' ELSE 'active' END, \
         acornHue: '2026-11-' + toString(10 + i % 3) + 'T' + CASE WHEN i % 24 < 10 THEN '0' ELSE '' END + toString(i % 24) + ':00:00Z', \
         relevanceScore: toFloat(i % 89) / 88.0}) \
         WITH s, i FOREACH (_ IN CASE WHEN i % 9 = 0 THEN [] ELSE [1] END | SET s.chestnutKnot = toFloat(i % 101) / 100.0)",
    );
    g
}

const HEAD: &str = "MATCH (s:Brook) WHERE s.status IN ['active', 'developing'] AND true";
const REC: &str = "CASE WHEN s.acornHue IS NULL THEN 0.0 ELSE exp(-((toFloat(1794571200000) - datetime(s.acornHue).epochMillis) / 3600000.0) / 48.0) END";

/// THE RANKINGS AND A RETURN OF SEVERAL PROPERTIES: rewritten, no survivor
/// hydrated, and the answer the node-carrying form gives.
#[test]
fn the_rankings_carry_their_stories_as_properties() {
    let g = estate();
    for (with, ret) in [
        ("WITH s, 0.0 AS score ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT toInteger(25000)", "RETURN collect(s.chestnutBark) AS ids"),
        (
            &format!("WITH s, coalesce(s.chestnutKnot, s.relevanceScore, 0.0) * ({REC}) AS score ORDER BY score DESC, s.chestnutBark ASC LIMIT toInteger(25000)") as &str,
            "RETURN collect(s.chestnutBark) AS ids",
        ),
        (
            "WITH s ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT 700",
            "RETURN collect(s.chestnutBark) AS ids, max(s.acornHue) AS last, count(s.chestnutKnot) AS scored, sum(s.relevanceScore) + 1 AS total",
        ),
    ] {
        let src = format!("{HEAD} {with} {ret}");
        // `count(s) AS whole` uses the node whole: the rewrite declines.
        let oracle = format!("{HEAD} {with} {ret}, count(s) AS whole");
        let (want, oc) = counted(&g, &oracle);
        let (got, c) = counted(&g, &src);
        assert_eq!(count(&oc, CARRIED), 0, "{oracle}");
        let want_cols: Vec<Vec<Value>> = want.iter().map(|r| r[..r.len() - 1].to_vec()).collect();
        assert_eq!(got, want_cols, "{src}");
        assert_eq!(count(&c, CARRIED), 1, "{src}: {c:#?}");
        assert_eq!(count(&c, HYDRATED), 0, "{src}: {c:#?}");
    }
}

/// A VALUE THAT IS NO ENTITY is not carried as its properties: `v.p` fails on
/// an integer, and the RETURN never read it of a row the LIMIT dropped
/// (the security session's reading).
#[test]
fn a_value_that_is_no_entity_is_left_alone() {
    let g = estate();
    // The WITH's own ORDER BY would read `.p` of every row; a LIMIT alone
    // keeps the map, the RETURN reads `.p` of it only.
    let src = "UNWIND [{p: 2}, 1] AS v WITH v LIMIT 1 RETURN count(v.p) AS n";
    let (got, c) = counted(&g, src);
    assert_eq!(got, [vec![Value::Int(1)]]);
    assert_eq!(count(&c, CARRIED), 0, "{c:#?}");
    let src = "MATCH (s:Brook) WITH s.chestnutBark AS s ORDER BY s DESC LIMIT 2 RETURN collect(s) AS ids";
    let (_, c) = counted(&g, src);
    assert_eq!(count(&c, CARRIED), 0, "a value renamed to the node's name: {c:#?}");
    let src = "MATCH (v:Brook) WITH *, v.chestnutBark AS v ORDER BY v LIMIT 1 RETURN count(v) AS n";
    let (got, c) = counted(&g, src);
    assert_eq!(got, [vec![Value::Int(1)]]);
    assert_eq!(count(&c, CARRIED), 0, "a star WITH renaming a value to the node's name: {c:#?}");
}

/// A NULL CARRY reads null, as the node's property would.
#[test]
fn a_null_carry_reads_null() {
    let g = estate();
    let src = "OPTIONAL MATCH (s:Nobody) WITH s ORDER BY s.x LIMIT 3 RETURN collect(s.x) AS xs, count(s.x) AS n";
    let (got, c) = counted(&g, src);
    assert_eq!(got, [vec![Value::List(vec![].into()), Value::Int(0)]]);
    assert_eq!(count(&c, CARRIED), 1, "{c:#?}");
}

/// WHAT IT MUST LEAVE ALONE: the node returned whole, its labels, an
/// unaliased item, a DISTINCT WITH, a WITH's WHERE, an EXISTS naming it; each
/// answers as the node-carrying form does.
#[test]
fn the_shapes_it_must_leave_alone_are_left_alone() {
    let g = estate();
    let with = "WITH s ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT 20";
    for src in [
        format!("{HEAD} {with} RETURN collect(s) AS ss"),
        format!("{HEAD} {with} RETURN collect(labels(s)) AS ls"),
        format!("{HEAD} {with} RETURN s.chestnutBark ORDER BY s.chestnutBark"),
        format!("{HEAD} WITH DISTINCT s ORDER BY s.acornHue DESC, s.chestnutBark ASC LIMIT 20 RETURN collect(s.chestnutBark) AS ids"),
        format!("{HEAD} WITH s, s.chestnutBark AS id WHERE id < 's-5' RETURN collect(s.chestnutBark) AS ids"),
        format!("{HEAD} {with} RETURN collect(CASE WHEN EXISTS {{ (s)--() }} THEN s.chestnutBark END) AS ids"),
    ] {
        let (_, c) = counted(&g, &src);
        assert_eq!(count(&c, CARRIED), 0, "{src}: {c:#?}");
    }
}
