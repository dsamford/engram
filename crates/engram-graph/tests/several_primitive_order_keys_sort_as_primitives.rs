//! An ORDER BY of several keys, each an integer in every row or a string in
//! every row, sorts them as integers and strings (ledger L-2323).
//!
//! Held here: two string keys (the by-date story ranking's), a string and an
//! integer, three keys with full ties among them, each over a stage's own
//! keys and over its projected columns, give the order the general
//! comparator gives (the same statement with one more key that is a list in
//! every row, which keeps the comparator, and equal in every row, so the
//! order is the same); a key with a null in it keeps the comparator.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const TYPED: &str = "interp.columnar order sorted several primitive keys";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 2,000 stories: 72 distinct times, three statuses, a rank of 7 values;
/// one in 50 has no rank.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    counted(
        &g,
        "UNWIND range(0, 1999) AS i CREATE (s:Brook {chestnutBark: 's-' + toString(i), \
         status: CASE WHEN i % 10 = 0 THEN 'stale' WHEN i % 3 = 0 THEN 'developing' ELSE 'active' END, \
         acornHue: '2026-11-' + toString(10 + i % 3) + 'T' + CASE WHEN i % 24 < 10 THEN '0' ELSE '' END + toString(i % 24) + ':00:00Z'}) \
         WITH s, i FOREACH (_ IN CASE WHEN i % 50 = 7 THEN [] ELSE [1] END | SET s.rank = i % 7)",
    );
    g
}

const HEAD: &str = "MATCH (s:Brook) WHERE s.status IN ['active', 'developing'] AND true";

#[test]
fn several_primitive_keys_sort_as_the_comparator_sorts() {
    let g = estate();
    for (with, keys, ret) in [
        // The stage's own keys: properties of the scanned node.
        ("WITH s, 0.0 AS score", "s.acornHue DESC, s.chestnutBark ASC", "RETURN collect(s.chestnutBark) AS ids"),
        ("WITH s, 0.0 AS score", "s.status ASC, s.acornHue DESC", "RETURN collect(s.chestnutBark) AS ids"),
        // Projected columns.
        ("WITH s.chestnutBark AS x, s.acornHue AS u, s.status AS st", "u DESC, x ASC", "RETURN collect(x) AS ids"),
        ("WITH s.chestnutBark AS x, s.acornHue AS u, s.status AS st", "st DESC, u ASC", "RETURN collect(x) AS ids"),
        ("WITH s.chestnutBark AS x, size(s.chestnutBark) AS n, s.status AS st", "n DESC, x DESC", "RETURN collect(x) AS ids"),
    ] {
        let src = format!("{HEAD} {with} ORDER BY {keys} LIMIT 25000 {ret}");
        let general = format!("{HEAD} {with} ORDER BY {keys}, [1] ASC LIMIT 25000 {ret}");
        let (want, gc) = counted(&g, &general);
        let (got, c) = counted(&g, &src);
        assert_eq!(count(&gc, TYPED), 0, "{general}: {gc:#?}");
        assert_eq!(got, want, "{src}");
        assert_eq!(count(&c, TYPED), 1, "{src}: {c:#?}");
    }
}

/// A KEY WITH A NULL in it keeps the comparator, and sorts its null last
/// ascending.
#[test]
fn a_key_with_a_null_keeps_the_comparator() {
    let g = estate();
    // `collect` drops a null: each rank goes in as a one-element list.
    let src = format!("{HEAD} WITH s, 0.0 AS score ORDER BY s.rank ASC, s.chestnutBark ASC LIMIT 25000 RETURN collect([s.rank]) AS ranks");
    let (got, c) = counted(&g, &src);
    assert_eq!(count(&c, TYPED), 0, "{c:#?}");
    let [row] = got.as_slice() else { panic!("{got:?}") };
    let Value::List(ranks) = &row[0] else { panic!("{row:?}") };
    let ranks: Vec<&Value> = ranks.iter().collect();
    assert_eq!(ranks.last(), Some(&&Value::List(vec![Value::Null].into())), "a null sorts last ascending");
    assert_eq!(ranks.first(), Some(&&Value::List(vec![Value::Int(0)].into())));
}
