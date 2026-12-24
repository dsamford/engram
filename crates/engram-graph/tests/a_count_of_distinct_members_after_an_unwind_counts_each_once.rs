//! `count(DISTINCT a)` after an UNWIND of a list on the scanned node counts
//! each member once (ledger L-2412). The columnar stage counted members as
//! rows (fix 86's `count(*)`), and an UNWIND gives a member a row per
//! element: a list naming a value twice counted its member twice under that
//! value, and a count not keyed by the element counted every element. The
//! stage now leaves the call as written after an UNWIND, the lane declines,
//! and the general path counts the members.
//!
//! Every answer is checked against counts made in the test from the data it
//! wrote, and against the same statement with the columnar paths off.

use std::collections::{BTreeMap, BTreeSet};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const STARRED: &str = "interp.columnar count distinct of the scanned variable counted its members";

/// The members past the window (`x >= 100`).
const WINDOW: &str = "MATCH (a:A) WHERE a.x >= 100";

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| rows(g, src));
    (r, trace.counters().clone())
}

fn general(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    g.set_columnar_scans(false);
    let r = rows(g, src);
    g.set_columnar_scans(true);
    r
}

/// Member `i`'s list: a third name one value twice and a second once, a
/// third name one value, a third have none.
fn tags(i: i64) -> Vec<String> {
    match i % 3 {
        0 => vec![format!("t{}", i % 5), format!("t{}", i % 5), format!("t{}", (i + 1) % 5)],
        1 => vec![format!("t{}", i % 5)],
        _ => Vec::new(),
    }
}

/// 3,000 `:A`, `x` from 0, each with its `tags`.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..3000i64 {
        let mut m = BTreeMap::new();
        m.insert("x".to_string(), Value::Int(i));
        let t = tags(i);
        if !t.is_empty() {
            m.insert("tags".to_string(), Value::List(t.into_iter().map(Value::Str).collect::<Vec<_>>().into()));
        }
        g.create_node(&["A".into()], &m).expect("node");
    }
    g
}

/// Per value, the members past the window whose list names it.
fn members_per_value() -> BTreeMap<String, i64> {
    let mut per: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for i in 100..3000i64 {
        for t in tags(i) {
            per.entry(t).or_default().insert(i);
        }
    }
    per.into_iter().map(|(t, m)| (t, i64::try_from(m.len()).expect("count"))).collect()
}

/// The members past the window with a list.
fn members_with_a_list() -> i64 {
    (100..3000i64).filter(|i| !tags(*i).is_empty()).count().try_into().expect("count")
}

/// Per parity of `x`, the members past the window with a list.
fn members_with_a_list_per_parity() -> Vec<Vec<Value>> {
    (0..2i64)
        .map(|k| {
            let n = (100..3000i64).filter(|i| i % 2 == k && !tags(*i).is_empty()).count();
            vec![Value::Int(k), Value::Int(n.try_into().expect("count"))]
        })
        .collect()
}

/// KEYED BY THE ELEMENT, a member whose list names a value twice is counted
/// once under it, the count alone or inside an item; KEYED BY ANOTHER
/// VALUE, a member whose list holds three elements is counted once under
/// its key; UNKEYED, each member with a list is counted once; and the form
/// that aggregates in a WITH and filters after it, the same.
#[test]
fn a_count_of_distinct_members_after_an_unwind_counts_each_once() {
    let g = graph();
    let per = members_per_value();
    let keyed_want: Vec<Vec<Value>> =
        per.iter().map(|(t, n)| vec![Value::Str(t.clone()), Value::Int(*n)]).collect();
    let halved: Vec<Vec<Value>> = per
        .iter()
        .map(|(t, n)| vec![Value::Str(t.clone()), Value::Float(f64::from(u32::try_from(*n).expect("count")) / 2.0)])
        .collect();
    let cases = [
        (
            format!("{WINDOW} UNWIND coalesce(a.tags, []) AS t RETURN t AS key, count(DISTINCT a) AS n ORDER BY key"),
            keyed_want.clone(),
        ),
        (
            format!(
                "{WINDOW} UNWIND coalesce(a.tags, []) AS t RETURN t AS key, count(DISTINCT a) * 1 AS n ORDER BY key"
            ),
            keyed_want.clone(),
        ),
        (
            format!(
                "{WINDOW} UNWIND coalesce(a.tags, []) AS t \
                 RETURN t AS key, toFloat(count(DISTINCT a)) / 2.0 AS n ORDER BY key"
            ),
            halved,
        ),
        (
            format!("{WINDOW} UNWIND coalesce(a.tags, []) AS t RETURN a.x % 2 AS k, count(DISTINCT a) AS n ORDER BY k"),
            members_with_a_list_per_parity(),
        ),
        (
            format!("{WINDOW} UNWIND coalesce(a.tags, []) AS t RETURN count(DISTINCT a) AS n"),
            vec![vec![Value::Int(members_with_a_list())]],
        ),
        (
            format!(
                "{WINDOW} UNWIND coalesce(a.tags, []) AS t WITH t, count(DISTINCT a) AS n WHERE t <> '' \
                 RETURN t AS key, n ORDER BY key"
            ),
            keyed_want,
        ),
    ];
    for (src, want) in cases {
        assert_eq!(general(&g, &src), want, "the general path, `{src}`");
        let _ = rows(&g, &src);
        let (got, c) = traced(&g, &src);
        assert_eq!(got, want, "`{src}`: {c:?}");
        assert_eq!(c.get(STARRED).copied().unwrap_or(0), 0, "`{src}`: {c:?}");
    }
}

/// CONTROL: with no UNWIND a member is one row, and `count(DISTINCT a)` is
/// still counted as the members, aggregated at once or after a WITH that
/// carries the member on (fix 86).
#[test]
fn b_with_no_unwind_the_members_are_still_counted_as_rows() {
    let g = graph();
    let want: Vec<Vec<Value>> = (0..7i64)
        .map(|k| vec![Value::Int(k), Value::Int((100..3000i64).filter(|i| i % 7 == k).count().try_into().expect("n"))])
        .collect();
    for src in [
        format!("{WINDOW} WITH a.x % 7 AS k, count(DISTINCT a) AS n RETURN k, n ORDER BY k"),
        format!("{WINDOW} WITH a, a.x % 7 AS k RETURN k, count(DISTINCT a) AS n ORDER BY k"),
    ] {
        assert_eq!(general(&g, &src), want, "the general path, `{src}`");
        let _ = rows(&g, &src);
        let (got, c) = traced(&g, &src);
        assert_eq!(got, want, "`{src}`: {c:?}");
        assert_eq!(c.get(STARRED).copied().unwrap_or(0), 1, "`{src}`: {c:?}");
    }
}
