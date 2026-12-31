//! A path whose far end the WHERE names by `elementId()` or `id()` is walked
//! from that end (ledger L-2730): `MATCH (a:L)-[:T]->(b:M) WHERE elementId(b)
//! = $x` was walked from every `:L`, on a graph with imported identities
//! always, where no other plan can say an imported node's id.
//!
//! The oracle is the same statement with the selective-anchor lever off, which
//! keeps the written direction.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const TURNED: &str = "interp.path driven from the end its WHERE names by id";
const READ_WHOLE: &str = "graph.nodes materialised in full";
const STOPPED: &str = "interp.parallel aggregation worker stopped: its path was turned round";
const SPLIT: &str = "interp.stage aggregated its seed shares on the workers";

type Params = [(&'static str, Value)];
/// Rows in one order, or the refusal.
type Sorted = Result<Vec<String>, String>;

fn traced(g: &Graph, q: &str, params: &Params) -> (Sorted, BTreeMap<String, u64>) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let params = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    let (rows, trace) = engram_observe::with_trace(|| run_query(g, &parsed, params));
    let rows = rows.map_err(|e| format!("{e:?}")).map(|r| {
        let mut out: Vec<String> = r.rows.iter().map(|r| format!("{r:?}")).collect();
        out.sort();
        out
    });
    (rows, trace.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// The statement as it is planned and as written, and what the first counted.
fn both(g: &Graph, q: &str, params: &Params) -> (Sorted, Sorted, BTreeMap<String, u64>) {
    let (rows, c) = traced(g, q, params);
    g.set_selective_anchor(false);
    let (written, off) = traced(g, q, params);
    g.set_selective_anchor(true);
    assert_eq!(count(&off, TURNED), 0, "`{q}` was turned with the lever off");
    (rows, written, c)
}

/// 100 `:L` and 20 `:M`, `L` i pointing at the `M` i, i + 1 and i + 2 round
/// twenty; two `:N` that point at them too, and each `M` at the next. `L` 1
/// and 21 point at a `:D`. The params name `M` 1 (`x`, and `i` its own id),
/// a list of it, 2 and a node that isn't, all the `M`, an `L`, and nobody.
fn graph(imported: bool) -> (Graph, Vec<(&'static str, Value)>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str, k: i64| {
        let m = BTreeMap::from([("k".to_string(), Value::Int(k)), ("ref".to_string(), Value::Str("4:x:1".into()))]);
        g.create_node(&[label.to_string()], &m).expect("node")
    };
    let rel = |a: u64, t: &str, b: u64, p: i64| {
        let m = BTreeMap::from([("p".to_string(), Value::Int(p))]);
        g.create_rel(a, t, b, &m).expect("relationship");
    };
    let starts: Vec<u64> = (0..100).map(|k| node("L", k)).collect();
    let ends: Vec<u64> = (0..20).map(|k| node("M", 1_000 + k)).collect();
    let others = [node("N", 2_000), node("N", 2_001)];
    let d = node("D", 1);
    for (i, a) in starts.iter().enumerate() {
        for step in 0..3 {
            rel(*a, "T", ends[(i + step) % 20], (10 * i + step) as i64);
        }
    }
    for (i, b) in ends.iter().enumerate() {
        rel(others[i % 2], "T", *b, 5_000 + i as i64);
        rel(*b, "T", ends[(i + 1) % 20], 6_000 + i as i64);
    }
    rel(starts[1], "S", d, 1);
    rel(starts[21], "S", d, 2);
    let index = parse_any("CREATE INDEX d_k FOR (n:D) ON (n.k)").expect("parse the index");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    let name = |n: u64, i: usize| {
        if !imported {
            return Value::Str(format!("n:{n}"));
        }
        g.adopt_identity(n, &format!("4:x:{i}")).expect("adopt");
        Value::Str(format!("4:x:{i}"))
    };
    let named: Vec<Value> = ends.iter().enumerate().map(|(i, n)| name(*n, i)).collect();
    let start = name(starts[7], 700);
    let few = vec![named[1].clone(), named[2].clone(), Value::Str("4:none:1".into()), named[1].clone()];
    let params = vec![
        ("x", named[1].clone()),
        ("i", Value::Int(ends[1] as i64)),
        ("xs", Value::List(few.into())),
        ("all", Value::List(named.into())),
        ("start", start),
        ("nobody", Value::Str("4:none:1".into())),
        ("null", Value::Null),
    ];
    if !imported {
        // The other plans leave it to the general one, whose walk this is.
        g.set_columnar_scans(false);
    }
    (g, params)
}

/// An end named by its id, however it is said, over the shapes that ask it.
#[test]
fn an_end_named_by_id_answers_as_written() {
    for imported in [false, true] {
        let (g, params) = graph(imported);
        for (what, q, some) in [
            ("equal", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k AS k", true),
            ("equal, the other way", "MATCH (a:L)-[:T]->(b:M) WHERE $x = elementId(b) RETURN a.k AS k", true),
            ("by id()", "MATCH (a:L)-[:T]->(b:M) WHERE id(b) = $i RETURN a.k AS k", true),
            ("in a list", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) IN $xs RETURN a.k AS k, b.k AS j", true),
            ("with more asked", "MATCH (a:L)-[r:T]->(b:M) WHERE elementId(b) = $x AND a.k > 40 AND r.p <> 410 RETURN a.k AS k, r.p AS p", true),
            ("counted", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN count(*) AS n", true),
            ("a page in an order", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k AS k ORDER BY k LIMIT 3", true),
            ("a start of any label", "MATCH (a)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k AS k", true),
            ("either way", "MATCH (a:M)-[:T]-(b:M) WHERE elementId(b) = $x RETURN a.k AS k", true),
            ("two hops", "MATCH (a:L)-[:T]->(m:M)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k AS k, m.k AS m", true),
            ("a named path", "MATCH p = (a:L)-[:T*1..2]->(b:M) WHERE elementId(b) = $x RETURN [n IN nodes(p) | n.k] AS ks, [r IN relationships(p) | r.p] AS ps", true),
            ("a named path, some", "MATCH p = (a:L)-[:T*1..2]->(b:M) WHERE elementId(b) = $x AND nodes(p)[0].k < 9 RETURN [n IN nodes(p) | n.k] AS ks LIMIT 100000", true),
            ("another label's node", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $start RETURN a.k AS k", false),
            ("nobody", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $nobody RETURN a.k AS k", false),
            ("a null", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $null RETURN a.k AS k", false),
            ("optional", "OPTIONAL MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN a.k AS k", true),
            ("optional, nobody", "OPTIONAL MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $nobody RETURN a.k AS k", true),
        ] {
            let (rows, written, c) = both(&g, q, &params);
            assert_eq!(rows, written, "{what}: turned and as written answer apart, imported {imported}: `{q}`");
            assert_eq!(rows.is_ok_and(|r| !r.is_empty()), some, "{what}, imported {imported}: `{q}`");
            // id() is the lanes' own to answer, on an imported graph too: they take the
            // statement before any path is walked.
            let turned = u64::from(!(imported && what == "by id()"));
            assert_eq!(count(&c, TURNED), turned, "{what}: turned or not, imported {imported}: `{q}`");
        }
    }
}

/// The start's own seeks, an end's id the path gives itself, a choice between
/// two ends' conditions and a long list keep the written direction.
#[test]
fn what_keeps_the_written_direction_answers_as_it_did() {
    for imported in [false, true] {
        let (g, params) = graph(imported);
        for (what, q) in [
            ("both ends", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(a) = $start AND elementId(b) IN $all RETURN b.k AS k"),
            ("a value of the start's", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = a.ref OR a.k = 3 RETURN a.k AS k, b.k AS j"),
            ("one or the other", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x OR a.k = 1 RETURN a.k AS k, b.k AS j"),
            ("a long list", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) IN $all RETURN a.k AS k, b.k AS j"),
            ("an existence test", "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = $x AND (a)-[:S]->(:D {k: 1}) RETURN a.k AS k"),
        ] {
            let (rows, written, c) = both(&g, q, &params);
            assert_eq!(count(&c, TURNED), 0, "{what} was turned, imported {imported}: `{q}`");
            assert_eq!(rows, written, "{what}: turned and as written answer apart, imported {imported}: `{q}`");
            assert!(rows.is_ok_and(|r| !r.is_empty()), "{what}: finds rows, imported {imported}: `{q}`");
        }
        // A value the path has yet to bind is never looked up.
        let q = "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) = a.ref RETURN a.k AS k";
        let (rows, written, c) = both(&g, q, &params);
        assert_eq!((rows, count(&c, TURNED)), (written, 0), "imported {imported}: `{q}`");
    }
}

/// The sought node is read, and what points at it; not the starts.
#[test]
fn only_what_is_about_the_named_end_is_read() {
    let (g, params) = graph(true);
    let q = "MATCH p = (a:L)-[:T]->(b:M) WHERE elementId(b) = $x RETURN [n IN nodes(p) | n.k] AS ks";
    let (rows, written, c) = both(&g, q, &params);
    assert_eq!(rows, written);
    let read = count(&c, READ_WHOLE);
    assert!(read <= 40, "{read} nodes read whole: {c:#?}");
    g.set_selective_anchor(false);
    let (_, c) = traced(&g, q, &params);
    assert!(count(&c, READ_WHOLE) >= 100, "the control read less: {c:#?}");
}

/// Grouped by its start, a stage is split over workers by the start's label. It
/// isn't where the path is walked from its other end: no worker is started for
/// a share it would never take.
#[test]
fn a_grouping_by_the_start_is_not_split_where_the_path_is_turned() {
    let (g, params) = graph(true);
    g.set_parallel_min_rows(2);
    g.set_exec(Some(Arc::new(TestExec(4))));
    // It counts, which the workers' parts do exactly. One that sums is not split at all,
    // and would say nothing of the turn.
    let split = "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) <> $x WITH a, count(b) AS n RETURN a.k AS k, n";
    let (_, c) = traced(&g, split, &params);
    assert_eq!(count(&c, SPLIT), 1, "the premise: such a stage is split where it is not turned: {c:#?}");
    let q = "MATCH (a:L)-[:T]->(b:M) WHERE elementId(b) IN $xs WITH a, count(b) AS n RETURN a.k AS k, n";
    let (rows, written, c) = both(&g, q, &params);
    assert_eq!(count(&c, STOPPED), 0, "a worker was started: {c:#?}");
    assert_eq!(rows, written, "`{q}`");
    assert!(rows.is_ok_and(|r| !r.is_empty()), "`{q}`");
    assert_eq!(count(&c, TURNED), 1, "not turned: {c:#?}");
}
