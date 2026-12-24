//! A WHERE conjunct that reads no variable but calls `rand()` is evaluated on
//! every row, not once for the statement (ledger L-2192).
//!
//! `MATCH (n) WHERE rand() < 0.1` keeps about a tenth of the nodes in Neo4j.
//! Fix 69 evaluates a conjunct that reads no variable once, before the
//! statement runs (an application's parameter guard, `$viewerOrgId IS NOT
//! NULL`), and a call to `rand()` reads none: the sample was every node or
//! none. A conjunct that calls `rand()` or `randomUUID()` anywhere, inside a
//! CASE included, is evaluated where it is written.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NODES: i64 = 2_000;

fn rows(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, p.clone()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(g: &Graph, src: &str) -> i64 {
    match rows(g, src, &BTreeMap::new()).as_slice() {
        [row] => match row.as_slice() {
            [Value::Int(n)] => *n,
            other => panic!("`{src}`: {other:?}"),
        },
        other => panic!("`{src}`: {other:?}"),
    }
}

fn nodes() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    rows(&g, &format!("UNWIND range(1, {NODES}) AS i CREATE (:N {{i: i}})"), &BTreeMap::new());
    g
}

/// A SAMPLE IS DRAWN PER ROW. Each node is kept with probability one half,
/// so every node or none has a chance of 2^-1999 between them: a count of
/// either says the conjunct was decided once for the statement.
#[test]
fn a_sampling_filter_keeps_some_rows_and_not_every_one() {
    let g = nodes();
    for src in [
        "MATCH (n:N) WHERE rand() < 0.5 RETURN count(n) AS c",
        "MATCH (n:N) WHERE CASE WHEN rand() < 0.5 THEN true ELSE false END RETURN count(n) AS c",
        "MATCH (n:N) WITH n WHERE rand() < 0.5 RETURN count(n) AS c",
        "MATCH (n:N) WHERE n.i > 0 AND rand() < 0.5 RETURN count(n) AS c",
    ] {
        let kept = count(&g, src);
        assert!(
            kept > 0 && kept < NODES,
            "`{src}` kept {kept} of {NODES}: the sample was decided once for the statement, not per row"
        );
    }
}

/// A PARAMETER GUARD STILL FOLDS. A conjunct that reads no variable and calls
/// nothing that answers anew is still evaluated once, before the statement
/// runs (fix 69): a true one leaves the WHERE, a false or null one empties it.
#[test]
fn a_parameter_guard_is_still_decided_once() {
    let g = nodes();
    let mut p = BTreeMap::new();
    p.insert("org".to_string(), Value::Str("o1".into()));
    let src = "MATCH (n:N) WHERE $org IS NOT NULL RETURN count(n) AS c";
    let (got, trace) = engram_observe::with_trace(|| rows(&g, src, &p));
    assert_eq!(got, vec![vec![Value::Int(NODES)]], "a true guard keeps every node");
    assert!(
        trace.counters().get("interp.constant conjunct folded").copied().unwrap_or(0) >= 1,
        "the guard was not folded: {:?}",
        trace.counters()
    );
    p.insert("org".to_string(), Value::Null);
    assert_eq!(rows(&g, src, &p), vec![vec![Value::Int(0)]], "a null guard keeps none");
}
