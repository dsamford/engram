//! A graph's projection is one for every session. A session that may read only part of the graph is either
//! refused the algorithm, in the same words whether a projection is kept or not, or answered from the whole
//! projection, the one it would have built itself; and one it built serves a session that may read everything
//! with the full answer.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::access::{AccessScope, Visibility, with_access};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "algo.graph built";
const REUSED: &str = "algo.graph reused across statements: nothing committed since its build";

/// The answer or its refusal, and whether a projection was built for it, and whether a kept one was read.
type Told = (Result<Vec<Vec<Value>>, String>, bool, bool);

fn told(g: &Graph, scope: Option<&Arc<AccessScope>>, q: &str) -> Told {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (out, trace) =
        engram_observe::with_trace(|| with_access(scope.cloned(), || run_stmt(g, &stmt, BTreeMap::new())));
    let counted: BTreeMap<String, u64> = trace.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect();
    let met = |what: &str| counted.contains_key(what);
    (out.map(|r| r.rows).map_err(|e| e.to_string()), met(BUILT), met(REUSED))
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(ToString::to_string).collect()
}

/// Four boats in a ring and one more, of another label too; each mooring with an open weight and a fee.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "UNWIND range(0, 3) AS i CREATE (:Boat {k: i})",
        "CREATE (:Boat:Sealed {k: 4})",
        "UNWIND range(0, 4) AS i MATCH (a:Boat {k: i}), (b:Boat {k: (i + 1) % 5}) CREATE (a)-[:MOORS {w: 1.0 + i, fee: 90.0 - i}]->(b)",
        "MATCH (a:Boat {k: 0}), (b:Boat {k: 4}) CREATE (a)-[:HIDES {w: 7.0, fee: 1.0}]->(b)",
    ] {
        told(&g, None, q).0.unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    g
}

const BY_W: &str = "CALL engram.algo.degree.stream({relationshipWeightProperty: 'w'}) YIELD nodeId, degree \
                    RETURN nodeId, degree ORDER BY nodeId";
const BY_FEE: &str = "CALL engram.algo.degree.stream({relationshipWeightProperty: 'fee'}) YIELD nodeId, degree \
                      RETURN nodeId, degree ORDER BY nodeId";

#[test]
fn one_built_by_a_session_that_reads_less_serves_everyone_the_full_answer() {
    let fresh = told(&graph(), None, BY_W).0.expect("the control, with nothing kept");
    assert_eq!(fresh.len(), 5);
    let denied = Arc::new(AccessScope { denied_props: set(&["fee"]), ..AccessScope::default() });
    // The restricted one first, then the other; and the other way about.
    for order in [[Some(&denied), None], [None, Some(&denied)]] {
        let g = graph();
        let (first, built, _) = told(&g, order[0], BY_W);
        assert!(built, "the premise: the first builds it");
        let (second, built, reused) = told(&g, order[1], BY_W);
        assert!(reused && !built, "the premise: the second is served the kept one");
        assert_eq!(first.expect("answered"), fresh, "the one that built it");
        assert_eq!(second.expect("answered"), fresh, "a projection lacks what its builder could not read");
    }
}

#[test]
fn a_kept_projection_opens_nothing_to_a_session_that_reads_less() {
    let hides = |names: &[&str]| Visibility { only: None, hidden: set(names) };
    let scopes = [
        ("a property", AccessScope { denied_props: set(&["fee"]), ..AccessScope::default() }, BY_FEE),
        ("a label", AccessScope { labels: hides(&["Sealed"]), ..AccessScope::default() }, BY_W),
        ("a type", AccessScope { types: hides(&["HIDES"]), ..AccessScope::default() }, BY_W),
    ];
    for (what, scope, q) in scopes {
        let (g, scope) = (graph(), Arc::new(scope));
        let (before, built, _) = told(&g, Some(&scope), q);
        let before = before.expect_err("refused with nothing kept");
        assert!(!built, "{what}: a refused call built a projection");
        told(&g, None, q).0.expect("answered");
        assert!(told(&g, None, q).2, "the premise: it is kept");
        let (after, built, reused) = told(&g, Some(&scope), q);
        assert_eq!(after.expect_err("refused with one kept"), before, "{what}: a kept projection changed the refusal");
        assert!(!built && !reused, "{what}");
    }
}
