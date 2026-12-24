#![allow(clippy::disallowed_methods)]
//! The single-namespace path is the code that shipped (security milestone §7,
//! the equivalence gate). A regression corpus runs twice on identical graphs —
//! plainly, and with a federation view installed — and every statement must
//! give the same rows AND the same trace digest, which would catch an extra
//! counted event or crash point on the path, not merely an equal answer. The
//! peer counter is asserted in both directions: zero in both of those arms, and
//! non-zero in an arm that does read another namespace — a zero everywhere
//! would mean the federation code is dead and this test certifies nothing.

use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{ColumnGrants, Federation, FederationView, Graph, Source, run_query, with_federation};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const CORPUS: &[&str] = &[
    "CREATE (a:Person {name: 'ann', age: 31})-[:KNOWS {since: 2001}]->(b:Person {name: 'bob', age: 42}), (b)-[:KNOWS]->(:Person {name: 'cy'})",
    "MATCH (p:Person) RETURN p.name ORDER BY p.name",
    "MATCH (p:Person) RETURN p ORDER BY p.name",
    "MATCH (a)-[k:KNOWS]->(b) RETURN a.name, k, b.name ORDER BY a.name",
    "MATCH p = (a:Person {name: 'ann'})-[:KNOWS*1..2]->(c) RETURN length(p), c.name ORDER BY c.name",
    "MATCH (p:Person) RETURN count(p), sum(p.age), collect(DISTINCT p.name)",
    "MATCH (p:Person) OPTIONAL MATCH (p)-[:KNOWS]->(q) RETURN p.name, q.name ORDER BY p.name",
    "MATCH (p:Person) WHERE p.age > 35 OR p.name STARTS WITH 'a' RETURN p.name ORDER BY p.name",
    "MATCH (p:Person) CALL { WITH p MATCH (p)-[:KNOWS]->(q) RETURN count(q) AS n } RETURN p.name, n ORDER BY p.name",
    "MATCH (p:Person {name: 'ann'}) RETURN p.name AS x UNION MATCH (p:Person {name: 'bob'}) RETURN p.name AS x",
    "UNWIND [3, 1, 2] AS x WITH x ORDER BY x RETURN collect(x)",
    "MATCH (p:Person) WITH p.age / 10 AS decade, count(*) AS n RETURN decade, n ORDER BY decade",
    "MATCH (p:Person) RETURN elementId(p) = elementId(p), labels(p), keys(p) ORDER BY p.name",
    "MATCH (p:Person) WHERE exists((p)-[:KNOWS]->()) RETURN p.name ORDER BY p.name",
    "MATCH (a:Person {name: 'ann'}) SET a.age = 32 RETURN a.age",
    "MATCH (a:Person {name: 'cy'}) DETACH DELETE a",
    "MERGE (d:Person {name: 'dee'}) RETURN d.name",
    "USE NAMESPACE 1 MATCH (p:Person) RETURN count(p)",
];

fn fresh() -> Graph {
    Graph::new(Store::new(), Realm(7), Namespace(1))
}

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let parsed = parse_statement(q).map_err(|e| e.to_string())?;
    run_query(g, &parsed, Default::default()).map(|r| r.rows).map_err(|e| e.to_string())
}

#[test]
fn a_single_namespace_query_never_takes_the_federation_path() {
    let plain = fresh();
    let viewed = fresh();
    let local = Arc::new(
        Federation::new(FederationView::Local(Realm(7), Namespace(1)), Vec::new()).expect("a local view"),
    );
    for q in CORPUS {
        let (a, ta) = engram_observe::with_trace(|| run(&plain, q));
        let (b, tb) = engram_observe::with_trace(|| with_federation(Some(Arc::clone(&local)), || run(&viewed, q)));
        assert_eq!(a, b, "{q}: the answers differ with a view installed");
        assert!(a.is_ok(), "{q}: {a:?}");
        assert_eq!(ta.digest(), tb.digest(), "{q}: the trace differs with a view installed");
        for t in [&ta, &tb] {
            assert_eq!(
                t.counters().get("federation.peer_ref minted").copied().unwrap_or(0),
                0,
                "{q}: a single-namespace statement minted a peer"
            );
            assert_eq!(t.counters().get("federation.sources read").copied().unwrap_or(0), 0, "{q}");
        }
    }
    // The other direction: an arm that reads another namespace mints peers,
    // so the counter above is live and its zero means something.
    let store = Store::new();
    let tenant = Graph::new(store.clone(), Realm(7), Namespace(1));
    let system = Arc::new(Graph::new(store, Realm(0), Namespace(5)));
    run(&system, "CREATE (:Caraway {code: 'A'}), (:Caraway {code: 'B'})").expect("the corpus");
    let fed = Arc::new(
        Federation::new(
            FederationView::Overlay {
                primary: (Realm(7), Namespace(1)),
                system: vec![(Realm(0), Namespace(5))].into(),
            },
            vec![Source::new(system, ColumnGrants::default())],
        )
        .expect("an overlay view"),
    );
    let (r, t) = engram_observe::with_trace(|| {
        with_federation(Some(fed), || run(&tenant, "USE NAMESPACE 5 MATCH (d:Caraway) RETURN d"))
    });
    assert_eq!(r.expect("read").len(), 2);
    assert_eq!(t.counters().get("federation.peer_ref minted").copied(), Some(2), "{:?}", t.counters());
}
