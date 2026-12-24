//! A new graph takes no plan that is bound to one schema's relationship names (ledger
//! L-2725): LDBC's IC2 shape, over that schema's own names, is answered by the plan a
//! schema with other names has, and with the same rows.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const ORDERED: &str = "interp.pipeline date index built";

/// A person, two friends and their dated messages, the types named `knows` and `wrote`.
fn fixture(knows: &str, wrote: &str) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let load = format!(
        "CREATE (p:Person {{id: 1}}) WITH p UNWIND [2, 3] AS f CREATE (p)-[:{knows}]->(q:Person {{id: f}}) \
         WITH q, f UNWIND range(1, 40) AS i CREATE (q)<-[:{wrote}]-(:Message {{id: f * 100 + i, creationDate: i * f}})"
    );
    run_query(&g, &parse_statement(&load).expect("parses"), BTreeMap::new()).expect("loads");
    g
}

/// The newest messages of a person's friends, and whether the ordered list was built.
fn newest(g: &Graph, knows: &str, wrote: &str) -> (Vec<Vec<Value>>, bool) {
    let q = format!(
        "MATCH (:Person {{id: 1}})-[:{knows}]-(f:Person)<-[:{wrote}]-(m:Message) WHERE m.creationDate <= 90 \
         RETURN f.id AS i, m.id AS j, m.creationDate AS d ORDER BY d DESC, j ASC LIMIT 7"
    );
    let q = parse_statement(&q).expect("parses");
    let (answer, t) = engram_observe::with_trace(|| run_query(g, &q, BTreeMap::new()).expect("answers"));
    (answer.rows, t.counters().get(ORDERED).is_some())
}

#[test]
fn a_new_graph_takes_no_plan_by_a_types_name() {
    let (theirs, others) = (fixture("KNOWS", "HAS_CREATOR"), fixture("FOLLOWS", "WRITTEN_BY"));
    let (rows, ordered) = newest(&theirs, "KNOWS", "HAS_CREATOR");
    assert_eq!(rows.len(), 7, "the premise: the query finds its rows");
    assert!(!ordered, "a new graph took a plan bound to one schema's relationship names");
    assert_eq!(newest(&others, "FOLLOWS", "WRITTEN_BY"), (rows.clone(), false));
    // Asked for, it is taken over those names alone, with the same rows.
    theirs.set_ic2_ordered(true);
    others.set_ic2_ordered(true);
    assert_eq!(newest(&theirs, "KNOWS", "HAS_CREATOR"), (rows.clone(), true), "the premise: this shape takes it");
    assert_eq!(newest(&others, "FOLLOWS", "WRITTEN_BY"), (rows, false));
}
