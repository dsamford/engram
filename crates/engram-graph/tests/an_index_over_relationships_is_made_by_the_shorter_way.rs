//! TO MAKE AN INDEX OVER THE RELATIONSHIPS OF ONE TYPE no more records are read than the type has
//! relationships, however many of other types have the property, and none where the property's column
//! answers; and it holds the same whichever way it was made.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "graph.relationship index built";
const READ: &str = "graph.relationship records read to make an index";
const SMALL: u64 = 600;

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `SMALL` relationships `FEW` that all have `day`, among `many` of the type `MANY`, of which one in
/// `one_in` has it. Between them a third, which has none, so that the types don't lie apart by their ids.
fn graph(many: u64, one_in: u64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX few_day FOR ()-[r:FEW]-() ON (r.day)");
    run(&g, "CREATE INDEX many_day FOR ()-[r:MANY]-() ON (r.day)");
    run(&g, "CREATE (:From), (:To)");
    let each = many / SMALL;
    run(
        &g,
        &format!(
            "MATCH (a:From), (b:To) UNWIND range(0, {}) AS i CREATE (a)-[:FEW {{k: i, day: i % 150}}]->(b) \
             WITH a, b, i UNWIND range(0, {}) AS j WITH a, b, i * {each} + j AS k \
             CREATE (a)-[:MANY {{k: k, day: CASE WHEN k % {one_in} = 0 THEN k % 150 ELSE null END}}]->(b)",
            SMALL - 1,
            each - 1
        ),
    );
    g
}

/// How many records were read to make the index of `ty`, sought for the first time here; its rows held
/// to the walk's.
fn read_for(g: &Graph, ty: &str) -> u64 {
    let ask = format!("MATCH ()-[r:{ty} {{day: 50}}]->() RETURN r.k AS k ORDER BY k");
    let (rows, c) = engram_observe::with_counters(|| run(g, &ask));
    assert_eq!(c.get(BUILT), Some(&1), "the premise: the index of {ty} is made here");
    g.set_property_seek(false);
    assert_eq!(rows, run(g, &ask), "the index of {ty} holds otherwise than its relationships do");
    g.set_property_seek(true);
    assert!(!rows.is_empty(), "the premise");
    c.get(READ).copied().unwrap_or(0)
}

#[test]
fn an_index_over_relationships_reads_no_record_it_can_do_without() {
    // Every one of ten thousand others has the property: the column, and the type's own known by their ids.
    let read = read_for(&graph(10_200, 1), "FEW");
    assert_eq!(read, 0, "{read} records were read to make an index over {SMALL} relationships");
    // The type is small beside the graph: its own records, and nothing of the others.
    assert_eq!(read_for(&graph(24_000, 1), "FEW"), SMALL, "a small type was not read by its own relationships");
    // Few of a large type have it, and a small type besides.
    let read = read_for(&graph(10_200, 100), "MANY");
    assert_eq!(read, 0, "{read} records were read for the 102 of a large type that have the property");
}

/// A STATEMENT THAT SAYS WHICH NODE its relationships begin or end at reads those, and makes no index
/// over all of the type for it; one that is there already it asks.
#[test]
fn a_statement_with_a_known_end_makes_no_index() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE INDEX few_day FOR ()-[r:FEW]-() ON (r.day)");
    run(&g, "UNWIND range(0, 1199) AS i CREATE (:From {k: i})-[:FEW {k: i, day: i % 150}]->(:To {k: i})");
    let asks = [
        "MATCH (a:From {k: 50})-[r:FEW {day: 50}]->(b) RETURN r.k AS k",
        "MATCH (a:From)-[r:FEW]->(b:To {k: 50}) WHERE r.day = 50 RETURN r.k AS k",
        "MATCH (a:From {k: 50}) MATCH (a)-[r:FEW]->(b) WHERE r.day > 49 RETURN r.k AS k",
    ];
    let made_by = |src: &str| {
        let (rows, c) = engram_observe::with_counters(|| run(&g, src));
        (rows, c.get(BUILT).copied().unwrap_or(0))
    };
    let one = vec![vec![Value::Int(50)]];
    for ask in asks {
        assert_eq!(made_by(ask), (one.clone(), 0), "an index over the whole type was made for one node's relationships: `{ask}`");
    }
    assert_eq!(made_by("MATCH ()-[r:FEW {day: 50}]->() RETURN count(r) AS n"), (vec![vec![Value::Int(8)]], 1), "with no end known");
    for ask in asks {
        assert_eq!(made_by(ask), (one.clone(), 0), "beside an index that is there: `{ask}`");
    }
}
