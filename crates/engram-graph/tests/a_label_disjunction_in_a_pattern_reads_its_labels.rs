//! `(n:A|B)` is found from the members of `A` and `B`, on every road a MATCH
//! takes, and never from every node: the parser writes it as the WHERE that
//! implies one of the two, which the engine finds a start by.
//!
//! Each answer is held to a twin graph that declares no index.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const EVERY_NODE: &str = "interp.seed walked every node";

/// Past the floor a label is sought at (512 nodes).
const EACH: u64 = 600;
const OTHERS: u64 = 30_000;

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

/// `A` and `B`, 600 each, one of which has an `R`; 30,000 of another label.
fn corpus(indexed: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for label in ["A", "B"] {
        if indexed {
            let ddl = format!("CREATE INDEX {}_k FOR (n:{label}) ON (n.k)", label.to_lowercase());
            run_stmt(&g, &parse_any(&ddl).expect("parse"), BTreeMap::new()).expect("ddl");
        }
        ok(&g, &format!("UNWIND range(1, {EACH}) AS i CREATE (:{label} {{k: '{label}-' + toString(i)}})"));
    }
    ok(&g, &format!("UNWIND range(1, {OTHERS}) AS i CREATE (:Other {{k: 'Other-' + toString(i)}})"));
    ok(&g, "MATCH (n:B {k: 'B-77'}) CREATE (n)-[:R]->(:P {n: 1})");
    // The declared indexes built once, by a seek of each.
    ok(&g, "MATCH (n:A {k: 'A-1'}) RETURN count(n)");
    ok(&g, "MATCH (n:B {k: 'B-1'}) RETURN count(n)");
    g
}

/// `src` on both lanes: the twin's answer, no walk of every node, and at most
/// `gets` records got.
fn held(src: &str, gets: u64) {
    for columnar in [true, false] {
        // Made anew, since a statement may write.
        let (g, twin) = (corpus(true), corpus(false));
        g.set_columnar_scans(columnar);
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, src));
        let c = trace.counters();
        assert_eq!(rows, ok(&twin, src), "`{src}`, columnar {columnar}");
        let count = |k: &str| c.get(k).copied().unwrap_or(0);
        assert_eq!(count(EVERY_NODE), 0, "`{src}`, columnar {columnar}: {c:#?}");
        let got = count("store.gets");
        assert!(got <= gets, "`{src}`, columnar {columnar}: {got} records got: {c:#?}");
    }
}

/// The members of both, a few times over: far from the 30,000 beside them.
const IN_PROPORTION: u64 = 4 * 2 * EACH;

#[test]
fn it_is_counted_from_its_labels() {
    held("MATCH (n:A|B) RETURN count(n)", IN_PROPORTION);
}

#[test]
fn it_is_sought_by_a_key_in_its_map() {
    held("MATCH (n:A|B {k: 'B-77'}) RETURN n.k", 200);
}

#[test]
fn it_is_the_start_of_a_hop() {
    held("MATCH (n:A|B)-[:R]->(p:P) RETURN n.k, p.n", IN_PROPORTION);
    held("MATCH (n:A|B {k: 'B-77'})-[:R]->(p:P) RETURN n.k, p.n", 200);
}

#[test]
fn it_is_found_the_same_way_to_write() {
    held("MATCH (n:A|B {k: 'B-77'}) SET n.seen = true RETURN n.k, n.seen", 200);
    held("MATCH (n:A|B) SET n.seen = true RETURN count(n)", IN_PROPORTION);
}

/// A CONDITION INSIDE A PATTERN IS READ FOR AS THE SAME ONE IN THE WHERE: every
/// counter alike, in a MATCH, an OPTIONAL one and one of two paths. The start
/// is sought by its key and the hop judged where the written-out form has them.
#[test]
fn a_condition_inside_a_pattern_costs_what_the_where_does() {
    for (short, whole) in [
        (
            "MATCH (a:B {k: 'B-77'})-[r:R WHERE r.p > 1]->(b) RETURN a.k, b.n",
            "MATCH (a:B {k: 'B-77'})-[r:R]->(b) WHERE r.p > 1 RETURN a.k, b.n",
        ),
        (
            "MATCH (a:B WHERE a.k = 'B-77')-[r:R WHERE r.p > 1]->(b) RETURN a.k, b.n",
            "MATCH (a:B)-[r:R]->(b) WHERE a.k = 'B-77' AND r.p > 1 RETURN a.k, b.n",
        ),
        (
            "MATCH (s:A {k: 'A-5'}) OPTIONAL MATCH (a:B WHERE a.k = 'B-77')-[r:R WHERE r.p > 1]->(b) RETURN s.k, a.k, b.n",
            "MATCH (s:A {k: 'A-5'}) OPTIONAL MATCH (a:B)-[r:R]->(b) WHERE a.k = 'B-77' AND r.p > 1 RETURN s.k, a.k, b.n",
        ),
        (
            "MATCH (s:A WHERE s.k = 'A-5'), (a:B WHERE a.k = 'B-77')-[r:R WHERE r.p > 1]->(b) RETURN s.k, a.k, b.n",
            "MATCH (s:A), (a:B)-[r:R]->(b) WHERE (s.k = 'A-5' AND a.k = 'B-77') AND r.p > 1 RETURN s.k, a.k, b.n",
        ),
    ] {
        for columnar in [true, false] {
            // A graph each, so that neither finds what the other built.
            let read = |src: &str| {
                let g = corpus(true);
                ok(&g, "MATCH (:B {k: 'B-77'})-[r:R]->() SET r.p = 2");
                g.set_columnar_scans(columnar);
                let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
                let (rows, trace) = engram_observe::with_trace(|| {
                    run_query(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
                });
                (rows, trace.counters().clone())
            };
            let ((rows, reads), (want, wanted)) = (read(short), read(whole));
            assert_eq!(rows.len(), 1, "`{short}`, columnar {columnar}: {rows:?}");
            assert_eq!(rows, want, "`{short}`, columnar {columnar}");
            assert_eq!(reads, wanted, "`{short}`, columnar {columnar}");
            let got = reads.get("store.gets").copied().unwrap_or(0);
            assert!(got <= 200, "`{short}`, columnar {columnar}: {got} records got: {reads:#?}");
        }
    }
}
