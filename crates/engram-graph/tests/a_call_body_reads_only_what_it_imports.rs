//! A `CALL` body is seeded with what the call imports, as Neo4j 5 imports it
//! (ledger L-2203): the scoped list of `CALL (a, b) { … }`, or the variables
//! its leading `WITH` reads. A name the body binds without importing it is
//! its own.
//!
//! The body was seeded with the whole outer row, so in `MATCH (p:Aster
//! {id: $id}) CALL { MATCH (p:Aster) RETURN count(p) AS c }` the inner
//! `p` was read as the outer one and the count was 1, not every project;
//! only where a whole-statement recogniser claimed the body, reading the
//! statement alone, was it answered as Neo4j answers. Neo4j 5's answers are
//! the expected values.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// 200 projects, `n` from 0 to 199.
fn corpus() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for p in 0..200i64 {
        let mut m = BTreeMap::new();
        m.insert("id".to_string(), Value::Str(format!("proj-{p:04}")));
        m.insert("n".to_string(), Value::Int(p));
        g.create_node(&["Aster".into()], &m).expect("project");
    }
    g
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn ints(v: &[i64]) -> Vec<Vec<Value>> {
    v.iter().map(|n| vec![Value::Int(*n)]).collect()
}

const ONE: &str = "MATCH (p:Aster {id: 'proj-0001'}) ";

#[test]
fn a_name_the_body_binds_without_importing_it_is_its_own() {
    let g = corpus();
    for (body, want) in [
        ("CALL { MATCH (p:Aster) RETURN count(p) AS c } RETURN c", 200),
        ("CALL { MATCH (p:Aster) RETURN sum(p.n) AS c } RETURN c", 19_900),
        ("CALL { MATCH (p:Aster) WHERE p.n % 2 = 0 WITH p ORDER BY p.n DESC LIMIT 150 RETURN count(p) AS c } RETURN c", 100),
        ("CALL { MATCH (p:Aster) WITH p.n % 10 AS d RETURN count(DISTINCT d) AS c } RETURN c", 10),
        ("CALL () { MATCH (p:Aster) RETURN count(p) AS c } RETURN c", 200),
        ("CALL { MATCH (x:Aster) RETURN count(x) AS c } RETURN c", 200),
    ] {
        assert_eq!(rows(&g, &format!("{ONE}{body}")), ints(&[want]), "{body}");
    }
}

#[test]
fn an_imported_name_is_the_outer_rows() {
    let g = corpus();
    for (body, want) in [
        ("CALL { WITH p MATCH (p) RETURN count(p) AS c } RETURN c", 1),
        ("CALL { WITH p RETURN p.n AS c } RETURN c", 1),
        ("CALL (p) { MATCH (p) RETURN count(p) AS c } RETURN c", 1),
        ("CALL (*) { MATCH (p) RETURN count(p) AS c } RETURN c", 1),
        ("CALL { WITH * MATCH (p) RETURN count(p) AS c } RETURN c", 1),
        ("CALL { USE NAMESPACE 1 WITH p RETURN p.n AS c } RETURN c", 1),
    ] {
        assert_eq!(rows(&g, &format!("{ONE}{body}")), ints(&[want]), "{body}");
    }
}

/// Each arm of a UNION body imports for itself.
#[test]
fn each_arm_of_a_union_body_imports_for_itself() {
    let g = corpus();
    let got = rows(
        &g,
        &format!(
            "{ONE}CALL {{ WITH p RETURN p.n AS v UNION ALL MATCH (p:Aster) RETURN count(p) AS v }} RETURN v ORDER BY v"
        ),
    );
    assert_eq!(got, ints(&[1, 200]));
}

/// The clause loop of a writing statement seeds its body the same way.
#[test]
fn a_writing_statements_call_body_reads_only_what_it_imports() {
    let g = corpus();
    assert_eq!(
        rows(&g, &format!("{ONE}CALL {{ MATCH (p:Aster) RETURN count(p) AS c }} SET p.c = c RETURN c")),
        ints(&[200])
    );
    assert_eq!(
        rows(&g, &format!("{ONE}CALL {{ WITH p MATCH (p) RETURN count(p) AS c }} SET p.d = c RETURN p.d")),
        ints(&[1])
    );
    assert_eq!(rows(&g, "MATCH (p:Aster) WHERE p.c = 200 AND p.d = 1 RETURN count(p)"), ints(&[1]));
}
