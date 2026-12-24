//! `engram.export.nodes` streams a label's nodes to the client — every one,
//! with its properties, gathered before the first row is returned. The row
//! budget is what keeps one tenant's statement from exhausting the process
//! every session shares (the memory ceiling admits a statement, and never
//! stops one part way), so the export is held to it like any statement that
//! materialises rows: past its share, refused by name. It used to gather the
//! label whatever its size.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, RunError, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).map(|r| r.rows)
}

const EXPORT: &str = "CALL engram.export.nodes('Big') YIELD id RETURN count(id)";

#[test]
fn an_export_to_the_client_past_its_row_budget_is_refused_by_name() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 50) AS i CREATE (:Big {i: i, pad: 'x'})").expect("seeded");
    g.set_row_budget(Some(10));
    match run(&g, EXPORT) {
        Err(RunError::Semantic(m)) if m.contains("row budget") => {}
        other => panic!("an export of 50 nodes under a 10-row budget was not refused by the budget: {other:?}"),
    }
    // Within its budget it answers, every node.
    g.set_row_budget(Some(1_000));
    assert_eq!(run(&g, EXPORT).expect("within its budget"), vec![vec![Value::Int(50)]]);
}
