//! `UNWIND … AS x` and `LOAD CSV … AS x` name something new, as Neo4j 5 has it: over an `x` the statement holds they are
//! refused before anything runs. `FOREACH (x IN …)` has a scope of its own, and may.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_query(g, &stmt, BTreeMap::new()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Person {name: 'a', tags: ['s', 't']})").expect("seed");
    g
}

#[test]
fn an_unwind_as_a_name_that_is_held_is_refused() {
    let g = graph();
    for q in [
        "UNWIND ['secret'] AS x UNWIND [1, 2] AS x RETURN x",
        "WITH ['secret'] AS x UNWIND x AS x RETURN x",
        "MATCH (p:Person) UNWIND p.tags AS p RETURN p",
        "MATCH (p:Nobody) UNWIND [1] AS p RETURN p",
        "UNWIND [1] AS x CALL (x) { UNWIND [2] AS x RETURN 1 AS one } RETURN one",
        "UNWIND [1] AS x CALL { WITH x UNWIND [2] AS x RETURN 1 AS one } RETURN one",
        "WITH 1 AS row LOAD CSV FROM 'none.csv' AS row RETURN row",
    ] {
        match run(&g, q) {
            Err(e) => assert!(e.contains("already declared") && !e.contains("secret"), "`{q}`: {e}"),
            Ok(rows) => panic!("`{q}` answered {rows:?}"),
        }
    }
}

#[test]
fn a_name_let_go_of_or_of_another_scope_is_new() {
    let g = graph();
    let int = |n: i64| vec![Value::Int(n)];
    assert_eq!(run(&g, "UNWIND [1, 2] AS x WITH collect(x) AS xs UNWIND xs AS x RETURN x"), Ok(vec![int(1), int(2)]));
    assert_eq!(run(&g, "UNWIND [1] AS x RETURN x UNION ALL UNWIND [2] AS x RETURN x"), Ok(vec![int(1), int(2)]));
    assert_eq!(run(&g, "UNWIND [1] AS x CALL { UNWIND [2] AS x RETURN x AS y } RETURN y"), Ok(vec![int(2)]));
    // A FOREACH's name hides one that is held, for its updates alone.
    assert_eq!(
        run(&g, "WITH 7 AS x FOREACH (x IN [1, 2] | CREATE (:Made {k: x})) RETURN x"),
        Ok(vec![int(7)])
    );
    assert_eq!(run(&g, "MATCH (m:Made) RETURN m.k AS k ORDER BY k"), Ok(vec![int(1), int(2)]));
}
