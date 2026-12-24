//! A Float written in the statement where a built-in wants an integer is refused by the column-at-a-time evaluator
//! as by the per-row one, and the same Float given as a parameter is taken, truncated, by both (ledger L-2365).
//!
//! Neo4j refuses `range(0, 2.5)` before the statement runs and takes `range(0, $f)` with `$f` = 2.5. engram refuses a
//! Float literal there before anything is evaluated; the columnar evaluator applies a built-in to values, which no
//! longer say a literal wrote them, so it declines such a call and the per-row path refuses it. Each statement runs
//! with columnar scans on and off.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    let q = "CREATE (:Person {name: 'ann', salary: 10}), (:Person {name: 'bob', salary: 20}), \
             (:Person {name: 'cy', salary: 30})";
    run_stmt(&g, &parse_any(q).expect("parse"), BTreeMap::new()).expect("create");
    g
}

fn run(g: &Graph, q: &str, params: &[(&str, Value)]) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    let params: BTreeMap<String, Value> = params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    run_stmt(g, &stmt, params).map(|r| r.rows).map_err(|e| e.to_string())
}

#[test]
fn a_float_literal_is_refused_and_a_float_parameter_taken_on_both_paths() {
    let g = graph();
    for columnar in [true, false] {
        g.set_columnar_scans(columnar);
        for (q, said) in [
            ("MATCH (n:Person) WHERE size(range(0, 2.5)) > 0 RETURN count(n)", "bounds must be integers"),
            ("MATCH (n:Person) WHERE size(range(n.salary, 40, 2.5)) > 0 RETURN count(n)", "step must be an integer"),
            ("MATCH (n:Person) RETURN left(n.name, 1.0) AS s", "takes (string, non-negative integer)"),
            ("MATCH (n:Person) RETURN substring(n.name, 1.0) AS s", "start must be a non-negative integer"),
            ("MATCH (n:Person) RETURN [1, 2, 3][1.5 ..] AS s", "slice bound"),
        ] {
            let e = run(&g, q, &[]).err().unwrap_or_else(|| panic!("{q} (columnar {columnar}) was answered"));
            assert!(e.contains(said), "{q} (columnar {columnar}): {e}");
        }
        let f = [("f", Value::Float(2.5))];
        assert_eq!(
            run(&g, "MATCH (n:Person) WHERE size(range(0, $f)) > 0 RETURN count(n)", &f),
            Ok(vec![vec![Value::Int(3)]]),
            "columnar {columnar}"
        );
        assert_eq!(
            run(&g, "MATCH (n:Person) WHERE n.name = 'ann' RETURN left(n.name, $f) AS s", &f),
            Ok(vec![vec![Value::Str("an".to_string())]]),
            "columnar {columnar}"
        );
    }
}
