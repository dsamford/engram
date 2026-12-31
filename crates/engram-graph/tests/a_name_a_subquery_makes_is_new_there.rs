//! Inside `EXISTS { … }`, `COUNT { … }` and `COLLECT { … }` a name of the statement around is that name: a MATCH, a WITH
//! or a RETURN of it uses it. One the body makes anew under it is refused before anything runs. By Neo4j 5.26's source
//! (SemanticExpressionCheck.checkForShadowedVariables).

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
    run(&g, "CREATE (a:Person {name: 'a'})-[:KNOWS {w: 1}]->(:Person {name: 'b'}), (a)-[:KEPT]->(:Thing {name: 't'})").expect("seed");
    g
}

/// THE COMMON CASE. Each of these is what most subqueries are.
#[test]
fn one_that_uses_the_outer_name_is_what_it_was() {
    let g = graph();
    for (q, want) in [
        ("MATCH (n:Person) WHERE EXISTS { (n)-->(m) } RETURN n.name AS v", "RETURN 'a' AS v"),
        ("MATCH (n:Person) WHERE EXISTS { MATCH (n)-->(m) RETURN m } RETURN n.name AS v", "RETURN 'a' AS v"),
        ("MATCH (n:Person)-[r]->(m) WHERE EXISTS { MATCH (n)-[r]->(m:Thing) } RETURN m.name AS v", "RETURN 't' AS v"),
        ("MATCH (n:Person {name: 'a'}) RETURN COUNT { (n)-->() } AS v", "RETURN 2 AS v"),
        ("MATCH (n:Person {name: 'a'}) RETURN COLLECT { MATCH (n)-[:KEPT]->(t) RETURN t.name } AS v", "RETURN ['t'] AS v"),
        // Carried on by a WITH, and used after it.
        ("MATCH (n:Person {name: 'a'}) RETURN COUNT { WITH n MATCH (n)-->(m) RETURN m } AS v", "RETURN 2 AS v"),
        ("MATCH (n:Person {name: 'a'}) RETURN COUNT { WITH n AS n, 1 AS one MATCH (n)-->(m) RETURN m } AS v", "RETURN 2 AS v"),
        ("MATCH (n:Person {name: 'a'}) RETURN COLLECT { RETURN n } = [n] AS v", "RETURN true AS v"),
        // Used behind a WITH that says nothing of it.
        ("MATCH (n:Person {name: 'a'}) RETURN COUNT { WITH 1 AS one MATCH (n)-->(m) RETURN m } AS v", "RETURN 2 AS v"),
        ("MATCH (n:Person {name: 'a'}) RETURN COUNT { WITH 1 AS one MATCH (n:Thing) RETURN n } AS v", "RETURN 0 AS v"),
        // The same name in two bodies side by side, and outside after them.
        ("MATCH (n:Person {name: 'a'}) RETURN COUNT { (n)-->(m) } + COUNT { (n)<--(m) } AS m", "RETURN 2 AS m"),
        // The outer name comes after the body: it is no outer name there.
        ("RETURN COUNT { UNWIND [1, 2] AS v RETURN v } AS v", "RETURN 2 AS v"),
        ("MATCH (n:Person {name: 'a'}) WITH COUNT { MATCH (n)-->(m) RETURN m AS c } AS c RETURN c AS v", "RETURN 2 AS v"),
        // A WITH outside has let go of it.
        ("UNWIND [1] AS x WITH x AS y RETURN COUNT { UNWIND [1, 2] AS x RETURN x } AS v", "RETURN 2 AS v"),
        // A name of the body used by a body in it.
        ("RETURN COUNT { MATCH (p:Person) WHERE EXISTS { (p)-->(t:Thing) } RETURN p } AS v", "RETURN 1 AS v"),
        // A comprehension's own name, outside and in, one after the other.
        ("RETURN [x IN [1, 2] | COUNT { UNWIND [x] AS y RETURN y }] AS v", "RETURN [1, 1] AS v"),
        // A CALL in a body has names of its own.
        ("UNWIND [1] AS x RETURN COUNT { CALL { UNWIND [1, 2] AS x RETURN x AS y } RETURN y } AS v", "RETURN 2 AS v"),
    ] {
        assert_eq!(run(&g, q), run(&g, want), "`{q}`");
    }
}

#[test]
fn one_made_anew_under_an_outer_name_is_refused() {
    let g = graph();
    for q in [
        "UNWIND ['secret'] AS x RETURN COUNT { UNWIND [1] AS x RETURN x } AS v",
        "MATCH (n:Person) WHERE EXISTS { UNWIND [1] AS n RETURN n } RETURN n",
        "MATCH (n:Person) RETURN COLLECT { MATCH (m:Thing) RETURN m.name AS n } AS v",
        "MATCH (n:Person) RETURN COUNT { MATCH (m:Thing) WITH m AS n RETURN n } AS v",
        "MATCH (label:Person) RETURN COUNT { CALL db.labels() YIELD label RETURN label } AS v",
        "MATCH p = (:Person)-->() WHERE EXISTS { MATCH p = ()-->(:Thing) } RETURN p",
        "MATCH p = (:Person)-->() WHERE EXISTS { p = ()-->(:Thing) } RETURN p",
        // By an expression in the body.
        "UNWIND ['secret'] AS x RETURN COUNT { MATCH (m) WHERE any(x IN [1] WHERE x = 1) RETURN m } AS v",
        "UNWIND ['secret'] AS x RETURN COLLECT { RETURN [x IN [1] | x] } AS v",
        "UNWIND ['secret'] AS x RETURN COLLECT { RETURN reduce(x = 0, y IN [1] | x + y) } AS v",
        // By a body in the body, and in one inside a CALL.
        "UNWIND ['secret'] AS x RETURN COUNT { MATCH (m) WHERE EXISTS { UNWIND [1] AS x RETURN x } RETURN m } AS v",
        "UNWIND ['secret'] AS x CALL (x) { RETURN COUNT { UNWIND [1] AS x RETURN x } AS c } RETURN c",
        // Under a name a comprehension around it holds, and one of the same clause's pattern.
        "RETURN [x IN [1] | COUNT { UNWIND [1] AS x RETURN x }] AS v",
        "MATCH (n) WHERE COUNT { UNWIND [1] AS n RETURN n } > 0 RETURN n",
        // In an update.
        "MATCH (n:Thing) SET n.c = COUNT { UNWIND [1] AS n RETURN n }",
    ] {
        match run(&g, q) {
            Err(e) => assert!(e.contains("is shadowing a variable") && !e.contains("secret"), "`{q}`: {e}"),
            Ok(rows) => panic!("`{q}` answered {rows:?}"),
        }
    }
}

/// `CASE x WHEN > 1 …` with a subject that draws is written by the parser with a name of its own, the same at every
/// place: one inside a body is not taken for another's.
#[test]
fn a_name_of_the_engines_own_hides_nothing() {
    let g = graph();
    let q = "RETURN CASE rand() WHEN >= 0 THEN COUNT { UNWIND [1] AS y RETURN CASE rand() WHEN >= 0 THEN y END AS z } END AS v";
    assert_eq!(run(&g, q), Ok(vec![vec![Value::Int(1)]]));
}
