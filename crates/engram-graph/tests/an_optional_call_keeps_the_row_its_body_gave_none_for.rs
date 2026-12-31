//! `OPTIONAL CALL`: a row for which the body, or the procedure, gives no row stays, with a null for each column it
//! would have given. In every other way it is the CALL without the word.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, String> {
    let stmt = parse_statement(q).map_err(|e| format!("parse: {e}"))?;
    let (txn, r) = g.with_autocommit_txn(g.open_txn(), || run_query(g, &stmt, BTreeMap::new()));
    match r {
        Ok(r) => g.commit_owned(txn).map(|()| r.rows).map_err(|e| e.to_string()),
        Err(e) => {
            g.rollback_owned(txn);
            Err(e.to_string())
        }
    }
}

/// Ann has two pets, Bob one, Cat none.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        "CREATE (a:Person {name: 'Ann'}), (b:Person {name: 'Bob'}), (:Person {name: 'Cat'}), \
         (a)-[:HAS]->(:Pet {name: 'Rex'}), (a)-[:HAS]->(:Pet {name: 'Tom'}), (b)-[:HAS]->(:Pet {name: 'Ada'})",
    )
    .expect("seed");
    g
}

/// `q` answers what `want` does.
#[track_caller]
fn same(g: &Graph, q: &str, want: &str) {
    let want = run(g, want).unwrap_or_else(|e| panic!("`{want}`: {e}"));
    assert_eq!(run(g, q), Ok(want), "`{q}`");
}

#[test]
fn a_row_with_none_stays_with_nulls() {
    let g = graph();
    let all = "UNWIND [['Ann', 'Rex'], ['Ann', 'Tom'], ['Bob', 'Ada'], ['Cat', null]] AS r RETURN r[0] AS n, r[1] AS pet";
    for q in [
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } RETURN p.name AS n, pet ORDER BY n, pet",
        "MATCH (p:Person) OPTIONAL CALL { WITH p MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } RETURN p.name AS n, pet ORDER BY n, pet",
        "MATCH (p:Person) OPTIONAL CALL (*) { MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } RETURN p.name AS n, pet ORDER BY n, pet",
        // On the road that streams, and on the one that makes every row first.
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } WITH p, pet ORDER BY p.name, pet RETURN p.name AS n, pet",
        // Of a union, one arm's row is enough.
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x.name AS pet UNION MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } \
         RETURN p.name AS n, pet ORDER BY n, pet",
        // The body's rows may be more than one column, and a name the row holds stays what it is.
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x, x.name AS pet } RETURN p.name AS n, pet ORDER BY n, pet",
    ] {
        same(&g, q, all);
    }
    // Without the word, the one with none goes.
    same(
        &g,
        "MATCH (p:Person) CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } RETURN count(*) AS n",
        "RETURN 3 AS n",
    );
}

#[test]
fn it_begins_a_statement_and_stands_in_another() {
    let g = graph();
    same(&g, "OPTIONAL CALL { MATCH (n:Nothing) RETURN n } RETURN n IS NULL AS x", "RETURN true AS x");
    same(&g, "OPTIONAL CALL { MATCH (n:Nothing) RETURN n, 1 AS one } RETURN *", "RETURN null AS n, null AS one");
    same(
        &g,
        "CALL { OPTIONAL CALL { MATCH (n:Nothing) RETURN n.k AS k } RETURN k } RETURN k",
        "RETURN null AS k",
    );
    same(&g, "RETURN COUNT { OPTIONAL CALL { MATCH (n:Nothing) RETURN n } RETURN n } AS c", "RETURN 1 AS c");
}

/// What it wrote for a row is written, and a body with nothing to return keeps each row once.
#[test]
fn a_body_that_writes_or_returns_nothing_is_as_without_the_word() {
    let g = graph();
    same(&g, "MATCH (p:Person) OPTIONAL CALL (p) { CREATE (:Log {of: p.name}) } RETURN count(*) AS n", "RETURN 3 AS n");
    same(
        &g,
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) SET x.seen = true RETURN x } RETURN count(*) AS n, count(x) AS x",
        "RETURN 4 AS n, 3 AS x",
    );
    same(&g, "MATCH (l:Log), (x:Pet {seen: true}) RETURN count(DISTINCT l) AS l, count(DISTINCT x) AS x", "RETURN 3 AS l, 3 AS x");
    same(
        &g,
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) SET x.again = true RETURN x } IN TRANSACTIONS OF 1 ROW \
         RETURN count(*) AS n, count(x) AS x",
        "RETURN 4 AS n, 3 AS x",
    );
}

#[test]
fn a_procedure_with_no_row_gives_nulls() {
    let g = graph();
    same(
        &g,
        "OPTIONAL CALL db.labels() YIELD label WHERE label = 'Nothing' RETURN label",
        "RETURN null AS label",
    );
    same(
        &g,
        "UNWIND ['Pet', 'Nothing'] AS l OPTIONAL CALL db.labels() YIELD label AS found WHERE found = l RETURN l, found ORDER BY l",
        "UNWIND [['Nothing', null], ['Pet', 'Pet']] AS r RETURN r[0] AS l, r[1] AS found",
    );
    for (q, says) in [
        ("OPTIONAL CALL db.labels() RETURN 1 AS x", "YIELD and the columns' names"),
        ("OPTIONAL CREATE (:X)", "MATCH or CALL after OPTIONAL"),
    ] {
        let refused = run(&g, q).expect_err(q);
        assert!(refused.contains(says), "`{q}`: {refused}");
    }
}

/// The plan shows it.
#[test]
fn a_plan_says_that_it_is_optional() {
    let g = graph();
    let stmt = engram_cypher::parse_any("MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x } RETURN p, x").expect("parses");
    let plan = format!("{:?}", engram_graph::explain::describe(&g, &stmt, &BTreeMap::new()).expect("explained").root);
    assert!(plan.contains("Apply") && plan.contains("Optional"), "{plan}");
}

/// Over a name the row holds, a null for no row could not be told from what was there.
#[test]
fn a_column_under_a_name_that_is_held_is_refused() {
    let g = graph();
    for q in [
        "UNWIND ['x'] AS label OPTIONAL CALL db.labels() YIELD label RETURN label",
        "UNWIND ['x'] AS l OPTIONAL CALL db.labels() YIELD label AS l RETURN l",
        "MATCH (p:Person) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x AS p } RETURN p",
        "MATCH (p:Person) OPTIONAL CALL { MATCH (x:Pet) RETURN x.name AS p UNION RETURN 'a' AS p } RETURN p",
    ] {
        match run(&g, q) {
            Err(e) => assert!(e.contains("already declared"), "`{q}`: {e}"),
            Ok(rows) => panic!("is_held: `{q}` answered {rows:?}"),
        }
    }
    // A star returns what is held beside what is new.
    same(
        &g,
        "MATCH (p:Person {name: 'Cat'}) OPTIONAL CALL (*) { MATCH (p)-[:HAS]->(x) RETURN * } RETURN p.name AS n, x",
        "RETURN 'Cat' AS n, null AS x",
    );
}

/// A procedure a session may not call is refused by the word, not answered with nulls.
#[test]
fn a_restricted_session_is_refused_as_without_the_word() {
    use std::collections::BTreeSet;
    use engram_graph::{AccessScope, Visibility, with_access};
    let g = graph();
    let scope = std::sync::Arc::new(AccessScope {
        labels: Visibility { only: None, hidden: BTreeSet::from(["Pet".to_string()]) },
        types: Visibility::all(),
        denied_props: BTreeSet::new(),
    });
    for call in ["CALL db.index.fulltext.queryNodes('none', 'x') YIELD node AS a", "CALL engram.export.nodes('Pet') YIELD id AS a"] {
        let said = |word: &str| with_access(Some(scope.clone()), || run(&g, &format!("{word}{call} RETURN a")));
        let (plain, optional) = (said(""), said("OPTIONAL "));
        assert!(plain.is_err(), "`{call}` is answered to a restricted session: {plain:?}");
        assert_eq!(optional, plain, "`{call}`");
    }
    // And what it may not see is not there: a null, as for one that was never made.
    let q = "MATCH (p:Person {name: 'Ann'}) OPTIONAL CALL (p) { MATCH (p)-[:HAS]->(x) RETURN x.name AS pet } RETURN pet";
    assert_eq!(with_access(Some(scope), || run(&g, q)), Ok(vec![vec![Value::Null]]));
}
