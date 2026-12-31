//! A write a constraint refuses is told which constraint where `SHOW CONSTRAINTS` lists it to the
//! session, by its label and properties. To a session it is not listed to, the refusal says that a
//! constraint refused the write and nothing more, the same for every kind of constraint.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::parse_any;
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

/// How many rows `q` gives under `scope`, or its error.
fn run(g: &Graph, scope: Option<&Arc<AccessScope>>, q: &str) -> Result<usize, String> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    with_access(scope.cloned(), || run_stmt(g, &stmt, BTreeMap::new())).map(|r| r.rows.len()).map_err(|e| e.to_string())
}

/// Two people under three constraints of another label they carry.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in [
        "CREATE CONSTRAINT one FOR (a:Audit) REQUIRE a.code IS NOT NULL",
        "CREATE CONSTRAINT two FOR (a:Audit) REQUIRE a.ref IS UNIQUE",
        "CREATE CONSTRAINT three FOR (a:Audit) REQUIRE (a.book, a.page) IS NODE KEY",
        "CREATE (:Person:Audit {name: 'ann', code: 1, ref: 'x', book: 'b', page: 1}), \
         (:Person:Audit {name: 'bob', code: 2, ref: 'y', book: 'b', page: 2})",
    ] {
        run(&g, None, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

fn only(labels: &[&str], denied: &[&str]) -> Arc<AccessScope> {
    Arc::new(AccessScope {
        labels: Visibility { only: Some(set(labels)), hidden: BTreeSet::new() },
        denied_props: set(denied),
        ..AccessScope::default()
    })
}

/// Each write a constraint refuses, and how the refusal names that constraint.
const WRITES: [(&str, &str); 4] = [
    ("MATCH (n:Person {name: 'ann'}) SET n.code = null", "`Audit`.`code` is required"),
    ("MATCH (n:Person {name: 'ann'}) SET n.ref = 'y'", "`Audit`.(`ref`): a value already exists"),
    ("MATCH (n:Person {name: 'ann'}) SET n.page = null", "`Audit`.`book`, `page` is required"),
    ("MATCH (n:Person {name: 'ann'}) SET n.page = 2", "`Audit`.(`book`, `page`): a value already exists"),
];

const REFUSED: &str = "constraint violation: a constraint refused the write";

#[test]
fn a_refusal_says_no_more_than_the_listing() {
    let g = graph();
    // The label not granted: none of the three is listed.
    let people = only(&["Person"], &[]);
    assert_eq!(run(&g, Some(&people), "SHOW CONSTRAINTS"), Ok(0), "none is listed");
    for (q, _) in WRITES {
        let e = run(&g, Some(&people), q).expect_err("the constraint holds");
        assert_eq!(e, REFUSED, "a session that is not shown the constraint: `{q}`");
    }
    // Every label granted and one property of the key denied: the key alone is left out.
    let no_book = only(&["Person", "Audit"], &["book"]);
    assert_eq!(run(&g, Some(&no_book), "SHOW CONSTRAINTS"), Ok(2), "the key is not listed");
    for (q, named) in WRITES {
        let e = run(&g, Some(&no_book), q).expect_err("the constraint holds");
        let want = if named.contains("book") { REFUSED.to_string() } else { format!("constraint violation: {named}") };
        assert_eq!(e, want, "a session that is not shown the key: `{q}`");
    }
}

#[test]
fn a_session_shown_the_constraint_is_told_which_refused() {
    let g = graph();
    let both = only(&["Person", "Audit"], &[]);
    for scope in [None, Some(&both)] {
        assert_eq!(run(&g, scope, "SHOW CONSTRAINTS"), Ok(3), "all are listed");
        for (q, named) in WRITES {
            let e = run(&g, scope, q).expect_err("the constraint holds");
            assert_eq!(e, format!("constraint violation: {named}"), "a session that is shown the constraint: `{q}`");
        }
    }
}
