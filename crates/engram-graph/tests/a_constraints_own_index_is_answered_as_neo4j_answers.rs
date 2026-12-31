//! A uniqueness or key constraint's own index is answered as Neo4j answers
//! for the index backing one (ledger L-2185), at its DROP and at its
//! constraint's CREATE.
//!
//! `SHOW INDEXES` lists each uniqueness or key constraint's own index under
//! the constraint's name (L-2167). Neo4j refuses a DROP INDEX of it ("Unable
//! to drop index: Index belongs to constraint"), where engram answered that
//! no such index existed, or dropped an index row of the constraint's name
//! and schema from under it. And Neo4j refuses a constraint over a schema a
//! range index already covers ("There already exists an index … A
//! constraint cannot be created until the index has been dropped."), where
//! engram declared it beside the index, two indexes on one schema. An index
//! row of the constraint's own name and schema is its index, as a copy of
//! Neo4j's catalogue writes it, and the constraint is declared over it.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

fn ok(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    run(g, src).unwrap_or_else(|e| panic!("`{src}`: {e}")).rows
}

fn refused(g: &Graph, src: &str) -> String {
    match run(g, src) {
        Err(e) => e.to_string(),
        Ok(r) => panic!("`{src}` was answered: {:?}", r.rows),
    }
}

fn index_names(g: &Graph) -> Vec<Value> {
    ok(g, "SHOW INDEXES YIELD name RETURN name ORDER BY name").into_iter().map(|mut r| r.remove(0)).collect()
}

/// A CONSTRAINT'S OWN INDEX IS DROPPED WITH ITS CONSTRAINT, NOT ALONE.
#[test]
fn a_drop_index_of_a_constraints_own_index_is_refused_as_belonging_to_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE CONSTRAINT person_key FOR (n:Person) REQUIRE n.k IS UNIQUE");
    assert_eq!(index_names(&g), vec![Value::Str("person_key".into())], "listed as its constraint's");
    for drop in ["DROP INDEX person_key", "DROP INDEX person_key IF EXISTS"] {
        let why = refused(&g, drop);
        assert!(
            why.contains("Unable to drop index: Index belongs to constraint: `person_key`"),
            "`{drop}`: {why}"
        );
    }
    assert_eq!(index_names(&g), vec![Value::Str("person_key".into())], "still listed");
    ok(&g, "CREATE (:Person {k: 1})");
    assert!(refused(&g, "CREATE (:Person {k: 1})").contains("a value already exists"), "the constraint still holds");
    ok(&g, "DROP CONSTRAINT person_key");
    assert_eq!(index_names(&g), Vec::<Value>::new(), "gone with its constraint");
    // A name nothing holds is answered as before.
    assert!(refused(&g, "DROP INDEX person_key").contains("does not exist"));
    ok(&g, "DROP INDEX person_key IF EXISTS");
}

/// AN INDEX ROW OF THE CONSTRAINT'S OWN NAME AND SCHEMA IS ITS INDEX, as a
/// copy of Neo4j's catalogue writes it: listed once, and dropped only with its
/// constraint.
#[test]
fn an_index_of_the_constraints_own_name_and_schema_is_its_own() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE INDEX repo_key FOR (r:Cinder) ON (r.id)");
    ok(&g, "CREATE CONSTRAINT repo_key FOR (r:Cinder) REQUIRE r.id IS UNIQUE");
    assert_eq!(index_names(&g), vec![Value::Str("repo_key".into())]);
    let why = refused(&g, "DROP INDEX repo_key");
    assert!(why.contains("Index belongs to constraint: `repo_key`"), "{why}");
}

/// A CONSTRAINT OVER A SCHEMA ANOTHER INDEX COVERS IS REFUSED, `IF NOT EXISTS`
/// too, and nothing is declared; once the index is dropped it is made.
#[test]
fn a_constraint_over_a_schema_another_index_covers_is_refused_as_neo4j_refuses_it() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE INDEX book_isbn_idx FOR (b:Book) ON (b.isbn)");
    ok(&g, "CREATE (:Book {isbn: '1'}), (:Book {isbn: '2'})");
    for create in [
        "CREATE CONSTRAINT book_isbn FOR (b:Book) REQUIRE b.isbn IS UNIQUE",
        "CREATE CONSTRAINT book_isbn IF NOT EXISTS FOR (b:Book) REQUIRE b.isbn IS UNIQUE",
        "CREATE CONSTRAINT book_isbn_key FOR (b:Book) REQUIRE b.isbn IS NODE KEY",
    ] {
        let why = refused(&g, create);
        assert!(
            why.contains(
                "There already exists an index (:Book {isbn}). A constraint cannot be created until the index has been dropped."
            ),
            "`{create}`: {why}"
        );
    }
    assert!(ok(&g, "SHOW CONSTRAINTS").is_empty(), "a refused constraint declared something");
    assert_eq!(index_names(&g), vec![Value::Str("book_isbn_idx".into())]);
    ok(&g, "CREATE (:Book {isbn: '1'})");
    // An existence constraint owns no index, and is declared beside it.
    ok(&g, "CREATE CONSTRAINT book_isbn_present FOR (b:Book) REQUIRE b.isbn IS NOT NULL");
    // A composite over more keys is another schema.
    ok(&g, "CREATE CONSTRAINT book_isbn_ed FOR (b:Book) REQUIRE (b.isbn, b.ed) IS UNIQUE");
    // Its index dropped, the constraint is made, and holds.
    ok(&g, "MATCH (b:Book {isbn: '1'}) WITH b SKIP 1 DELETE b");
    ok(&g, "DROP INDEX book_isbn_idx");
    ok(&g, "CREATE CONSTRAINT book_isbn FOR (b:Book) REQUIRE b.isbn IS UNIQUE");
    assert!(refused(&g, "CREATE (:Book {isbn: '2'})").contains("a value already exists"), "the constraint holds");
}

/// The relationship form is refused alike, its schema written as Neo4j writes
/// a relationship's.
#[test]
fn a_relationship_constraint_over_an_indexed_schema_is_refused_alike() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ok(&g, "CREATE INDEX knows_since FOR ()-[r:KNOWS]-() ON (r.since)");
    let why = refused(&g, "CREATE CONSTRAINT knows_since_unique FOR ()-[r:KNOWS]-() REQUIRE r.since IS UNIQUE");
    assert!(why.contains("There already exists an index ()-[:KNOWS {since}]-()."), "{why}");
    assert!(ok(&g, "SHOW CONSTRAINTS").is_empty());
    ok(&g, "CREATE CONSTRAINT knows_id_unique FOR ()-[r:KNOWS]-() REQUIRE r.id IS UNIQUE");
}
