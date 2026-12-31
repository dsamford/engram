//! `SHOW INDEXES` and `SHOW CONSTRAINTS` have Neo4j's columns, and what
//! `createStatement` says makes a rule makes it again: run on an empty graph it
//! declares one that is equal in every setting, for every kind there is.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn ok(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}")).rows
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// The one text `q` answers.
fn text(g: &Graph, q: &str) -> String {
    match ok(g, q).as_slice() {
        [row] => match row.as_slice() {
            [Value::Str(s)] => s.clone(),
            other => panic!("`{q}` answered {other:?}"),
        },
        other => panic!("`{q}` answered {other:?}"),
    }
}

#[test]
fn an_index_is_made_again_equal_in_every_setting() {
    for (kind, declare) in [
        ("range", "CREATE INDEX i FOR (n:Crate) ON (n.number)"),
        ("range of two", "CREATE RANGE INDEX i FOR (n:Crate) ON (n.number, n.weight)"),
        ("range of relationships", "CREATE INDEX i FOR ()-[r:UNDER]-() ON (r.since)"),
        ("text", "CREATE TEXT INDEX i FOR (n:Crate) ON (n.note)"),
        ("point", "CREATE POINT INDEX i FOR (n:Crate) ON (n.spot)"),
        ("full-text", "CREATE FULLTEXT INDEX i FOR (n:Crate|Shelf) ON EACH [n.note, n.title]"),
        (
            "full-text by an analyzer",
            "CREATE FULLTEXT INDEX i FOR (n:Crate) ON EACH [n.note] OPTIONS {indexConfig: {`fulltext.analyzer`: 'english'}}",
        ),
        ("full-text of relationships", "CREATE FULLTEXT INDEX i FOR ()-[r:UNDER|BESIDE]-() ON EACH [r.note]"),
        ("vector", "CREATE VECTOR INDEX i FOR (n:Crate) ON n.taste"),
        (
            "vector with all it takes",
            "CREATE VECTOR INDEX i FOR (n:Crate|Shelf) ON n.taste WITH [n.number, n.weight] OPTIONS {indexConfig: {\
             `vector.dimensions`: 3, `vector.similarity_function`: 'cosine', `vector.quantization.enabled`: true, \
             `vector.quantization.type`: 'binary', `vector.default_search_expansion_factor`: 1.15, `vector.hnsw.m`: 7, \
             `vector.hnsw.ef_construction`: 33, `engram.space`: 'it\\'s a \\\\ space'}}",
        ),
        (
            "vector by distance",
            "CREATE VECTOR INDEX i FOR (n:Crate) ON n.taste OPTIONS {indexConfig: {`vector.similarity_function`: 'euclidean'}}",
        ),
        ("vector of relationships", "CREATE VECTOR INDEX i FOR ()-[r:UNDER]-() ON r.taste"),
        ("sparse", "CREATE SPARSE INDEX i FOR (n:Crate) ON (n.words)"),
        (
            "sparse with all it takes",
            "CREATE SPARSE INDEX i FOR (n:Crate) ON (n.words) WITH [n.number] OPTIONS {indexConfig: {\
             `sparse.quantization.enabled`: true, `sparse.default_search_expansion_factor`: 4}}",
        ),
        // Names that hold what a statement gives a meaning to.
        ("odd names", "CREATE INDEX `i` FOR (n:`A ``crate``, or \\ 'two'`) ON (n.`the number`, n.`n.b`)"),
    ] {
        let (first, again) = (graph(), graph());
        ok(&first, declare);
        let create = text(&first, "SHOW INDEXES YIELD createStatement");
        ok(&again, &create);
        let def = |g: &Graph| g.index_def("i").expect("the catalogue reads").expect("declared");
        assert_eq!(def(&again), def(&first), "{kind} was not made again as it was by `{create}`");
        assert_eq!(ok(&again, "SHOW INDEXES YIELD *"), ok(&first, "SHOW INDEXES YIELD *"), "{kind}: `{create}`");
    }
}

#[test]
fn a_constraint_is_made_again_and_its_index_with_it() {
    for (kind, declare, owns) in [
        ("unique", "CREATE CONSTRAINT c FOR (n:Crate) REQUIRE n.number IS UNIQUE", true),
        ("unique together", "CREATE CONSTRAINT c FOR (n:Crate) REQUIRE (n.number, n.weight) IS UNIQUE", true),
        ("unique, of relationships", "CREATE CONSTRAINT c FOR ()-[r:UNDER]-() REQUIRE r.since IS UNIQUE", true),
        ("a key", "CREATE CONSTRAINT c FOR (n:Crate) REQUIRE (n.number, n.weight) IS NODE KEY", true),
        ("a key of relationships", "CREATE CONSTRAINT c FOR ()-[r:UNDER]-() REQUIRE r.since IS RELATIONSHIP KEY", true),
        ("required", "CREATE CONSTRAINT c FOR (n:Crate) REQUIRE n.number IS NOT NULL", false),
        ("required, of relationships", "CREATE CONSTRAINT c FOR ()-[r:UNDER]-() REQUIRE r.since IS NOT NULL", false),
        ("a type", "CREATE CONSTRAINT c FOR (n:Crate) REQUIRE n.number IS :: FLOAT | INTEGER", false),
        (
            "a list's type, of relationships",
            "CREATE CONSTRAINT c FOR ()-[r:UNDER]-() REQUIRE r.tags IS :: LIST<STRING NOT NULL>",
            false,
        ),
    ] {
        let (first, again) = (graph(), graph());
        ok(&first, declare);
        let create = text(&first, "SHOW CONSTRAINTS YIELD createStatement");
        ok(&again, &create);
        for listing in ["SHOW CONSTRAINTS YIELD *", "SHOW INDEXES YIELD *"] {
            assert_eq!(ok(&again, listing), ok(&first, listing), "{kind} was not made again as it was by `{create}`");
        }
        // Its own index is made by it, and by no statement of the index's own.
        let indexes = ok(&first, "SHOW INDEXES YIELD createStatement, owningConstraint");
        let want = if owns { vec![vec![Value::Str(create), s("c")]] } else { Vec::new() };
        assert_eq!(indexes, want, "{kind}: the index it owns");
    }
}

/// A full-text index that scores as none declared now does is made again by no
/// statement: null, and not one that would score another way.
#[test]
fn an_index_no_statement_makes_again_has_none() {
    let g = graph();
    g.set_bm25_by_default(false);
    ok(&g, "CREATE FULLTEXT INDEX i FOR (n:Crate) ON EACH [n.note]");
    let create = "SHOW INDEXES YIELD createStatement";
    assert!(matches!(ok(&g, create)[0][0], Value::Str(_)), "a server that scores so makes it again");
    g.set_bm25_by_default(true);
    assert_eq!(ok(&g, create), [[Value::Null]], "a statement that would make an index of another scoring");
}

#[test]
fn the_columns_are_neo4js_and_what_is_not_known_is_null() {
    let g = graph();
    ok(&g, "CREATE CONSTRAINT one FOR (n:Crate) REQUIRE n.number IS UNIQUE");
    ok(&g, "CREATE INDEX two FOR (n:Crate) ON (n.weight)");
    let columns = |q: &str| {
        let stmt = parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
        run_stmt(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e}")).columns
    };
    let few = [
        "id",
        "name",
        "state",
        "populationPercent",
        "type",
        "entityType",
        "labelsOrTypes",
        "properties",
        "indexProvider",
        "owningConstraint",
        "lastRead",
        "readCount",
    ];
    let more = ["trackedSince", "options", "failureMessage", "createStatement"];
    assert_eq!(columns("SHOW INDEXES"), few, "a bare SHOW INDEXES");
    assert_eq!(columns("SHOW INDEXES WHERE name = 'two'"), few, "a WHERE alone");
    assert_eq!(columns("SHOW INDEXES YIELD *"), [&few[..], &more[..]].concat(), "every column");
    let few = ["id", "name", "type", "entityType", "labelsOrTypes", "properties", "ownedIndex", "propertyType"];
    assert_eq!(columns("SHOW CONSTRAINTS"), few, "a bare SHOW CONSTRAINTS");
    assert_eq!(columns("SHOW CONSTRAINTS YIELD *"), [&few[..], &["options", "createStatement"][..]].concat());

    assert_eq!(
        ok(
            &g,
            "SHOW INDEXES YIELD * WHERE name = 'two' \
             RETURN id, indexProvider, lastRead, readCount, trackedSince, failureMessage, createStatement"
        ),
        [[
            Value::Null,
            s("range-1.0"),
            Value::Null,
            Value::Null,
            Value::Null,
            s(""),
            s("CREATE RANGE INDEX `two` FOR (n:`Crate`) ON (n.`weight`)"),
        ]]
    );
    assert_eq!(
        text(&g, "SHOW CONSTRAINTS YIELD createStatement"),
        "CREATE CONSTRAINT `one` FOR (n:`Crate`) REQUIRE (n.`number`) IS UNIQUE"
    );
}
