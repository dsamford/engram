//! `SHOW` with a kind before `CONSTRAINTS` or `INDEXES` lists that kind and no
//! other, in every form Neo4j reads. What `CREATE TEXT INDEX` makes is a `TEXT`
//! index, by its type and by `SHOW TEXT INDEXES`.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) -> Result<Vec<Vec<Value>>, RunError> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).map(|r| r.rows)
}

fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "CREATE CONSTRAINT n_exists FOR (n:Crate) REQUIRE n.a IS NOT NULL",
        "CREATE CONSTRAINT n_key FOR (n:Crate) REQUIRE n.b IS NODE KEY",
        "CREATE CONSTRAINT n_type FOR (n:Crate) REQUIRE n.c IS :: INTEGER",
        "CREATE CONSTRAINT n_unique FOR (n:Crate) REQUIRE n.d IS UNIQUE",
        "CREATE CONSTRAINT r_exists FOR ()-[r:UNDER]-() REQUIRE r.a IS NOT NULL",
        "CREATE CONSTRAINT r_key FOR ()-[r:UNDER]-() REQUIRE r.b IS RELATIONSHIP KEY",
        "CREATE CONSTRAINT r_type FOR ()-[r:UNDER]-() REQUIRE r.c IS :: INTEGER",
        "CREATE CONSTRAINT r_unique FOR ()-[r:UNDER]-() REQUIRE r.d IS UNIQUE",
        "CREATE FULLTEXT INDEX i_full FOR (n:Shelf) ON EACH [n.a]",
        "CREATE POINT INDEX i_point FOR (n:Shelf) ON (n.b)",
        "CREATE RANGE INDEX i_range FOR (n:Shelf) ON (n.c)",
        "CREATE TEXT INDEX i_text FOR (n:Shelf) ON (n.d)",
        "CREATE VECTOR INDEX i_vector FOR (n:Shelf) ON n.e",
    ] {
        run(&g, q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    }
    g
}

/// The names `q` lists.
fn names(g: &Graph, q: &str) -> Vec<String> {
    run(g, &format!("{q} YIELD name"))
        .unwrap_or_else(|e| panic!("`{q}`: {e}"))
        .into_iter()
        .map(|r| match r.as_slice() {
            [Value::Str(name)] => name.clone(),
            other => panic!("`{q}` lists {other:?}"),
        })
        .collect()
}

#[test]
fn each_kind_of_constraint_is_listed_by_every_name_it_has() {
    let g = graph();
    let all = ["n_exists", "n_key", "n_type", "n_unique", "r_exists", "r_key", "r_type", "r_unique"];
    let cases: &[(&[&str], &[&str])] = &[
        (&["ALL", ""], &all),
        (&["UNIQUENESS", "UNIQUE", "PROPERTY UNIQUENESS", "PROPERTY UNIQUE"], &["n_unique", "r_unique"]),
        (&["NODE UNIQUENESS", "NODE UNIQUE", "NODE PROPERTY UNIQUENESS"], &["n_unique"]),
        (&["RELATIONSHIP UNIQUENESS", "RELATIONSHIP UNIQUE", "REL UNIQUENESS", "REL UNIQUE"], &["r_unique"]),
        (&["KEY"], &["n_key", "r_key"]),
        (&["NODE KEY"], &["n_key"]),
        (&["RELATIONSHIP KEY", "REL KEY"], &["r_key"]),
        (&["EXISTENCE", "EXIST", "PROPERTY EXISTENCE", "PROPERTY EXIST"], &["n_exists", "r_exists"]),
        (&["NODE EXISTENCE", "NODE EXIST", "NODE PROPERTY EXISTENCE", "node property exist"], &["n_exists"]),
        (&["RELATIONSHIP EXISTENCE", "REL EXIST", "REL PROPERTY EXISTENCE"], &["r_exists"]),
        (&["PROPERTY TYPE"], &["n_type", "r_type"]),
        (&["NODE PROPERTY TYPE"], &["n_type"]),
        (&["RELATIONSHIP PROPERTY TYPE", "REL PROPERTY TYPE"], &["r_type"]),
    ];
    for (kinds, want) in cases {
        for kind in kinds.iter() {
            for word in ["CONSTRAINTS", "CONSTRAINT"] {
                assert_eq!(names(&g, &format!("SHOW {kind} {word}")), *want, "the constraints of `SHOW {kind} {word}`");
            }
        }
    }
    // Without a YIELD the columns are every listing's, and a WHERE filters.
    assert_eq!(run(&g, "SHOW KEY CONSTRAINTS").expect("answered")[0].len(), 8);
    assert_eq!(run(&g, "SHOW KEY CONSTRAINTS WHERE name = 'r_key'").expect("answered").len(), 1);
    // What is no kind is refused, and not read as every one.
    for q in ["SHOW NODE CONSTRAINTS", "SHOW TYPE CONSTRAINTS", "SHOW ODD KEY CONSTRAINTS", "SHOW NODE NODE KEY CONSTRAINTS"] {
        assert!(run(&g, q).is_err(), "`{q}` was answered");
    }
}

#[test]
fn each_kind_of_index_is_listed_by_its_name() {
    let g = graph();
    let cases: &[(&str, &[&str])] = &[
        ("FULLTEXT", &["i_full"]),
        ("POINT", &["i_point"]),
        ("RANGE", &["i_range", "n_key", "n_unique", "r_key", "r_unique"]),
        ("TEXT", &["i_text"]),
        // Engram's own word for it.
        ("TRIGRAM", &["i_text"]),
        ("VECTOR", &["i_vector"]),
        // There is none: every label's and type's members are kept without.
        ("LOOKUP", &[]),
        ("ALL", &["i_full", "i_point", "i_range", "i_text", "i_vector", "n_key", "n_unique", "r_key", "r_unique"]),
    ];
    for (kind, want) in cases {
        for word in ["INDEXES", "INDEX"] {
            assert_eq!(names(&g, &format!("SHOW {kind} {word}")), *want, "the indexes of `SHOW {kind} {word}`");
        }
    }
    let kind = run(&g, "SHOW INDEXES YIELD name, type WHERE name = 'i_text' RETURN type").expect("answered");
    assert_eq!(kind, [[Value::Str("TEXT".into())]], "what CREATE TEXT INDEX makes");
}
