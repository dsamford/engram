//! WHAT A SESSION MAY NOT SEE OF A GRAPH'S RELATIONSHIPS, FULL TEXT ANSWERS AS
//! WHAT ISN'T THERE. A relationship of a hidden type, one with a hidden end
//! and one with a denied property are neither found nor counted, and are not
//! felt in another's score.
//!
//! Every statement runs under one scope on two graphs that differ only in
//! what that scope hides, the relationships and the indexes over them, and is
//! answered alike on both, byte for byte. A session that sees only some
//! labels or types is refused every full-text search by name, before anything
//! is read: a score holds how many documents there are, and the hidden ones
//! would be among them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use engram_cypher::{Value, parse_any};
use engram_graph::{AccessScope, Graph, Visibility, run_stmt, with_access};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

/// The whole answer as a client is told it: the rows, or the error's kind and
/// its message.
fn answer(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> String {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    format!("{:?}", with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new())).map(|r| r.rows))
}

fn ok(g: &Graph, s: Option<&Arc<AccessScope>>, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    with_access(s.cloned(), || run_stmt(g, &stmt, BTreeMap::new())).unwrap_or_else(|e| panic!("`{src}`: {e}")).rows
}

/// What every graph holds.
const OPEN: &[&str] = &[
    "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT]-() ON EACH [r.note]",
    "CREATE (a:Depot {k: 1}), (b:Depot {k: 2}), (a)-[:SENT {k: 1, note: 'late parcel'}]->(b), \
     (b)-[:SENT {k: 2, note: 'late late crate'}]->(a), (a)-[:SENT {k: 3, note: 'salt'}]->(a)",
];

/// What the scopes that hide rows hide.
const HIDDEN_ROWS: &[&str] = &[
    "MATCH (a:Depot {k: 1}), (b:Depot {k: 2}) UNWIND range(10, 40) AS k CREATE (a)-[:COVERT {k: k, note: 'late'}]->(b)",
    "MATCH (a:Depot {k: 1}) UNWIND range(50, 80) AS k CREATE (a)-[:SENT {k: k, note: 'late'}]->(:Vault {k: k})",
    "CREATE FULLTEXT INDEX covert_notes FOR ()-[r:COVERT]-() ON EACH [r.note]",
    "CREATE FULLTEXT INDEX both_notes FOR ()-[r:SENT|COVERT]-() ON EACH [r.note]",
];

/// What the scope that denies a property hides.
const HIDDEN_VALUES: &[&str] = &[
    "MATCH ()-[r:SENT]->() SET r.price = 'late dear dear'",
    "CREATE FULLTEXT INDEX prices FOR ()-[r:SENT]-() ON EACH [r.price]",
    "CREATE FULLTEXT INDEX notes_and_prices FOR ()-[r:SENT]-() ON EACH [r.note, r.price]",
];

fn graph(hidden: &[&str]) -> Graph {
    let g = Graph::new(Store::new(), Realm(7), Namespace(1));
    for q in OPEN.iter().chain(hidden) {
        ok(&g, None, q);
    }
    g
}

/// Every statement that could tell of a relationship by full text, over the
/// index everybody may know of, over the hidden ones, and over none.
fn statements() -> Vec<String> {
    let mut out = Vec::new();
    for index in ["notes", "covert_notes", "both_notes", "prices", "notes_and_prices", "nowhere"] {
        for q in ["late", "dear", "nothing"] {
            out.push(format!(
                "CALL db.index.fulltext.queryRelationships('{index}', '{q}') YIELD relationship, score \
                 RETURN relationship.k AS k, score"
            ));
            out.push(format!(
                "CALL db.index.fulltext.queryRelationships('{index}', '{q}', {{limit: 1}}) YIELD score RETURN count(score)"
            ));
        }
        out.push(format!("CALL db.index.fulltext.queryNodes('{index}', 'late') YIELD node RETURN count(node)"));
        out.push(format!("CALL db.index.vector.queryRelationships('{index}', 1, [1.0]) YIELD score RETURN count(score)"));
        out.push(format!("DROP INDEX {index}"));
    }
    out.push("SHOW INDEXES YIELD name, entityType, labelsOrTypes, properties".to_string());
    out.push("SHOW FULLTEXT INDEXES YIELD name RETURN count(name)".to_string());
    out
}

#[test]
fn four_scopes_are_answered_alike_with_and_without_what_they_hide() {
    let scope = |labels: Visibility, types: Visibility, denied: &[&str]| {
        Arc::new(AccessScope { labels, types, denied_props: set(denied) })
    };
    let hidden = |x: &str| Visibility { only: None, hidden: set(&[x]) };
    let only = |x: &str| Visibility { only: Some(set(&[x])), hidden: BTreeSet::new() };
    let covert: &[&str] = &HIDDEN_ROWS[..1];
    let covert_indexed: Vec<&str> = covert.iter().chain(&HIDDEN_ROWS[2..]).copied().collect();
    let vaults: &[&str] = &HIDDEN_ROWS[1..2];
    for (which, s, hides) in [
        ("a hidden type", scope(Visibility::all(), hidden("COVERT"), &[]), covert_indexed.as_slice()),
        ("a hidden end", scope(hidden("Vault"), Visibility::all(), &[]), vaults),
        ("one type and one label alone", scope(only("Depot"), only("SENT"), &[]), HIDDEN_ROWS),
        ("a denied property", scope(Visibility::all(), Visibility::all(), &["price"]), HIDDEN_VALUES),
    ] {
        for q in statements() {
            // A graph of each for every statement: a DROP that went through
            // leaves the next one a graph without the index.
            let (holds, never) = (graph(hides), graph(&[]));
            assert_eq!(
                answer(&holds, Some(&s), &q),
                answer(&never, Some(&s), &q),
                "under {which}, `{q}` tells a graph that holds it from one that doesn't"
            );
        }
        // The premise: a session that sees everything tells the two apart.
        let q = "CALL db.index.fulltext.queryRelationships('notes', 'late') YIELD relationship, score RETURN score";
        if which == "a hidden end" {
            assert_ne!(answer(&graph(hides), None, q), answer(&graph(&[]), None, q), "the fixture hides nothing");
        }
    }
}

#[test]
fn a_session_that_sees_some_rows_is_refused_and_one_denied_another_property_is_answered() {
    let g = graph(HIDDEN_ROWS);
    ok(&g, None, "MATCH ()-[r:SENT]->() SET r.price = 'dear'");
    let q = "CALL db.index.fulltext.queryRelationships('notes', 'late') YIELD relationship, score RETURN relationship.k AS k, score";
    let types = Arc::new(AccessScope { types: Visibility { only: None, hidden: set(&["COVERT"]) }, ..AccessScope::default() });
    let said = answer(&g, Some(&types), q);
    assert!(said.contains("Forbidden") && said.contains("db.index.fulltext.queryRelationships"), "{said}");
    let denied = Arc::new(AccessScope { denied_props: set(&["price"]), ..AccessScope::default() });
    let mine = ok(&g, Some(&denied), q);
    assert_eq!(mine, ok(&g, None, q), "the index covers nothing this session may not read");
    assert!(!mine.is_empty());
    // And what it is handed is read as it may read it.
    let handed = "CALL db.index.fulltext.queryRelationships('notes', 'late') YIELD relationship RETURN relationship.k, relationship";
    assert!(!format!("{:?}", ok(&g, Some(&denied), handed)).contains("dear"), "a denied value was handed out");
}

/// A NAME IS A TYPE'S HERE, and no label's: what decides is whether the
/// session sees relationships of that type.
#[test]
fn an_index_is_shown_and_declared_by_the_types_a_session_sees() {
    let g = graph(&[]);
    ok(&g, None, "CREATE FULLTEXT INDEX memos FOR ()-[r:Memo]-() ON EACH [r.note]");
    let names = |s: &Arc<AccessScope>| ok(&g, Some(s), "SHOW INDEXES YIELD name WHERE name = 'memos' RETURN name").len();
    let memo = || Visibility { only: None, hidden: set(&["Memo"]) };
    let no_type = Arc::new(AccessScope { types: memo(), ..AccessScope::default() });
    let no_label = Arc::new(AccessScope { labels: memo(), ..AccessScope::default() });
    assert_eq!(names(&no_type), 0, "an index over a hidden type is listed");
    assert_eq!(names(&no_label), 1, "an index over a type is hidden by a label of its name");
    let declare = "CREATE FULLTEXT INDEX more FOR ()-[r:Memo]-() ON EACH [r.note]";
    let said = answer(&g, Some(&no_type), declare);
    assert!(said.contains("Forbidden") && said.contains("relationship type"), "{said}");
    assert!(answer(&g, Some(&no_label), declare).starts_with("Ok"), "a label of its name refused a type's index");
}
