//! A FULL-TEXT INDEX OVER RELATIONSHIPS ANSWERS AS A SCAN OF THEM, to the
//! last bit of every score, whatever is written between the questions.
//!
//! * its documents are the relationships of its types with at least one word
//!   in a covered property: one without a word is not counted, so making or
//!   deleting one moves no score;
//! * it is carried on from the relationship properties' log, over loops, a
//!   DETACH DELETE and a value that is no text, and is then what a build over
//!   the same store gives;
//! * a transaction's own writes are in its answers, and in no other's before
//!   the commit;
//! * a relationship vector index over the same property reads the same log and
//!   doesn't prune from it what the full-text index has yet to read;
//! * a node index and a relationship index that bore one name over one word
//!   are never answered from each other;
//! * each surface asks the entity it names, and the definition is listed, kept
//!   over a restart and built by a warm.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{
    FulltextWindow, Graph, IndexDef, QueryResult, RunError, run_stmt, set_index_build_race_hook_for_test,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn try_run(g: &Graph, src: &str) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    try_run(g, src).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

const WORDS: [&str; 10] = ["late", "parcel", "crate", "harbour", "winter", "ledger", "copper", "lantern", "ferry", "salt"];

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A sentence of `n` words, the same for the same seed.
fn text(seed: u64, n: u64) -> String {
    (0..n).map(|i| WORDS[(splitmix(seed * 131 + i) % WORDS.len() as u64) as usize]).collect::<Vec<_>>().join(" ")
}

/// Twenty depots, and `n` relationships between them: SENT and LENT, which
/// the index `notes` covers, and OWED, which it doesn't, all with texts; every
/// ninth is a loop.
fn graph(n: u64) -> (Store, Graph) {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    run(&g, "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT|LENT]-() ON EACH [r.note, r.reason]");
    run(&g, "UNWIND range(0, 19) AS i CREATE (:Depot {i: i, note: 'late late parcel'})");
    for k in 0..n {
        let (from, to) = (splitmix(k) % 20, if k % 9 == 0 { splitmix(k) % 20 } else { splitmix(k ^ 77) % 20 });
        let of = ["SENT", "LENT", "OWED"][(k % 3) as usize];
        run(
            &g,
            &format!(
                "MATCH (a:Depot {{i: {from}}}), (b:Depot {{i: {to}}}) \
                 CREATE (a)-[:{of} {{k: {k}, note: '{}', reason: '{}'}}]->(b)",
                text(k, 2 + k % 7),
                text(k + 10_000, 1 + k % 3)
            ),
        );
    }
    (store, g)
}

/// `(k, score bits)` of every hit of `index`, best first.
fn answer(g: &Graph, index: &str, q: &str) -> Vec<(i64, u64)> {
    g.fulltext_query_relationships(index, q, FulltextWindow::default())
        .unwrap_or_else(|e| panic!("`{q}` of `{index}`: {e}"))
        .into_iter()
        .map(|(hit, score)| match &hit {
            Value::Rel { props, .. } => match props.get("k") {
                Some(Value::Int(k)) => (*k, score.to_bits()),
                other => panic!("{other:?}"),
            },
            other => panic!("no relationship: {other:?}"),
        })
        .collect()
}

const QUESTIONS: [&str; 5] = ["late", "copper lantern", "ferry salt late", "winter winter ledger", "Harbour, crate!"];

/// `g` answers as its own scan does, and as a build over the same store does.
fn answers_as_the_scan(store: &Store, g: &Graph, after: &str) {
    let fresh = Graph::new(store.clone(), Realm(1), Namespace(1));
    for q in QUESTIONS {
        let carried = answer(g, "notes", q);
        assert_eq!(carried, answer(&fresh, "notes", q), "after {after} `{q}` is answered otherwise than by a build anew");
        g.set_bm25_scoring(false);
        let scanned = answer(g, "notes", q);
        g.set_bm25_scoring(true);
        assert_eq!(carried, scanned, "after {after} `{q}` is answered otherwise than by a scan");
        assert!(!carried.is_empty(), "`{q}` finds nothing, which proves nothing");
    }
}

#[test]
fn every_write_is_carried_on_and_answered_as_by_a_scan() {
    let (store, g) = graph(120);
    answers_as_the_scan(&store, &g, "the build");
    let built = g.relationship_fulltext_index_stats("notes").expect("built");
    assert_eq!((built.docs, built.pending), (80, 0), "two of three types are covered");
    for (what, stmt) in [
        ("a covered property set", "MATCH ()-[r {k: 3}]->() SET r.note = 'late late ferry'"),
        ("the other covered property set", "MATCH ()-[r {k: 4}]->() SET r.reason = 'salt salt salt late'"),
        ("a covered property removed", "MATCH ()-[r {k: 6}]->() REMOVE r.note"),
        ("both covered properties removed", "MATCH ()-[r {k: 7}]->() REMOVE r.note, r.reason"),
        ("a text made a number", "MATCH ()-[r {k: 10}]->() SET r.note = 42, r.reason = 7"),
        ("a text made one without a word", "MATCH ()-[r {k: 12}]->() SET r.note = '...', r.reason = '!'"),
        ("several set as one", "MATCH ()-[r {k: 13}]->() SET r += {note: 'copper', reason: 'winter'}"),
        ("all properties replaced", "MATCH ()-[r {k: 15}]->() SET r = {k: 15, note: 'lantern lantern'}"),
        ("a relationship made", "MATCH (a:Depot {i: 1}), (b:Depot {i: 2}) CREATE (a)-[:SENT {k: 1000, note: 'late'}]->(b)"),
        ("a loop made", "MATCH (a:Depot {i: 1}) CREATE (a)-[:LENT {k: 1001, reason: 'crate harbour'}]->(a)"),
        ("a relationship deleted", "MATCH ()-[r {k: 16}]->() DELETE r"),
        ("a loop deleted", "MATCH ()-[r {k: 18}]->() DELETE r"),
        ("a node detached and deleted", "MATCH (a:Depot {i: 1}) DETACH DELETE a"),
    ] {
        run(&g, stmt);
        answers_as_the_scan(&store, &g, what);
        let held = g.relationship_fulltext_index_stats("notes").expect("held");
        assert!(held.pending > 0, "after {what} the index was built anew and not carried on: {held:?}");
    }
}

/// THE NUMBER OF DOCUMENTS IS IN EVERY SCORE, and a relationship without a
/// word is none of them: not at the build, not when it is written later, and
/// not in the scan.
#[test]
fn a_relationship_without_a_word_moves_no_score() {
    let (store, g) = graph(60);
    let before = answer(&g, "notes", "late");
    let docs = g.relationship_fulltext_index_stats("notes").expect("built").docs;
    run(&g, "MATCH (a:Depot {i: 3}), (b:Depot {i: 4}) UNWIND range(1, 50) AS i CREATE (a)-[:SENT {k: 2000 + i}]->(b)");
    run(&g, "MATCH (a:Depot {i: 3}), (b:Depot {i: 4}) UNWIND range(1, 50) AS i CREATE (a)-[:SENT {k: 3000 + i, note: '?!'}]->(b)");
    run(&g, "MATCH (a:Depot {i: 3}), (b:Depot {i: 4}) UNWIND range(1, 50) AS i CREATE (a)-[:LENT {k: 4000 + i, note: i}]->(b)");
    assert_eq!(answer(&g, "notes", "late"), before, "a relationship without a word moved a score");
    assert_eq!(g.relationship_fulltext_index_stats("notes").expect("held").docs, docs, "and was counted");
    answers_as_the_scan(&store, &g, "a hundred and fifty relationships without a word");
    run(&g, "MATCH ()-[r:SENT|LENT]->() WHERE r.k > 2000 DELETE r");
    assert_eq!(answer(&g, "notes", "late"), before, "a relationship without a word moved a score as it went");
}

#[test]
fn a_transaction_finds_its_own_writes_and_nobody_else_does_before_the_commit() {
    let (store, g) = graph(60);
    let before = answer(&g, "notes", "quince");
    assert!(before.is_empty());
    let late = answer(&g, "notes", "late");
    let txn = g.open_txn();
    let (txn, ()) = g.with_txn(txn, || {
        run(&g, "MATCH (a:Depot {i: 5}), (b:Depot {i: 6}) CREATE (a)-[:SENT {k: 5000, note: 'quince quince'}]->(b)");
        run(&g, "MATCH ()-[r {k: 3}]->() SET r.note = 'quince pear'");
        run(&g, "MATCH ()-[r {k: 4}]->() DELETE r");
        // One without a word is none of its documents either.
        run(&g, "MATCH (a:Depot {i: 5}), (b:Depot {i: 6}) CREATE (a)-[:SENT {k: 5001, note: '--'}]->(b)");
        let own = answer(&g, "notes", "quince");
        assert_eq!(own.iter().map(|h| h.0).collect::<Vec<_>>(), [5000, 3], "a transaction misses its own writes");
        let (by_index, late_in_it) = (own, answer(&g, "notes", "late"));
        assert!(late_in_it.iter().all(|h| h.0 != 4), "and finds what it deleted");
        g.set_bm25_scoring(false);
        assert_eq!(answer(&g, "notes", "quince"), by_index, "its own writes are scored otherwise by a scan");
        assert_eq!(answer(&g, "notes", "late"), late_in_it, "its own writes are scored otherwise by a scan");
        g.set_bm25_scoring(true);
    });
    assert!(answer(&g, "notes", "quince").is_empty(), "an open transaction's writes are found outside it");
    assert_eq!(answer(&g, "notes", "late"), late, "an open transaction's writes move a score outside it");
    g.commit_owned(txn).expect("commit");
    assert_eq!(answer(&g, "notes", "quince").len(), 2);
    answers_as_the_scan(&store, &g, "the commit");
}

/// ONE LOG, TWO READERS. The vector index is asked after every write, so it
/// is always the newer of the two and prunes the log as it catches up.
#[test]
fn a_vector_index_over_the_same_property_takes_nothing_the_text_has_yet_to_read() {
    let (store, g) = graph(60);
    run(&g, "CREATE VECTOR INDEX bearings FOR ()-[r:BEARS]-() ON r.note");
    run(&g, "MATCH (a:Depot {i: 7}), (b:Depot {i: 8}) CREATE (a)-[:BEARS {k: 6000, note: [1.0, 0.0]}]->(b)");
    let nearest = "CALL db.index.vector.queryRelationships('bearings', 1, [1.0, 0.0]) YIELD relationship RETURN relationship.k";
    assert_eq!(run(&g, nearest), [[Value::Int(6000)]]);
    answers_as_the_scan(&store, &g, "the build");
    for k in [0, 1, 3, 4, 6, 7, 9, 10, 12, 13] {
        run(&g, &format!("MATCH ()-[r {{k: {k}}}]->() SET r.note = 'late ferry {k}'"));
        assert_eq!(run(&g, nearest), [[Value::Int(6000)]]);
    }
    answers_as_the_scan(&store, &g, "ten writes the vector index read first");
    let held = g.relationship_fulltext_index_stats("notes").expect("held");
    assert!(held.pending > 0, "the log was pruned of what the full-text index had yet to read: {held:?}");
}

/// A TYPE FIRST WRITTEN WHILE ITS INDEX IS ABOUT TO BE BUILT, or carried on.
/// The write is before what the build reads and before its log, so an index
/// that asked for the type too early would lack the relationship for good.
#[test]
fn the_first_relationship_of_a_type_made_beside_a_build_is_in_it() {
    let (_store, g) = graph(30);
    run(&g, "CREATE FULLTEXT INDEX hires FOR ()-[r:HIRED|FIRED]-() ON EACH [r.note]");
    let made_at_the_look = |of: &'static str, k: i64| {
        set_index_build_race_hook_for_test(Some(Box::new(move |g: &Graph| {
            run(g, &format!("MATCH (a:Depot {{i: 5}}), (b:Depot {{i: 6}}) CREATE (a)-[:{of} {{k: {k}, note: 'quince'}}]->(b)"));
        })));
    };
    let ks = || answer(&g, "hires", "quince").iter().map(|h| h.0).collect::<Vec<_>>();
    made_at_the_look("HIRED", 7000);
    assert_eq!(ks(), [7000], "the first relationship of a type made beside a build is missing");
    assert_eq!(ks(), [7000], "and is missing from then on");
    // And beside a question that carries the index on.
    made_at_the_look("FIRED", 7001);
    assert_eq!(ks(), [7000, 7001], "the first relationship of a type made beside a catch-up is missing");
    assert_eq!(ks(), [7000, 7001], "and is missing from then on");
}

/// THE LOG IS IN THE MEMORY REPORT, as the nodes' logs are: it holds an entry
/// for each write since the index was last asked.
#[test]
fn what_the_log_holds_for_it_is_counted() {
    let (_store, g) = graph(30);
    let _ = answer(&g, "notes", "late");
    let before = g.memory_report();
    run(&g, "MATCH ()-[r:SENT]->() SET r.note = 'late ferry quince'");
    let after = g.memory_report();
    assert!(after.change_log_entries >= before.change_log_entries + 10, "ten writes are in no count: {before:?} {after:?}");
    assert!(after.change_log_bytes > before.change_log_bytes, "and hold nothing: {before:?} {after:?}");
}

#[test]
fn a_node_index_and_a_relationship_index_of_one_name_and_word_are_told_apart() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Memo {k: 1, body: 'quince'})-[:Memo {k: 2, body: 'pear'}]->(:Memo {k: 3, body: 'plum'})");
    let over_nodes = "CREATE FULLTEXT INDEX memos FOR (m:Memo) ON EACH [m.body]";
    let over_rels = "CREATE FULLTEXT INDEX memos FOR ()-[m:Memo]-() ON EACH [m.body]";
    let nodes = |q: &str| g.fulltext_query("memos", q, FulltextWindow::default()).expect("the nodes").len();
    for _ in 0..2 {
        run(&g, over_nodes);
        assert_eq!((nodes("quince"), nodes("pear")), (1, 0), "a node index answers with a relationship's word");
        run(&g, "DROP INDEX memos");
        run(&g, over_rels);
        assert_eq!(answer(&g, "memos", "pear").len(), 1);
        assert!(answer(&g, "memos", "quince").is_empty(), "a relationship index answers with a node's word");
        assert_eq!(g.memory_report().text_indexes, 1, "the report doesn't count the index over relationships alone");
        run(&g, "DROP INDEX memos");
        assert_eq!(g.memory_report().text_indexes, 0, "a dropped index is still in memory");
    }
}

#[test]
fn it_is_listed_kept_warmed_and_asked_by_its_own_name_alone() {
    let (store, g) = graph(30);
    run(&g, "CREATE FULLTEXT INDEX depots FOR (d:Depot) ON EACH [d.note]");
    // The procedure's own columns, its order, and its window.
    let all = run(&g, "CALL db.index.fulltext.queryRelationships('notes', 'late ferry') YIELD relationship, score RETURN relationship.k AS k, score");
    let k_of = |rows: &[Vec<Value>]| rows.iter().map(|r| r[0].clone()).collect::<Vec<_>>();
    let by_method: Vec<Value> = answer(&g, "notes", "late ferry").iter().map(|h| Value::Int(h.0)).collect();
    assert_eq!(k_of(&all), by_method);
    let some = run(
        &g,
        "CALL db.index.fulltext.queryRelationships('notes', 'late ferry', {skip: 1, limit: 2}) YIELD relationship AS r \
         RETURN r.k AS k",
    );
    assert_eq!(k_of(&some), by_method[1..3].to_vec(), "the window is not cut out of the ranking");

    for (src, says) in [
        ("CALL db.index.fulltext.queryNodes('notes', 'late') YIELD node RETURN node", "relationship fulltext index"),
        ("CALL engram.fulltext.search('notes', 'late') YIELD node RETURN node", "relationship fulltext index"),
        (
            "CALL engram.search.hybrid({sources: [{name: 't', fulltext: {index: 'notes', query: 'late', k: 2}}]}) \
             YIELD node RETURN node",
            "relationship fulltext index",
        ),
        ("CALL db.index.fulltext.queryRelationships('depots', 'late') YIELD relationship RETURN relationship", "node fulltext index"),
        ("CALL db.index.fulltext.queryRelationships('nowhere', 'late') YIELD relationship RETURN relationship", "no such index"),
        ("CREATE FULLTEXT INDEX twice FOR ()-[r:SENT|SENT]-() ON EACH [r.note]", "is listed twice"),
    ] {
        let said = parse_any(src).map_err(|e| e.to_string()).and_then(|s| {
            run_stmt(&g, &s, BTreeMap::new()).map(|r| format!("{:?}", r.rows)).map_err(|e| e.to_string())
        });
        assert!(said.as_ref().is_err_and(|e| e.contains(says)), "`{src}`\n  said: {said:?}\n  want: {says}");
    }

    let reopened = Graph::new(store, Realm(1), Namespace(1));
    let def = reopened.index_def("notes").expect("reads").expect("kept");
    assert!(matches!(&def, IndexDef::Fulltext { on_relationships: true, labels, .. } if labels == &["SENT", "LENT"]), "{def:?}");
    let listed = run(
        &reopened,
        "SHOW FULLTEXT INDEXES YIELD name, entityType, labelsOrTypes, properties WHERE name = 'notes' \
         RETURN entityType, size(labelsOrTypes), size(properties)",
    );
    assert_eq!(listed, [[Value::Str("RELATIONSHIP".into()), Value::Int(2), Value::Int(2)]]);
    assert!(reopened.relationship_fulltext_index_stats("notes").is_none());
    let _ = reopened.warm();
    assert!(reopened.relationship_fulltext_index_stats("notes").is_some(), "a warm leaves it to its first question");
    assert!(reopened.fulltext_index_stats("depots").is_some(), "a warm leaves the node index to its first question");
    assert_eq!(answer(&reopened, "notes", "late"), answer(&g, "notes", "late"));
    run(&reopened, "DROP INDEX notes");
    assert!(reopened.relationship_fulltext_index_stats("notes").is_none());
}

/// AN INDEX SCORED BY TERM FREQUENCY is one over nodes, of an older vintage:
/// one over relationships is scored by BM25 however new ones are stamped.
#[test]
fn an_index_over_relationships_has_one_scoring() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_bm25_by_default(false);
    run(&g, "CREATE FULLTEXT INDEX notes FOR ()-[r:SENT]-() ON EACH [r.note]");
    run(&g, "CREATE (:Depot)-[:SENT {k: 1, note: 'late'}]->(:Depot)-[:SENT {k: 2, note: 'ferry'}]->(:Depot)");
    let hits = answer(&g, "notes", "late");
    assert_eq!(hits.len(), 1);
    assert_ne!(f64::from_bits(hits[0].1), 1.0, "a score that counts words");
}
