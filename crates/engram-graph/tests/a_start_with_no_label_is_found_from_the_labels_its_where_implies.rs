//! A start that requires no label, whose WHERE implies the node carries one
//! of several, is found from those labels and never from every node (ledger
//! L-2216).
//!
//! An application reads a knowledge-management document by its id whatever its
//! kind: `MATCH (d) WHERE d.id = $id AND (d:Document OR d:Glacier OR
//! d:Granite OR d:Hemlock OR d:Fennel) OPTIONAL MATCH
//! (d)-[:FORAGES_IN]->(p:Aster) ...`. Each of those labels
//! declares an index on `id`, and Neo4j answers by a seek of each. A
//! statement of one clause is the columnar lane's, which walks the union of
//! the labels; one with a second clause is the general lane's, which walked
//! every node of the partition: on a loaded server 9.5M nodes, 588 s of execute in
//! seven runs, the longest 122.5 s. The general lane now seeks each label's
//! declared index of an equality the start offers and puts the ids together,
//! and walks alone the members of a label that has none (ledger L-2712), or of
//! them all where none has one.
//!
//! A WRITING statement takes another matcher, which took every node as well:
//! the same read with `WITH s, s.chestnutStalk AS prior SET ...` after it ran
//! up to 218 s on a loaded server. It finds its start the same way.
//!
//! Every statement is also run on a twin graph that declares no index: the
//! answers must be the same.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const EVERY_NODE: &str = "interp.seed walked every node";
const SOUGHT: &str = "interp.seed sought the labels its WHERE implies by their declared indexes";
const WALKED: &str = "interp.seed walked the labels its WHERE implies";
const DECLARED: &str = "interp.seed answered by a declared index";

/// The three kinds past the floor a label is sought at (512 nodes), 2,000
/// each; `Hemlock` holds three, under it; `Archive` holds none.
const KINDS: [&str; 3] = ["Document", "Glacier", "Granite"];

fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, String> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, p.clone()).map(|r| r.rows).map_err(|e| e.to_string())
}

fn ok(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    run(g, src, p).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

/// `indexed`: whether each kind declares an index on `id`. `but`: a kind
/// that declares none, though the others do.
fn corpus(indexed: bool, but: Option<&str>) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    if indexed {
        for label in KINDS.iter().chain(&["Hemlock", "Archive"]) {
            if Some(*label) != but {
                let ddl = format!("CREATE INDEX {}_id FOR (n:{label}) ON (n.id)", label.to_lowercase());
                run_stmt(&g, &parse_any(&ddl).expect("parse"), BTreeMap::new()).expect("ddl");
            }
        }
    }
    for label in KINDS {
        ok(&g, &format!("UNWIND range(1, 2000) AS i CREATE (:{label} {{id: '{label}-' + toString(i)}})"), &none);
    }
    ok(&g, "UNWIND range(1, 3) AS i CREATE (:Hemlock {id: 'Hemlock-' + toString(i)})", &none);
    ok(&g, "UNWIND range(1, 30000) AS i CREATE (:Other {id: 'Other-' + toString(i)})", &none);
    ok(&g, "MATCH (d:Glacier {id: 'Glacier-77'}) CREATE (d)-[:FORAGES_IN]->(:Aster {id: 'p-1'})", &none);
    if indexed {
        // The declared indexes built once, by a seek of each.
        for label in KINDS {
            if Some(label) != but {
                ok(&g, &format!("MATCH (n:{label} {{id: '{label}-1'}}) RETURN count(n)"), &none);
            }
        }
    }
    g
}

fn id(v: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([("id".to_string(), Value::Str(v.to_string()))])
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// An application's read of a document of any kind, by its id.
const BY_ID: &str = "MATCH (d) WHERE d.id = $id AND (d:Document OR d:Glacier OR d:Granite OR d:Hemlock OR d:Archive) \
                     OPTIONAL MATCH (d)-[:FORAGES_IN]->(p:Aster) RETURN d.id, collect(p.id)";

/// A DOCUMENT OF ANY KIND IS READ BY ITS ID FROM EACH KIND'S DECLARED INDEX,
/// on either lane: no walk of every node, and a handful of store reads.
#[test]
fn a_document_of_any_kind_is_read_by_its_id_from_each_kinds_declared_index() {
    let g = corpus(true, None);
    let twin = corpus(false, None);
    for (what, p) in [
        ("one of a kind past the floor", id("Glacier-77")),
        ("one of the kind under the floor", id("Hemlock-2")),
        ("none of any kind", id("Other-5")),
    ] {
        let want = ok(&twin, BY_ID, &p);
        for columnar in [true, false] {
            g.set_columnar_scans(columnar);
            let (rows, trace) = engram_observe::with_trace(|| ok(&g, BY_ID, &p));
            let c = trace.counters();
            assert_eq!(rows, want, "{what}, columnar {columnar}: answers otherwise than the graph with no index");
            assert_eq!(count(c, EVERY_NODE), 0, "{what}, columnar {columnar}: every node was walked: {c:#?}");
            assert_eq!(count(c, SOUGHT), 1, "{what}, columnar {columnar}: the labels were not sought: {c:#?}");
            assert_eq!(count(c, DECLARED), 1, "{what}, columnar {columnar}: not counted as a declared seek: {c:#?}");
            // The three members of the kind under the floor, the node found
            // and its project: not the 6,003 of the kinds, nor the 36,004 of
            // the partition.
            assert!(
                count(c, "store.gets") <= 40,
                "{what}, columnar {columnar}: {} store gets: {c:#?}",
                count(c, "store.gets")
            );
        }
    }
    g.set_columnar_scans(true);
    assert_eq!(
        ok(&g, BY_ID, &id("Glacier-77")),
        vec![vec![Value::Str("Glacier-77".into()), Value::List(vec![Value::Str("p-1".into())].into())]],
        "the document and its project"
    );
    let described = engram_graph::interp::anchor_attempts_for_test(&g, BY_ID, &id("Glacier-77")).expect("described");
    assert_eq!(described[0].first().copied(), Some(DECLARED), "the start is not described as a declared seek: {described:?}");
}

/// WHERE A KIND DECLARES NO INDEX, ITS MEMBERS ARE WALKED, and not every
/// node: every kind's on the twin with no index at all, and that one kind's
/// alone where the others declare theirs (ledger L-2712).
#[test]
fn where_a_kind_declares_no_index_the_kinds_members_are_walked_and_not_every_node() {
    let twin = corpus(false, None);
    let want = ok(&twin, BY_ID, &id("Granite-1999"));
    assert_eq!(want.len(), 1, "the premise: the document is found");
    for (what, g) in [("no index", corpus(false, None)), ("one kind with none", corpus(true, Some("Granite")))] {
        for columnar in [true, false] {
            g.set_columnar_scans(columnar);
            let (rows, trace) = engram_observe::with_trace(|| ok(&g, BY_ID, &id("Granite-1999")));
            let c = trace.counters();
            assert_eq!(rows, want, "{what}, columnar {columnar}");
            assert_eq!(count(c, EVERY_NODE), 0, "{what}, columnar {columnar}: every node was walked: {c:#?}");
            let one = what == "one kind with none";
            assert_eq!(
                (count(c, WALKED), count(c, SOUGHT)),
                if one { (0, 1) } else { (1, 0) },
                "{what}, columnar {columnar}: the kinds' members were not walked as they should be: {c:#?}"
            );
            assert_eq!(count(c, "graph.range index builds"), 0, "{what}, columnar {columnar}: an index was built: {c:#?}");
            // The kinds' 6,003 members, or the one's 2,000 and what the
            // others' seeks find, and not the partition's 36,004 nodes.
            assert!(
                count(c, "store.gets") <= if one { 2_100 } else { 6_100 },
                "{what}, columnar {columnar}: {} store gets: {c:#?}",
                count(c, "store.gets")
            );
        }
    }
}

/// A WHERE THAT IMPLIES NO LABEL STILL WALKS EVERY NODE, and answers as
/// before: a disjunction one branch of which names no label says nothing of
/// the node's labels.
#[test]
fn a_where_that_implies_no_label_still_walks_every_node() {
    let g = corpus(true, None);
    let twin = corpus(false, None);
    let src = "MATCH (d) WHERE d.id = $id AND (d:Document OR d.id STARTS WITH 'Other') \
               OPTIONAL MATCH (d)-[:FORAGES_IN]->(p:Aster) RETURN d.id, collect(p.id)";
    for p in [id("Other-5"), id("Document-5"), id("Glacier-77")] {
        let want = ok(&twin, src, &p);
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, src, &p));
        assert_eq!(rows, want, "{p:?}");
        assert_eq!(count(trace.counters(), SOUGHT) + count(trace.counters(), WALKED), 0, "{p:?}: {:#?}", trace.counters());
    }
}

/// An application's write of a document of any kind, by its id.
const WRITE_BY_ID: &str = "MATCH (s) WHERE s.id = $id AND (s:Document OR s:Glacier OR s:Granite OR s:Hemlock OR s:Archive) \
                           WITH s, s.chestnutStalk AS prior SET s.chestnutStalk = 'scanned' RETURN s.id, prior, s.chestnutStalk";

fn status(g: &Graph, id: &str) -> Vec<Vec<Value>> {
    ok(g, "MATCH (n) WHERE n.id = $id AND n.chestnutStalk IS NOT NULL RETURN labels(n), n.chestnutStalk", &self::id(id))
}

/// A WRITING STATEMENT FINDS ITS DOCUMENT FROM EACH KIND'S DECLARED INDEX
/// TOO: no walk of every node, a handful of store reads, the one node
/// written, and the answer and the write of the graph with no index.
#[test]
fn a_writing_statement_finds_a_document_of_any_kind_from_each_kinds_declared_index() {
    let g = corpus(true, None);
    let twin = corpus(false, None);
    for (what, key) in [
        ("one of a kind past the floor", "Glacier-77"),
        ("one of the kind under the floor", "Hemlock-2"),
        ("none of any kind", "Other-5"),
    ] {
        let p = id(key);
        let want = ok(&twin, WRITE_BY_ID, &p);
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, WRITE_BY_ID, &p));
        let c = trace.counters();
        assert_eq!(rows, want, "{what}: the write answers otherwise than on the graph with no index");
        assert_eq!(count(c, EVERY_NODE), 0, "{what}: the writing statement walked every node: {c:#?}");
        assert_eq!(count(c, SOUGHT), 1, "{what}: the labels were not sought: {c:#?}");
        assert!(count(c, "store.gets") <= 60, "{what}: {} store gets: {c:#?}", count(c, "store.gets"));
        assert_eq!(status(&g, key), status(&twin, key), "{what}: what was written");
    }
    assert_eq!(
        status(&g, "Glacier-77"),
        vec![vec![Value::List(vec![Value::Str("Glacier".into())].into()), Value::Str("scanned".into())]],
        "the document was not written"
    );
    assert_eq!(status(&g, "Other-5"), Vec::<Vec<Value>>::new(), "a node of no kind named was written");
    // Written again: the statement reads what it wrote before.
    assert_eq!(
        ok(&g, WRITE_BY_ID, &id("Glacier-77")),
        vec![vec![Value::Str("Glacier-77".into()), Value::Str("scanned".into()), Value::Str("scanned".into())]]
    );
}

/// WHERE A KIND DECLARES NO INDEX A WRITING STATEMENT WALKS THE KINDS'
/// MEMBERS, and a WHERE that implies no label walks every node, as before:
/// each writes what the graph with no index writes.
#[test]
fn a_writing_statement_walks_the_kinds_members_where_a_kind_has_no_index() {
    let twin = corpus(false, None);
    let want = ok(&twin, WRITE_BY_ID, &id("Granite-1999"));
    assert_eq!(want.len(), 1, "the premise: the document is found");
    for (what, g) in [("no index", corpus(false, None)), ("one kind with none", corpus(true, Some("Granite")))] {
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, WRITE_BY_ID, &id("Granite-1999")));
        let c = trace.counters();
        assert_eq!(rows, want, "{what}");
        assert_eq!(count(c, EVERY_NODE), 0, "{what}: every node was walked: {c:#?}");
        // Where one kind has none, the others are sought beside its walk but
        // where the commit has the walk alone to go by (ledger L-2712).
        let walks = count(c, WALKED) + if what == "no index" { 0 } else { count(c, SOUGHT) };
        assert_eq!(walks, 1, "{what}: the kinds' members were not walked: {c:#?}");
        assert_eq!(status(&g, "Granite-1999"), status(&twin, "Granite-1999"), "{what}: what was written");
    }
    // No label implied: every node, and the one write.
    let g = corpus(true, None);
    let src = "MATCH (s) WHERE s.id = $id AND (s:Document OR s.id STARTS WITH 'Other') \
               WITH s SET s.chestnutStalk = 'scanned' RETURN s.id";
    for key in ["Other-5", "Document-5", "Glacier-77"] {
        let (rows, trace) = engram_observe::with_trace(|| ok(&g, src, &id(key)));
        let c = trace.counters();
        assert_eq!(rows, ok(&twin, src, &id(key)), "{key}");
        assert_eq!(count(c, SOUGHT) + count(c, WALKED), 0, "{key}: {c:#?}");
        assert_eq!(status(&g, key), status(&twin, key), "{key}: what was written");
    }
}
