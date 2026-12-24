//! A hop whose start has no label and no seek is driven from its
//! relationships where they are the smallest population (ledger L-2283).
//!
//! An application reads what transcludes a surface, whatever the host is:
//! `MATCH (h)-[r:HATCHES_IN]->(t {id: $surfaceId}) WHERE h:Document OR
//! h:Glacier OR .. RETURN ..`. Neither end has a label in the pattern.
//! The far end offers a key, so the path was turned to it; with no label
//! that key is the partition's index of `id`, which on a loaded server is over
//! 9.96M nodes and not held: its build was declined and every node walked,
//! 16 to 30 s a run, for a type that has 3 relationships. Not turned, the
//! seed was the walk of the labels the WHERE implies, 155,911 nodes.
//!
//! Held here: the statement is driven from the relationships of its type,
//! as a read and as a write, builds no index and walks no label, and reads
//! the type's relationships from their adjacency table, never every
//! relationship of the partition: where that table is not held it is asked
//! for and the statement keeps the plan it had; every
//! answer is what the same statement answers with the choice switched off
//! (`Graph::set_hop_from_relationships(false)`), which is the plan it had;
//! the share is a line with a statement on each side of it; and what has a
//! better driver keeps it (a seek that is held, a labelled end's index, a
//! start with a label, a path variable, a variable-length hop, a `MERGE`).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DROVE: &str = "interp.a hop was driven from its relationships: they are the smallest population";
const PAST: &str =
    "interp.a hop was not driven from its relationships: they are past a sixteenth of what its start walks";
const REACHED: &str = "interp.a start with no label was reached from its labelled end";
const EVERY_NODE: &str = "interp.seed walked every node";
const IMPLIED: &str = "interp.seed walked the labels its WHERE implies";
const BUILDS: &str = "graph.range index builds";
const WALKED_TABLE: &str = "graph.rel-driven seed walked the adjacency table";
const SCANNED_ALL: &str = "graph.rel-driven seed scanned the whole partition";
const NOT_HELD: &str = "graph.a type's relationships are not held as a table: asked for";
const IN_TXN: &str = "graph.a type's relationships are not walked from a table: the transaction has written";
const ASKED_OF_THE_THREAD: &str = "graph.adjacency table asked of the build thread";
const TABLES_BUILT: &str = "graph.adjacency tables built";
const GETS: &str = "store.gets";

/// The nodes of the estate: 20,000 things, 300 documents, 200 work items
/// and 50 dashboards.
const NODES: i64 = 20_550;

fn counted(g: &Graph, src: &str, id: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let params = BTreeMap::from([("id".to_string(), Value::Str(id.to_string()))]);
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, params));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn run(g: &Graph, src: &str, id: &str) -> Vec<Vec<Value>> {
    counted(g, src, id).0
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn s(text: &str) -> Value {
    Value::Str(text.into())
}

/// The estate. Every node has an `id` (so the partition's index of `id`
/// would be over all of them) and a `k`; the relationships are made by `k`,
/// so nothing here builds or probes an index of `id`. Four `HATCHES_IN`:
/// a document, a work item and a thing each transclude dashboard `s-5`,
/// and a document transcludes another.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for src in [
        "UNWIND range(0, 19999) AS i CREATE (:Thing {id: 't-' + toString(i), k: i})",
        "UNWIND range(0, 299) AS i CREATE (:Document {id: 'd-' + toString(i), k: i, title: 'doc ' + toString(i)})",
        "UNWIND range(0, 199) AS i CREATE (:Anvil {id: 'w-' + toString(i), k: i, title: 'item ' + toString(i)})",
        "UNWIND range(0, 49) AS i CREATE (:Hemlock {id: 's-' + toString(i), k: i, title: 'board ' + toString(i)})",
        "MATCH (h:Document {k: 1}), (t:Hemlock {k: 5}) CREATE (h)-[:HATCHES_IN {mode: 'live'}]->(t)",
        "MATCH (h:Anvil {k: 2}), (t:Hemlock {k: 5}) CREATE (h)-[:HATCHES_IN {mode: 'frozen'}]->(t)",
        "MATCH (h:Document {k: 3}), (t:Document {k: 7}) CREATE (h)-[:HATCHES_IN {mode: 'live'}]->(t)",
        "MATCH (h:Thing {k: 9}), (t:Hemlock {k: 5}) CREATE (h)-[:HATCHES_IN {mode: 'live'}]->(t)",
    ] {
        run(&g, src, "");
    }
    assert_eq!(run(&g, "MATCH (n) RETURN count(n)", ""), [vec![Value::Int(NODES)]]);
    g
}

/// The estate with the choice switched off: the plan the statement had.
fn oracle() -> Graph {
    let g = estate();
    g.set_hop_from_relationships(false);
    g
}

const PLATFORM: &str = "MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) WHERE h:Document OR h:Glacier OR h:Granite \
                        OR h:Hemlock OR h:Fennel OR h:Anvil RETURN h.id AS hostId, labels(h)[0] AS \
                        hostLabel, h.title AS hostTitle, r.mode AS mode ORDER BY hostId";

/// An application's read: the four relationships of the type are what it
/// reads. FAILING FIRST is the oracle's arm, which is the plan main had: it
/// turns the path to its far end and builds the partition's index of `id`,
/// every node of the estate read for a statement about four relationships
/// (on a loaded server that build is declined, and each run walks every node).
#[test]
fn a_read_of_that_shape_is_driven_from_the_relationships_of_its_type() {
    let subject = estate();
    for pass in ["first", "second"] {
        let (rows, c) = counted(&subject, PLATFORM, "s-5");
        assert_eq!(
            rows,
            [
                vec![s("d-1"), s("Document"), s("doc 1"), s("live")],
                vec![s("w-2"), s("Anvil"), s("item 2"), s("frozen")]
            ],
            "{pass}"
        );
        assert_eq!(count(&c, DROVE), 1, "{pass}: {c:#?}");
        // From the type's adjacency table: without it the walk of a type
        // reads every relationship of the partition, whatever the type's
        // size (41 million records on a loaded server).
        assert_eq!(count(&c, WALKED_TABLE), 1, "{pass}: {c:#?}");
        assert_eq!(count(&c, SCANNED_ALL), 0, "{pass}: every relationship of the partition was read: {c:#?}");
        assert_eq!(count(&c, BUILDS), 0, "{pass}: an index was built: {c:#?}");
        assert_eq!(count(&c, EVERY_NODE) + count(&c, IMPLIED) + count(&c, REACHED), 0, "{pass}: {c:#?}");
        // Four relationships, and the two ends of each.
        assert!(count(&c, GETS) <= 16, "{pass}: {} gets: {c:#?}", count(&c, GETS));
    }
    assert_eq!(run(&subject, PLATFORM, "s-6"), Vec::<Vec<Value>>::new());
    assert_eq!(run(&subject, PLATFORM, "nobody"), Vec::<Vec<Value>>::new());

    let oracle = oracle();
    let (want, oc) = counted(&oracle, PLATFORM, "s-5");
    assert_eq!(run(&subject, PLATFORM, "s-5"), want);
    assert_eq!(count(&oc, DROVE), 0, "{oc:#?}");
    assert_eq!(count(&oc, BUILDS), 1, "the premise: the plan it had builds an index over every node: {oc:#?}");
}

/// The answer with the choice on and with it off, a statement at a time on
/// two estates built alike, and whether the first was driven by the share.
fn alike(setup: &[&str], cases: &[(&str, &str, &str, bool)]) {
    let (subject, oracle) = (estate(), oracle());
    for src in setup {
        run(&subject, src, "");
        run(&oracle, src, "");
    }
    // Every statement on the subject first: nothing the oracle builds (the
    // partition's index of `id`) is there to seed a start of the subject's.
    let mut got = Vec::new();
    for (what, src, id, drove) in cases {
        let (rows, c) = counted(&subject, src, id);
        assert_eq!(count(&c, DROVE) > 0, *drove, "{what}: {c:#?}");
        assert_eq!(count(&c, BUILDS), 0, "{what}: an index was built: {c:#?}");
        got.push(rows);
    }
    for ((what, src, id, _), rows) in cases.iter().zip(&got) {
        let (want, oc) = counted(&oracle, src, id);
        assert_eq!(*rows, want, "{what}");
        assert_eq!(count(&oc, DROVE), 0, "{what}: {oc:#?}");
    }
}

/// The hop however it is written: from its far end, with no WHERE, with no
/// direction, over several types, under a LIMIT. And its multiplicity: two
/// relationships of the type between one pair are two rows, a relationship
/// from a node to itself is one, and a pattern with no direction gives each
/// relationship once for each orientation that fits.
#[test]
fn every_way_the_hop_is_written_answers_what_the_walk_answered() {
    let setup = [
        "MATCH (h:Document {k: 1}), (t:Hemlock {k: 5}) CREATE (h)-[:EMBEDS {n: 1}]->(t), (h)-[:EMBEDS {n: 2}]->(t)",
        "MATCH (t:Hemlock {k: 5}) CREATE (t)-[:EMBEDS {n: 3}]->(t)",
    ];
    alike(&setup, &[
        (
            "from its far end",
            "MATCH (t {id: $id})<-[r:HATCHES_IN]-(h) WHERE h:Document OR h:Anvil RETURN h.id, r.mode ORDER BY h.id",
            "s-5",
            true,
        ),
        ("with no WHERE", "MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) RETURN h.id, r.mode ORDER BY h.id", "s-5", true),
        ("another surface", "MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) RETURN h.id, labels(h) ORDER BY h.id", "d-7", true),
        ("no surface", "MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) RETURN h.id ORDER BY h.id", "nobody", true),
        ("the other way", "MATCH (h)<-[r:HATCHES_IN]-(t {id: $id}) RETURN h.id ORDER BY h.id", "d-1", true),
        ("no direction", "MATCH (h)-[r:HATCHES_IN]-(t {id: $id}) RETURN h.id, r.mode ORDER BY h.id", "s-5", true),
        ("no direction, from a host", "MATCH (h)-[r:HATCHES_IN]-(t {id: $id}) RETURN h.id ORDER BY h.id", "d-3", true),
        ("two between one pair, and a loop", "MATCH (h)-[r:EMBEDS]->(t {id: $id}) RETURN h.id, r.n ORDER BY r.n", "s-5", true),
        ("a loop with no direction", "MATCH (h)-[r:EMBEDS]-(t {id: $id}) RETURN h.id, r.n ORDER BY r.n, h.id", "s-5", true),
        (
            "several types",
            "MATCH (h)-[r:HATCHES_IN|EMBEDS]->(t {id: $id}) RETURN h.id, type(r), r.n ORDER BY h.id, type(r), r.n",
            "s-5",
            true,
        ),
        (
            "a WHERE over the relationship and both ends",
            "MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) WHERE r.mode = 'live' AND h.k < 5 AND t.k = 5 RETURN h.id ORDER BY h.id",
            "s-5",
            true,
        ),
        ("a limit", "MATCH (h)-[r:EMBEDS]->(t {id: $id}) WITH h, r ORDER BY r.n LIMIT 2 RETURN h.id, r.n", "s-5", true),
        ("an aggregate", "MATCH (h)-[r:HATCHES_IN|EMBEDS]->(t {id: $id}) RETURN count(r), count(DISTINCT h)", "s-5", true),
        (
            "an OPTIONAL MATCH nothing answers",
            "OPTIONAL MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) RETURN h.id, r.mode",
            "nobody",
            true,
        ),
    ]);
    // The rows themselves, once, so that two arms cannot be wrong alike.
    let g = estate();
    for src in setup {
        run(&g, src, "");
    }
    assert_eq!(
        run(&g, "MATCH (h)-[r:EMBEDS]->(t {id: $id}) RETURN h.id, r.n ORDER BY r.n", "s-5"),
        [vec![s("d-1"), Value::Int(1)], vec![s("d-1"), Value::Int(2)], vec![s("s-5"), Value::Int(3)]]
    );
    assert_eq!(
        run(&g, "MATCH (h)-[r:EMBEDS]-(t {id: $id}) RETURN h.id, r.n ORDER BY r.n, h.id", "s-5"),
        [vec![s("d-1"), Value::Int(1)], vec![s("d-1"), Value::Int(2)], vec![s("s-5"), Value::Int(3)]]
    );
    assert_eq!(run(&g, "MATCH (h)-[r:HATCHES_IN]-(t {id: $id}) RETURN h.id ORDER BY h.id", "d-3"), [vec![s("d-7")]]);
}

/// The same hop in a statement that writes: the relationships drive it, and
/// the graph it leaves is the one the walk left.
#[test]
fn a_write_is_driven_from_its_relationships_and_leaves_what_the_walk_left() {
    let write = "MATCH (h)-[r:HATCHES_IN]->(t {id: $id}) WHERE h:Document OR h:Anvil SET r.seen = true, h.hosts = \
                 t.id RETURN count(r)";
    let far = "MATCH (t {id: $id})<-[r:HATCHES_IN]-(h) SET r.far = true RETURN count(r)";
    let left = "MATCH (h)-[r:HATCHES_IN]->(t) RETURN h.id, h.hosts, r.seen, r.far, t.id ORDER BY h.id";
    let subject = estate();
    let (rows, c) = counted(&subject, write, "s-5");
    assert_eq!(rows, [vec![Value::Int(2)]]);
    assert!(count(&c, DROVE) >= 1, "{c:#?}");
    assert_eq!(count(&c, BUILDS) + count(&c, EVERY_NODE) + count(&c, IMPLIED), 0, "{c:#?}");
    let (rows, c) = counted(&subject, far, "s-5");
    assert_eq!(rows, [vec![Value::Int(3)]]);
    assert!(count(&c, DROVE) >= 1, "{c:#?}");
    assert_eq!(count(&c, BUILDS) + count(&c, EVERY_NODE), 0, "{c:#?}");

    let oracle = oracle();
    let (rows, oc) = counted(&oracle, write, "s-5");
    assert_eq!(rows, [vec![Value::Int(2)]]);
    assert_eq!(count(&oc, DROVE), 0, "{oc:#?}");
    assert!(count(&oc, IMPLIED) + count(&oc, BUILDS) >= 1, "the premise: the plan it had walks or builds: {oc:#?}");
    assert_eq!(run(&oracle, far, "s-5"), [vec![Value::Int(3)]]);
    assert_eq!(run(&subject, left, ""), run(&oracle, left, ""));
}

/// THE SHARE IS A LINE, with a statement on each side of it. Under the 500
/// nodes a WHERE implies (300 documents and 200 work items): 31
/// relationships drive (496 <= 500) and 32 do not (512 > 500). Under every
/// node of the estate, 20,550: 1,284 drive (20,544) and 1,285 do not
/// (20,560). Past the line the plan the statement had stands, and is
/// counted as declined by the share.
#[test]
fn the_share_is_a_line_with_a_statement_on_each_side() {
    let g = estate();
    for n in [31, 32, 1284, 1285] {
        run(&g, &format!("MATCH (a:Thing) WHERE a.k < {n} MATCH (b:Thing {{k: a.k + 5000}}) CREATE (a)-[:E{n}]->(b)"), "");
        assert_eq!(run(&g, &format!("MATCH ()-[r:E{n}]->() RETURN count(r)"), ""), [vec![Value::Int(n)]]);
    }
    for (n, drove) in [(31, true), (32, false)] {
        let src = format!("MATCH (h)-[r:E{n}]->(t {{id: $id}}) WHERE h:Document OR h:Anvil RETURN h.k ORDER BY h.k");
        let (rows, c) = counted(&g, &src, "t-5003");
        assert_eq!(rows, Vec::<Vec<Value>>::new(), "E{n}: its relationships are between things");
        assert_eq!(count(&c, DROVE) > 0, drove, "E{n}: {c:#?}");
        assert_eq!(count(&c, PAST) > 0, !drove, "E{n}: {c:#?}");
        assert_eq!(count(&c, IMPLIED) > 0, !drove, "E{n}: past the line the labels the WHERE implies are walked: {c:#?}");
        assert_eq!(count(&c, BUILDS), 0, "E{n}: {c:#?}");
    }
    // Under every node. Past the line the path is turned to its far end as
    // it was, whose key is the partition's index: built here, at its first
    // probe.
    for (n, drove) in [(1284, true), (1285, false)] {
        let src = format!("MATCH (t {{id: $id}})<-[r:E{n}]-(h) RETURN h.k");
        let (rows, c) = counted(&g, &src, "t-5003");
        assert_eq!(rows, [vec![Value::Int(3)]], "E{n}");
        assert_eq!(count(&c, DROVE) > 0, drove, "E{n}: {c:#?}");
        assert_eq!(count(&c, PAST) > 0, !drove, "E{n}: {c:#?}");
        assert_eq!(count(&c, BUILDS) > 0, !drove, "E{n}: {c:#?}");
    }
}

/// WHAT HAS A BETTER DRIVER KEEPS IT, and what the walk must carry keeps the
/// walk: a far end with a label and a key is turned to and sought; a start
/// with a label is seeded from its label; a path variable, a
/// variable-length hop and a `MERGE` are matched as they were; a
/// relationship an earlier clause bound pins the hop to itself; a key the
/// partition's index holds is sought. Each answers what it answers with
/// the choice off.
#[test]
fn what_has_a_better_driver_keeps_it() {
    let (subject, oracle) = (estate(), oracle());
    let cases = [
        ("a far end with a label and a key", "MATCH (h)-[r:HATCHES_IN]->(t:Hemlock {id: $id}) RETURN h.id ORDER BY h.id", "s-5"),
        ("a start with a label", "MATCH (h:Document)-[r:HATCHES_IN]->(t {k: 5}) RETURN h.id ORDER BY h.id", "s-5"),
        ("a path variable", "MATCH p = (h)-[r:HATCHES_IN]->(t {k: 7}) RETURN h.id, length(p) ORDER BY h.id", "d-7"),
        ("a variable-length hop", "MATCH (h)-[r:HATCHES_IN*1..2]->(t {k: 7}) RETURN h.id ORDER BY h.id", "d-7"),
        ("a hop of no type", "MATCH (h:Document {k: 3})-[r]->(t {k: 7}) RETURN h.id ORDER BY h.id", "d-7"),
        (
            "a relationship an earlier clause bound",
            "MATCH (:Document {k: 1})-[r:HATCHES_IN]->() WITH r MATCH (h)-[r]->(t {k: 5}) RETURN h.id",
            "s-5",
        ),
        (
            "an end the row binds",
            "MATCH (t:Hemlock {k: 5}) WITH t MATCH (h)-[r:HATCHES_IN]->(t) RETURN h.id ORDER BY h.id",
            "s-5",
        ),
    ];
    for (what, src, id) in cases {
        let (rows, c) = counted(&subject, src, id);
        assert_eq!(count(&c, DROVE), 0, "{what}: {c:#?}");
        assert!(!rows.is_empty(), "{what}: the case answers nothing");
        assert_eq!(rows, run(&oracle, src, id), "{what}");
    }
    // A MERGE of the pattern finds what is there and makes nothing.
    let merge = "MERGE (h:Document {k: 1})-[r:HATCHES_IN]->(t:Hemlock {k: 5}) RETURN r.mode";
    let (rows, c) = counted(&subject, merge, "");
    assert_eq!(rows, [vec![s("live")]]);
    assert_eq!(count(&c, DROVE), 0, "{c:#?}");
    assert_eq!(run(&subject, "MATCH ()-[r:HATCHES_IN]->() RETURN count(r)", ""), [vec![Value::Int(4)]]);
    // A key the partition's index holds is sought. The index is built here
    // by the plan the statement had, with the choice off for one run.
    subject.set_hop_from_relationships(false);
    let (_, built) = counted(&subject, PLATFORM, "s-5");
    assert_eq!(count(&built, BUILDS), 1, "the premise: {built:#?}");
    subject.set_hop_from_relationships(true);
    let (rows, c) = counted(&subject, PLATFORM, "s-5");
    assert_eq!(rows.len(), 2);
    assert_eq!(count(&c, DROVE), 0, "a key that is held is sought: {c:#?}");
    assert_eq!(count(&c, EVERY_NODE) + count(&c, IMPLIED) + count(&c, BUILDS), 0, "{c:#?}");
}

/// A PRINCIPAL WHO MAY SEE ONLY SOME LABELS OR TYPES is answered what the
/// walk answers it: the rows of the hosts it may see, and nothing, neither
/// a row nor a refusal, of a relationship between nodes it may not.
#[test]
fn a_restricted_principal_is_answered_what_the_walk_answers_it() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use engram_graph::{AccessScope, Visibility, with_access};

    let only = |names: &[&str]| Visibility {
        only: Some(names.iter().map(|n| (*n).to_string()).collect::<BTreeSet<_>>()),
        hidden: BTreeSet::new(),
    };
    let hidden = |names: &[&str]| Visibility {
        only: None,
        hidden: names.iter().map(|n| (*n).to_string()).collect::<BTreeSet<_>>(),
    };
    // (what, the scope, the rows it is answered, whether the relationships drive it)
    let scopes: Vec<(&str, AccessScope, usize, u64)> = vec![
        ("documents and dashboards alone", AccessScope { labels: only(&["Document", "Hemlock"]), ..AccessScope::default() }, 1, 1),
        ("no work item", AccessScope { labels: hidden(&["Anvil"]), ..AccessScope::default() }, 1, 1),
        ("no dashboard", AccessScope { labels: hidden(&["Hemlock"]), ..AccessScope::default() }, 0, 1),
        ("no TRANSCLUDES", AccessScope { types: hidden(&["HATCHES_IN"]), ..AccessScope::default() }, 0, 0),
        // The types it may read are a list each relationship is held to:
        // the four are offered and none is kept.
        ("another type alone", AccessScope { types: only(&["EMBEDS"]), ..AccessScope::default() }, 0, 1),
    ];
    let q = parse_statement(PLATFORM).expect("parse");
    let params = || BTreeMap::from([("id".to_string(), s("s-5"))]);
    let (subject, oracle) = (estate(), oracle());
    for (what, scope, rows, drove) in scopes {
        let scope = Some(Arc::new(scope));
        let (got, c) =
            engram_observe::with_counters(|| with_access(scope.clone(), || run_query(&subject, &q, params())));
        let got = got.unwrap_or_else(|e| panic!("{what}: a refusal: {e:?}")).rows;
        assert_eq!(got.len(), rows, "{what}: {got:?}");
        // The scope is a condition on each element the pattern binds, not a
        // label in the pattern: the relationships drive this principal's
        // statement too, and each end is held to the scope where it is read.
        // A type hidden from it by name is a condition that is constant,
        // decided before anything is read: nothing is walked, nothing got.
        assert_eq!(count(&c, DROVE), drove, "{what}: {c:#?}");
        assert_eq!(count(&c, BUILDS) + count(&c, EVERY_NODE), 0, "{what}: {c:#?}");
        if drove == 0 {
            assert_eq!(count(&c, GETS) + count(&c, IMPLIED), 0, "{what}: something was read: {c:#?}");
        }
        let (want, oc) =
            engram_observe::with_counters(|| with_access(scope, || run_query(&oracle, &q, params())));
        let want = want.unwrap_or_else(|e| panic!("{what}: the walk refused: {e:?}")).rows;
        assert_eq!(got, want, "{what}");
        assert_eq!(count(&oc, DROVE), 0, "{what}: {oc:#?}");
    }
}

/// A TRANSACTION THAT HAS WRITTEN KEEPS THE PLAN IT HAD. The walk of a
/// type's relationships is their adjacency table's, which does not hold a
/// transaction's own writes: with them the walk reads every relationship of
/// the partition. So the hop is not driven from its relationships there,
/// and the statement is answered as it was: a relationship the transaction
/// made is matched, one it deleted is not. A transaction that has written
/// nothing is driven as a statement alone is.
#[test]
fn a_transaction_that_has_written_keeps_the_plan_it_had() {
    let seen = |g: &Graph, write_first: bool| {
        g.begin_txn().expect("begin");
        if write_first {
            run(g, "MATCH (h:Anvil {k: 9}), (t:Hemlock {k: 5}) CREATE (h)-[:HATCHES_IN {mode: 'new'}]->(t)", "");
            run(g, "MATCH (:Document {k: 1})-[x:HATCHES_IN]->(:Hemlock {k: 5}) DELETE x", "");
        }
        let (rows, c) = counted(g, PLATFORM, "s-5");
        g.commit_txn().expect("commit");
        (rows, c)
    };
    let (rows, c) = seen(&estate(), true);
    assert_eq!(
        rows,
        [
            vec![s("w-2"), s("Anvil"), s("item 2"), s("frozen")],
            vec![s("w-9"), s("Anvil"), s("item 9"), s("new")],
        ]
    );
    assert_eq!(count(&c, DROVE), 0, "{c:#?}");
    assert!(count(&c, IN_TXN) >= 1, "{c:#?}");
    assert_eq!(count(&c, SCANNED_ALL), 0, "every relationship of the partition was read: {c:#?}");
    assert_eq!(seen(&oracle(), true).0, rows);

    let (rows, c) = seen(&estate(), false);
    assert_eq!(
        rows,
        [
            vec![s("d-1"), s("Document"), s("doc 1"), s("live")],
            vec![s("w-2"), s("Anvil"), s("item 2"), s("frozen")],
        ]
    );
    assert_eq!(count(&c, DROVE), 1, "{c:#?}");
    assert_eq!(count(&c, WALKED_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, SCANNED_ALL), 0, "{c:#?}");
}

/// WHERE THE TYPE'S ADJACENCY TABLE IS NOT HELD THE PLAN IT HAD STANDS, and
/// the table is asked for. A server leaves the build of a table to a thread
/// of its own; here that thread is not running, so the first statement finds
/// no table. It is not driven from the relationships (their walk would read
/// every relationship of the partition): it walks the labels its WHERE
/// implies, as it did, asks for the table once, and answers what it
/// answered. The thread's work done, the next statement is driven from the
/// table; and after a write of the type, which makes the table stale, the
/// one after that still is. (The hosts of every surface: with a key at the
/// far end the plan it keeps would build that key's index here, which
/// A loaded server declines, and the next statement would seek it.)
#[test]
fn a_type_whose_table_is_not_held_is_asked_for_and_drives_the_next_statement() {
    let hosts = "MATCH (h)-[r:HATCHES_IN]->(t) WHERE h:Document OR h:Anvil RETURN h.id, r.mode, t.id ORDER BY h.id";
    let g = estate();
    // Three thousand relationships of another type, so that a build of the
    // table walks past its first look at its stop (every 1,024 rows).
    run(&g, "MATCH (a:Thing) WHERE a.k < 3000 MATCH (b:Thing {k: a.k + 5000}) CREATE (a)-[:BESIDE]->(b)", "");
    g.set_adj_build_on_thread(true);
    let (rows, c) = counted(&g, hosts, "");
    assert_eq!(
        rows,
        [
            vec![s("d-1"), s("live"), s("s-5")],
            vec![s("d-3"), s("live"), s("d-7")],
            vec![s("w-2"), s("frozen"), s("s-5")],
        ]
    );
    assert_eq!(count(&c, DROVE), 0, "{c:#?}");
    assert!(count(&c, NOT_HELD) >= 1, "{c:#?}");
    assert_eq!(count(&c, ASKED_OF_THE_THREAD), 1, "{c:#?}");
    assert!(count(&c, IMPLIED) >= 1, "the plan it had walks the labels its WHERE implies: {c:#?}");
    assert_eq!(count(&c, SCANNED_ALL), 0, "every relationship of the partition was read: {c:#?}");

    // A BUILD THAT IS STOPPED PUBLISHES NOTHING: the thread takes the table,
    // its walk is told to stop at its first look, and no table is held. The
    // next statement is answered as the first was, and asks again.
    let looks = std::cell::Cell::new(0u32);
    let stopped = g.bring_asked_adj_tables_current(&|| {
        looks.set(looks.get() + 1);
        looks.get() > 1
    });
    assert_eq!(stopped, (0, 0), "a stopped build was reported as done");
    assert!(looks.get() >= 2, "the walk never looked at its stop");
    let (unheld, c) = counted(&g, hosts, "");
    assert_eq!(unheld, rows);
    assert_eq!(count(&c, DROVE) + count(&c, WALKED_TABLE) + count(&c, SCANNED_ALL), 0, "{c:#?}");
    assert_eq!(count(&c, ASKED_OF_THE_THREAD), 1, "the statement after a stopped build asks again: {c:#?}");

    let (_, built) = g.bring_asked_adj_tables_current(&|| false);
    assert_eq!(built, 1, "the thread's work: the table of the type, built");
    let (again, c) = counted(&g, hosts, "");
    assert_eq!(again, rows);
    assert_eq!(count(&c, DROVE), 1, "{c:#?}");
    assert_eq!(count(&c, WALKED_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, NOT_HELD) + count(&c, SCANNED_ALL) + count(&c, IMPLIED), 0, "{c:#?}");

    run(&g, "MATCH (h:Document {k: 4}), (t:Hemlock {k: 5}) CREATE (h)-[:HATCHES_IN {mode: 'live'}]->(t)", "");
    let (after, c) = counted(&g, hosts, "");
    assert_eq!(after.len(), 4, "{after:?}");
    assert_eq!(count(&c, DROVE), 1, "{c:#?}");
    assert_eq!(count(&c, SCANNED_ALL), 0, "every relationship of the partition was read: {c:#?}");
}

/// A SHUT ADMISSION GATE STAYS SHUT. `set_degree_table_after(u64::MAX)` is a
/// deployment's word that no adjacency table is to be built, which the
/// typed seed keeps (`a_typed_match_never_builds_a_table_the_admission_gate_refused`).
/// The question this unit asks of a type's table keeps it too, on a bare
/// graph and with a build thread: nothing is built, nothing is asked of the
/// thread, and the statement keeps the plan it had and answers what it
/// answered. FAILING FIRST: asked as any other table is, the table was
/// built on the bare graph and asked of the thread on the other.
#[test]
fn a_shut_admission_gate_is_asked_for_no_table() {
    const GATE_SHUT: &str = "graph.a type's relationships are not held as a table: the admission gate is shut";
    let hosts = "MATCH (h)-[r:HATCHES_IN]->(t) WHERE h:Document OR h:Anvil RETURN h.id, r.mode, t.id ORDER BY h.id";
    for on_thread in [false, true] {
        let g = estate();
        g.set_degree_table_after(u64::MAX);
        g.set_adj_build_on_thread(on_thread);
        for run_no in 1..=2 {
            let (rows, c) = counted(&g, hosts, "");
            assert_eq!(
                rows,
                [
                    vec![s("d-1"), s("live"), s("s-5")],
                    vec![s("d-3"), s("live"), s("d-7")],
                    vec![s("w-2"), s("frozen"), s("s-5")],
                ],
                "a build thread {on_thread}, run {run_no}"
            );
            assert!(count(&c, GATE_SHUT) >= 1, "a build thread {on_thread}, run {run_no}: {c:#?}");
            assert!(count(&c, IMPLIED) >= 1, "the plan it had walks the labels its WHERE implies: {c:#?}");
            assert_eq!(
                count(&c, DROVE)
                    + count(&c, NOT_HELD)
                    + count(&c, ASKED_OF_THE_THREAD)
                    + count(&c, TABLES_BUILT)
                    + count(&c, WALKED_TABLE)
                    + count(&c, SCANNED_ALL),
                0,
                "a build thread {on_thread}, run {run_no}: {c:#?}"
            );
            assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 0), "a table was asked of the thread");
        }
    }
}

/// A PATTERN OF SEVERAL TYPES FINDS ONE TABLE, HOWEVER IT IS WRITTEN. An
/// adjacency table is kept under its types' tokens, sorted and without
/// repeats. The walk of a pattern's relationships looked its table up under
/// the tokens in the order the pattern wrote them, so `EMBEDS|HATCHES_IN`
/// missed the table `TRANSCLUDES|EMBEDS` had, and read every relationship
/// of the partition. Both now walk the one table, built once.
#[test]
fn a_pattern_of_two_types_written_either_way_walks_one_table() {
    let g = estate();
    run(&g, "MATCH (h:Document {k: 1}), (t:Hemlock {k: 5}) CREATE (h)-[:EMBEDS {n: 1}]->(t)", "");
    let one_way = "MATCH (h)-[r:HATCHES_IN|EMBEDS]->(t {id: $id}) RETURN h.id, type(r) ORDER BY h.id, type(r)";
    let the_other = "MATCH (h)-[r:EMBEDS|HATCHES_IN]->(t {id: $id}) RETURN h.id, type(r) ORDER BY h.id, type(r)";
    let twice = "MATCH (h)-[r:EMBEDS|HATCHES_IN|EMBEDS]->(t {id: $id}) RETURN h.id, type(r) ORDER BY h.id, type(r)";
    let (rows, c) = counted(&g, one_way, "s-5");
    assert_eq!(
        rows,
        [
            vec![s("d-1"), s("EMBEDS")],
            vec![s("d-1"), s("HATCHES_IN")],
            vec![s("t-9"), s("HATCHES_IN")],
            vec![s("w-2"), s("HATCHES_IN")],
        ]
    );
    assert_eq!(count(&c, DROVE), 1, "{c:#?}");
    assert_eq!(count(&c, TABLES_BUILT), 1, "{c:#?}");
    assert_eq!(count(&c, WALKED_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, SCANNED_ALL), 0, "{c:#?}");
    for (what, src) in [("the other way round", the_other), ("a type named twice", twice)] {
        let (other, c) = counted(&g, src, "s-5");
        assert_eq!(other, rows, "{what}");
        assert_eq!(count(&c, DROVE), 1, "{what}: {c:#?}");
        assert_eq!(count(&c, TABLES_BUILT), 0, "{what}: the table the first statement built is the one it walks: {c:#?}");
        assert_eq!(count(&c, WALKED_TABLE), 1, "{what}: {c:#?}");
        assert_eq!(count(&c, SCANNED_ALL), 0, "{what}: every relationship of the partition was read: {c:#?}");
    }
}

/// A LIMIT STOPS THE WALK. A thousand relationships of a type, under the
/// share of the 20,000 things its WHERE implies: three rows are three
/// relationships offered and their ends read, not the thousand.
#[test]
fn a_limit_stops_the_walk_of_the_relationships() {
    let limited = "MATCH (h)-[r:E1000]->(t) WHERE h:Thing RETURN h.k, t.k LIMIT 3";
    let make = "MATCH (a:Thing) WHERE a.k < 1000 MATCH (b:Thing {k: a.k + 5000}) CREATE (a)-[:E1000]->(b)";
    let subject = estate();
    run(&subject, make, "");
    let (rows, c) = counted(&subject, limited, "");
    assert_eq!(rows.len(), 3);
    for row in &rows {
        let (Value::Int(h), Value::Int(t)) = (&row[0], &row[1]) else {
            panic!("{row:?}");
        };
        assert_eq!(*t, h + 5000, "{row:?}");
    }
    assert_eq!(count(&c, DROVE), 1, "{c:#?}");
    assert!(count(&c, GETS) < 100, "{} gets for three rows: {c:#?}", count(&c, GETS));
    // All of them, with no limit, and what the walk of the label answers.
    let all = "MATCH (h)-[r:E1000]->(t) WHERE h:Thing RETURN h.k, t.k ORDER BY h.k";
    let (rows, c) = counted(&subject, all, "");
    assert_eq!(rows.len(), 1000);
    assert_eq!(count(&c, DROVE), 1, "{c:#?}");
    let oracle = oracle();
    run(&oracle, make, "");
    let (want, oc) = counted(&oracle, all, "");
    assert_eq!(rows, want);
    assert_eq!(count(&oc, DROVE), 0, "{oc:#?}");
}

/// WHAT IT RECORDS, AND WHAT ABORTS IT. The statement that writes records
/// each relationship it was offered, by its record, the ones its pattern
/// rejects too, and the ends its pattern tests or binds. A host it bound,
/// written by another transaction before it commits, aborts it; a
/// relationship it rejected, re-keyed to match or deleted, does too. A node
/// it read nothing of does not: the walk of the labels its WHERE implies
/// read every one of their members, so a write to any document aborted a
/// statement about four relationships.
///
/// A RELATIONSHIP ANOTHER TRANSACTION MAKES after its snapshot (ledger
/// L-2285), with precision locking on: one the pattern would match aborts
/// both plans; one to another surface aborts the walk driven from the
/// relationships, which records the type whole, and not the walk of the
/// nodes, which records each start's relationships narrowed to the end its
/// pattern asks for. With precision locking off, neither.
#[test]
fn the_statement_records_what_it_read_and_is_aborted_by_nothing_else() {
    use engram_graph::{GraphError, GraphTxn};

    let write = "MATCH (h)-[r:HATCHES_IN {mode: 'live'}]->(t {id: $id}) WHERE h:Document OR h:Anvil SET r.seen = true";
    let buffered = |g: &Graph| -> GraphTxn {
        let q = parse_statement(write).expect("parse");
        let params = BTreeMap::from([("id".to_string(), s("s-5"))]);
        let txn = g.open_txn();
        let (txn, r) = g.with_txn(txn, || run_query(g, &q, params));
        r.expect("the write");
        txn
    };
    let outcome = |g: Graph, other: &str| {
        let held = buffered(&g);
        run(&g, other, "");
        g.commit_owned(held)
    };
    let a_host = "MATCH (h:Document {k: 1}) SET h.title = 'renamed'";
    let rekeyed = "MATCH (:Anvil {k: 2})-[x:HATCHES_IN]->() SET x.mode = 'live'";
    let its_end = "MATCH (t:Hemlock {k: 5}) SET t.id = 's-500'";
    let apart = "MATCH (d:Document {k: 200}) SET d.title = 'apart'";
    let made = "CREATE (:Document {id: 'd-new', k: 1000})";
    let made_matching = "MATCH (h:Document {k: 250}), (t:Hemlock {k: 5}) CREATE (h)-[:HATCHES_IN {mode: 'live'}]->(t)";
    let made_apart = "MATCH (h:Document {k: 251}), (t:Hemlock {k: 6}) CREATE (h)-[:HATCHES_IN {mode: 'live'}]->(t)";
    let rejected_deleted = "MATCH (:Thing {k: 9})-[x:HATCHES_IN]->(:Hemlock {k: 5}) DELETE x";
    for precise in [false, true] {
        let subject = || {
            let g = estate();
            g.set_precision_locking(precise);
            g
        };
        let oracle = || {
            let g = oracle();
            g.set_precision_locking(precise);
            g
        };
        for (what, other) in [("a host it bound", a_host), ("a relationship it rejected, re-keyed", rekeyed), ("its far end", its_end)] {
            assert!(
                matches!(outcome(subject(), other), Err(GraphError::TxnConflict)),
                "precision locking {precise}: {what}, written, did not abort it"
            );
            assert!(
                matches!(outcome(oracle(), other), Err(GraphError::TxnConflict)),
                "precision locking {precise}: the premise: {what} aborts the walk too"
            );
        }
        // A document it read nothing of, written: the plan it had read every
        // document and was aborted.
        let got = outcome(subject(), apart);
        assert!(got.is_ok(), "precision locking {precise}: a document apart, written, aborted it: {got:?}");
        assert!(
            matches!(outcome(oracle(), apart), Err(GraphError::TxnConflict)),
            "precision locking {precise}: the premise: the walk of the implied labels read every document"
        );
        // A document made meanwhile aborts neither: no row of the statement
        // is a node alone.
        assert!(outcome(subject(), made).is_ok(), "precision locking {precise}: a document made aborted it");
        assert!(outcome(oracle(), made).is_ok(), "precision locking {precise}: the premise: nor the walk");
        // A RELATIONSHIP MADE MEANWHILE (ledger L-2285).
        for (what, other, driven, walked) in [
            ("a matching relationship", made_matching, precise, precise),
            ("a relationship to another surface", made_apart, precise, false),
        ] {
            let got = outcome(subject(), other);
            assert_eq!(matches!(got, Err(GraphError::TxnConflict)), driven, "precision locking {precise}: {what}, made: {got:?}");
            let got = outcome(oracle(), other);
            assert_eq!(
                matches!(got, Err(GraphError::TxnConflict)),
                walked,
                "precision locking {precise}: the walk of the nodes: {what}, made: {got:?}"
            );
        }
        // A relationship it was offered and rejected (a thing's), deleted:
        // it is in the record, so the statement is aborted, where the walk
        // of the nodes never read it. The one place the record is wider:
        // a conflict no row of the statement needed.
        assert!(
            matches!(outcome(subject(), rejected_deleted), Err(GraphError::TxnConflict)),
            "precision locking {precise}: a relationship it rejected, deleted, did not abort it"
        );
        let got = outcome(oracle(), rejected_deleted);
        assert!(got.is_ok(), "precision locking {precise}: the premise: the walk never read it: {got:?}");
    }
}
