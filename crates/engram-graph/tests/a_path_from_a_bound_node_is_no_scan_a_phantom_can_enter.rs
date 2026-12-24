//! A `MATCH` path that begins at a bound node registers no predicate for
//! precision locking: its start is a read of that node, not a scan a phantom
//! can enter (ledger L-2226).
//!
//! The registration read the statement's text and took every WHERE-less
//! MATCH's start. The bare `(a)` of `WITH a MATCH (a)-[:R]->(b)` has no label
//! and no property, so its restriction was one every node satisfies, and the
//! statement's commit was refused for any node another transaction committed
//! while it ran. A statement of milliseconds mostly won its re-run; the
//! exposure projection on a loaded server (build 1042, 2026-11-11) ran a minute an
//! attempt, lost 26 commits in a row to nodes it never read, and was stopped
//! by the watchdog at 1,800 s with its follower's breaker open.
//!
//! Staged as `precision_locking.rs` stages its phantom: one store, two
//! graphs, T1 left open while T2 commits.

use std::collections::BTreeMap;

use engram_cypher::parse_statement;
use engram_graph::{Graph, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RECORDED: &str = "graph.predicate restrictions recorded";
const PASSED: &str = "interp.a path from a bound node registered no restriction";
const NEEDS_AN_EDGE: &str = "interp.a start every node satisfies registered no restriction: its path has a hop";

fn graph_on(store: &Store) -> Graph {
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    // The server's default; a graph of a test's own is made without it.
    g.set_precision_locking(true);
    g
}

/// Run a statement inside `txn`, leaving the transaction open; the rows it
/// answered and the counters it moved.
fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, usize, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((txn, r), counters) = engram_observe::with_counters(|| g.with_txn(txn, || run_query(g, &q, BTreeMap::new())));
    let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows.len();
    (txn, rows, counters)
}

/// A whole statement in its own transaction, committed.
fn stmt(g: &Graph, src: &str) {
    let txn = g.open_txn();
    let (txn, _, _) = run_in(g, txn, src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// T1 runs `statement` and stays open; T2 commits `meanwhile`; whether T1
/// then commits, and the counters T1's statement moved.
fn staged(seed: &[&str], statement: &str, meanwhile: &str) -> (bool, BTreeMap<String, u64>) {
    let store = Store::new();
    let t1 = graph_on(&store);
    let t2 = graph_on(&store);
    for s in seed {
        stmt(&t1, s);
    }
    let txn = t1.open_txn();
    let (txn, _, counters) = run_in(&t1, txn, statement);
    stmt(&t2, meanwhile);
    (t1.commit_owned(txn).is_ok(), counters)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

const ESTATE: &[&str] = &[
    "CREATE (:A {k: 1})-[:R]->(:B {k: 1})",
    "CREATE (:A {k: 2})-[:R]->(:B {k: 2})",
    "CREATE (:Total {v: 0})",
];

/// The statement that met it, in small: the exposure projection's shape, a
/// WHERE on its first MATCH and its second MATCH from the asset the WITH
/// passed on. A node of no label it names, committed while it runs, is
/// nothing it could have read.
#[test]
fn the_projection_commits_beside_a_node_it_could_not_have_read() {
    let seed = [
        "CREATE (a:Garnet {id: 'a1', orgId: 'o'})-[:WINTERS_IN]->(i:Sycamore {digest: 'd1', acornMist: 't'}) \
         CREATE (i)-[:BURROWS_IN]->(p:Magpie {id: 'p1'})-[:RIPPLES_TO {severity: 'high', chestnutHollow: '2'}]->(:Cowslip {chestnutTide: 'c1'}) \
         CREATE (p)-[:RIPPLES_TO {severity: 'low', chestnutHollow: '3'}]->(:Cowslip {chestnutTide: 'c2'})",
    ];
    let projection = "MATCH (a:Garnet)-[:WINTERS_IN]->(i:Sycamore) \
                      WHERE a.deletedAt IS NULL AND i.acornMist IS NOT NULL \
                      WITH DISTINCT a LIMIT 500 \
                      MATCH (a)-[:WINTERS_IN]->(img:Sycamore)-[:BURROWS_IN]->(p:Magpie)-[af:RIPPLES_TO]->(c:Cowslip) \
                      WITH a, c, collect(DISTINCT p.id) AS cinderBark, head(collect(af.chestnutHollow)) AS chestnutHollow \
                      MERGE (a)-[v:OVERLOOKS]->(c) \
                      SET v.orgId = a.orgId, v.cinderBark = cinderBark, v.chestnutHollow = chestnutHollow \
                      WITH a, count(v) AS written \
                      SET a.cinderGlow = written \
                      RETURN count(a) AS assetsProjected, sum(written) AS edgesWritten";
    let (committed, c) = staged(&seed, projection, "CREATE (:Bracken {id: 'e1'})");
    assert!(committed, "a node the projection names no label of refused its commit: {c:#?}");
    assert_eq!(count(&c, RECORDED), 0, "its first MATCH has a WHERE and its second begins at a bound node: {c:#?}");
    assert_eq!(count(&c, PASSED), 1, "{c:#?}");
}

/// The least of it: the start an earlier clause bound.
#[test]
fn a_match_from_the_node_a_with_passed_on_registers_nothing() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (a:A {k: 1}) WITH a MATCH (a)-[:R]->(b) SET b.x = 1",
        "CREATE (:Unrelated {n: 1})",
    );
    assert!(committed, "an unrelated node refused the commit: {c:#?}");
    // The first MATCH's `(a:A {k: 1})` is a scan and is registered; the
    // second's `(a)` is not.
    assert_eq!(count(&c, RECORDED), 1, "{c:#?}");
    assert_eq!(count(&c, PASSED), 1, "{c:#?}");
}

/// An earlier path of the same MATCH binds as an earlier clause does.
#[test]
fn a_comma_path_from_a_node_an_earlier_path_bound_registers_nothing() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (a:A {k: 1}), (a)-[:R]->(b) SET b.x = 2",
        "CREATE (:Unrelated {n: 2})",
    );
    assert!(committed, "an unrelated node refused the commit: {c:#?}");
    assert_eq!(count(&c, RECORDED), 1, "{c:#?}");
    assert_eq!(count(&c, PASSED), 1, "{c:#?}");
}

/// A start of no label and no map, in a path whose END is bound: the path is
/// walked from the bound node, and its start is reached over an edge, as a
/// hop's node is.
#[test]
fn an_unrestricted_start_of_a_path_to_a_bound_node_registers_nothing() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (b:B {k: 1}) WITH b MATCH (x)-[:R]->(b) SET x.y = 1",
        "CREATE (:Unrelated {n: 3})",
    );
    assert!(committed, "an unrelated node refused the commit: {c:#?}");
    assert_eq!(count(&c, RECORDED), 1, "{c:#?}");
    assert_eq!(count(&c, PASSED), 1, "{c:#?}");
}

/// What a subquery returns is bound for the clauses after it.
#[test]
fn a_match_from_the_node_a_subquery_returned_registers_nothing() {
    let (committed, c) = staged(
        ESTATE,
        "CALL { MATCH (a:A) WHERE a.k = 1 RETURN a } MATCH (a)-[:R]->(b) SET b.x = 3",
        "CREATE (:Unrelated {n: 4})",
    );
    assert!(committed, "an unrelated node refused the commit: {c:#?}");
    assert_eq!(count(&c, RECORDED), 0, "{c:#?}");
    assert_eq!(count(&c, PASSED), 1, "{c:#?}");
}

/// The scan before the bound start keeps its protection: a node that enters
/// the first MATCH's set is the phantom precision locking exists for.
#[test]
fn a_node_that_enters_the_scan_before_it_still_refuses_the_commit() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (a:A {k: 1}) WITH a MATCH (a)-[:R]->(b) SET b.x = 4",
        "CREATE (:A {k: 1})",
    );
    assert!(!committed, "a second (:A {{k: 1}}) entered the first MATCH's scan: {c:#?}");
}

/// A name a WITH dropped is bound no more: the MATCH that names it again
/// scans, and is registered.
#[test]
fn a_name_a_with_dropped_is_a_scan_again() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (a:A {k: 1}) WITH 1 AS one MATCH (a:A {k: 2}) SET a.z = 1",
        "CREATE (:A {k: 2})",
    );
    assert!(!committed, "a second (:A {{k: 2}}) entered the second MATCH's scan: {c:#?}");
    assert_eq!(count(&c, RECORDED), 2, "{c:#?}");
    assert_eq!(count(&c, PASSED), 0, "{c:#?}");
}

/// A NODE CREATED TOGETHER WITH AN EDGE at the bound node: the every-node
/// restriction refused T1 by accident of the node's put. That case is a hop
/// end's: the row set needs a new edge, which the hop's range read from the
/// bound node refuses (ledger L-2285), in the two-clause form as in the
/// one-clause form of the same statement. Each test asserts the two forms
/// agree, and prints it.
#[test]
fn a_node_created_with_an_edge_from_the_bound_start_is_judged_as_the_one_clause_form_is() {
    let meanwhile = "MATCH (a:A {k: 1}) CREATE (a)-[:R]->(:New)";
    let (two, c2) = staged(
        ESTATE,
        "MATCH (a:A {k: 1}) WITH a MATCH (a)-[:R]->(b) WITH a, count(b) AS n SET a.n = n",
        meanwhile,
    );
    let (one, c1) = staged(
        ESTATE,
        "MATCH (a:A {k: 1})-[:R]->(b) WITH a, count(b) AS n SET a.n = n",
        meanwhile,
    );
    eprintln!("[L-2226] a node created with an edge from the bound start: the two-clause form committed {two}, the one-clause form {one}");
    assert_eq!(two, one, "two clauses: {c2:#?}\none clause: {c1:#?}");
    assert_eq!(count(&c2, PASSED), 1, "{c2:#?}");
}

/// The same for a start of no label and no map whose path ends at the bound
/// node. Its one-clause form is the one that starts at that node, `(b:B {k:
/// 1})<-[:R]-(x)`, where `x` is a hop's end.
#[test]
fn a_node_created_with_an_edge_to_the_bound_end_is_judged_as_the_one_clause_form_is() {
    let meanwhile = "MATCH (b:B {k: 1}) CREATE (:New)-[:R]->(b)";
    let (two, c2) = staged(
        ESTATE,
        "MATCH (b:B {k: 1}) WITH b MATCH (x)-[:R]->(b) WITH b, count(x) AS n SET b.n = n",
        meanwhile,
    );
    let (one, c1) = staged(
        ESTATE,
        "MATCH (b:B {k: 1})<-[:R]-(x) WITH b, count(x) AS n SET b.n = n",
        meanwhile,
    );
    eprintln!("[L-2226] a node created with an edge to the bound end: the two-clause form committed {two}, the one-clause form {one}");
    assert_eq!(two, one, "two clauses: {c2:#?}\none clause: {c1:#?}");
    assert_eq!(count(&c2, PASSED), 1, "{c2:#?}");
}

/// A start nothing bound, with no label and no map and no bound node in its
/// path, scans every node, and any new node is its phantom.
#[test]
fn a_scan_of_every_node_keeps_its_restriction() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (n) WITH count(n) AS c MATCH (t:Total) SET t.v = c",
        "CREATE (:Unrelated {n: 5})",
    );
    assert!(!committed, "a node entered the scan of every node: {c:#?}");
    assert_eq!(count(&c, PASSED), 0, "{c:#?}");
}

/// A START OF NO LABEL AND NO MAP, IN A PATH WITH A HOP OF LENGTH AT LEAST 1,
/// REGISTERS NOTHING, bound node or none (ledger L-2247). Every node
/// satisfies it, so its restriction refused the statement's commit for any
/// node another transaction made: an application's `MATCH ()-[x:GRAFTS_ONTO
/// {proposalId: $pid}]->() SET …` among them. A node alone is no row of such
/// a path. A node the statement read nothing of, written meanwhile, refuses
/// nothing either where the path is driven from its relationships (ledger
/// L-2246).
#[test]
fn a_start_every_node_satisfies_registers_nothing_where_its_path_has_a_hop() {
    for (statement, reads_only_its_relationships) in [
        ("MATCH ()-[r:R]->() SET r.seen = 1", true),
        ("MATCH (x)-[r:R]->(y) SET y.seen = 1", true),
        ("MATCH (x)-[:R*1..2]->(y) SET y.far = 1", false),
        ("MATCH (x)-[*0..1]->(m)-[:R]->(y) SET y.near = 1", false),
    ] {
        let (committed, c) = staged(ESTATE, statement, "CREATE (:Unrelated {n: 6})");
        assert!(committed, "a node made refused the commit of {statement}: {c:#?}");
        assert_eq!(count(&c, RECORDED), 0, "{statement}: {c:#?}");
        assert_eq!(count(&c, NEEDS_AN_EDGE), 1, "{statement}: {c:#?}");
        assert_eq!(count(&c, PASSED), 0, "{statement}: {c:#?}");
        if reads_only_its_relationships {
            let (committed, c) = staged(ESTATE, statement, "MATCH (t:Total) SET t.v = 9");
            assert!(committed, "a node it read nothing of, written, refused the commit of {statement}: {c:#?}");
        }
    }
}

/// A PATH WHOSE EVERY HOP MAY BE OF NO LENGTH KEEPS ITS START'S RESTRICTION:
/// there the start alone is a row, and a node made is its phantom.
#[test]
fn a_path_whose_every_hop_may_be_of_no_length_keeps_its_restriction() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (n)-[*0..1]->(m) WITH count(*) AS c MATCH (t:Total) SET t.v = c",
        "CREATE (:Unrelated {n: 7})",
    );
    assert!(!committed, "a node entered a path it is a row of by itself: {c:#?}");
    assert_eq!(count(&c, NEEDS_AN_EDGE), 0, "{c:#?}");
    assert!(count(&c, RECORDED) >= 1, "{c:#?}");
}

/// A start with a label keeps its restriction, hop or none: a node of the
/// label made meanwhile refuses the commit, as it did.
#[test]
fn a_start_with_a_label_keeps_its_restriction_whatever_its_path() {
    let (committed, c) = staged(
        ESTATE,
        "MATCH (a:A)-[:R]->(b) WITH count(*) AS c MATCH (t:Total) SET t.v = c",
        "CREATE (:A {k: 3})",
    );
    assert!(!committed, "a node of the start's label entered its scan: {c:#?}");
    assert_eq!(count(&c, NEEDS_AN_EDGE), 0, "{c:#?}");
}

/// WHAT THE CHANGE GIVES UP, PINNED AS A FACT. The every-node restriction
/// also refused T1 when T2 made a node TOGETHER WITH an edge the pattern
/// matches, by accident of the node's put. What the pattern's rows need is
/// the edge, which no node restriction describes: an edge made between two
/// nodes that stood was never refused. The two are now judged alike, by
/// read-set validation alone, and the test prints which way.
#[test]
fn a_node_made_with_a_matching_edge_is_judged_as_an_edge_between_standing_nodes_is() {
    let statement = "MATCH ()-[r:R]->() WITH count(r) AS c MATCH (t:Total) SET t.v = c";
    let (with_nodes, c1) = staged(ESTATE, statement, "CREATE (:New)-[:R]->(:New)");
    let (between, c2) = staged(ESTATE, statement, "MATCH (a:A {k: 2}), (b:B {k: 1}) CREATE (a)-[:R]->(b)");
    eprintln!("[L-2247] a matching edge made with its nodes: committed {with_nodes}; between standing nodes: {between}");
    assert_eq!(with_nodes, between, "with its nodes: {c1:#?}\nbetween standing nodes: {c2:#?}");
    assert_eq!(count(&c1, NEEDS_AN_EDGE), 1, "{c1:#?}");
}
