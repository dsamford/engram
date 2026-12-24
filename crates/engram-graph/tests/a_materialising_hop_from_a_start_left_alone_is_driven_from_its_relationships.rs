//! A materialising hop from a start its pattern leaves alone is driven from
//! its relationships (ledger L-2246).
//!
//! `MATCH ()-[x:GRAFTS_ONTO {proposalId: $pid}]->() SET x.chestnutWhorl = …`
//! is how an application marks a proposal's edges. A read of the pattern is
//! answered from the type's relationships. A statement that writes binds its
//! rows in the materialising matcher, where a start of no label was every
//! node of the partition, each read as a candidate and its adjacency scanned
//! for the type: on a loaded server 9,502,451 nodes read to reach 350 `GRAFTS_ONTO`
//! relationships, 211 to 1,800 s a statement.
//!
//! The oracle of every case is the same statement with a path variable,
//! which keeps the walk of every node.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, QueryResult, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const DRIVEN: &str = "interp.materialising hop from a start left alone was driven from its relationships";
const NO_POPULATION: &str =
    "interp.materialising hop from a start left alone walked for its relationships: no population";
const EVERY_NODE: &str = "interp.seed walked every node";
const NODES_IN_FULL: &str = "graph.nodes materialised in full";
const NODES_PROJECTED: &str = "graph.projected node materialisations";
const RELS_IN_FULL: &str = "graph.rels materialised in full";
const AS_ONE: &str = "graph.props of one entity set as one write";

/// The nodes of the fixture, and its `GRAFTS_ONTO` relationships.
const NODES: usize = 190;
const SUPPLIES: u64 = 21;

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn run(g: &Graph, src: &str) -> QueryResult {
    counted(g, src).0
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Sixty assets, thirty components and a hundred nodes nothing connects;
/// sixty `RUNS`, and twenty `GRAFTS_ONTO` from a component to every third asset
/// with one more from a component to itself. `pid` is `p0` on five of them.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for q in [
        "UNWIND range(1, 60) AS i CREATE (:Foxglove {k: i})",
        "UNWIND range(1, 30) AS i CREATE (:Quartz {k: i})",
        "UNWIND range(1, 100) AS i CREATE (:Lone {k: i})",
        "MATCH (a:Foxglove) WITH a MATCH (c:Quartz {k: (a.k % 30) + 1}) CREATE (a)-[:RUNS {w: a.k}]->(c)",
        "MATCH (a:Foxglove) WHERE a.k % 3 = 0 WITH a MATCH (c:Quartz {k: (a.k % 30) + 1}) CREATE \
         (c)-[:GRAFTS_ONTO {pid: 'p' + toString(a.k % 4), w: a.k}]->(a)",
        "MATCH (c:Quartz {k: 1}) CREATE (c)-[:GRAFTS_ONTO {pid: 'loop', w: 0}]->(c)",
    ] {
        run(&g, q);
    }
    g
}

const EVERY_REL: &str = "MATCH ()-[x]->() RETURN type(x) AS t, x.w AS w, properties(x) AS x ORDER BY t, w";
const EVERY_NODE_OF_IT: &str = "MATCH (n) RETURN labels(n)[0] AS l, n.k AS k, properties(n) AS n ORDER BY l, k";

/// A statement run in a transaction that is handed back uncommitted.
fn buffered(g: &Graph, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("txn {src}: {e:?}"));
    txn
}

/// An application's statement: the relationships of its type are read, each
/// once, and no node. Its oracle reads every node of the partition. Both
/// leave the same graph.
#[test]
fn a_write_of_that_shape_reads_the_relationships_of_its_type_and_no_node() {
    let set = "SET x.chestnutWhorl = 'valid', x.validationNote = 'a note', x.acornStalk = '2026-11-11'";
    let subject = estate();
    let (_, c) = counted(&subject, &format!("MATCH ()-[x:GRAFTS_ONTO {{pid: 'p0'}}]->() {set}"));
    assert_eq!(count(&c, DRIVEN), 1, "{c:#?}");
    assert_eq!(count(&c, NO_POPULATION), 0, "{c:#?}");
    assert_eq!(count(&c, EVERY_NODE), 0, "{c:#?}");
    assert_eq!(count(&c, NODES_IN_FULL) + count(&c, NODES_PROJECTED), 0, "a node was read: {c:#?}");
    assert_eq!(count(&c, RELS_IN_FULL), SUPPLIES, "each relationship of the type, once: {c:#?}");
    assert_eq!(count(&c, AS_ONE), 5, "{c:#?}");

    let oracle = estate();
    let (_, oc) = counted(&oracle, &format!("MATCH p = ()-[x:GRAFTS_ONTO {{pid: 'p0'}}]->() {set}"));
    assert_eq!(count(&oc, DRIVEN), 0, "the premise: a path variable keeps the walk: {oc:#?}");
    assert_eq!(count(&oc, EVERY_NODE), 1, "{oc:#?}");
    assert!(count(&oc, NODES_IN_FULL) + count(&oc, NODES_PROJECTED) >= NODES as u64, "{oc:#?}");
    assert_eq!(run(&subject, EVERY_REL).rows, run(&oracle, EVERY_REL).rows);
    assert_eq!(
        run(&subject, "MATCH ()-[x:GRAFTS_ONTO {chestnutWhorl: 'valid'}]->() RETURN count(x)").rows,
        [vec![Value::Int(5)]]
    );

    // A MERGE of the pattern walks as it did: what it creates on is the
    // absence that walk found.
    let (_, c) = counted(&subject, "MERGE ()-[x:GRAFTS_ONTO {pid: 'p0'}]->() SET x.merged = true");
    assert_eq!(count(&c, DRIVEN), 0, "{c:#?}");
    // And a pattern comprehension's hop is the matcher's as well.
    let (r, c) = counted(&subject, "MATCH (c:Quartz {k: 1}) SET c.n = size([()-[x:GRAFTS_ONTO]->() | x.w]) RETURN c.n");
    assert_eq!(r.rows, [vec![Value::Int(SUPPLIES as i64)]]);
    assert_eq!(count(&c, DRIVEN), 1, "{c:#?}");
    assert_eq!(count(&c, EVERY_NODE), 0, "{c:#?}");
}

/// Every shape the walk of every node answered is answered alike: each
/// direction, a relationship from a node to itself, either end named,
/// labelled or held by a map, several types and none, a WHERE, a
/// relationship an earlier clause bound, an OPTIONAL MATCH nothing answers,
/// a map that reads the row, two paths of one MATCH, a DELETE. Each case:
/// the statement, the same with a path variable, and whether the statement
/// must be driven from its relationships (`None` where another rule takes
/// it first: an end the row binds or an index serves, a type never minted).
#[test]
fn every_shape_the_walk_answered_is_answered_alike() {
    let cases: &[(&str, &str, Option<bool>)] = &[
        (
            "MATCH (a)-[x:GRAFTS_ONTO]->(b) SET x.seen = 1 RETURN a.k AS a, x.w AS w, b.k AS b ORDER BY a, w, b",
            "MATCH p = (a)-[x:GRAFTS_ONTO]->(b) SET x.seen = 1 RETURN a.k AS a, x.w AS w, b.k AS b ORDER BY a, w, b",
            Some(true),
        ),
        (
            "MATCH (a)<-[x:GRAFTS_ONTO]-(b) SET x.seen = 2 RETURN a.k AS a, x.w AS w, b.k AS b ORDER BY a, w, b",
            "MATCH p = (a)<-[x:GRAFTS_ONTO]-(b) SET x.seen = 2 RETURN a.k AS a, x.w AS w, b.k AS b ORDER BY a, w, b",
            Some(true),
        ),
        (
            "MATCH (a)-[x:GRAFTS_ONTO]-(b) SET x.seen = 3 RETURN a.k AS a, x.w AS w, b.k AS b ORDER BY a, w, b",
            "MATCH p = (a)-[x:GRAFTS_ONTO]-(b) SET x.seen = 3 RETURN a.k AS a, x.w AS w, b.k AS b ORDER BY a, w, b",
            Some(true),
        ),
        (
            "MATCH (n)-[x:GRAFTS_ONTO]->(n) SET x.seen = 4 RETURN n.k AS n, x.w AS w ORDER BY n, w",
            "MATCH p = (n)-[x:GRAFTS_ONTO]->(n) SET x.seen = 4 RETURN n.k AS n, x.w AS w ORDER BY n, w",
            Some(true),
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO|RUNS {w: 12}]->(b) SET x.seen = 5 RETURN type(x) AS t, x.w AS w, b.k AS b ORDER BY t, w, b",
            "MATCH p = ()-[x:GRAFTS_ONTO|RUNS {w: 12}]->(b) SET x.seen = 5 RETURN type(x) AS t, x.w AS w, b.k AS b ORDER BY t, w, b",
            Some(true),
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO]->(b:Foxglove {k: 12}) SET x.seen = 6 RETURN x.w AS w, b.k AS b ORDER BY w, b",
            "MATCH p = ()-[x:GRAFTS_ONTO]->(b:Foxglove {k: 12}) SET x.seen = 6 RETURN x.w AS w, b.k AS b ORDER BY w, b",
            None,
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO]->(b) WHERE x.w > 30 AND b.k < 50 SET x.seen = 7 RETURN x.w AS w, b.k AS b ORDER BY w, b",
            "MATCH p = ()-[x:GRAFTS_ONTO]->(b) WHERE x.w > 30 AND b.k < 50 SET x.seen = 7 RETURN x.w AS w, b.k AS b ORDER BY w, b",
            Some(true),
        ),
        (
            "MATCH ()-[x:NOPE]->() SET x.seen = 8 RETURN count(x) AS n",
            "MATCH p = ()-[x:NOPE]->() SET x.seen = 8 RETURN count(x) AS n",
            None,
        ),
        (
            "MATCH ()-[x]->() WHERE x.w = 12 SET x.seen = 9 RETURN type(x) AS t, x.w AS w ORDER BY t, w",
            "MATCH p = ()-[x]->() WHERE x.w = 12 SET x.seen = 9 RETURN type(x) AS t, x.w AS w ORDER BY t, w",
            Some(true),
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->() WITH x MATCH (a)-[x]->(b) SET x.seen = 10 RETURN a.k AS a, x.w AS w, b.k AS b \
             ORDER BY a, w, b",
            "MATCH p = ()-[x:GRAFTS_ONTO {pid: 'p0'}]->() WITH x MATCH q = (a)-[x]->(b) SET x.seen = 10 RETURN a.k AS a, x.w AS w, \
             b.k AS b ORDER BY a, w, b",
            Some(true),
        ),
        (
            "OPTIONAL MATCH ()-[x:GRAFTS_ONTO {pid: 'none'}]->() SET x.seen = 11 RETURN x.w AS w",
            "OPTIONAL MATCH p = ()-[x:GRAFTS_ONTO {pid: 'none'}]->() SET x.seen = 11 RETURN x.w AS w",
            Some(true),
        ),
        (
            "MATCH (a)-[:GRAFTS_ONTO]->(b) SET a.touched = true RETURN a.k AS a, b.k AS b ORDER BY a, b",
            "MATCH p = (a)-[:GRAFTS_ONTO]->(b) SET a.touched = true RETURN a.k AS a, b.k AS b ORDER BY a, b",
            Some(true),
        ),
        (
            "UNWIND ['p0', 'p1'] AS pid MATCH ()-[x:GRAFTS_ONTO {pid: pid}]->(b) SET x.seen = 13 RETURN pid, x.w AS w, b.k AS b \
             ORDER BY pid, w, b",
            "UNWIND ['p0', 'p1'] AS pid MATCH p = ()-[x:GRAFTS_ONTO {pid: pid}]->(b) SET x.seen = 13 RETURN pid, x.w AS w, b.k AS b \
             ORDER BY pid, w, b",
            Some(true),
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->(), ()-[y:GRAFTS_ONTO {pid: 'p0'}]->() SET x.pair = 1 RETURN x.w AS x, y.w AS y \
             ORDER BY x, y",
            "MATCH p = ()-[x:GRAFTS_ONTO {pid: 'p0'}]->(), q = ()-[y:GRAFTS_ONTO {pid: 'p0'}]->() SET x.pair = 1 RETURN x.w AS x, \
             y.w AS y ORDER BY x, y",
            Some(true),
        ),
        (
            "MATCH (b:Foxglove {k: 12}) WITH b MATCH ()-[x:GRAFTS_ONTO]->(b) SET x.seen = 15 RETURN x.w AS w ORDER BY w",
            "MATCH (b:Foxglove {k: 12}) WITH b MATCH p = ()-[x:GRAFTS_ONTO]->(b) SET x.seen = 15 RETURN x.w AS w ORDER BY w",
            None,
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO {pid: 'p1'}]->() DELETE x RETURN count(*) AS n",
            "MATCH p = ()-[x:GRAFTS_ONTO {pid: 'p1'}]->() DELETE x RETURN count(*) AS n",
            Some(true),
        ),
        (
            "MATCH ()-[x:GRAFTS_ONTO {pid: 'loop'}]-() SET x.seen = 17 RETURN count(*) AS n",
            "MATCH p = ()-[x:GRAFTS_ONTO {pid: 'loop'}]-() SET x.seen = 17 RETURN count(*) AS n",
            Some(true),
        ),
    ];
    for (statement, with_a_path, driven) in cases {
        let (subject, oracle) = (estate(), estate());
        let (r, c) = counted(&subject, statement);
        let (or, oc) = counted(&oracle, with_a_path);
        assert_eq!(count(&oc, DRIVEN), 0, "the premise: a path variable keeps the walk: {with_a_path}");
        if let Some(driven) = driven {
            assert_eq!(count(&c, DRIVEN) > 0, *driven, "{statement}: {c:#?}");
            assert_eq!(count(&c, EVERY_NODE), 0, "{statement}: {c:#?}");
        }
        assert_eq!(r.columns, or.columns, "{statement}");
        assert_eq!(r.rows, or.rows, "{statement}");
        assert_eq!(run(&subject, EVERY_REL).rows, run(&oracle, EVERY_REL).rows, "{statement}");
        assert_eq!(run(&subject, EVERY_NODE_OF_IT).rows, run(&oracle, EVERY_NODE_OF_IT).rows, "{statement}");
    }
    // The cases answer something: the pairs of two different relationships
    // of five, and one row for a relationship from a node to itself matched
    // in either direction.
    let g = estate();
    let pairs = "MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->(), ()-[y:GRAFTS_ONTO {pid: 'p0'}]->() SET x.pair = 1 RETURN count(*)";
    assert_eq!(run(&g, pairs).rows, [vec![Value::Int(20)]]);
    let either_way = "MATCH ()-[x:GRAFTS_ONTO {pid: 'loop'}]-() SET x.seen = 1 RETURN count(*)";
    assert_eq!(run(&g, either_way).rows, [vec![Value::Int(1)]]);
    // Under no direction every relationship is matched once each way round,
    // and the one from a node to itself once: 20 twice, and 1.
    let every = "MATCH ()-[x:GRAFTS_ONTO]-() SET x.seen = 2 RETURN count(*)";
    assert_eq!(run(&g, every).rows, [vec![Value::Int(41)]]);
}

/// THE TURNS COME FIRST. A path whose end the row binds is driven from that
/// end, and one whose end a declared index serves is driven from its seek:
/// each reads the relationships of one node, where this walk reads every
/// relationship of the type. Where two rules apply the turn wins, so a type
/// of millions with an end that can be sought is not read whole.
#[test]
fn an_end_the_row_binds_or_an_index_serves_is_chosen_first() {
    let g = estate();
    let bound = "MATCH (b:Foxglove {k: 12}) WITH b MATCH ()-[x:GRAFTS_ONTO]->(b) SET x.seen = 1 RETURN x.w AS w";
    let (r, c) = counted(&g, bound);
    assert_eq!(r.rows, [vec![Value::Int(12)]]);
    assert_eq!(count(&c, DRIVEN), 0, "{c:#?}");
    assert_eq!(count(&c, "interp.path driven from its bound end"), 1, "{c:#?}");
    assert!(count(&c, RELS_IN_FULL) <= 2, "the relationships of the bound end, not of the type: {c:#?}");

    run_stmt(&g, &parse_any("CREATE INDEX asset_k FOR (a:Foxglove) ON (a.k)").expect("parse"), BTreeMap::new())
        .expect("the index");
    let sought = "MATCH ()-[x:GRAFTS_ONTO]->(b:Foxglove {k: 24}) SET x.seen = 2 RETURN x.w AS w";
    let (r, c) = counted(&g, sought);
    assert_eq!(r.rows, [vec![Value::Int(24)]]);
    assert_eq!(count(&c, DRIVEN), 0, "{c:#?}");
    assert_eq!(count(&c, "interp.materialising path driven from its index-servable end"), 1, "{c:#?}");
    assert!(count(&c, RELS_IN_FULL) <= 2, "the relationships of the sought end, not of the type: {c:#?}");
}

/// THE STATEMENT'S OWN WRITES. A relationship an earlier clause of the
/// statement made is offered, one it deleted is not, and neither is one that
/// went with an end an earlier clause detached and deleted: the walk lays
/// the transaction's writes over the store's. Each case: the clauses before,
/// and the `w` of every relationship the statement must then match.
#[test]
fn a_statement_sees_what_its_earlier_clauses_made_and_deleted() {
    let tail = "SET x.seen = true RETURN x.w AS w, b.k AS b ORDER BY w, b";
    let cases: &[(&str, &[i64])] = &[
        (
            "MATCH (c:Quartz {k: 2}), (a:Foxglove {k: 1}) CREATE (c)-[:GRAFTS_ONTO {pid: 'p0', w: 999}]->(a) WITH count(*) AS made",
            &[12, 24, 36, 48, 60, 999],
        ),
        ("MATCH (:Quartz)-[d:GRAFTS_ONTO {w: 12}]->() DELETE d WITH count(*) AS gone", &[24, 36, 48, 60]),
        ("MATCH (a:Foxglove {k: 12}) DETACH DELETE a WITH count(*) AS gone", &[24, 36, 48, 60]),
    ];
    // In a transaction, as a server runs every statement: its writes are
    // buffered until its commit.
    let in_a_transaction = |g: &Graph, q: &str| {
        g.begin_txn().expect("begin");
        let out = counted(g, q);
        g.commit_txn().expect("commit");
        out
    };
    for (before, ws) in cases {
        let (subject, oracle) = (estate(), estate());
        let (r, c) = in_a_transaction(&subject, &format!("{before} MATCH ()-[x:GRAFTS_ONTO {{pid: 'p0'}}]->(b) {tail}"));
        let (or, oc) = in_a_transaction(&oracle, &format!("{before} MATCH p = ()-[x:GRAFTS_ONTO {{pid: 'p0'}}]->(b) {tail}"));
        assert_eq!(count(&c, DRIVEN), 1, "{before}: {c:#?}");
        assert_eq!(count(&c, NO_POPULATION), 1, "the walk that overlays the statement's writes: {before}: {c:#?}");
        assert_eq!(count(&oc, DRIVEN), 0, "the premise: a path variable keeps the walk: {before}");
        let got: Vec<Value> = r.rows.iter().map(|row| row[0].clone()).collect();
        let want: Vec<Value> = ws.iter().map(|w| Value::Int(*w)).collect();
        assert_eq!(got, want, "{before}");
        assert_eq!(r.rows, or.rows, "{before}");
        assert_eq!(run(&subject, EVERY_REL).rows, run(&oracle, EVERY_REL).rows, "{before}");
    }
}

/// ITS START REGISTERS NOTHING (ledger L-2247). Under precision locking, the
/// server's default, a MATCH with no WHERE registers its start's pattern,
/// and a start of no label and no map was a restriction every node
/// satisfies: this statement, short as it now is, was aborted by any node
/// another transaction made or wrote before it committed. A path with a hop
/// has no row a node alone can enter, so nothing is registered, and a node
/// made or written meanwhile aborts it no more. A matching relationship made
/// meanwhile aborts it: the walk driven from the relationships records their
/// type (ledger L-2285); one of another type does not.
#[test]
fn a_start_left_alone_registers_nothing_under_precision_locking() {
    let statement = "MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->() SET x.status = 'v', x.note = 'n'";
    let a_relationship = "MATCH (c:Quartz {k: 2}), (a:Foxglove {k: 1}) CREATE (c)-[:GRAFTS_ONTO {pid: 'p0', w: 1}]->(a)";
    let outcome = |other: &str| {
        let g = estate();
        g.set_precision_locking(true);
        let held = buffered(&g, statement);
        run(&g, other);
        g.commit_owned(held)
    };
    assert!(outcome("CREATE (:Lone {k: 1000})").is_ok(), "a node made aborted it");
    assert!(outcome("MATCH (l:Lone {k: 1}) SET l.x = 1").is_ok(), "a node it read nothing of, written, aborted it");
    assert!(
        matches!(outcome(a_relationship), Err(GraphError::TxnConflict)),
        "a matching relationship made did not abort it"
    );
    let another_type = "MATCH (c:Quartz {k: 2}), (a:Foxglove {k: 1}) CREATE (c)-[:STOCKS]->(a)";
    assert!(outcome(another_type).is_ok(), "a relationship of another type made aborted it");
    // What it read still aborts it: a rejected relationship re-keyed to match.
    let rekeyed = "MATCH ()-[x:GRAFTS_ONTO {pid: 'p1'}]->() SET x.pid = 'p0'";
    assert!(matches!(outcome(rekeyed), Err(GraphError::TxnConflict)), "a relationship it read, re-keyed, did not");
    let g = estate();
    g.set_precision_locking(true);
    g.begin_txn().expect("begin");
    let (_, c) = counted(&g, statement);
    g.rollback_txn();
    assert_eq!(count(&c, "graph.predicate restrictions recorded"), 0, "{c:#?}");
    assert_eq!(
        count(&c, "interp.a start every node satisfies registered no restriction: its path has a hop"),
        1,
        "{c:#?}"
    );
}

/// WHAT IT RECORDS. Every relationship of the type, matched or not: the
/// read set is the walk's without the partition's nodes, and a rejected
/// relationship re-keyed to match by another transaction aborts the
/// statement's as it did. An end the pattern binds is read and recorded. A
/// node the pattern neither binds nor tests is not read, so a write to it
/// no longer aborts a statement that read nothing of it.
#[test]
fn every_relationship_of_the_type_is_recorded_and_no_node_the_pattern_leaves_alone() {
    let statement = "MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->() SET x.status = 'v', x.note = 'n'";
    let with_a_path = "MATCH p = ()-[x:GRAFTS_ONTO {pid: 'p0'}]->() SET x.status = 'v', x.note = 'n'";
    let read_set = |q: &str| {
        let g = estate();
        g.begin_txn().expect("begin");
        run(&g, q);
        let n = g.read_set_len_for_test();
        g.rollback_txn();
        n
    };
    let (driven, walked) = (read_set(statement), read_set(with_a_path));
    assert_eq!(driven + NODES, walked, "the read set is the walk's without the nodes");
    assert!(driven >= SUPPLIES as usize, "every relationship of the type is in it: {driven}");

    let outcome = |q: &str, other: &str| {
        let g = estate();
        let held = buffered(&g, q);
        run(&g, other);
        g.commit_owned(held)
    };
    // A relationship the map rejected, re-keyed to match.
    let rekeyed = "MATCH ()-[x:GRAFTS_ONTO {pid: 'p1'}]->() SET x.pid = 'p0'";
    assert!(matches!(outcome(statement, rekeyed), Err(GraphError::TxnConflict)), "a rejected candidate was not recorded");
    assert!(matches!(outcome(with_a_path, rekeyed), Err(GraphError::TxnConflict)), "the premise: nor by the walk");
    // An end the pattern binds: asset 12 is the end of a `p0` relationship.
    let binds_its_end = "MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->(b) SET x.to = b.k";
    let its_end = "MATCH (a:Foxglove {k: 12}) SET a.k = 1200";
    assert!(matches!(outcome(binds_its_end, its_end), Err(GraphError::TxnConflict)), "a bound end was not recorded");
    // A node the pattern neither binds nor tests.
    let a_node_apart = "MATCH (l:Lone {k: 1}) SET l.x = 1";
    assert!(outcome(statement, a_node_apart).is_ok(), "a node the statement read nothing of aborted it");
    assert!(
        matches!(outcome(with_a_path, a_node_apart), Err(GraphError::TxnConflict)),
        "the premise: the walk read every node"
    );
}

/// IN A TRANSACTION THAT HAS WRITTEN there is no population to ask (it is
/// committed state): the relationships are walked with the transaction's own
/// laid over them, so a relationship it made is matched and one it deleted
/// is not, and each one offered is recorded.
#[test]
fn a_transaction_that_has_written_sees_its_own_relationships() {
    let seen = |q: &str| {
        let g = estate();
        g.begin_txn().expect("begin");
        run(&g, "MATCH (c:Quartz {k: 2}), (a:Foxglove {k: 1}) CREATE (c)-[:GRAFTS_ONTO {pid: 'p0', w: 999}]->(a)");
        run(&g, "MATCH (c)-[x:GRAFTS_ONTO {w: 12}]->(a:Foxglove {k: 12}) DELETE x");
        let (r, c) = counted(&g, q);
        let n = g.read_set_len_for_test();
        g.commit_txn().expect("commit");
        (r.rows, c, n, run(&g, EVERY_REL).rows)
    };
    let (rows, c, n, after) =
        seen("MATCH ()-[x:GRAFTS_ONTO {pid: 'p0'}]->(b) SET x.seen = true RETURN x.w AS w, b.k AS b ORDER BY w, b");
    assert_eq!(count(&c, DRIVEN), 1, "{c:#?}");
    assert_eq!(count(&c, NO_POPULATION), 1, "{c:#?}");
    assert_eq!(count(&c, EVERY_NODE), 0, "{c:#?}");
    let ws: Vec<&Value> = rows.iter().map(|r| &r[0]).collect();
    assert_eq!(ws, [&Value::Int(24), &Value::Int(36), &Value::Int(48), &Value::Int(60), &Value::Int(999)]);
    let (orows, oc, on, oafter) =
        seen("MATCH p = ()-[x:GRAFTS_ONTO {pid: 'p0'}]->(b) SET x.seen = true RETURN x.w AS w, b.k AS b ORDER BY w, b");
    assert_eq!(count(&oc, DRIVEN), 0, "the premise: a path variable keeps the walk: {oc:#?}");
    assert_eq!(rows, orows);
    assert_eq!(after, oafter);
    assert!(n < on, "the walk of the relationships recorded {n} reads, the walk of every node {on}");
    assert!(n >= SUPPLIES as usize, "every relationship of the type is recorded: {n}");
}
