//! A MERGE of one relationship between two nodes its row has bound reads the
//! relationships between them from the end with fewer of the type on its
//! side (ledger L-2385).
//!
//! An application's most frequent write, replayed on a loaded server by the durable
//! follower, is `MATCH (w:Hazel {cinder_reach: $cinderGrain}) MATCH
//! (e:Bramble {chestnut_crest: $chestnutGirth}) MERGE
//! (w)-[:THATCHES]->(e)`. 998 hazels hold 2.73M of the
//! relationships, one of them 630,133, and a bramble one to three. The
//! match between two bound nodes (ledger L-2242) read them from the start
//! always, and each new bramble moves its hazel, so between publishes
//! the adjacency table is stale for the hazel and serves it nothing: the
//! read paid for the hazel's row, p99 204 ms against Neo4j's ~17 ms. The
//! ends are now compared by their rows in the resident tables, current or
//! stale, and the shorter is probed.
//!
//! Held here: the production shape at a reduced size, with the tables current
//! and with them stale for the hub, is probed from the new node (the counter),
//! leaves the hub's stale table unrepaired, and answers, counts and leaves
//! what the probe from the start does, which a graph that uses no table takes
//! (it has no row to estimate from); a pattern written against the arrow is
//! probed from its end's outgoing side; a start that is the smaller end, and
//! a tie, are probed from the start; inside a transaction whose buffered rows
//! the estimates do not count, on either end, one relationship is made and
//! then found; and two transactions that each MERGE the one relationship
//! leave one, the second refused at its commit and run again to a match.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Dir, Graph, GraphError, GraphTxn, StatementCounts, run_stmt, run_stmt_counted};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SMALLER: &str = "interp.merge between bound nodes probed from the smaller end";
const DIRECT: &str = "interp.merge matched a relationship between two bound nodes from their adjacency";
const STALE: &str = "graph.adjacency degree estimated from a stale table";
const REPAIRED: &str = "graph.adjacency tables repaired";
const SERVED_UNMOVED: &str = "graph.adjacency stale table served an unmoved node";
const PAIR_ROWS: &str = "interp.merge between bound nodes read their pair's own rows";
const BUILT: &str = "graph.adjacency tables built";

/// The hub's relationships in the production shape, at a reduced size.
const HUB: usize = 20_000;
/// Everywhere else: which end is probed turns on the order of the two
/// estimates, not on their size.
const SMALL_HUB: usize = 500;

/// One statement with no transaction around it: its rows, its counts and its
/// counters.
fn run(g: &Graph, src: &str) -> (Vec<Vec<Value>>, StatementCounts, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_stmt_counted(g, &stmt, BTreeMap::new()));
    let (answer, counts) = r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    (answer.rows, counts, c)
}

/// One statement in a transaction of its own, which is left open: the
/// transaction, the rows and the counters.
fn open(g: &Graph, src: &str) -> (GraphTxn, Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let ((txn, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_stmt(g, &stmt, BTreeMap::new())));
    (txn, r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// How many matches `pattern` has.
fn matches(g: &Graph, pattern: &str) -> i64 {
    match &run(g, &format!("MATCH {pattern} RETURN count(*)")).0[0][0] {
        Value::Int(n) => *n,
        v => panic!("a count answered {v:?}"),
    }
}

/// One `Hub` with `fan` relationships of type `T` to as many `Leaf`s (from
/// them, where `into_hub`), and four `New {k: 1..4}` with none: the
/// application's hazel, and brambles it has not met yet. With `tables`,
/// the type's outgoing and incoming adjacency tables are built, and current.
/// Without, the graph uses no table, so the estimates have nothing to answer
/// from and every probe is the start's, as every probe was before. The
/// fixture is built through the write API, as `adjacency_cost_repair`'s is,
/// so tens of thousands of relationships take seconds in a debug build.
fn estate(fan: usize, into_hub: bool, tables: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let hub = g.create_node(&["Hub".to_string()], &none).expect("hub");
    let leaf = ["Leaf".to_string()];
    for _ in 0..fan {
        let l = g.create_node(&leaf, &none).expect("leaf");
        let (src, dst) = if into_hub { (l, hub) } else { (hub, l) };
        g.create_rel(src, "T", dst, &none).expect("rel");
    }
    run(&g, "UNWIND range(1, 4) AS k CREATE (:New {k: k})");
    if tables {
        // The first probe admits a table, and one read of a side builds it.
        g.set_degree_table_after(0);
        let t = g.type_tokens_peek(&["T".to_string()]);
        let (on, off) = if into_hub { (Dir::In, Dir::Out) } else { (Dir::Out, Dir::In) };
        assert_eq!(g.adjacent_slim(hub, on, &t).len(), fan, "the hub's side");
        assert!(g.adjacent_slim(hub, off, &t).is_empty(), "the hub's other side");
    } else {
        g.set_adj_table_max_entries(0);
    }
    g
}

/// `src` on `subject` and on `oracle`, which uses no table: the same rows and
/// the same counts, the oracle's from the start, both matched from the
/// adjacency. The subject's rows, counts and counters.
fn against_the_start(subject: &Graph, oracle: &Graph, src: &str) -> (Vec<Vec<Value>>, StatementCounts, BTreeMap<String, u64>) {
    let (rows, counts, c) = run(subject, src);
    let (want_rows, want_counts, oc) = run(oracle, src);
    assert_eq!(rows, want_rows, "{src}: the rows of the probe from the start");
    assert_eq!(counts, want_counts, "{src}: the counts of the probe from the start");
    assert_eq!(count(&oc, SMALLER), 0, "{src}: the oracle has no table to estimate from: {oc:#?}");
    assert_eq!(count(&c, DIRECT), 1, "{src}: {c:#?}");
    assert_eq!(count(&oc, DIRECT), 1, "{src}: {oc:#?}");
    (rows, counts, c)
}

/// The production statement's shape toward `New {k: k}`. ON CREATE and ON
/// MATCH each set `r.n`, so a row says which arm it took and how often.
fn merge_from_the_hub(k: i64) -> String {
    format!(
        "MATCH (h:Hub) MATCH (n:New {{k: {k}}}) MERGE (h)-[r:T]->(n) \
         ON CREATE SET r.n = 1 ON MATCH SET r.n = r.n + 1 RETURN r.n"
    )
}

/// What a MERGE that creates the relationship counts, and one that matches
/// it: one relationship and its `r.n`, then `r.n` alone.
fn created(c: &StatementCounts) -> bool {
    (c.nodes_created, c.relationships_created, c.properties_set) == (0, 1, 1)
}

fn matched(c: &StatementCounts) -> bool {
    (c.nodes_created, c.relationships_created, c.properties_set) == (0, 0, 1)
}

/// The production shape at a reduced size: a hub of 20,000 and a node with
/// none. With the tables current, the first MERGE creates the relationship
/// and the second, the tables now stale for both ends, matches it. With the
/// hub moved past the tables by relationships of its own, as each bramble
/// moves its hazel, a second node is probed from its own row, which the
/// stale table still serves (it has not moved), and the hub's table is left
/// unrepaired. Every step answers and counts as the probe from the start does.
#[test]
fn the_production_shape_is_probed_from_the_new_node_and_answers_as_from_the_hub() {
    let (subject, oracle) = (estate(HUB, false, true), estate(HUB, false, false));

    let (rows, counts, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(1));
    assert_eq!(rows, [vec![Value::Int(1)]], "created");
    assert!(created(&counts), "{counts:?}");
    assert_eq!(count(&c, SMALLER), 1, "probed from the new node: {c:#?}");
    assert_eq!(count(&c, STALE), 0, "the tables were current: {c:#?}");

    let (rows, counts, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(1));
    assert_eq!(rows, [vec![Value::Int(2)]], "matched, once");
    assert!(matched(&counts), "{counts:?}");
    assert_eq!(count(&c, SMALLER), 1, "{c:#?}");
    assert!(count(&c, STALE) > 0, "the first MERGE left the tables stale: {c:#?}");

    // The hub moves past its table: more of its relationships, as the
    // platform makes them.
    for g in [&subject, &oracle] {
        run(g, "MATCH (h:Hub) UNWIND range(1, 10) AS i CREATE (h)-[:T]->(:Leaf)");
    }
    let (rows, counts, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(2));
    assert_eq!(rows, [vec![Value::Int(1)]], "created");
    assert!(created(&counts), "{counts:?}");
    assert_eq!(count(&c, SMALLER), 1, "the hub's stale row still estimates it: {c:#?}");
    assert!(count(&c, STALE) > 0, "{c:#?}");
    assert!(count(&c, SERVED_UNMOVED) > 0, "the new node's row was served by the stale table: {c:#?}");
    assert_eq!(count(&c, REPAIRED), 0, "nothing was repaired for the hub: {c:#?}");

    let (rows, counts, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(2));
    assert_eq!(rows, [vec![Value::Int(2)]], "matched, once");
    assert!(matched(&counts), "{counts:?}");
    assert_eq!(count(&c, SMALLER), 1, "{c:#?}");

    let each = "MATCH (:Hub)-[r:T]->(n:New) RETURN n.k AS k, count(r) AS rels, max(r.n) AS most ORDER BY k";
    for g in [&subject, &oracle] {
        assert_eq!(
            run(g, each).0,
            [
                vec![Value::Int(1), Value::Int(1), Value::Int(2)],
                vec![Value::Int(2), Value::Int(1), Value::Int(2)],
            ],
            "one relationship to each new node, made once and found once"
        );
        assert_eq!(matches(g, "(:Hub)-[:T]->()"), HUB as i64 + 10 + 2, "the hub's others are as they were");
    }
}

/// Written against the arrow from a hub of incoming relationships: the new
/// node, the smaller end, is probed on its outgoing side, and the
/// relationship runs from it to the hub, as the pattern says.
#[test]
fn against_the_arrow_the_smaller_end_is_probed_on_its_outgoing_side() {
    let (subject, oracle) = (estate(SMALL_HUB, true, true), estate(SMALL_HUB, true, false));
    let merge = "MATCH (h:Hub) MATCH (n:New {k: 1}) MERGE (h)<-[r:T]-(n) \
                 ON CREATE SET r.n = 1 ON MATCH SET r.n = r.n + 1 RETURN r.n";
    let (rows, counts, c) = against_the_start(&subject, &oracle, merge);
    assert_eq!(rows, [vec![Value::Int(1)]], "created");
    assert!(created(&counts), "{counts:?}");
    assert_eq!(count(&c, SMALLER), 1, "{c:#?}");
    let (rows, counts, c) = against_the_start(&subject, &oracle, merge);
    assert_eq!(rows, [vec![Value::Int(2)]], "matched");
    assert!(matched(&counts), "{counts:?}");
    assert_eq!(count(&c, SMALLER), 1, "{c:#?}");
    for g in [&subject, &oracle] {
        assert_eq!(matches(g, "(:New {k: 1})-[:T]->(:Hub)"), 1, "from the new node to the hub");
        assert_eq!(matches(g, "(:Hub)-[:T]->(:New)"), 0, "and not the other way");
    }
}

/// A start that is the smaller end is probed from the start: `MERGE
/// (a)<-[:T]-(b)` with `a` the new node and `b` the hub. So is a tie, two
/// nodes with none. The same graph probes from the new node where the hub is
/// the start, so the tables are there to answer: the estimates were asked,
/// and chose the start.
#[test]
fn a_start_that_is_the_smaller_end_or_a_tie_is_probed_from_the_start() {
    let (subject, oracle) = (estate(SMALL_HUB, false, true), estate(SMALL_HUB, false, false));
    let (_, _, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(1));
    assert_eq!(count(&c, SMALLER), 1, "the hub as the start is the larger end: {c:#?}");

    for (what, merge) in [
        (
            "the new node as the start, against the arrow",
            "MATCH (h:Hub) MATCH (n:New {k: 2}) MERGE (n)<-[r:T]-(h) \
             ON CREATE SET r.n = 1 ON MATCH SET r.n = r.n + 1 RETURN r.n",
        ),
        (
            "two nodes with none",
            "MATCH (a:New {k: 3}) MATCH (b:New {k: 4}) MERGE (a)-[r:T]->(b) \
             ON CREATE SET r.n = 1 ON MATCH SET r.n = r.n + 1 RETURN r.n",
        ),
    ] {
        let (rows, counts, c) = against_the_start(&subject, &oracle, merge);
        assert_eq!(rows, [vec![Value::Int(1)]], "{what}: created");
        assert!(created(&counts), "{what}: {counts:?}");
        assert_eq!(count(&c, SMALLER), 0, "{what}: probed from the start: {c:#?}");
        let (rows, counts, c) = against_the_start(&subject, &oracle, merge);
        assert_eq!(rows, [vec![Value::Int(2)]], "{what}: matched");
        assert!(matched(&counts), "{what}: {counts:?}");
        assert_eq!(count(&c, SMALLER), 0, "{what}: {c:#?}");
    }
    for g in [&subject, &oracle] {
        assert_eq!(matches(g, "(:Hub)-[:T]->(:New {k: 2})"), 1);
        assert_eq!(matches(g, "(:New {k: 3})-[:T]->(:New {k: 4})"), 1);
        assert_eq!(matches(g, "(:Hub)-[:T]->()"), SMALL_HUB as i64 + 2);
    }
}

/// Inside an explicit transaction that made more of the hub's relationships
/// earlier, and relationships into the second new node from others: the
/// estimates read the committed tables and count neither, the new node is
/// probed, and the probe reads its side's buffered rows, the transaction's
/// own relationship among them once the first MERGE has made it. Each pair
/// holds one relationship after two MERGEs, in the transaction and after it.
#[test]
fn inside_a_transaction_that_wrote_both_ends_one_relationship_is_made_and_then_found() {
    let g = estate(SMALL_HUB, false, true);
    g.begin_txn().expect("begin");
    run(&g, "MATCH (h:Hub) UNWIND range(1, 50) AS i CREATE (h)-[:T]->(:Leaf)");
    run(&g, "MATCH (n:New {k: 2}) UNWIND range(1, 5) AS i CREATE (n)<-[:T]-(:Leaf)");
    for k in [1, 2] {
        let (rows, counts, c) = run(&g, &merge_from_the_hub(k));
        assert_eq!(rows, [vec![Value::Int(1)]], "k = {k}: created");
        assert!(created(&counts), "k = {k}: {counts:?}");
        assert_eq!(count(&c, SMALLER), 1, "k = {k}: {c:#?}");
        let (rows, counts, c) = run(&g, &merge_from_the_hub(k));
        assert_eq!(rows, [vec![Value::Int(2)]], "k = {k}: the transaction's own relationship matched");
        assert!(matched(&counts), "k = {k}: {counts:?}");
        assert_eq!(count(&c, SMALLER), 1, "k = {k}: {c:#?}");
        assert_eq!(matches(&g, &format!("(:Hub)-[:T]->(:New {{k: {k}}})")), 1, "k = {k}: in the transaction");
    }
    g.commit_txn().expect("commit");
    for k in [1, 2] {
        assert_eq!(matches(&g, &format!("(:Hub)-[:T]->(:New {{k: {k}}})")), 1, "k = {k}: committed");
    }
    assert_eq!(matches(&g, "(:Leaf)-[:T]->(:New {k: 2})"), 5);
    assert_eq!(matches(&g, "(:Hub)-[:T]->()"), SMALL_HUB as i64 + 50 + 2);
}

/// Two transactions on one graph each MERGE the one relationship from the hub
/// to a new node, each probed from the new node, and each finds none while
/// the other has not committed. The first commits; the second is refused at
/// its commit by the range its create recorded between the two (ledger
/// L-2243), which the probe's end does not change; and run again it matches
/// the first's relationship. With precision locking on, and off, which the
/// range does not lean on.
#[test]
fn two_transactions_that_merge_the_one_relationship_leave_one() {
    for precision in [true, false] {
        let said = format!("precision locking {precision}");
        let g = estate(SMALL_HUB, false, true);
        g.set_precision_locking(precision);
        let src = merge_from_the_hub(1);
        let (t1, rows1, c1) = open(&g, &src);
        let (t2, rows2, c2) = open(&g, &src);
        assert_eq!((rows1, rows2), (vec![vec![Value::Int(1)]], vec![vec![Value::Int(1)]]), "{said}: each created");
        assert_eq!((count(&c1, SMALLER), count(&c2, SMALLER)), (1, 1), "{said}: {c1:#?} {c2:#?}");
        g.commit_owned(t1).unwrap_or_else(|e| panic!("{said}: the first: {e:?}"));
        let refused = g.commit_owned(t2);
        assert!(matches!(refused, Err(GraphError::TxnConflict)), "{said}: the second committed: {refused:?}");
        assert_eq!(matches(&g, "(:Hub)-[:T]->(:New {k: 1})"), 1, "{said}: a refused commit left nothing");
        let (again, rows, c) = open(&g, &src);
        assert_eq!(rows, [vec![Value::Int(2)]], "{said}: run again, it matches the first's");
        assert_eq!(count(&c, SMALLER), 1, "{said}: {c:#?}");
        g.commit_owned(again).unwrap_or_else(|e| panic!("{said}: run again: {e:?}"));
        assert_eq!(matches(&g, "(:Hub)-[:T]->(:New {k: 1})"), 1, "{said}: one relationship");
        assert_eq!(matches(&g, "(:Hub)-[:T]->()"), SMALL_HUB as i64 + 1, "{said}");
    }
}

/// The end's side has no resident table: only the hub's outgoing table was
/// ever read, so nothing admitted the type's incoming one (the incoming side
/// of THATCHES on a loaded server, which nothing reads that way). The hub's row
/// is long, so the pair is read by its own rows from the hub's side, and no
/// table is built, repaired or read for it: probed from the new node through
/// `edges_to_peer_slim`, the incoming side's whole table would have been
/// built on the statement's thread (the security session's review). It
/// answers and counts as the probe from the start does.
#[test]
fn an_end_whose_side_has_no_table_is_found_by_the_pairs_own_rows_and_builds_none() {
    let subject = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let hub = subject.create_node(&["Hub".to_string()], &none).expect("hub");
    for _ in 0..HUB {
        let l = subject.create_node(&["Leaf".to_string()], &none).expect("leaf");
        subject.create_rel(hub, "T", l, &none).expect("rel");
    }
    run(&subject, "UNWIND range(1, 4) AS k CREATE (:New {k: k})");
    subject.set_degree_table_after(0);
    let t = subject.type_tokens_peek(&["T".to_string()]);
    assert_eq!(subject.adjacent_slim(hub, Dir::Out, &t).len(), HUB, "the hub's outgoing table, and only it");
    let oracle = estate(HUB, false, false);

    let (rows, counts, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(1));
    assert_eq!(rows, [vec![Value::Int(1)]], "created");
    assert!(created(&counts), "{counts:?}");
    assert_eq!(count(&c, PAIR_ROWS), 1, "the pair's own rows: {c:#?}");
    assert_eq!(count(&c, SMALLER), 0, "no end table to estimate: {c:#?}");
    assert_eq!(count(&c, BUILT), 0, "no table was built for the end's side: {c:#?}");
    assert_eq!(count(&c, REPAIRED), 0, "nor repaired: {c:#?}");

    let (rows, counts, c) = against_the_start(&subject, &oracle, &merge_from_the_hub(1));
    assert_eq!(rows, [vec![Value::Int(2)]], "matched, once");
    assert!(matched(&counts), "{counts:?}");
    assert_eq!(count(&c, PAIR_ROWS), 1, "{c:#?}");
    assert_eq!(count(&c, BUILT), 0, "{c:#?}");
    assert_eq!(matches(&subject, "(:Hub)-[:T]->(:New {k: 1})"), 1, "one relationship, made once and found once");
}
