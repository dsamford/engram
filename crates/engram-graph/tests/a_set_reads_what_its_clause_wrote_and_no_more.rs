//! A SET, REMOVE or MERGE clause reads a binding again where the statement
//! goes on to read what the clause wrote, and nowhere else (ledgers L-2231,
//! L-2228).
//!
//! Two defects of one piece of code. A binding is a snapshot of its entity
//! and `n.k` reads the snapshot, so a clause that writes has to read the
//! binding again for the write to be seen:
//!
//! * it did so for the row it was writing and for no other, so `MATCH
//!   (n:N)-[:R]->(m) SET n.c = n.c + 1` over three rows of one `n` read
//!   `n.c` from three snapshots of the same moment and left 1 (L-2231).
//!   Neo4j's SetProperty takes its rows one at a time from the transaction's
//!   state and leaves 3, and its planner puts an Eager between it and a
//!   later read of `n.c`, so `RETURN n.c` answers 3, 3, 3;
//! * and it did so for EVERY binding of the row after EVERY item, whatever
//!   the item wrote (L-2228). An application's exposure projection sets nine
//!   properties of one relationship a row: each item read the asset, the CVE
//!   and the relationship again, 24 nodes and 11 relationships materialised
//!   in full for each relationship merged, a minute a statement on a loaded server
//!   where Neo4j takes three seconds.
//!
//! What Neo4j does is read from its plans: EXPLAIN on 5.26.27 of each
//! statement here ("Eager | read/set conflict for property: c" before every
//! later read of what a SetProperty set). No statement was run on a Neo4j.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const NODES_IN_FULL: &str = "graph.nodes materialised in full";
const RELS_IN_FULL: &str = "graph.rels materialised in full";
const FOR_ITS_ROW: &str = "interp.a binding was read again for what its row wrote";
const FOR_AN_EARLIER_ROW: &str = "interp.a binding was read again for what an earlier row wrote";
const FOR_ITS_CLAUSE: &str = "interp.an entity was read again for what its clause wrote";
const BY_NOTHING_AFTER: &str = "interp.a writing clause's bindings are read by nothing after it";

fn graph() -> Graph {
    Graph::new(Store::new(), Realm(1), Namespace(1))
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"))
}

fn counted(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")), c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// The first column of every row, sorted.
fn ints(r: &QueryResult) -> Vec<i64> {
    let mut out: Vec<i64> = r
        .rows
        .iter()
        .map(|row| match &row[0] {
            Value::Int(i) => *i,
            other => panic!("not an integer: {other:?}"),
        })
        .collect();
    out.sort_unstable();
    out
}

/// One node `(:N {c: 0})` with three `(:M)` under it.
fn one_node_three_rows() -> Graph {
    let g = graph();
    run(
        &g,
        "CREATE (n:N {c: 0}) CREATE (n)-[:R]->(:M {i: 1}) CREATE (n)-[:R]->(:M {i: 2}) CREATE (n)-[:R]->(:M {i: 3})",
    );
    g
}

/// `rows` relationships `(h:Hub)-[:V]->(:C)` from one hub.
fn a_hub_of(rows: u64) -> Graph {
    let g = graph();
    run(&g, "CREATE (:Hub {name: 'h'})");
    run(
        &g,
        &format!("MATCH (h:Hub) UNWIND range(1, {rows}) AS i CREATE (h)-[:V {{w: 0}}]->(:C {{id: i}})"),
    );
    g
}

#[test]
fn a_row_reads_what_an_earlier_row_of_the_clause_wrote() {
    let g = one_node_three_rows();
    let (r, c) = counted(&g, "MATCH (n:N)-[:R]->(m:M) SET n.c = n.c + 1 RETURN n.c AS c");
    assert_eq!(ints(&r), [3, 3, 3], "the RETURN reads what the whole clause wrote");
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [3]);
    // The second and third rows read `n` again for the rows before them,
    // and the three rows' `n` is read once for the RETURN.
    assert_eq!(count(&c, FOR_AN_EARLIER_ROW), 2, "{c:#?}");
    assert_eq!(count(&c, FOR_ITS_CLAUSE), 1, "{c:#?}");
}

#[test]
fn rows_an_unwind_made_of_one_node_each_read_the_one_before() {
    let g = one_node_three_rows();
    run(&g, "UNWIND range(1, 5) AS i MATCH (n:N) SET n.c = n.c + 1");
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [5]);
}

#[test]
fn a_later_clause_reads_what_the_whole_clause_wrote() {
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) SET n.c = n.c + 1 WITH n, m SET m.seen = n.c RETURN m.seen");
    assert_eq!(ints(&r), [3, 3, 3]);
    // The node returned whole, and its map.
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) SET n.c = n.c + 1 RETURN n.c, properties(n).c, n");
    assert_eq!(r.rows.len(), 3);
    for row in &r.rows {
        assert_eq!(row[0], Value::Int(3));
        assert_eq!(row[1], Value::Int(3));
        match &row[2] {
            Value::Node { props, .. } => assert_eq!(props.get("c"), Some(&Value::Int(3))),
            other => panic!("not a node: {other:?}"),
        }
    }
}

#[test]
fn a_merges_arms_read_what_an_earlier_rows_arm_wrote() {
    let g = one_node_three_rows();
    run(&g, "MATCH (n:N) UNWIND [1, 2, 3] AS i MERGE (x:X {i: i}) ON CREATE SET n.c = n.c + 1");
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [3]);
    run(&g, "MATCH (n:N) UNWIND [1, 2, 3] AS i MERGE (x:X {i: i}) ON MATCH SET n.c = n.c + 10");
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [33]);
    // Both arms taken in one statement: three creates and two matches.
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N) UNWIND [1, 2, 1, 3, 2] AS i MERGE (y:Y {i: i}) ON CREATE SET n.c = n.c + 1 \
         ON MATCH SET n.c = n.c + 10 RETURN n.c",
    );
    assert_eq!(ints(&r), [23, 23, 23, 23, 23]);
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [23]);
}

/// WITHIN ONE ROW consecutive property items on one variable read the row
/// as it was before them, as Neo4j's one SetProperties operator evaluates
/// them (ledger L-2315; measured on Neo4j 5.26.33): `d` is set from the `c`
/// the row read. Every other item is applied in order, reading what the
/// ones before it wrote.
#[test]
fn an_item_reads_what_the_items_before_it_wrote_in_its_row() {
    let g = graph();
    run(&g, "CREATE (:N {c: 0})");
    let r = run(&g, "MATCH (n:N) SET n.c = n.c + 1, n.d = n.c * 10 RETURN n.d, n.c");
    assert_eq!(r.rows, [vec![Value::Int(0), Value::Int(1)]]);
    // Under another name for the same node.
    let r = run(&g, "MATCH (n:N), (x:N) SET n.c = 5, x.e = x.c + 1 RETURN x.e, n.e");
    assert_eq!(r.rows, [vec![Value::Int(6), Value::Int(6)]]);
    // A map that reads the row, and a label the next item counts.
    let r = run(&g, "MATCH (n:N) SET n.c = 1, n += {f: n.c + 1} RETURN n.f");
    assert_eq!(ints(&r), [2]);
    let r = run(&g, "MATCH (n:N) SET n:L, n.k = size(labels(n)) RETURN n.k");
    assert_eq!(ints(&r), [2]);
}

#[test]
fn a_replacement_removes_what_an_item_before_it_set() {
    let g = graph();
    run(&g, "CREATE (:N {c: 0})");
    let r = run(&g, "MATCH (n:N) SET n.z = 1, n = {a: 1} RETURN keys(n) AS k");
    assert_eq!(r.rows, [vec![Value::List(vec![Value::Str("a".into())].into())]]);
    let r = run(&g, "MATCH (n:N) RETURN keys(n) AS k");
    assert_eq!(r.rows, [vec![Value::List(vec![Value::Str("a".into())].into())]]);
}

#[test]
fn a_remove_is_read_by_its_row_and_by_the_clauses_after_it() {
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N) SET n.c = 1 REMOVE n.c RETURN n.c");
    assert_eq!(r.rows, [vec![Value::Null]]);
    run(&g, "MATCH (n:N) SET n.c = 7, n.d = 1");
    let r = run(
        &g,
        "MATCH (n:N)-[:R]->(m:M) REMOVE n.c SET m.was = coalesce(n.c, -1) RETURN m.was",
    );
    assert_eq!(ints(&r), [-1, -1, -1]);
    // A label removed is gone from the test after it.
    run(&g, "MATCH (n:N) SET n:Gone");
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) REMOVE n:Gone WITH n WHERE n:Gone RETURN count(n)");
    assert_eq!(ints(&r), [0]);
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) SET n:Back WITH n WHERE n:Back RETURN count(n)");
    assert_eq!(ints(&r), [3]);
}

/// Nine items on one relationship read no more than one item does: nothing
/// the row did not write is read again, and what it wrote is read once, and
/// only for a clause that reads it.
#[test]
fn nine_items_on_one_relationship_read_what_one_item_reads() {
    const ROWS: u64 = 50;
    let made = || {
        let g = graph();
        run(
            &g,
            "UNWIND range(1, 50) AS i CREATE (:A {k: i, org: 'o'})-[:V {w: 0}]->(:C {id: i, text: 'a long description'})",
        );
        g
    };
    let nine_items = "MATCH (a:A)-[v:V]->(c:C) SET v.p1 = a.org, v.p2 = 2, v.p3 = 3, v.p4 = c.id, v.p5 = 5, v.p6 = 6, \
                      v.p7 = 7, v.p8 = 'x', v.p9 = a.k";
    let (_, one) = counted(&made(), "MATCH (a:A)-[v:V]->(c:C) SET v.p1 = a.org RETURN count(*)");
    let (r, nine) = counted(&made(), &format!("{nine_items} RETURN count(*)"));
    assert_eq!(ints(&r), [ROWS as i64]);
    assert_eq!(count(&nine, FOR_ITS_ROW), 0, "no item reads the relationship it writes: {nine:#?}");
    assert_eq!(count(&nine, FOR_AN_EARLIER_ROW), 0, "{nine:#?}");
    assert_eq!(count(&nine, FOR_ITS_CLAUSE), 0, "the RETURN reads nothing of it: {nine:#?}");
    assert_eq!(count(&nine, BY_NOTHING_AFTER), 1, "{nine:#?}");
    assert_eq!(
        count(&nine, NODES_IN_FULL),
        count(&one, NODES_IN_FULL),
        "nine items read a node no oftener than one: {nine:#?}"
    );
    assert_eq!(
        count(&nine, RELS_IN_FULL),
        count(&one, RELS_IN_FULL),
        "nine items read a relationship no oftener than one: {nine:#?}"
    );
    // A RETURN that reads what was written reads each relationship once.
    let (r, read) = counted(&made(), &format!("{nine_items} RETURN v.p9"));
    assert_eq!(ints(&r), (1..=ROWS as i64).collect::<Vec<_>>());
    assert_eq!(count(&read, FOR_ITS_CLAUSE), ROWS, "{read:#?}");
    // And one that counts it, its presence alone, reads none.
    let (r, counted_only) = counted(&made(), &format!("{nine_items} RETURN count(v)"));
    assert_eq!(ints(&r), [ROWS as i64]);
    assert_eq!(count(&counted_only, FOR_ITS_CLAUSE), 0, "{counted_only:#?}");
}

/// A hub every row binds and every row writes is read once at the clause's
/// end, not once a row: rows + 1 entities, not 2 x rows.
#[test]
fn a_hub_every_row_wrote_is_read_once_for_the_clauses_after() {
    const ROWS: u64 = 40;
    let (r, c) = counted(
        &a_hub_of(ROWS),
        "MATCH (h:Hub)-[v:V]->(c:C) SET v.p = 1, h.flag = 7 RETURN v.p + h.flag",
    );
    assert_eq!(ints(&r), vec![8; ROWS as usize]);
    assert_eq!(count(&c, FOR_ITS_CLAUSE), ROWS + 1, "each relationship once and the hub once: {c:#?}");
    assert_eq!(count(&c, FOR_AN_EARLIER_ROW), 0, "no item reads the hub: {c:#?}");
    assert_eq!(count(&c, FOR_ITS_ROW), 0, "{c:#?}");
    // Read by an item, the hub is read again by each row after the first,
    // and once more for the RETURN; the relationships, read by nothing
    // after, not at all.
    let (r, c) = counted(
        &a_hub_of(ROWS),
        "MATCH (h:Hub)-[v:V]->(c:C) SET v.p = 1, h.n = coalesce(h.n, 0) + 1 RETURN h.n",
    );
    assert_eq!(ints(&r), vec![ROWS as i64; ROWS as usize]);
    assert_eq!(count(&c, FOR_AN_EARLIER_ROW), ROWS - 1, "{c:#?}");
    assert_eq!(count(&c, FOR_ITS_CLAUSE), 1, "{c:#?}");
}

/// A statement that reads nothing of what it wrote reads nothing again.
#[test]
fn a_write_nothing_reads_after_it_reads_nothing_again() {
    const ROWS: u64 = 40;
    let (r, c) = counted(&a_hub_of(ROWS), "MATCH (n:C) SET n.flag = true RETURN count(n)");
    assert_eq!(ints(&r), [ROWS as i64]);
    assert_eq!(count(&c, FOR_ITS_CLAUSE), 0, "count(n) reads its presence alone: {c:#?}");
    let (_, c) = counted(&a_hub_of(ROWS), "MATCH (n:C) SET n.flag = true");
    assert_eq!(count(&c, FOR_ITS_CLAUSE), 0, "{c:#?}");
    assert_eq!(count(&c, BY_NOTHING_AFTER), 1, "{c:#?}");
}

/// A FOREACH's body and a CALL's are writing clauses of the statement too:
/// a body reads its row as the bodies before it left it, an earlier item's
/// and an earlier row's alike, and the clauses after read what every body
/// wrote.
#[test]
fn a_nested_body_reads_what_the_bodies_before_it_wrote() {
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N) FOREACH (i IN range(1, 3) | SET n.c = n.c + 1) RETURN n.c");
    assert_eq!(ints(&r), [3], "the RETURN reads what the three bodies wrote");
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [3]);
    // Three rows of one node, three items each.
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N)-[:R]->(m:M) FOREACH (i IN range(1, 3) | SET n.c = n.c + i) RETURN n.c",
    );
    assert_eq!(ints(&r), [18, 18, 18]);
    // A unit subquery over three rows of one node.
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) CALL { WITH n SET n.c = n.c + 1 } RETURN n.c");
    assert_eq!(ints(&r), [3, 3, 3]);
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [3]);
    // And one that returns: each body's own answer is its turn's, and the
    // outer binding after the clause is the whole clause's.
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N)-[:R]->(m:M) CALL { WITH n SET n.c = n.c + 1 RETURN n.c AS mine } RETURN n.c, mine",
    );
    assert_eq!(ints(&r), [3, 3, 3]);
    let mut mine: Vec<&Value> = r.rows.iter().map(|row| &row[1]).collect();
    mine.sort_by_key(|v| match v {
        Value::Int(i) => *i,
        other => panic!("not an integer: {other:?}"),
    });
    assert_eq!(mine, [&Value::Int(1), &Value::Int(2), &Value::Int(3)]);
    // A body that reads nothing of what it writes reads nothing again.
    let (_, c) = counted(&one_node_three_rows(), "MATCH (n:N) FOREACH (i IN range(1, 5) | SET n.flag = i)");
    assert_eq!(count(&c, FOR_ITS_ROW) + count(&c, FOR_AN_EARLIER_ROW) + count(&c, FOR_ITS_CLAUSE), 0, "{c:#?}");
}

/// A label written on a node forty rows bind is read once for the test
/// after it.
#[test]
fn a_label_written_on_a_hub_is_read_once_for_the_test_after_it() {
    const ROWS: u64 = 40;
    let (r, c) = counted(
        &a_hub_of(ROWS),
        "MATCH (h:Hub)-[v:V]->(c:C) SET h:Seen WITH h WHERE h:Seen RETURN count(*)",
    );
    assert_eq!(ints(&r), [ROWS as i64]);
    assert_eq!(count(&c, FOR_ITS_CLAUSE), 1, "{c:#?}");
}

/// An item that reads its row only through a subquery reads what was
/// written before it: within its row, and by the rows before. A label item
/// ends a run of property items (ledger L-2315), so the item after it reads
/// what the one before it wrote; within one run it reads the row as it was
/// before the run.
#[test]
fn an_item_that_reads_through_a_subquery_reads_what_was_written_before_it() {
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N) SET n.c = 2, n:Seen, n.d = COUNT { MATCH (n)-[:R]->(m) WHERE m.i <= n.c } RETURN n.d",
    );
    assert_eq!(ints(&r), [2], "the body ran under the row as item 1 left it");
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N)-[:R]->(x:M) SET n.c = n.c + 1, n:Seen, n.d = COUNT { MATCH (n)-[:R]->(m) WHERE m.i <= n.c } RETURN n.d",
    );
    assert_eq!(ints(&r), [3, 3, 3]);
    // A pattern comprehension reads its row as a subquery does.
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N) SET n.c = 2, n:Seen, n.d = size([(n)-[:R]->(m) WHERE m.i <= n.c | m]) RETURN n.d",
    );
    assert_eq!(ints(&r), [2]);
    // One run: the body reads the row as it was before it.
    let g = one_node_three_rows();
    let r = run(
        &g,
        "MATCH (n:N) SET n.c = 2, n.d = COUNT { MATCH (n)-[:R]->(m) WHERE m.i <= n.c } RETURN n.d",
    );
    assert_eq!(ints(&r), [0], "a run's body read the row before the run");
}

/// `SET n += …` and `SET n = …` across rows of one node, each reading what
/// the row before it wrote.
#[test]
fn a_map_set_across_rows_reads_what_the_row_before_it_wrote() {
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) SET n += {c: n.c + 1} RETURN n.c");
    assert_eq!(ints(&r), [3, 3, 3]);
    let g = one_node_three_rows();
    let r = run(&g, "MATCH (n:N)-[:R]->(m:M) SET n = {c: n.c + 1} RETURN n.c");
    assert_eq!(ints(&r), [3, 3, 3]);
    assert_eq!(ints(&run(&g, "MATCH (n:N) RETURN n.c")), [3]);
}

/// A subquery a recogniser claims re-enters the statement runner for its
/// prelude (`MATCH … WITH <scalar> MATCH …`: the scalar prelude's probe).
/// The record of what the statement wrote is the outermost statement's, so
/// the items after such a body still read what the items before it wrote.
/// The probe runs with its trace suppressed, so nothing here can count it:
/// the unit test `a_statement_run_inside_another_continues_its_count…` in
/// `interp.rs` holds the mechanism itself.
#[test]
fn a_body_that_re_enters_the_runner_does_not_begin_the_record_again() {
    let g = one_node_three_rows();
    run(&g, "CREATE (:T {v: 2})");
    let r = run(
        &g,
        "MATCH (n:N) SET n.a = 1, n:A, n.b = n.a + COUNT { MATCH (t:T) WITH t.v AS v MATCH (x:M) WHERE x.i <= v RETURN x }, n:B, n.e = n.b + 1 RETURN n.e, n.b",
    );
    assert_eq!(r.rows, [vec![Value::Int(4), Value::Int(3)]]);
    // And between the rows of a CALL that writes.
    let g = one_node_three_rows();
    run(&g, "CREATE (:T {v: 2})");
    let r = run(
        &g,
        "MATCH (n:N)-[:R]->(m:M) CALL { WITH n SET n.c = n.c + 1 WITH n CALL { MATCH (t:T) WITH t.v AS v MATCH (x:M) WHERE x.i <= v RETURN count(x) AS k } RETURN k } RETURN n.c, k",
    );
    assert_eq!(ints(&r), [3, 3, 3]);
}
