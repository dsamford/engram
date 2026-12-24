//! A read before a write in one transaction is validated as the same read in
//! a writing statement is (ledger L-2451).
//!
//! A statement that cannot write is streamed, whatever its transaction. Two
//! streamed roads recorded nothing of what they read:
//! - a hop from a start with no label, map or binding, walked from its type's
//!   relationships: under precision locking the materialising walk records
//!   the type, and the streamed one did not, so a reader that then wrote
//!   committed beside a relationship of the type made meanwhile;
//! - a creator's newest messages paged from the date index (SNB Interactive
//!   IS2's shape, whose index IC2's shape builds): the page read its own
//!   messages alone, so a message the creator gained meanwhile, or one of its
//!   others re-dated onto the page, refused nothing.
//!
//! Each case runs on one graph: T1 reads and writes, T2 commits on the same
//! graph, then T1 commits. Both modes, with a write that must not refuse
//! beside each one that must, and the roads a read-only transaction and an
//! autocommit read keep.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;

use engram_cypher::{parse_any, parse_statement};
use engram_graph::{Graph, GraphTxn, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MARK: &str = "MATCH (m:Marker) SET m.seen = 1";

fn ddl(g: &Graph, q: &str) {
    let s = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{q}`: {e}"));
}

/// Runs `src` in `txn`; the transaction back, and the counters it moved.
fn traced(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((t, r), c) = engram_observe::with_counters(|| g.with_txn(txn, || run_query(g, &q, BTreeMap::new())));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    (t, c.into_iter().collect())
}

fn counter(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// T1 runs `reads` then MARK; T2 runs `meanwhile` and commits; then T1
/// commits. Whether T1 committed, and the counters of T1's first statement.
fn staged(g: &Graph, reads: &str, meanwhile: &str) -> (bool, BTreeMap<String, u64>) {
    let (t1, c) = traced(g, g.open_txn(), reads);
    let (t1, _) = traced(g, t1, MARK);
    let (t2, _) = traced(g, g.open_txn(), meanwhile);
    g.commit_owned(t2).expect("T2 commits");
    (g.commit_owned(t1).is_ok(), c)
}

const DRIVEN: &str = "graph.rel-driven seeds";
const RECORDED_TYPES: &str = "graph.a transaction recorded a hop's types as one range";
const STREAMED_HOP: &str = "MATCH (x)-[:STOWED_IN]->(y) RETURN x.n AS a, y.n AS b";

fn stowed(precise: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    ddl(&g, "CREATE (:Marker {n: 0})");
    ddl(&g, "UNWIND range(0, 1999) AS i CREATE (:Crate {n: i})");
    ddl(&g, "UNWIND [0, 1, 2] AS i MATCH (a:Crate {n: i}), (b:Crate {n: i + 100}) CREATE (a)-[:STOWED_IN]->(b)");
    g.set_precision_locking(precise);
    // A bare graph builds the types' table at its first ask.
    ddl(&g, STREAMED_HOP);
    g
}

#[test]
fn a_streamed_hop_from_a_start_left_alone_records_its_type() {
    let made = |t: &str| format!("MATCH (a:Crate {{n: 10}}), (b:Crate {{n: 11}}) CREATE (a)-[:{t}]->(b)");
    // The control: the same hop in a writing statement records the type.
    let g = stowed(true);
    let (committed, _) = staged(
        &g,
        "MATCH (x)-[:STOWED_IN]->(y) WITH count(*) AS k MATCH (m:Marker) SET m.k = k",
        &made("STOWED_IN"),
    );
    assert!(!committed, "the control: a writing statement's hop did not refuse a STOWED_IN made meanwhile");

    let g = stowed(true);
    let (committed, c) = staged(&g, STREAMED_HOP, &made("STOWED_IN"));
    assert!(counter(&c, DRIVEN) > 0, "the vacuous case: the read was not driven from the relationships: {c:?}");
    assert!(counter(&c, RECORDED_TYPES) > 0, "the streamed hop recorded no type: {c:?}");
    assert!(!committed, "a read before a write committed beside a STOWED_IN made meanwhile");

    // Another type made meanwhile is nothing the walk would have offered.
    let g = stowed(true);
    let (committed, _) = staged(&g, STREAMED_HOP, &made("PACKED_IN"));
    assert!(committed, "a relationship of another type refused the reader");

    // Without precision locking nothing is recorded, and a phantom commits.
    let g = stowed(false);
    let (committed, c) = staged(&g, STREAMED_HOP, &made("STOWED_IN"));
    assert_eq!(counter(&c, RECORDED_TYPES), 0, "{c:?}");
    assert!(committed);
}

const PAGED: &str = "interp.stage paged a creator's newest messages from the date index";
const RECORDED_RANGE: &str = "graph.a transaction recorded a hop's range from a node it expanded";
const PAGE: &str = "MATCH (:Person {id: 2})<-[:HAS_CREATOR]-(message) \
     WITH message, message.id AS messageId, message.creationDate AS messageCreationDate \
     ORDER BY messageCreationDate DESC, messageId ASC LIMIT 5 \
     RETURN messageId, messageCreationDate";

/// Persons 1 to 3, known by person 0, each with twelve messages an hour
/// apart, and the per-creator date index built by IC2's shape.
fn creators(precise: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Off by default: a plan of one schema's names (ledger L-2725).
    g.set_ic2_ordered(true);
    ddl(&g, "CREATE (:Marker {n: 0})");
    ddl(&g, "UNWIND [0, 1, 2, 3] AS i CREATE (:Person {id: i})");
    ddl(&g, "MATCH (p:Person {id: 0}), (f:Person) WHERE f.id IN [1, 2, 3] CREATE (p)-[:KNOWS]->(f)");
    ddl(
        &g,
        "MATCH (f:Person) WHERE f.id > 0 UNWIND range(0, 11) AS k \
         CREATE (f)<-[:HAS_CREATOR]-(:Message {id: f.id * 100 + k, \
             creationDate: datetime.fromepochmillis(1300000000000 + (k + f.id) * 3600000)})",
    );
    ddl(&g, "CREATE INDEX person_id FOR (p:Person) ON (p.id)");
    let _ = g.warm();
    ddl(
        &g,
        "MATCH (:Person {id: 0})-[:KNOWS]-(friend:Person)<-[:HAS_CREATOR]-(message:Message) \
         WHERE message.creationDate <= datetime.fromepochmillis(1300000000000 + 30 * 3600000) \
         RETURN friend.id AS personId, message.id AS postOrCommentId, \
                message.creationDate AS postOrCommentCreationDate \
         ORDER BY postOrCommentCreationDate DESC, toInteger(postOrCommentId) ASC LIMIT 20",
    );
    g.set_precision_locking(precise);
    g
}

fn new_message(creator: i64) -> String {
    format!(
        "MATCH (f:Person {{id: {creator}}}) CREATE (f)<-[:HAS_CREATOR]-(:Message {{id: {creator}99, \
         creationDate: datetime.fromepochmillis(1300000000000 + 40 * 3600000)}})"
    )
}

/// Person 2's oldest message, off the page, re-dated to the newest.
const REDATED: &str =
    "MATCH (m:Message {id: 200}) SET m.creationDate = datetime.fromepochmillis(1300000000000 + 41 * 3600000)";

#[test]
fn a_creators_page_is_walked_in_a_transaction_that_can_write() {
    // The roads kept, and the premise that the index answers the page: an
    // autocommit read, and a read-only transaction's.
    let g = creators(true);
    let q = parse_statement(PAGE).expect("parse");
    let (r, c) = engram_observe::with_counters(|| run_query(&g, &q, BTreeMap::new()));
    r.expect("autocommit");
    let c: BTreeMap<String, u64> = c.into_iter().collect();
    assert!(counter(&c, PAGED) > 0, "an autocommit read was not paged from the index: {c:?}");
    let (_, c) = traced(&g, g.open_txn().reading_only(), PAGE);
    assert!(counter(&c, PAGED) > 0, "a read-only transaction's read was not paged from the index: {c:?}");

    for precise in [true, false] {
        // A message re-dated onto the page: the walk read its record.
        let g = creators(precise);
        let (committed, c) = staged(&g, PAGE, REDATED);
        assert_eq!(counter(&c, PAGED), 0, "precise={precise}: paged from the index: {c:?}");
        assert!(!committed, "precise={precise}: a message re-dated onto the page refused nothing");

        // Another creator's message made meanwhile refuses nothing.
        let g = creators(precise);
        let (committed, _) = staged(&g, PAGE, &new_message(3));
        assert!(committed, "precise={precise}: another creator's message refused the reader");
    }
    // Under precision locking a message the creator gained meanwhile refuses:
    // the walk recorded the creator's range.
    let g = creators(true);
    let (committed, c) = staged(&g, PAGE, &new_message(2));
    assert!(counter(&c, RECORDED_RANGE) > 0, "{c:?}");
    assert!(!committed, "a message the creator gained meanwhile refused nothing");
}
