#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! Two transactions that each MERGE one relationship between the same two
//! bound nodes leave one (ledger L-2243).
//!
//! Each finds none while the other has not committed, and each creates.
//! Either order of the two leaves one relationship: the second matches the
//! first's. Both committed, and the graph held two, with precision locking
//! on or off, because nothing a transaction records named the relationships
//! that were not there: the match records each relationship it finds between
//! the two, and where it finds none there is no key to record.
//!
//! A MERGE that creates a relationship between two nodes its row had bound
//! records the relationships of the type between them as a range read as it
//! stood, and its commit is refused where another's was committed since its
//! snapshot. Held here on each way a commit's validation is reached (the
//! commit window, the tail where the window is off, a segment the tail was
//! sealed into), with precision locking off and on: the second of two is
//! refused and run again matches; what is recorded and when; a relationship
//! that is no match of the pattern refuses nothing, another of the same hub
//! among them; one made and deleted again refuses nothing; a CREATE beside a
//! MERGE commits as an order of the two would; and threads that MERGE the
//! same relationships leave one of each. Not closed here, and pinned as it
//! stands: a MERGE that creates one of its relationship's ends (ledger
//! L-2256).

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const RECORDED: &str = "graph.merge recorded what it read between two bound nodes";
const REFUSED: &str = "store.txn conflicts on a range read";
const WALKED: &str = "store.validate walked a range read's span";

const MERGE: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T]->(c)";
const CREATE: &str = "MATCH (a:A {k: 1}), (c:C {k: 1}) CREATE (a)-[:T]->(c)";

/// How a commit's validation is reached.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    /// From the commit window, as a served store's is.
    Window,
    /// With the window off: from the tail.
    Tail,
    /// With the window off and every commit sealed into a segment before the
    /// next validates.
    Sealed,
}

const ARMS: [Arm; 3] = [Arm::Window, Arm::Tail, Arm::Sealed];

struct Estate {
    g: Graph,
    store: Store,
    arm: Arm,
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// One `A`, one `C` and one `D`, each `{k: 1}`, and no relationship.
fn estate(precision: bool, arm: Arm) -> Estate {
    let store = Store::new();
    store.set_commit_window_validation(arm == Arm::Window);
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    g.set_precision_locking(precision);
    let e = Estate { g, store, arm };
    e.auto("CREATE (:A {k: 1}), (:C {k: 1}), (:D {k: 1})");
    e
}

impl Estate {
    /// One statement run in a transaction of its own, which is left open.
    fn open(&self, src: &str) -> GraphTxn {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.g.open_txn();
        let (txn, r) = self.g.with_txn(txn, || run_query(&self.g, &q, BTreeMap::new()));
        r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
        txn
    }

    fn commit(&self, txn: GraphTxn) -> Result<(), GraphError> {
        let done = self.g.commit_owned(txn);
        if self.arm == Arm::Sealed {
            let _ = self.store.seal();
        }
        done
    }

    /// One statement, committed.
    fn auto(&self, src: &str) -> Vec<Vec<Value>> {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let txn = self.g.open_txn();
        let (txn, r) = self.g.with_txn(txn, || run_query(&self.g, &q, BTreeMap::new()));
        let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
        self.commit(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
        rows
    }

    /// How many matches `pattern` has.
    fn matches(&self, pattern: &str) -> i64 {
        match &self.auto(&format!("MATCH {pattern} RETURN count(*)"))[0][0] {
            Value::Int(n) => *n,
            v => panic!("a count answered {v:?}"),
        }
    }
}

fn every_arm(mut f: impl FnMut(bool, Arm)) {
    for precision in [false, true] {
        for arm in ARMS {
            f(precision, arm);
        }
    }
}

/// The anomaly and its end. Each of two transactions finds none while the
/// other has not committed; the first commits, the second is refused at its
/// commit by the range it read, and run again it matches the first's
/// relationship. Each shape: the first's statement, the second's, and the
/// pattern both are a match of.
#[test]
fn the_second_of_two_merges_of_one_relationship_is_refused_and_run_again_matches() {
    let shapes: [(&str, &str, &str); 7] = [
        (MERGE, MERGE, "(:A)-[:T]->(:C)"),
        // The second written against the arrow.
        (MERGE, "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (c)<-[:T]-(a)", "(:A)-[:T]->(:C)"),
        // A map on the relationship, a path variable: the general matcher's.
        (
            "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T {w: 1}]->(c)",
            "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T {w: 1}]->(c)",
            "(:A)-[:T {w: 1}]->(:C)",
        ),
        (
            "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE p = (a)-[:T]->(c)",
            "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE p = (a)-[:T]->(c)",
            "(:A)-[:T]->(:C)",
        ),
        // No direction: either way is a match, and the second is written
        // from the other end, so what it would create runs the other way.
        (
            "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T]-(c)",
            "MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (c)-[:T]-(a)",
            "(:A)-[:T]-(:C)",
        ),
        // A relationship from a node to itself.
        ("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(a)", "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(a)", "(:A)-[:T]->(:A)"),
        // The two nodes bound by MERGEs of their own, and a named
        // relationship set where it is created.
        (
            "MERGE (a:A {k: 1}) MERGE (c:C {k: 1}) MERGE (a)-[v:T]->(c) ON CREATE SET v.by = 'first'",
            "MERGE (a:A {k: 1}) MERGE (c:C {k: 1}) MERGE (a)-[v:T]->(c) ON CREATE SET v.by = 'second'",
            "(:A)-[:T {by: 'first'}]->(:C)",
        ),
    ];
    every_arm(|precision, arm| {
        for (first, second, pattern) in shapes {
            let said = format!("precision locking {precision}, {arm:?}, `{first}` then `{second}`");
            let e = estate(precision, arm);
            let (t1, t2) = (e.open(first), e.open(second));
            e.commit(t1).unwrap_or_else(|err| panic!("{said}: the first: {err:?}"));
            let (c2, counters) = engram_observe::with_counters(|| e.commit(t2));
            assert!(matches!(c2, Err(GraphError::TxnConflict)), "{said}: the second committed: {c2:?}");
            assert_eq!(count(&counters, REFUSED), 1, "{said}: {counters:#?}");
            assert_eq!(count(&counters, WALKED) > 0, arm != Arm::Window, "{said}: {counters:#?}");
            assert_eq!(e.matches(pattern), 1, "{said}: a refused commit left something");
            let again = e.open(second);
            e.commit(again).unwrap_or_else(|err| panic!("{said}: run again: {err:?}"));
            assert_eq!(e.matches(pattern), 1, "{said}: run again, the second matches the first's");
            assert_eq!(e.matches("()-[:T]->()"), 1, "{said}: one relationship of the type in all");
        }
    });
}

/// What a MERGE records, and when: one range where it creates a
/// relationship between two nodes its row had bound, two where its pattern
/// has no direction, and none where it matched, where the statement is a
/// CREATE, or where the MERGE creates one of the relationship's ends.
#[test]
fn a_merge_records_the_range_it_created_on_and_nothing_where_it_matched() {
    let e = estate(true, Arm::Window);
    let recorded = |src: &str| {
        let ((), c) = engram_observe::with_counters(|| {
            let txn = e.open(src);
            e.g.rollback_owned(txn);
        });
        count(&c, RECORDED)
    };
    assert_eq!(recorded(MERGE), 1);
    assert_eq!(recorded("MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[:T]-(c)"), 2, "either way is a match");
    assert_eq!(recorded("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(a)"), 1);
    assert_eq!(recorded("MATCH (a:A {k: 1}) MERGE (a)-[:T]-(a)"), 1, "a loop runs one way");
    assert_eq!(recorded(CREATE), 0, "a CREATE read nothing");
    assert_eq!(
        recorded("MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})"),
        0,
        "an end the MERGE creates is no node its row had bound"
    );
    // Three rows of one statement: the first creates, the others match it.
    assert_eq!(recorded("UNWIND [1, 2, 3] AS i MATCH (a:A {k: 1}), (d:D {k: 1}) MERGE (a)-[:T]->(d)"), 1);
    // Both hops between bound nodes.
    assert_eq!(recorded("MATCH (a:A {k: 1}), (c:C {k: 1}), (d:D {k: 1}) MERGE (a)-[:T]->(c)-[:U]->(d)"), 2);
    e.auto(CREATE);
    assert_eq!(recorded(MERGE), 0, "a MERGE that matched created nothing");
}

/// No wider than the anomaly. A relationship that is no match of the MERGE's
/// pattern refuses nothing: another type between the two, the type from the
/// start to another node (another relationship of one hub), the type to the
/// end from another node, and the type the other way round.
#[test]
fn a_relationship_that_is_no_match_of_the_pattern_does_not_refuse_the_merge() {
    every_arm(|precision, arm| {
        let e = estate(precision, arm);
        let t1 = e.open(MERGE);
        e.auto(
            "MATCH (a:A {k: 1}), (c:C {k: 1}), (d:D {k: 1}) \
             CREATE (a)-[:U]->(c), (a)-[:T]->(d), (d)-[:T]->(c), (c)-[:T]->(a)",
        );
        let (done, counters) = engram_observe::with_counters(|| e.commit(t1));
        done.unwrap_or_else(|err| panic!("precision locking {precision}, {arm:?}: {err:?}"));
        assert_eq!(count(&counters, REFUSED), 0);
        assert_eq!(e.matches("(:A)-[:T]->(:C)"), 1);
        // A MERGE that matched, beside a second relationship of its pattern
        // made since: it read the one it matched and no absence.
        let e = estate(precision, arm);
        e.auto(CREATE);
        let t1 = e.open("MATCH (a:A {k: 1}), (c:C {k: 1}) MERGE (a)-[v:T]->(c) ON MATCH SET v.seen = 1");
        e.auto(CREATE);
        e.commit(t1)
            .unwrap_or_else(|err| panic!("precision locking {precision}, {arm:?}: a MERGE that matched: {err:?}"));
        assert_eq!(e.matches("(:A)-[:T {seen: 1}]->(:C)"), 1);
        assert_eq!(e.matches("(:A)-[:T]->(:C)"), 2);
    });
}

/// A relationship made and deleted again since the snapshot leaves what the
/// MERGE read as it read it.
#[test]
fn a_relationship_made_and_deleted_since_the_snapshot_does_not_refuse_the_merge() {
    every_arm(|precision, arm| {
        let e = estate(precision, arm);
        let t1 = e.open(MERGE);
        e.auto(CREATE);
        e.auto("MATCH (:A {k: 1})-[r:T]->(:C {k: 1}) DELETE r");
        e.commit(t1)
            .unwrap_or_else(|err| panic!("precision locking {precision}, {arm:?}: {err:?}"));
        assert_eq!(e.matches("(:A)-[:T]->(:C)"), 1);
    });
}

/// A CREATE beside a MERGE commits as an order of the two would. The CREATE
/// committed first: the MERGE read none where there is now one, is refused,
/// and run again matches it. The MERGE committed first: the CREATE read
/// nothing, and there are two, as the MERGE and then the CREATE leave.
#[test]
fn a_create_beside_a_merge_commits_as_an_order_of_the_two_would() {
    every_arm(|precision, arm| {
        let said = format!("precision locking {precision}, {arm:?}");
        let e = estate(precision, arm);
        let (create, merge) = (e.open(CREATE), e.open(MERGE));
        e.commit(create).unwrap_or_else(|err| panic!("{said}: the CREATE: {err:?}"));
        let refused = e.commit(merge);
        assert!(matches!(refused, Err(GraphError::TxnConflict)), "{said}: {refused:?}");
        let again = e.open(MERGE);
        e.commit(again).unwrap_or_else(|err| panic!("{said}: the MERGE again: {err:?}"));
        assert_eq!(e.matches("(:A)-[:T]->(:C)"), 1, "{said}");

        let e = estate(precision, arm);
        let (merge, create) = (e.open(MERGE), e.open(CREATE));
        e.commit(merge).unwrap_or_else(|err| panic!("{said}: the MERGE: {err:?}"));
        e.commit(create).unwrap_or_else(|err| panic!("{said}: the CREATE after it: {err:?}"));
        assert_eq!(e.matches("(:A)-[:T]->(:C)"), 2, "{said}");
    });
}

/// A MERGE that creates one of its relationship's ends (ledger L-2256): the
/// second of two is refused, and run again it matches the first's, as
/// Neo4j's second waits on the first's lock and matches (5.26.33). Held in
/// a test of its own:
/// `a_merge_that_creates_its_relationships_end_is_refused_where_its_end_was_made`.
#[test]
fn two_merges_that_each_create_the_relationships_end_leave_one() {
    every_arm(|precision, arm| {
        let e = estate(precision, arm);
        let src = "MATCH (a:A {k: 1}) MERGE (a)-[:T]->(:N {k: 1})";
        let (t1, t2) = (e.open(src), e.open(src));
        e.commit(t1).expect("the first commits");
        let c2 = e.commit(t2);
        assert!(matches!(c2, Err(GraphError::TxnConflict)), "precision locking {precision}, {arm:?}: {c2:?}");
        e.commit(e.open(src)).expect("run again");
        assert_eq!(e.matches("(:A)-[:T]->(:N {k: 1})"), 1, "precision locking {precision}, {arm:?}");
        assert_eq!(e.matches("(:N)"), 1, "precision locking {precision}, {arm:?}: one end made");
    });
}

/// Threads that MERGE the same relationships, each run again where its
/// commit is refused, leave one of each: with precision locking off, which
/// this does not lean on.
#[test]
fn threads_merging_the_same_relationships_leave_one_of_each() {
    const THREADS: usize = 8;
    const PEERS: i64 = 24;
    let e = estate(false, Arm::Window);
    e.auto(&format!("UNWIND range(1, {PEERS}) AS k CREATE (:P {{k: k}})"));
    let start = std::sync::Barrier::new(THREADS);
    let refused = std::sync::atomic::AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                start.wait();
                for k in 1..=PEERS {
                    let src = format!("MATCH (a:A {{k: 1}}), (p:P {{k: {k}}}) MERGE (a)-[:T]->(p)");
                    let q = parse_statement(&src).expect("parse");
                    let mut tries = 0;
                    loop {
                        let txn = e.g.open_txn();
                        let (txn, r) = e.g.with_txn(txn, || run_query(&e.g, &q, BTreeMap::new()));
                        r.unwrap_or_else(|err| panic!("run {src}: {err:?}"));
                        match e.g.commit_owned(txn) {
                            Ok(()) => break,
                            Err(GraphError::TxnConflict) => {
                                refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                tries += 1;
                                assert!(tries < 10_000, "{src}: refused {tries} times");
                            }
                            Err(err) => panic!("commit {src}: {err:?}"),
                        }
                    }
                }
            });
        }
    });
    let rows = e.auto("MATCH (:A {k: 1})-[r:T]->(p:P) RETURN p.k AS k, count(r) AS n ORDER BY k");
    let want: Vec<Vec<Value>> = (1..=PEERS).map(|k| vec![Value::Int(k), Value::Int(1)]).collect();
    assert_eq!(
        rows,
        want,
        "{} commits were refused and run again",
        refused.load(std::sync::atomic::Ordering::Relaxed)
    );
}
