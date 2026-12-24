//! An existence test stops at its first match (ledger L-2446).
//!
//! `EXISTS { (c)-[:STOWED_IN]->() }` from a start the row does not bind is
//! taken by none of the fast paths, which each need a bound start or a bound
//! end, and fell to the general matcher, which bound every match and then
//! asked whether there was one: 15,000 rows each time over 20,000 crates,
//! 26 to 30 ms. The matcher now stops at the first, under the cap a `WITH`
//! that keeps its first rows already sets it.
//!
//! The answers stand in every lane; the walk stops only where it found a
//! match; a match it never reached is never asked, so a WHERE that would
//! raise on one does not. The read set is the walk's, as a WITH's cap
//! leaves it: in both modes another's write to the match it found refuses
//! the reader's commit, and a write to a match past it does not, the answer
//! resting on the match it read, which is still there; under precision
//! locking a relationship made that matches the pattern refuses it, as
//! after a walk of every match. The isolation cases run on one graph, as a
//! server's transactions do, with ledger L-2285's write skew as the control
//! that the staging refuses what it must.

use std::collections::BTreeMap;
use std::sync::Arc;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;

use morsel_exec::TestExec;

const STOPPED: &str = "interp.an existence test stopped at its first match";

/// Crates in the estate: crate n is stowed in depot n % 4 when n % 4 is not
/// 3, so a quarter of them are not.
const CRATES: i64 = 2_000;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Depots 0 to 2, then crates 0 to 1,999 in order, then one marker.
fn fill(g: &Graph) {
    let none = BTreeMap::new();
    let depots: Vec<u64> = (0..3).map(|d| node(g, "Depot", d)).collect();
    for n in 0..CRATES {
        let c = node(g, "Crate", n);
        if n % 4 != 3 {
            g.create_rel(c, "STOWED_IN", depots[(n % 4) as usize], &none).expect("stowed");
        }
    }
    node(g, "Marker", 0);
}

fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    fill(&g);
    g
}

fn show(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".into(),
        other => format!("{other:?}"),
    }
}

fn traced(g: &Graph, src: &str) -> (String, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    let rows = r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows;
    let got: Vec<String> = rows
        .iter()
        .map(|row| row.iter().map(show).collect::<Vec<_>>().join("|"))
        .collect();
    (got.join("; "), c)
}

fn stops(c: &BTreeMap<String, u64>) -> u64 {
    c.get(STOPPED).copied().unwrap_or(0)
}

/// One lane a statement may be claimed by before the matcher sees it.
#[derive(Clone, Copy, Debug)]
struct Lane {
    columnar: bool,
    count_fold: bool,
    /// A 4-wide executor, with every row set split across it.
    wide: bool,
    bind_at_the_breaker: bool,
    late_projection: bool,
}

/// Every lane: each switch on and off.
const LANES: [Lane; 32] = {
    let first = Lane {
        columnar: true,
        count_fold: true,
        wide: false,
        bind_at_the_breaker: true,
        late_projection: true,
    };
    let mut out = [first; 32];
    let mut m = 0;
    while m < 32 {
        out[m] = Lane {
            columnar: m & 1 == 0,
            count_fold: m & 2 == 0,
            wide: m & 4 != 0,
            bind_at_the_breaker: m & 8 == 0,
            late_projection: m & 16 == 0,
        };
        m += 1;
    }
    out
};

fn in_lane(g: &Graph, lane: Lane) {
    g.set_columnar_scans(lane.columnar);
    g.set_chain_count_fold(lane.count_fold);
    if lane.wide {
        g.set_exec(Some(Arc::new(TestExec(4))));
        g.set_parallel_min_rows(1);
    }
    g.set_bind_at_the_breaker(lane.bind_at_the_breaker);
    g.set_late_projection(lane.late_projection);
}

#[test]
fn the_answers_stand_in_every_lane() {
    let g = estate();
    for (src, want) in [
        ("RETURN EXISTS { (c)-[:STOWED_IN]->() } AS e", "true"),
        ("RETURN NOT EXISTS { (c)-[:STOWED_IN]->() } AS e", "false"),
        ("RETURN EXISTS { (c:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.n = 2 } AS e", "true"),
        ("RETURN EXISTS { (c:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.n = 7 } AS e", "false"),
        (
            "MATCH (m:Depot) RETURN m.n, EXISTS { (c)-[:STOWED_IN]->(:Depot {n: 2}) } AS e ORDER BY m.n",
            "0|true; 1|true; 2|true",
        ),
        (
            "MATCH (c:Crate) WHERE c.n < 8 RETURN c.n, EXISTS { (c)-[:STOWED_IN]->() } AS e ORDER BY c.n",
            "0|true; 1|true; 2|true; 3|false; 4|true; 5|true; 6|true; 7|false",
        ),
    ] {
        for lane in LANES {
            let g = estate();
            in_lane(&g, lane);
            assert_eq!(traced(&g, src).0, want, "{lane:?}: {src}");
        }
        assert_eq!(traced(&g, src).0, want, "{src}");
    }
}

#[test]
fn the_walk_stops_only_where_it_found_a_match() {
    let g = estate();
    let (got, c) = traced(&g, "RETURN EXISTS { (c)-[:STOWED_IN]->() } AS e");
    assert_eq!(got, "true");
    assert!(stops(&c) >= 1, "a true answer from an unbound start did not stop: {c:#?}");
    let (got, c) = traced(&g, "RETURN EXISTS { (c:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.n = 2 } AS e");
    assert_eq!(got, "true");
    assert!(stops(&c) >= 1, "a WHERE run as the path emits took no cap: {c:#?}");
    // Nothing matches: every candidate is walked, and nothing stops.
    let (got, c) = traced(&g, "RETURN EXISTS { (c:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.n = 7 } AS e");
    assert_eq!(got, "false");
    assert_eq!(stops(&c), 0, "{c:#?}");
    // A bound start is the fast path's, as it was.
    let (_, c) = traced(&g, "MATCH (c:Crate) WHERE c.n < 8 RETURN EXISTS { (c)-[:STOWED_IN]->() } AS e");
    assert_eq!(stops(&c), 0, "{c:#?}");
    // A WHERE run after the match (a start chunk of 0) takes no cap: an
    // emitted row is not yet a kept one.
    g.set_match_start_chunk(0);
    let (got, c) = traced(&g, "RETURN EXISTS { (c:Crate)-[:STOWED_IN]->(d:Depot) WHERE d.n = 2 } AS e");
    assert_eq!(got, "true");
    assert_eq!(stops(&c), 0, "{c:#?}");
}

/// The first match is crate 0's, whose depot 0 answers the WHERE on the far
/// end; crate 1's depot 1 would divide by zero. Walking every match raised
/// it; the stop never asks. (A predicate on the start alone is tested over
/// every candidate start before the walk, so it raises as before.)
#[test]
fn a_match_after_the_first_is_never_asked() {
    let src = "RETURN EXISTS { (c:Crate)-[:STOWED_IN]->(d) WHERE 10 / (d.n - 1) <= 10 } AS e";
    let g = estate();
    let (got, c) = traced(&g, src);
    assert_eq!(got, "true");
    assert!(stops(&c) >= 1, "the walk did not stop at its first match: {c:#?}");
    // The premise: a walk of every match asks the one that divides by zero.
    g.set_match_start_chunk(0);
    let q = parse_statement(src).expect("parse");
    let err = run_query(&g, &q, BTreeMap::new()).expect_err("a walk of every match divides by zero");
    assert!(err.to_string().contains("division by zero"), "{err}");
}

/// Run `src` on `g` in a transaction of its own, left open.
fn open(g: &Graph, src: &str) -> GraphTxn {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
    txn
}

/// Run `src` on `g` and commit it.
fn auto(g: &Graph, src: &str) {
    let txn = open(g, src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// T1 runs `statement` and stays open; T2 runs `meanwhile` and commits;
/// whether T1 then commits. One graph, as a server's transactions share one;
/// precision locking is `precise`, and the match start chunk `chunk` where
/// given.
fn staged(precise: bool, chunk: Option<usize>, statement: &str, meanwhile: &str) -> bool {
    let g = estate();
    g.set_precision_locking(precise);
    if let Some(n) = chunk {
        g.set_match_start_chunk(n);
    }
    let t1 = open(&g, statement);
    auto(&g, meanwhile);
    g.commit_owned(t1).is_ok()
}

/// [`staged`] under precision locking, T1 running each of `statements` in
/// turn in its one transaction: whether T1 then commits, and what its commit
/// counted.
fn staged_in_one(statements: &[&str], meanwhile: &str) -> (bool, BTreeMap<String, u64>) {
    let g = estate();
    g.set_precision_locking(true);
    let mut t1 = g.open_txn();
    for src in statements {
        let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
        let (txn, r) = g.with_txn(t1, || run_query(&g, &q, BTreeMap::new()));
        r.unwrap_or_else(|e| panic!("run {src}: {e:?}"));
        t1 = txn;
    }
    auto(&g, meanwhile);
    let (r, c) = engram_observe::with_counters(|| g.commit_owned(t1));
    (r.is_ok(), c)
}

/// T1 marks the marker when any crate is stowed: the walk finds crate 0's
/// relationship to depot 0 and stops.
const MARK: &str = "MATCH (m:Marker) WHERE EXISTS { (c)-[:STOWED_IN]->() } SET m.seen = 1";
/// The same test walked in full: a WHERE the matcher runs after the match
/// (with a start chunk of 0) takes no cap.
const MARK_IN_FULL: &str = "MATCH (m:Marker) WHERE EXISTS { (c)-[:STOWED_IN]->() WHERE c.n >= 0 } SET m.seen = 1";
/// The mark with a body whose WHERE reads the far end, so the walk binds it:
/// its first match is crate 0's relationship to depot 0.
const MARK_READING_THE_END: &str = "MATCH (m:Marker) WHERE EXISTS { (c)-[:STOWED_IN]->(d) WHERE d.n >= 0 } SET m.seen = 1";
/// The same test walked in full, with a start chunk of 0.
const MARK_READING_THE_END_IN_FULL: &str =
    "MATCH (m:Marker) WHERE EXISTS { (c)-[:STOWED_IN]->(d) WHERE d.n >= 0 AND c.n >= 0 } SET m.seen = 1";

/// The match the walk found, its relationship taken away.
const FOUND_REL_GONE: &str = "MATCH (:Crate {n: 0})-[r:STOWED_IN]->() DELETE r";
/// The match the walk found, its far end taken away with its relationships.
const FOUND_END_GONE: &str = "MATCH (d:Depot {n: 0}) DETACH DELETE d";
/// The match the walk found, its start written: a property the body does
/// not read.
const FOUND_START_CHANGED: &str = "MATCH (c:Crate {n: 0}) SET c.k = 1";
/// The match the walk found, its far end alone changed so it no longer
/// matches a body that reads it; its relationship untouched.
const FOUND_END_CHANGED: &str = "MATCH (d:Depot {n: 0}) SET d.n = -1";
/// A match past the stop, its relationship taken away: crate 1,996's.
const FAR_REL_GONE: &str = "MATCH (:Crate {n: 1996})-[r:STOWED_IN]->() DELETE r";
/// A match past the stop, its start written.
const FAR_START_CHANGED: &str = "MATCH (c:Crate {n: 1996}) SET c.k = 1";
/// Depot 2, the end of every match past the stop from a crate n with
/// n % 4 = 2, written.
const FAR_END_CHANGED: &str = "MATCH (d:Depot {n: 2}) SET d.k = 1";
/// A relationship made that matches the pattern, from crate 1,999, which
/// was stowed nowhere.
const FAR_REL_MADE: &str = "MATCH (c:Crate {n: 1999}), (d:Depot {n: 0}) CREATE (c)-[:STOWED_IN]->(d)";

#[test]
fn the_premise_the_mark_stops_its_walk() {
    let g = estate();
    let q = parse_statement(MARK).expect("parse");
    let (r, c) = engram_observe::with_counters(|| run_query(&g, &q, BTreeMap::new()));
    r.expect("the mark");
    assert!(stops(&c) >= 1, "the mark's EXISTS did not stop at its first match: {c:#?}");
}

#[test]
fn the_premise_a_body_reading_its_end_stops_too() {
    let g = estate();
    let q = parse_statement(MARK_READING_THE_END).expect("parse");
    let (r, c) = engram_observe::with_counters(|| run_query(&g, &q, BTreeMap::new()));
    r.expect("the mark");
    assert!(stops(&c) >= 1, "{c:#?}");
}

/// The control, ledger L-2285's write skew on this estate: T1 marks the
/// marker alone while T2 stows it, each reading what the other writes.
/// Under precision locking the staging refuses it, and without, it commits;
/// so a commit the cases below let through is let through by the rule, not
/// by a staging that refuses nothing.
#[test]
fn the_control_a_write_skew_is_refused_under_precision_locking() {
    const ALONE: &str = "MATCH (m:Marker) WHERE NOT EXISTS { (m)-[:STOWED_IN]->() } SET m.alone = true";
    const STOWED: &str = "MATCH (m:Marker), (d:Depot {n: 0}) CREATE (m)-[:STOWED_IN]->(d)";
    assert!(!staged(true, None, ALONE, STOWED), "the write skew was let through under precision locking");
    assert!(staged(false, None, ALONE, STOWED), "without precision locking the write skew commits");
}

/// Another's write to the match the walk found refuses the reader's commit
/// in both modes: any write to its start, the removal of its relationship or
/// of its end, and a change to its end that the body reads.
#[test]
fn a_write_to_the_match_found_refuses_the_commit_in_both_modes() {
    for precise in [true, false] {
        for (what, write) in [
            ("its relationship's removal", FOUND_REL_GONE),
            ("its far end's removal", FOUND_END_GONE),
            ("a write to its start", FOUND_START_CHANGED),
        ] {
            assert!(!staged(precise, None, MARK, write), "precise {precise}: {what} was let through");
        }
        assert!(
            !staged(precise, None, MARK_READING_THE_END, FOUND_END_CHANGED),
            "precise {precise}: a change to its far end, which the body reads, was let through"
        );
    }
}

/// A write to a match past the first does not refuse the reader's commit,
/// in either mode: the answer rests on the match the walk read, which is
/// still there, and T1 then T2 is a serial order, as a WITH's cap lets it
/// (ledger L-2335). The premise each time: walked in full, the same write
/// refuses it.
///
/// The walk leaves its type's deletes to its read set, which holds each
/// relationship it read (ledger L-2522), only while nothing else its
/// transaction read of the type read rows it did not record: a count of the
/// type after the walk, in the same transaction, holds the type's range for
/// its deletes for the whole transaction, and the same removal past the stop
/// refuses the commit again.
#[test]
fn a_write_to_a_match_past_the_first_does_not_refuse_the_commit() {
    const COUNTED: &str = "MATCH ()-[:STOWED_IN]->() RETURN count(*) AS c";
    const RANGE_DELETE: &str = "store.a range read was refused by a delete of a row it read";
    let (committed, c) = staged_in_one(&[MARK, COUNTED], FAR_REL_GONE);
    assert!(!committed, "a count of the type after the walk: a relationship's removal past the stop was let through: {c:#?}");
    assert!(
        c.get(RANGE_DELETE).copied().unwrap_or(0) >= 1,
        "refused as a delete under the type's range: {c:#?}"
    );
    for precise in [true, false] {
        for (what, write) in [("a relationship's removal", FAR_REL_GONE), ("a write to a start", FAR_START_CHANGED)] {
            assert!(staged(precise, None, MARK, write), "precise {precise}: {what} past the stop refused the commit");
            assert!(
                !staged(precise, Some(0), MARK_IN_FULL, write),
                "precise {precise}: the premise, {what} refuses a walk of every match"
            );
        }
        assert!(
            staged(precise, None, MARK_READING_THE_END, FAR_END_CHANGED),
            "precise {precise}: a write to an end past the stop refused the commit"
        );
        assert!(
            !staged(precise, Some(0), MARK_READING_THE_END_IN_FULL, FAR_END_CHANGED),
            "precise {precise}: the premise, a write to an end the body reads refuses a walk of every match"
        );
    }
}

/// A relationship made that matches the pattern is judged as after a walk
/// of every match: under precision locking it refuses the reader's commit.
#[test]
fn a_match_made_is_judged_as_after_a_walk_of_every_match() {
    for precise in [true, false] {
        let capped = staged(precise, None, MARK, FAR_REL_MADE);
        let full = staged(precise, Some(0), MARK_IN_FULL, FAR_REL_MADE);
        assert_eq!(capped, full, "precise {precise}: the stop and a walk of every match disagree");
        if precise {
            assert!(!capped, "a match made past the stop was let through under precision locking");
        }
    }
}

/// A test that found nothing walked every candidate, as before, and a match
/// made since is judged as after a walk of every match.
#[test]
fn a_test_that_found_nothing_is_judged_as_a_walk_of_every_match() {
    const NONE_YET: &str = "MATCH (m:Marker) WHERE NOT EXISTS { (c)-[:STOWED_IN]->(:Depot {n: 9}) } SET m.seen = 1";
    const NONE_YET_IN_FULL: &str =
        "MATCH (m:Marker) WHERE NOT EXISTS { (c)-[:STOWED_IN]->(:Depot {n: 9}) WHERE c.n >= 0 } SET m.seen = 1";
    const MADE: &str = "MATCH (c:Crate {n: 5}) CREATE (c)-[:STOWED_IN]->(:Depot {n: 9})";
    for precise in [true, false] {
        assert_eq!(
            staged(precise, None, NONE_YET, MADE),
            staged(precise, Some(0), NONE_YET_IN_FULL, MADE),
            "precise {precise}: the stop and a walk of every match disagree"
        );
    }
}
