//! A transaction's reads are validated at its commit, whatever road answered
//! them (ledger L-2334).
//!
//! The book's promise (Transactions): once a transaction has written, its
//! commit validates what it read. A served or in-process session runs a
//! transaction's reads before its first write on the graph itself while the
//! graph stands at the transaction's snapshot (the Bolt server's
//! `read_at_snapshot`), with the transaction installed, as these do. The
//! general path notes each candidate it reads. The columnar paths answer from
//! columns and note no key, and `columnar_scans_enabled` lets them run in a
//! transaction until its first write. Some stand aside while a transaction
//! records what it reads; the streaming stage's did not: its starts bound
//! from a label's columns, its seed filter's members dropped by a WHERE read
//! from columns, its hop ends skipped because a label's membership did not
//! hold them, and its count over a MATCH with a WHERE. Each transaction here
//! runs with the columnar paths on and off, on one graph as a server holds
//! one for a namespace, and must be refused alike. The same booking through
//! the embedded library's sessions is
//! `crates/engram/tests/a_booking_on_a_read_another_session_changed_is_refused.rs`.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphTxn, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Seats in the hall: past every columnar floor (`LEAN_COLUMN_BATCH`, 64).
const SEATS: i64 = 80;

/// Run a statement inside `txn`, leaving the transaction OPEN: its rows, and
/// the counters of the columnar roads it took, for a failure to name.
fn run_in(g: &Graph, txn: GraphTxn, src: &str) -> (GraphTxn, Vec<Vec<Value>>, String) {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (txn, (r, c)) = g.with_txn(txn, || engram_observe::with_counters(|| run_stmt(g, &q, BTreeMap::new())));
    let roads: Vec<String> = c
        .iter()
        .filter(|(k, n)| {
            **n > 0 && ["column", "member", "seed", "lean", "count", "known end", "hop"].iter().any(|w| k.contains(w))
        })
        .map(|(k, n)| format!("{k}: {n}"))
        .collect();
    (txn, r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, roads.join("; "))
}

/// A whole statement in its own transaction, committed.
fn stmt(g: &Graph, src: &str) {
    let txn = g.open_txn();
    let (txn, _, _) = run_in(g, txn, src);
    g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}"));
}

/// One graph: `SEATS` seats, the first three free, and a hall; precision
/// locking as given, on being the server's and the embedded library's
/// default. Each seat's price falls as its number rises, so the
/// cheapest free seat is the third.
fn a_hall_with(columnar: bool, precise: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(precise);
    g.set_columnar_scans(columnar);
    for n in 0..SEATS {
        stmt(&g, &format!("CREATE (:Seat {{n: {n}, taken: {}, price: {}}})", n >= 3, 1000 - n));
    }
    stmt(&g, "CREATE (:Hall {k: 1, booked: 0})");
    // Read once outside any transaction, as a server's traffic would, so the
    // label's columns are warm when the transaction reads.
    for q in ["MATCH (s:Seat) WHERE s.taken = false RETURN count(s)", "MATCH (s:Seat) RETURN s.n, s.taken, s.price"] {
        stmt(&g, q);
    }
    g
}

fn ints(ns: impl IntoIterator<Item = i64>) -> Vec<Vec<Value>> {
    ns.into_iter().map(|n| vec![Value::Int(n)]).collect()
}

/// T1 reads `read`, which must answer `want`; T2 runs `change` and commits;
/// T1 then books the hall on the strength of its read. Whether T1 committed,
/// and the columnar roads T1's read took.
fn decide_on_a_read_changed_under_it(columnar: bool, read: &str, want: &[Vec<Value>], change: &str) -> (bool, String) {
    decide_on_a_read_changed_under_it_with(columnar, true, read, want, change)
}

/// [`decide_on_a_read_changed_under_it`] with precision locking as given.
fn decide_on_a_read_changed_under_it_with(
    columnar: bool,
    precise: bool,
    read: &str,
    want: &[Vec<Value>],
    change: &str,
) -> (bool, String) {
    let g = a_hall_with(columnar, precise);
    let t1 = g.open_txn();
    let (t1, rows, roads) = run_in(&g, t1, read);
    assert_eq!(rows, want, "T1's read, columnar {columnar}: {read}");
    stmt(&g, change);
    let (t1, _, _) = run_in(&g, t1, "MATCH (h:Hall {k: 1}) SET h.booked = 3");
    (g.commit_owned(t1).is_ok(), roads)
}

/// Both arms must refuse T1's commit.
fn refused_on_both_arms(read: &str, want: &[Vec<Value>], change: &str) {
    let (committed, roads) = decide_on_a_read_changed_under_it(false, read, want, change);
    assert!(
        !committed,
        "the control: with the columnar paths off, a write decided on `{read}` committed over `{change}` ({roads})"
    );
    let (committed, roads) = decide_on_a_read_changed_under_it(true, read, want, change);
    assert!(
        !committed,
        "with the columnar paths on, a write decided on `{read}` committed over `{change}`: what the read rested \
         on was noted nowhere ({roads})"
    );
}

const TAKE_A_FREE_SEAT: &str = "MATCH (s:Seat {n: 1}) SET s.taken = true";
const FREE_A_TAKEN_SEAT: &str = "MATCH (s:Seat {n: 10}) SET s.taken = false";

#[test]
fn a_count_over_a_where_read_in_a_transaction_is_validated_at_its_commit() {
    for read in [
        "MATCH (s:Seat) WHERE s.taken = false RETURN count(s) AS free",
        "MATCH (s:Seat) WHERE s.taken = false WITH count(s) AS free RETURN free",
        "MATCH (s:Seat {taken: false}) RETURN count(s) AS free",
    ] {
        for change in [TAKE_A_FREE_SEAT, FREE_A_TAKEN_SEAT] {
            refused_on_both_arms(read, &ints([3]), change);
        }
    }
}

/// A seat its start's map would match, made after the read: a phantom, which
/// precision locking closes by default for a start with a literal map (the
/// book's Transactions, What it covers). A reading statement's WHERE is not
/// among what it covers, so the phantom is asked of the map's form.
const ADD_A_FREE_SEAT: &str = "CREATE (:Seat {n: 1000, taken: false})";

#[test]
fn a_new_member_a_transactions_start_map_would_have_matched_is_validated_at_its_commit() {
    for (read, want) in [
        ("MATCH (s:Seat {taken: false}) RETURN count(s) AS free", ints([3])),
        ("MATCH (s:Seat {taken: false}) RETURN s.n AS n ORDER BY n", ints(0..3)),
    ] {
        refused_on_both_arms(read, &want, ADD_A_FREE_SEAT);
    }
}

/// The cheapest free seat, its order's keys read for every free seat: a
/// commit that makes another free seat cheaper changes the answer, so a
/// write decided on it must be refused, though only the winner's row came
/// back.
#[test]
fn a_top_k_read_in_a_transaction_is_validated_at_its_commit_over_a_row_it_ranked_and_dropped() {
    refused_on_both_arms(
        "MATCH (s:Seat) WHERE s.taken = false RETURN s.n AS n ORDER BY s.price LIMIT 1",
        &ints([2]),
        "MATCH (s:Seat {n: 0}) SET s.price = 1",
    );
}

/// With precision locking off a transaction still validates what it read
/// (the book's Transactions: `--no-precision-locking` leaves phantoms open,
/// and only them): the roads that stand aside while a transaction records
/// its hops stand aside while it validates its reads.
#[test]
fn with_precision_locking_off_a_read_in_a_transaction_is_still_validated_at_its_commit() {
    for (read, want) in [
        ("MATCH (s:Seat) WHERE s.taken = false RETURN count(s) AS free", ints([3])),
        ("MATCH (s:Seat) WHERE s.taken = false RETURN s.n AS n ORDER BY n", ints(0..3)),
    ] {
        for columnar in [false, true] {
            let (committed, roads) =
                decide_on_a_read_changed_under_it_with(columnar, false, read, &want, TAKE_A_FREE_SEAT);
            assert!(
                !committed,
                "precision locking off, columnar {columnar}: a write decided on `{read}` committed over \
                 `{TAKE_A_FREE_SEAT}` ({roads})"
            );
        }
    }
}

#[test]
fn rows_read_over_a_where_in_a_transaction_are_validated_at_its_commit() {
    let read = "MATCH (s:Seat) WHERE s.taken = false RETURN s.n AS n ORDER BY n";
    // A row it read, and a row its WHERE rejected.
    for change in [TAKE_A_FREE_SEAT, FREE_A_TAKEN_SEAT] {
        refused_on_both_arms(read, &ints(0..3), change);
    }
}

#[test]
fn a_start_moved_out_of_its_label_in_a_transaction_is_validated_at_its_commit() {
    refused_on_both_arms(
        "MATCH (s:Seat) RETURN s.n AS n ORDER BY n",
        &ints(0..SEATS),
        "MATCH (s:Seat {n: 1}) REMOVE s:Seat",
    );
}

/// T1 reads a hall's seats by a hop whose end names one label, and writes on
/// the strength of what it read; T2 makes one of the hall's spare rooms, an
/// end T1's hop reached and the label did not hold, a seat, and commits
/// between T1's read and its commit. A hop's range is the relationships
/// committed under it, so only the end's own read covers this. Whether T1
/// committed, and the columnar roads its read took.
fn seat_a_hall_on_a_stale_hop(columnar: bool) -> (bool, String) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g.set_columnar_scans(columnar);
    stmt(&g, "CREATE (:Hall {k: 1, seated: 0})");
    for n in 0..8 {
        let label = if n < 3 { "Seat" } else { "Spare" };
        stmt(&g, &format!("MATCH (h:Hall {{k: 1}}) CREATE (h)-[:HAS]->(:{label} {{n: {n}}})"));
    }
    let read = "MATCH (h:Hall {k: 1})-[:HAS]->(s:Seat) RETURN s.n AS n ORDER BY n";
    stmt(&g, read);

    let t1 = g.open_txn();
    let (t1, rows, roads) = run_in(&g, t1, read);
    assert_eq!(rows, ints(0..3), "T1 must read the hall's three seats, columnar {columnar}");

    stmt(&g, "MATCH (x:Spare {n: 5}) SET x:Seat");

    let (t1, _, _) = run_in(&g, t1, "MATCH (h:Hall {k: 1}) SET h.seated = 3");
    (g.commit_owned(t1).is_ok(), roads)
}

/// T1 reads the starts whose hop reaches one known end; T2 joins another
/// start to that end and commits; T1 then writes on the strength of its
/// read. A start none of the known ends reaches may be skipped before its
/// expansion reads anything (ledger L-2313), so this holds only while the
/// start's range is recorded before the skip (ledger L-2285). Whether T1
/// committed, and the roads its read took.
fn book_on_a_known_ends_hop(columnar: bool) -> (bool, String) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_precision_locking(true);
    g.set_columnar_scans(columnar);
    stmt(&g, "CREATE (:Hall {k: 1, seated: 0}), (:Stage {k: 1})");
    for n in 0..SEATS {
        stmt(&g, &format!("CREATE (:Act {{n: {n}}})"));
    }
    for n in 0..3 {
        stmt(&g, &format!("MATCH (a:Act {{n: {n}}}), (s:Stage {{k: 1}}) CREATE (a)-[:ON]->(s)"));
    }
    let read = "MATCH (a:Act)-[:ON]->(s:Stage {k: 1}) RETURN a.n AS n ORDER BY n";
    stmt(&g, read);

    let t1 = g.open_txn();
    let (t1, rows, roads) = run_in(&g, t1, read);
    assert_eq!(rows, ints(0..3), "T1 must read the three acts on the stage, columnar {columnar}");

    stmt(&g, "MATCH (a:Act {n: 50}), (s:Stage {k: 1}) CREATE (a)-[:ON]->(s)");

    let (t1, _, _) = run_in(&g, t1, "MATCH (h:Hall {k: 1}) SET h.seated = 3");
    (g.commit_owned(t1).is_ok(), roads)
}

#[test]
fn a_hop_to_a_known_end_a_start_was_skipped_for_is_validated_at_its_commit() {
    for columnar in [false, true] {
        let (committed, roads) = book_on_a_known_ends_hop(columnar);
        assert!(
            !committed,
            "columnar {columnar}: a write decided on the acts on a stage committed over an act another transaction \
             put on it ({roads})"
        );
    }
}

#[test]
fn a_hops_end_its_label_did_not_hold_is_validated_at_its_commit() {
    let (committed, roads) = seat_a_hall_on_a_stale_hop(false);
    assert!(
        !committed,
        "the control: with the columnar paths off, a write decided on a hop's rows committed over a label a \
         concurrent commit added to an end the hop reached ({roads})"
    );
    let (committed, roads) = seat_a_hall_on_a_stale_hop(true);
    assert!(
        !committed,
        "a write decided on a hop's rows committed over a label a concurrent commit added to an end the hop \
         reached, with the columnar paths on: the end its label's membership rejected was noted nowhere ({roads})"
    );
}
