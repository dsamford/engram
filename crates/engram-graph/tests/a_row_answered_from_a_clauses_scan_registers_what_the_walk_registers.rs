//! A ROW ANSWERED FROM A CLAUSE'S SCAN REGISTERS WHAT THE WALK REGISTERS
//! (ledger L-2521).
//!
//! Under precision locking a writing clause that walks its start's label
//! registers, for each row, the WHERE's list or equality of fewest values
//! the row gives: a node another transaction commits meanwhile holding one
//! of them refuses this commit. Where the clause keeps one scan of the label
//! for its rows (ledger L-2252), the first row walks and every later row is
//! a lookup in the scan, which reads no member again; each of those rows
//! registers by the walk's rule all the same. So the scan's read set holds
//! the walk's: every member read once, and each row's predicate.
//!
//! The statement joins four driving keys, `k1` to `k4`, to two hundred
//! `Far`s by `f.key = v`. Between the statement and its commit another
//! transaction commits a `Far` keyed `k3`, the third row's: the commit is
//! refused with every lever (the scan; each row tested from the label's
//! columns by itself; the walk) and in every form (one statement whose own
//! commit validates, as an autocommit statement's does; the first
//! statement of a transaction; one after a write of another label's, where
//! the scan is kept past it, ledger L-2519). A `Far` keyed `k77`, which no
//! row asks for, and a node of another label are admitted.
//!
//! PAST THE TRANSACTION'S CAP of 10,000 restrictions, which an earlier
//! statement of the transaction fills or nearly fills, the clause registers
//! one restriction of `Far` whole, once, whichever row passes the cap: a
//! row answered from the scan, or a walked one, with every lever. The
//! counter of such clauses moves. What it costs: any `Far` another
//! transaction makes or changes meanwhile refuses the commit, the one keyed
//! `k77` that no row asks for as much as the one keyed `k3`; a node of
//! another label is still admitted.
//!
//! One graph per race, as a server holds one for a namespace: the other
//! transaction commits between the statement and the commit.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::parse_statement;
use engram_graph::counters::LABEL_WIDE_RESTRICTIONS_PAST_THE_CAP;
use engram_graph::{Graph, GraphError, GraphTxn, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const STATEMENT: &str = "UNWIND ['k1', 'k2', 'k3', 'k4'] AS v MATCH (f:Far) WHERE f.key = v SET f.hit = 1";

const KEPT: &str = "interp.materialising clause kept one scan of its start's label for its rows";
const KEPT_PAST_WRITES: &str =
    "interp.materialising clause kept one scan of its start's label past its transaction's writes: they touched none of what it reads";
const SCANNED_REGISTERED: &str = "interp.materialising start answered from its clause's scan registered its WHERE's list";
const SCANNED_WHOLE: &str =
    "interp.materialising start answered from its clause's scan registered its label whole: more values than the transaction may register";
const WALKED_WHOLE: &str = "interp.materialising start walked its label and registered its label whole: its WHERE's list \
                            has more values than the transaction may register";
const WHOLE_RECORDED: &str = "graph.a restriction of a label whole recorded past the cap";
const MATCHED: &str = "graph.a restriction matched a concurrently committed node";

/// The phantom a row answered from the scan asks for: the third row's key.
const INTO_A_ROW: &str = "CREATE (:Far {id: 900, key: 'k3'})";
/// A `Far` no row asks for.
const INTO_NO_ROW: &str = "CREATE (:Far {id: 901, key: 'k77'})";
/// A node of another label.
const APART: &str = "CREATE (:Aside {id: 902, key: 'k3'})";

/// How the clause finds its start's candidates.
#[derive(Debug, Clone, Copy)]
enum Lever {
    /// One scan for the clause's rows.
    Scan,
    /// Each row tested from the label's columns by itself.
    PerRow,
    /// Each row walks the label.
    Walk,
}

/// How the statement runs.
#[derive(Debug, Clone, Copy)]
enum Form {
    /// One statement in a transaction of its own, committed after: an
    /// autocommit statement's.
    Autocommit,
    /// The first statement of a transaction.
    Transaction,
    /// After a write of another label's in the same transaction.
    AfterAWrite,
}

/// Two hundred `Far`s keyed `k0` to `k39`, five to a key, and one `Aside`;
/// precision locking on, the clause's candidates found as `lever` says.
fn graph(lever: Lever) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // Past the cap a label is held whole, as it is past the room for the
    // prints of values (ledger L-2770), which this does without filling.
    g.set_restrictions_cap_for_test(10_000);
    for q in [
        "UNWIND range(0, 199) AS i CREATE (:Far {id: i, key: 'k' + toString(i % 40)})",
        "CREATE (:Aside {id: 1, key: 'k0'})",
        "CREATE (:Pad {k: 0})",
    ] {
        let stmt = parse_statement(q).unwrap_or_else(|e| panic!("parse {q}: {e}"));
        run_query(&g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {q}: {e:?}"));
    }
    g.set_precision_locking(true);
    match lever {
        Lever::Scan => {}
        Lever::PerRow => g.set_writer_clause_scan(false),
        Lever::Walk => {
            g.set_writer_clause_scan(false);
            g.set_writer_column_filter(false);
        }
    }
    g
}

/// Run `src` in `txn`, as an autocommit statement where `autocommit`, and
/// hand the transaction back open: with what the statement counted.
fn run_in(g: &Graph, txn: GraphTxn, src: &str, autocommit: bool) -> (GraphTxn, BTreeMap<String, u64>) {
    let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let ((txn, r), c) = engram_observe::with_counters(|| {
        if autocommit {
            g.with_autocommit_txn(txn, || run_query(g, &stmt, BTreeMap::new()))
        } else {
            g.with_txn(txn, || run_query(g, &stmt, BTreeMap::new()))
        }
    });
    r.unwrap_or_else(|e| panic!("run {src} in the transaction: {e:?}"));
    (txn, c)
}

/// Another transaction's write, committed at once.
fn commit_other(g: &Graph, src: &str) {
    let stmt = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}"));
}

/// Commit `txn`: whether it was refused, and what the commit counted.
fn commit(g: &Graph, txn: GraphTxn) -> (bool, BTreeMap<String, u64>) {
    let (r, c) = engram_observe::with_counters(|| g.commit_owned(txn));
    let refused = match r {
        Ok(()) => false,
        Err(GraphError::TxnConflict) => true,
        Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
    };
    (refused, c)
}

fn count(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// The statement in `form` on a fresh graph of `lever`, `other` committed
/// between it and its commit: whether the commit was refused, and what the
/// statement and the commit counted.
fn race(lever: Lever, form: Form, other: &str) -> (bool, BTreeMap<String, u64>, BTreeMap<String, u64>) {
    let g = graph(lever);
    let txn = g.open_txn();
    let (txn, said) = match form {
        Form::Autocommit => run_in(&g, txn, STATEMENT, true),
        Form::Transaction => run_in(&g, txn, STATEMENT, false),
        Form::AfterAWrite => {
            let (txn, _) = run_in(&g, txn, "CREATE (:Aside {id: 2})", false);
            run_in(&g, txn, STATEMENT, false)
        }
    };
    commit_other(&g, other);
    let (refused, committed) = commit(&g, txn);
    (refused, said, committed)
}

const LEVERS: [Lever; 3] = [Lever::Scan, Lever::PerRow, Lever::Walk];
const FORMS: [Form; 3] = [Form::Autocommit, Form::Transaction, Form::AfterAWrite];

/// A `Far` COMMITTED MEANWHILE THAT A LATER ROW ASKS FOR REFUSES THE COMMIT,
/// with every lever and in every form; with the scan, that row was answered
/// from it, and registered by the walk's rule.
#[test]
fn a_far_a_later_row_asks_for_refuses_the_commit_with_every_lever_in_every_form() {
    for lever in LEVERS {
        for form in FORMS {
            let (refused, said, committed) = race(lever, form, INTO_A_ROW);
            assert!(refused, "{lever:?}, {form:?}: the Far keyed k3 was admitted: {said:#?}");
            assert!(count(&committed, MATCHED) >= 1, "{lever:?}, {form:?}: refused by no restriction: {committed:#?}");
            if let Lever::Scan = lever {
                assert_eq!(count(&said, KEPT), 1, "{form:?}: the premise, one scan: {said:#?}");
                assert_eq!(count(&said, SCANNED_REGISTERED), 3, "{form:?}: the three rows after the first: {said:#?}");
                assert_eq!(count(&said, SCANNED_WHOLE), 0, "{form:?}: {said:#?}");
                if let Form::AfterAWrite = form {
                    assert_eq!(count(&said, KEPT_PAST_WRITES), 1, "the scan was kept past the write: {said:#?}");
                }
            }
        }
    }
}

/// A `Far` NO ROW ASKS FOR, AND A NODE OF ANOTHER LABEL, ARE ADMITTED under
/// the cap, with every lever and in every form: the rows register their own
/// values, not the label.
#[test]
fn a_far_no_row_asks_for_and_a_node_of_another_label_are_admitted() {
    for lever in LEVERS {
        for form in FORMS {
            for other in [INTO_NO_ROW, APART] {
                let (refused, said, _) = race(lever, form, other);
                assert!(!refused, "{lever:?}, {form:?}: `{other}` refused the commit: {said:#?}");
            }
        }
    }
}

/// Forty driving keys, `k1` to `k39` and `k0`, each a `Far` key: the rows
/// after the first answered from the scan.
fn forty() -> String {
    let keys: Vec<String> = (1..=40).map(|i| format!("'k{}'", i % 40)).collect();
    format!("UNWIND [{}] AS v MATCH (f:Far) WHERE f.key = v SET f.hit = 1", keys.join(", "))
}

/// The cap filled by an earlier statement, one restriction a row: past it
/// by one, so no room is left.
const FILL_FULL: &str = "UNWIND range(1, 10001) AS x MATCH (p:Pad {k: x}) SET p.seen = 1";
/// The cap nearly filled: ten restrictions' room, fewer than the forty rows
/// ask for, more than the first row's one.
const FILL_NEAR: &str = "UNWIND range(1, 9990) AS x MATCH (p:Pad {k: x}) SET p.seen = 1";

/// Which row of the clause holds the label whole past the cap.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Holder {
    /// A row answered from the scan.
    Scanned,
    /// A walked row: the first, which builds the scan, or every row where
    /// none is kept.
    Walked,
}

/// PAST THE CAP THE CLAUSE REGISTERS THE LABEL WHOLE, once, whichever of
/// its rows passes the cap: one answered from the scan, where the
/// transaction has room for the first row's value and not for every row's;
/// the first, walked, row where it has none, and the scanned rows after it
/// register nothing more; and a walked row with each lever that keeps no
/// scan. The counter of such clauses moves. A `Far` committed meanwhile
/// refuses the commit whether a row asks for it or not; a node of another
/// label is admitted.
#[test]
fn past_the_cap_the_clause_registers_the_label_whole() {
    let statement = forty();
    for (lever, fill, holder) in [
        (Lever::Scan, FILL_NEAR, Holder::Scanned),
        (Lever::Scan, FILL_FULL, Holder::Walked),
        (Lever::PerRow, FILL_FULL, Holder::Walked),
        (Lever::Walk, FILL_FULL, Holder::Walked),
    ] {
        for (other, refused_too) in [(INTO_A_ROW, true), (INTO_NO_ROW, true), (APART, false)] {
            let what = format!("{lever:?}, {holder:?} holds it, `{other}`");
            let g = graph(lever);
            let (txn, _) = run_in(&g, g.open_txn(), fill, false);
            let before = LABEL_WIDE_RESTRICTIONS_PAST_THE_CAP.load(Relaxed);
            let (txn, said) = run_in(&g, txn, &statement, false);
            let moved = LABEL_WIDE_RESTRICTIONS_PAST_THE_CAP.load(Relaxed) - before;
            let (scanned, walked) = (count(&said, SCANNED_WHOLE), count(&said, WALKED_WHOLE));
            match holder {
                Holder::Scanned => assert_eq!((scanned, walked), (1, 0), "{what}: {said:#?}"),
                Holder::Walked => assert_eq!((scanned, walked), (0, 1), "{what}: {said:#?}"),
            }
            assert_eq!(count(&said, WHOLE_RECORDED), 1, "{what}: once for the clause: {said:#?}");
            assert!(moved >= 1, "{what}: the counter of clauses that registered a label whole did not move");
            if let Lever::Scan = lever {
                assert_eq!(count(&said, KEPT), 1, "{what}: the premise, one scan: {said:#?}");
                // The rows the room was left for registered their values,
                // the first by its walk; none after the label was held.
                let own = count(&said, SCANNED_REGISTERED);
                match holder {
                    Holder::Scanned => assert!((1..39).contains(&own), "{what}: {own} scanned rows registered: {said:#?}"),
                    Holder::Walked => assert_eq!(own, 0, "{what}: {said:#?}"),
                }
            }
            commit_other(&g, other);
            let (refused, committed) = commit(&g, txn);
            assert_eq!(refused, refused_too, "{what}: {committed:#?}");
        }
    }
}
