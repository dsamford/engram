#![allow(clippy::disallowed_methods)]
//! A transaction's `COMMIT` under a write scope that narrowed after its
//! writes decides them again (remediation plan M1), and decides them from
//! the writes themselves (L-1163): what the buffered node and relationship
//! records change against the same records at the transaction's snapshot.
//! Nothing is noted while the writes are made, so a transaction that nothing
//! asked to keep a record is decided as fully as any other, and what is
//! decided is what the `COMMIT` publishes — the net effect of its writes.

use std::collections::BTreeSet;

use engram_cypher::parse_statement;
use engram_graph::{Graph, GraphError, GraphTxn, Visibility, WriteScope, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn set(xs: &[&str]) -> BTreeSet<String> {
    xs.iter().map(|s| s.to_string()).collect()
}

fn hide(xs: &[&str]) -> Visibility {
    Visibility { only: None, hidden: set(xs) }
}

fn only(xs: &[&str]) -> Visibility {
    Visibility { only: Some(set(xs)), hidden: BTreeSet::new() }
}

/// A scope hiding `labels` and `types` and denying `props`, with DELETE or
/// without.
fn scope(labels: &[&str], types: &[&str], props: &[&str], may_delete: bool) -> WriteScope {
    WriteScope { labels: hide(labels), types: hide(types), denied_props: set(props), may_delete }
}

fn run(g: &Graph, q: &str) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_query(g, &parsed, Default::default()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// `qs`, run in one transaction on `g` that is left open: no write scope is
/// installed while they run, and nothing asks it to keep anything.
fn written(g: &Graph, qs: &[&str]) -> GraphTxn {
    let mut txn = g.open_txn();
    for q in qs {
        let (t, ()) = g.with_txn(txn, || run(g, q));
        txn = t;
    }
    txn
}

/// What the commit's re-check under `w` answers: `Ok`, or the refusal's
/// message, which must be the choke point's `Forbidden`.
fn decided(g: &Graph, txn: &GraphTxn, w: &WriteScope) -> Result<(), String> {
    match g.recheck_writes(txn, Some(w)) {
        Ok(()) => Ok(()),
        Err(GraphError::Forbidden(m)) => Err(m),
        Err(e) => panic!("refused, but not as Forbidden: {e:?}"),
    }
}

fn count(g: &Graph, label: &str) -> i64 {
    let parsed = parse_statement(&format!("MATCH (n:{label}) RETURN count(n)")).expect("parses");
    match run_query(g, &parsed, Default::default()).expect("count").rows[0][0] {
        engram_cypher::Value::Int(n) => n,
        ref v => panic!("{v:?}"),
    }
}

/// Every kind of write one transaction makes — a property set, a label
/// added, a relationship and a node created, a node and a relationship
/// deleted — is decided again at its `COMMIT` by what it changed. A scope
/// narrowed on a label, type or property it never changed admits it; one
/// narrowed on anything it did change refuses it, naming that label, type
/// or property as the write choke point names it — though nothing asked the
/// transaction to keep a record of its writes while it made them.
#[test]
fn a_transaction_whose_grants_narrow_between_its_write_and_its_commit_is_refused_at_commit_by_name() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Base {k: 1}), (:Gone), (:Ends)-[:OLD {v: 1}]->(:Ends)");
    let txn = written(
        &g,
        &[
            "MATCH (b:Base) SET b.k = 2, b:Tagged CREATE (b)-[:TOWS {w: 1}]->(:Fresh {p: 1})",
            "MATCH (g:Gone) DELETE g",
            "MATCH ()-[r:OLD]->() DELETE r",
        ],
    );
    // Narrowed on nothing the transaction changed: admitted.
    for w in [
        scope(&["Untouched"], &["IGNORED"], &["never"], true),
        scope(&["Ends"], &[], &["v"], true),
        WriteScope { labels: only(&["Base", "Fresh", "Gone"]), ..WriteScope::default() },
    ] {
        assert_eq!(decided(&g, &txn, &w), Ok(()), "a scope narrowed on nothing the transaction changed: {w:?}");
    }
    // Narrowed on what it changed: refused by name.
    for (w, named) in [
        (scope(&["Fresh"], &[], &[], true), "`Fresh`"),
        (scope(&["Tagged"], &[], &[], true), "`Tagged`"),
        (scope(&["Base"], &[], &[], true), "`Base`"),
        (scope(&["Gone"], &[], &[], true), "`Gone`"),
        (scope(&[], &["TOWS"], &[], true), "`TOWS`"),
        (scope(&[], &["OLD"], &[], true), "`OLD`"),
        (scope(&[], &[], &["p"], true), "`p`"),
        (scope(&[], &[], &["k"], true), "`k`"),
        (scope(&[], &[], &["w"], true), "`w`"),
        (scope(&[], &[], &[], false), "may not delete"),
        (WriteScope { labels: only(&["Base", "Tagged"]), ..WriteScope::default() }, "`Fresh`"),
    ] {
        match decided(&g, &txn, &w) {
            Ok(()) => panic!("a scope narrowed on {named}, which the transaction changed, admitted it: {w:?}"),
            Err(m) => assert!(m.contains(named), "the refusal names {named}: {m}"),
        }
    }
    // A scope that restricts nothing reads nothing, and admits everything.
    assert_eq!(decided(&g, &txn, &WriteScope::unrestricted()), Ok(()));
    // The control: the same transaction, committed, published all of it.
    g.commit_owned(txn).expect("commits");
    assert_eq!((count(&g, "Fresh"), count(&g, "Tagged"), count(&g, "Gone")), (1, 1, 0));
}

/// What a `COMMIT` decides again is what it publishes: a label a transaction
/// added and removed again, a property it set back to the value it had, and
/// a node it created and deleted again are no change, and a scope narrowed
/// on them since refuses none of it. Its other writes are still decided.
#[test]
fn what_a_transaction_undid_before_its_commit_is_not_decided_again() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Base {k: 1})");
    let txn = written(
        &g,
        &[
            "MATCH (b:Base) SET b:Temp, b.k = 5",
            "MATCH (b:Base) REMOVE b:Temp SET b.k = 1",
            "CREATE (:Ephemeral {e: 1})",
            "MATCH (e:Ephemeral) DELETE e",
            "CREATE (:Kept)",
        ],
    );
    assert_eq!(
        decided(&g, &txn, &scope(&["Temp", "Ephemeral"], &[], &["k", "e"], true)),
        Ok(()),
        "a scope narrowed on what the transaction undid refused it"
    );
    match decided(&g, &txn, &scope(&["Kept"], &[], &[], true)) {
        Ok(()) => panic!("a scope narrowed on a label the transaction still writes admitted it"),
        Err(m) => assert!(m.contains("`Kept`"), "{m}"),
    }
}

/// An explicit write the scope would refuse is the scope's to refuse at the
/// `COMMIT` however the scope narrowed: to fewer labels it may write (`only`)
/// as well as by a label it denies, and a node relabelled from one it may
/// write to one it may not is refused for what it would be left.
#[test]
fn a_node_relabelled_into_a_label_the_scope_no_longer_writes_is_refused_for_what_it_would_be_left() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Draft {n: 1})");
    let txn = written(&g, &["MATCH (d:Draft) REMOVE d:Draft SET d:Published"]);
    let w = WriteScope { labels: only(&["Draft"]), ..WriteScope::default() };
    match decided(&g, &txn, &w) {
        Ok(()) => panic!("a node relabelled out of the only label the scope writes was admitted"),
        Err(m) => assert!(m.contains("`Published`"), "the refusal names what the node would be left: {m}"),
    }
    let w = WriteScope { labels: only(&["Draft", "Published"]), ..WriteScope::default() };
    assert_eq!(decided(&g, &txn, &w), Ok(()), "a scope that writes both labels");
}

/// The counter of the records a `COMMIT`'s re-check decoded whole.
const WHOLE: &str = "graph.records decoded whole to decide a commit again";

/// The counter of the buffered records a `COMMIT`'s re-check decided.
const DECIDED: &str = "graph.buffered records decided again at a commit";

/// A scope that denies no property decides a `COMMIT` from the labels and
/// types it asks about alone (ledger L-1606). Each buffered record and its
/// version at the snapshot were decoded whole, every property copied out,
/// whatever the scope asked: 0.6–1.7 µs a record, 11–20% of a transaction of
/// 10,000 nodes whose grants changed (a local run). Only a scope that denies a
/// property reads the properties a write changed. A record is still walked
/// whole, with the decoder's checks, so a corrupt one is refused as before.
///
/// Both ways: scopes narrowed on labels, types and DELETE decide every record
/// and decode none whole, admitting or refusing by name as before; one that
/// denies a property decodes them.
#[test]
fn a_scope_that_denies_no_property_decides_a_commit_without_decoding_a_record_whole() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Base {k: 1, a: 1, b: 2}), (:Gone {c: 3}), (:Ends)-[:OLD {v: 1}]->(:Ends)");
    let txn = written(
        &g,
        &[
            "MATCH (b:Base) SET b.k = 2, b:Tagged CREATE (b)-[:TOWS {w: 1}]->(:Fresh {p: 1})",
            "MATCH (g:Gone) DELETE g",
            "MATCH ()-[r:OLD]->() DELETE r",
        ],
    );
    let traced = |w: &WriteScope| {
        let (answer, trace) = engram_observe::with_trace(|| decided(&g, &txn, w));
        let counter = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
        (answer, counter(DECIDED), counter(WHOLE))
    };
    for (w, refused) in [
        (scope(&["Untouched"], &["IGNORED"], &[], true), None),
        (WriteScope { labels: only(&["Base", "Fresh", "Gone"]), ..WriteScope::default() }, None),
        (scope(&["Fresh"], &[], &[], true), Some("`Fresh`")),
        (scope(&[], &["TOWS"], &[], true), Some("`TOWS`")),
        (scope(&[], &[], &[], false), Some("may not delete")),
    ] {
        let (answer, decided, whole) = traced(&w);
        match (answer, refused) {
            (Ok(()), None) => {}
            (Err(m), Some(named)) => assert!(m.contains(named), "the refusal names {named}: {m}"),
            (answer, _) => panic!("{w:?} answered {answer:?}, where {refused:?} was its answer before"),
        }
        assert!(decided >= 1, "{w:?} decided no buffered record");
        assert_eq!(whole, 0, "{w:?}, which denies no property, decoded {whole} records whole to decide {decided}");
    }
    let (answer, decided, whole) = traced(&scope(&[], &[], &["never"], true));
    assert_eq!(answer, Ok(()), "a property the transaction never wrote");
    assert!(decided >= 1 && whole >= 1, "a scope denying a property decoded {whole} records whole for {decided}");
}
