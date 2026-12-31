//! A cached property column folds a property write from what its commit wrote,
//! and reads no record for it (ledger L-2340).
//!
//! On a loaded server an application's chit sweep over 738,000 brambles
//! (records of 330 KB on average) ran 1 to 60 s against Neo4j's 140 ms. Each
//! chit renewal noted its bramble on the sweep's columns, and the next fold
//! re-read every noted execution, opening its record whole. Renewals landed
//! while the folds read; a column with a note still pending after them was not
//! served, and the read walked the label. A commit now takes, from its own
//! buffer just before it commits, the property each noted node's record holds,
//! and a fold decodes those bytes as a read of the record would have.
//!
//! Every answer here is held to a twin graph with the cache off, which takes
//! the same writes and walks every column afresh. The cases the security
//! session's review asked for are pinned: two writes of a property in one
//! transaction, a write then a REMOVE, a rollback, a statement that fails
//! inside a transaction that commits, a value past the carry's cap, writes
//! landing while reads fold, and an ENCRYPT between a write and its fold. That
//! a carry enters no column under another coordinate's key view is asked of the
//! column itself, in `src/carried_view_tests.rs`.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use engram_crypto::column::Mode;
use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase, Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::{AtRest, Store};

const SERVED: &str = "graph.property column served";
const KEPT: &str = "graph.property column kept";
const NOTED: &str = "graph.property column delta noted";
const FOLDED: &str = "graph.property column folded its pending delta";
const FROM_WRITES: &str = "graph.property column folded nodes from what their commits left";
const BY_READING: &str = "graph.property column folded nodes by reading them";
const CARRIED: &str = "graph.commit carried properties to the cached columns it notes";

const MEMBERS: i64 = 2_000;

/// A value column (`p`) summed and filtered, a presence column (`q`) counted.
const COUNT: &str = "MATCH (a:A) WHERE a.q IS NULL AND coalesce(a.p, 0) >= 3 RETURN count(a) AS n";
const SUM: &str = "MATCH (a:A) RETURN sum(a.p) AS s, count(a.q) AS q";

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run {src}: {e:?}"))
        .rows
}

fn traced(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (r, t) = engram_observe::with_trace(|| run(g, src));
    (r, t.counters().clone())
}

/// A write as the server runs it: a statement in a transaction of its own.
fn commit(g: &Graph, src: &str) -> BTreeMap<String, u64> {
    let (_, t) = engram_observe::with_trace(|| {
        g.begin_txn().expect("begin");
        run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
            .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
        g.commit_txn().expect("commit");
    });
    t.counters().clone()
}

/// Several statements in one transaction, then a commit.
fn commit_all(g: &Graph, srcs: &[&str]) -> BTreeMap<String, u64> {
    let (_, t) = engram_observe::with_trace(|| {
        g.begin_txn().expect("begin");
        for src in srcs {
            run_stmt(g, &parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}")), BTreeMap::new())
                .unwrap_or_else(|e| panic!("run {src}: {e:?}"));
        }
        g.commit_txn().expect("commit");
    });
    t.counters().clone()
}

fn count_of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 2,000 :A, `p` = i % 5 on all but every ninth, `q` on all but every fifth,
/// and `w`, 8 KB a node, which no statement here reads: what a fold that
/// reads a record opens with it.
fn corpus_on(g: Graph, cache: bool) -> Graph {
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:A {{i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
             q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END, \
             w: reduce(s = '', k IN range(1, 512) | s + 'sixteen bytes ..')}})",
            MEMBERS - 1
        ),
    );
    g
}

fn corpus(cache: bool) -> Graph {
    corpus_on(Graph::new(Store::new(), Realm(1), Namespace(1)), cache)
}

type Rows = Vec<Vec<Value>>;

fn answers(g: &Graph) -> (Rows, Rows, BTreeMap<String, u64>) {
    let (count, mut c) = traced(g, COUNT);
    let (sum, c2) = traced(g, SUM);
    for (k, v) in c2 {
        *c.entry(k).or_default() += v;
    }
    (count, sum, c)
}

/// The subject warmed: its columns kept, then served.
fn warmed(g: &Graph) {
    let (_, _, c) = answers(g);
    assert!(count_of(&c, KEPT) >= 2, "the corpus's columns were not kept: {c:#?}");
    let (_, _, c) = answers(g);
    assert!(count_of(&c, SERVED) >= 2 && count_of(&c, KEPT) == 0, "not served from the cache: {c:#?}");
}

fn agree(g: &Graph, oracle: &Graph, what: &str) -> BTreeMap<String, u64> {
    let (count, sum, c) = answers(g);
    let (want_count, want_sum, _) = answers(oracle);
    assert_eq!(count, want_count, "after {what}: the count answered apart from a walk");
    assert_eq!(sum, want_sum, "after {what}: the sum answered apart from a walk");
    c
}

/// A property write, set, nulled or removed, and a node deleted: each folded
/// from what its commit wrote, no record read, and answered as a walk.
#[test]
fn a_property_write_is_folded_from_what_its_commit_wrote() {
    let g = corpus(true);
    let oracle = corpus(false);
    warmed(&g);
    for w in [
        "MATCH (a:A {i: 7}) SET a.p = 4",
        "MATCH (a:A {i: 11}) SET a.q = 'y'",
        "MATCH (a:A {i: 12}) REMOVE a.q",
        "MATCH (a:A {i: 16}) SET a.p = null",
        "UNWIND range(20, 40) AS k MATCH (a:A {i: k}) SET a.p = 9, a.q = null",
        "MATCH (a:A {i: 61}) SET a.p = 4.5",
        "MATCH (a:A) WHERE a.i IN [50, 51] FOREACH (x IN [1] | SET a.p = 5)",
    ] {
        let wc = commit(&g, w);
        commit(&oracle, w);
        assert!(count_of(&wc, NOTED) >= 1 && count_of(&wc, CARRIED) >= 1, "`{w}`: {wc:#?}");
        let c = agree(&g, &oracle, w);
        assert!(count_of(&c, FOLDED) >= 1, "after `{w}`: nothing was folded: {c:#?}");
        assert!(count_of(&c, FROM_WRITES) >= 1, "after `{w}`: nothing folded from what it wrote: {c:#?}");
        assert_eq!(count_of(&c, BY_READING), 0, "after `{w}`: a fold read a record: {c:#?}");
        assert_eq!(count_of(&c, KEPT), 0, "after `{w}`: a column was gathered again: {c:#?}");
    }
    // A node created and one deleted fold too, and answer as a walk; a new
    // node without `q` is read for it, as a membership is.
    for w in ["CREATE (:A {i: 100001, p: 3, q: 'z'})", "MATCH (a:A {i: 13}) DETACH DELETE a", "MATCH (a:A {i: 14}) REMOVE a:A"] {
        commit(&g, w);
        commit(&oracle, w);
        let c = agree(&g, &oracle, w);
        assert_eq!(count_of(&c, KEPT), 0, "after `{w}`: a column was gathered again: {c:#?}");
    }
}

/// Two writes of a property in one transaction: the column holds the second.
#[test]
fn twice_in_one_transaction_the_column_holds_the_second_write() {
    let g = corpus(true);
    let oracle = corpus(false);
    warmed(&g);
    let w = ["MATCH (a:A) WHERE a.i < 10 SET a.p = 100", "MATCH (a:A) WHERE a.i < 10 SET a.p = 200"];
    commit_all(&g, &w);
    commit_all(&oracle, &w);
    let c = agree(&g, &oracle, "two SETs in one transaction");
    assert!(count_of(&c, FROM_WRITES) >= 10, "{c:#?}");
    assert_eq!(
        run(&g, "MATCH (a:A) WHERE a.i < 10 RETURN collect(DISTINCT a.p) AS ps"),
        vec![vec![Value::List(Arc::new(vec![Value::Int(200)]))]]
    );
}

/// A write and a REMOVE in one transaction: absent.
#[test]
fn a_set_then_a_remove_in_one_transaction_is_absent() {
    let g = corpus(true);
    let oracle = corpus(false);
    warmed(&g);
    let w = ["MATCH (a:A) WHERE a.i < 10 SET a.q = 'set'", "MATCH (a:A) WHERE a.i < 10 REMOVE a.q"];
    commit_all(&g, &w);
    commit_all(&oracle, &w);
    let c = agree(&g, &oracle, "a SET then a REMOVE");
    assert!(count_of(&c, FROM_WRITES) >= 10, "{c:#?}");
}

/// A write rolled back notes nothing, and the column answers as before.
#[test]
fn a_rolled_back_write_notes_nothing() {
    let g = corpus(true);
    let oracle = corpus(false);
    warmed(&g);
    let (_, t) = engram_observe::with_trace(|| {
        g.begin_txn().expect("begin");
        run_stmt(&g, &parse_any("MATCH (a:A) WHERE a.i < 10 SET a.p = 77").expect("parse"), BTreeMap::new())
            .expect("run");
        g.rollback_txn();
    });
    let t = t.counters().clone();
    assert_eq!(count_of(&t, NOTED), 0, "{t:#?}");
    assert_eq!(count_of(&t, CARRIED), 0, "{t:#?}");
    let c = agree(&g, &oracle, "a rollback");
    assert_eq!(count_of(&c, FOLDED), 0, "{c:#?}");
}

/// A statement that fails inside a transaction, which then commits (or is
/// refused its commit): the subject answers as the oracle that ran the same.
#[test]
fn a_statement_failing_inside_a_transaction_answers_as_a_walk() {
    let g = corpus(true);
    let oracle = corpus(false);
    warmed(&g);
    let mut outcomes = Vec::new();
    for graph in [&g, &oracle] {
        graph.begin_txn().expect("begin");
        run_stmt(graph, &parse_any("MATCH (a:A) WHERE a.i < 5 SET a.p = 50").expect("parse"), BTreeMap::new())
            .expect("the first statement");
        let failed = run_stmt(
            graph,
            &parse_any("MATCH (a:A) WHERE a.i >= 5 AND a.i < 10 SET a.p = 999 RETURN 1 / 0 AS x").expect("parse"),
            BTreeMap::new(),
        );
        assert!(failed.is_err(), "the second statement was to fail");
        let committed = graph.commit_txn();
        if committed.is_err() {
            graph.rollback_txn();
        }
        outcomes.push(committed.is_ok());
    }
    assert_eq!(outcomes[0], outcomes[1], "the subject and the oracle disagree on the commit");
    agree(&g, &oracle, "a statement that failed inside a transaction");
}

/// A value past the carry's cap is not carried: its fold reads the node.
#[test]
fn a_value_past_the_cap_is_read_again() {
    let g = corpus(true);
    let oracle = corpus(false);
    warmed(&g);
    let w = "MATCH (a:A) WHERE a.i < 4 SET a.q = reduce(s = '', k IN range(1, 40) | s + 'ten bytes.')";
    commit(&g, w);
    commit(&oracle, w);
    let c = agree(&g, &oracle, w);
    assert!(count_of(&c, BY_READING) >= 4, "{c:#?}");
}

/// Writes landing while reads fold, as an application's chit renewals land
/// beside its sweep: each read folds what was noted and is served; once the
/// writes stop, the subject answers as the oracle that took the same writes.
#[test]
fn writes_landing_while_reads_fold_are_folded_not_walked() {
    let g = Arc::new(corpus(true));
    let oracle = corpus(false);
    warmed(&g);
    let stop = AtomicBool::new(false);
    let written = std::sync::Mutex::new(Vec::new());
    let mut walked = 0;
    let mut from_writes = 0;
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut k = 0i64;
            while !stop.load(Ordering::Relaxed) {
                let w = format!("MATCH (a:A {{i: {}}}) SET a.p = {}", (k * 37) % MEMBERS, k % 7);
                commit(&g, &w);
                written.lock().expect("the log").push(w);
                k += 1;
                // A trickle, as renewals are, not a commit back to back.
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        for _ in 0..40 {
            let (_, _, c) = answers(&g);
            walked += count_of(&c, KEPT);
            from_writes += count_of(&c, FROM_WRITES);
        }
        stop.store(true, Ordering::Relaxed);
    });
    for w in written.lock().expect("the log").iter() {
        commit(&oracle, w);
    }
    agree(&g, &oracle, "writes beside the reads");
    assert!(from_writes >= 1, "no read folded what the writes left");
    assert!(walked <= 4, "the reads walked the label {walked} times beside the writes");
}

/// An ENCRYPT landing between a write and its fold: no column of the
/// property is kept, and nothing is folded from what the write carried.
#[test]
fn an_encrypt_between_a_write_and_its_fold_keeps_no_carry() {
    let rng = Arc::new(SystemKeyRng::new());
    let ring = Arc::new(KeyRing::new(
        Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
        Arc::new(MemoryKeyTable::new()),
        rng,
        KeyRingConfig::default(),
    ));
    let g = corpus_on(
        Graph::new(Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1))), Realm(1), Namespace(1)),
        true,
    );
    warmed(&g);
    let wc = commit(&g, "MATCH (a:A) WHERE a.i < 10 SET a.q = 'secret'");
    assert!(count_of(&wc, CARRIED) >= 1, "{wc:#?}");
    ring.provision(Realm(1), 1).expect("tenant key");
    let key = ring.create_column_key(Realm(1), 1).expect("column key");
    let mut cat = ColumnCatalog::default();
    cat.columns.insert(
        "q".to_string(),
        ColumnDef {
            mode: Mode::Randomized,
            keys: vec![key],
            audit_reads: false,
            state: ColumnPhase::Active,
        },
    );
    g.set_columns(cat).expect("encrypt `q`");
    assert!(
        !g.cached_prop_columns().iter().any(|(l, p, _)| l == "A" && p == "q"),
        "a column of the encrypted property is still cached: {:?}",
        g.cached_prop_columns()
    );
    // Asked by a session that may read it, or the statement is refused before it asks for a column.
    let may = ColumnGrants { decrypt: ["q".to_string()].into_iter().collect(), search: Default::default() };
    let written = "MATCH (a:A) WHERE a.i < 10 RETURN a.i AS i, a.q AS q ORDER BY i";
    let ((values, t), _) = g.with_columns(&may, || traced(&g, written)).expect("keys");
    let secret = |i| vec![Value::Int(i), Value::Str("secret".into())];
    assert_eq!(values, (0..10).map(secret).collect::<Vec<_>>(), "what was written, read by who may");
    assert_eq!(count_of(&t, FROM_WRITES), 0, "a carry of the encrypted property was folded: {t:#?}");
    let ((sum, t), _) = g.with_columns(&may, || traced(&g, SUM)).expect("keys");
    assert_eq!(count_of(&t, FROM_WRITES), 0, "a carry of the encrypted property was folded: {t:#?}");

    // The control: with no ENCRYPT between, the same question folds the ten, and answers the same.
    let clear = corpus(true);
    warmed(&clear);
    commit(&clear, "MATCH (a:A) WHERE a.i < 10 SET a.q = 'secret'");
    let (want, t) = traced(&clear, SUM);
    assert!(count_of(&t, FROM_WRITES) >= 10, "the control: nothing was carried to fold: {t:#?}");
    assert_eq!(sum, want, "an ENCRYPT changed what a session that may read it is answered");
}
