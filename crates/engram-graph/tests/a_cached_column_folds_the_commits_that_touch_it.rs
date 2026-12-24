//! A cached property column is brought up to date past the commits that touch
//! it, instead of retired (ledger L-2217).
//!
//! On a loaded server an application adds NewsArticles and writes their counters all
//! day, and every one of those commits retired every Basin column: the
//! rederive count walked 208,906 records again each time, 8.9 s against
//! Neo4j's 279 ms, where the column served from the cache answers in 20 ms. A
//! commit that touches a cached column now notes the nodes it changed, and the
//! next serve reads those again into the column.
//!
//! Every answer here is held to a twin graph with the cache off, which takes
//! the same writes and gathers every column afresh: the fold must answer
//! exactly as a walk does, through every kind of write that can move a
//! column — a property set, removed and nulled, a node created, deleted,
//! labelled and unlabelled, a MERGE, a FOREACH, a batch — and through a
//! transaction's snapshot.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SERVED: &str = "graph.property column served";
const KEPT: &str = "graph.property column kept";
const RETIRED: &str = "graph.property column retired by a commit";
const NOTED: &str = "graph.property column delta noted";
const FOLDED: &str = "graph.property column folded its pending delta";
const PAST_BOUND: &str = "graph.property column retired past the fold bound";

const MEMBERS: i64 = 4_000;

/// The rederive count's shape: a presence column (`q`, absent on a fifth)
/// and a value column (`p`).
const COUNT: &str = "MATCH (a:A) WHERE a.q IS NULL AND coalesce(a.p, 0) >= 3 RETURN count(a) AS n";
/// A value column summed, and a presence column counted.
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

fn count_of(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// 4,000 :A, `p` = i % 5 on all but every ninth, `q` on all but every fifth;
/// 500 :B with `p` and `q`, for the label added. `cache`: the column cache on
/// with the re-stamp (the subject), or off (the oracle).
fn corpus(cache: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    if cache {
        g.set_prop_column_restamp(true);
    } else {
        g.set_prop_column_budget(0);
    }
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:A {{i: i, p: CASE WHEN i % 9 = 0 THEN null ELSE i % 5 END, \
             q: CASE WHEN i % 5 = 1 THEN null ELSE 'x' END}})",
            MEMBERS - 1
        ),
    );
    run(&g, "UNWIND range(0, 499) AS i CREATE (:B {i: i, p: 4})");
    g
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

/// Every write that can move a column, in turn: the subject's columns are
/// folded, never gathered again, and answer as the oracle's walk does.
#[test]
fn every_write_that_moves_a_column_is_folded_and_answers_as_a_walk() {
    let g = corpus(true);
    let oracle = corpus(false);
    let (_, _, c) = answers(&g);
    assert!(count_of(&c, KEPT) >= 3, "the corpus's columns were not kept: {c:#?}");
    let (_, _, c) = answers(&g);
    assert!(count_of(&c, SERVED) >= 3 && count_of(&c, KEPT) == 0, "not served from the cache: {c:#?}");

    let writes = [
        "MATCH (a:A {i: 7}) SET a.p = 4",
        "MATCH (a:A {i: 11}) SET a.q = 'y'",
        "MATCH (a:A {i: 12}) REMOVE a.q",
        "MATCH (a:A {i: 16}) SET a.p = null",
        "CREATE (:A {i: 100001, p: 3})",
        "CREATE (:A {i: 100002, p: 4, q: 'z'})",
        "MATCH (a:A {i: 13}) DETACH DELETE a",
        "MATCH (b:B {i: 3}) SET b:A",
        "MATCH (a:A {i: 14}) REMOVE a:A",
        "MERGE (a:A {i: 100003}) ON CREATE SET a.p = 4",
        "MATCH (a:A) WHERE a.i IN [50, 51] FOREACH (x IN [1] | SET a.p = 5)",
        "UNWIND range(20, 40) AS k MATCH (a:A {i: k}) SET a.p = 9, a.q = null",
        "MATCH (a:A {i: 61}) SET a.p = 4.5",
    ];
    for w in writes {
        let wc = commit(&g, w);
        commit(&oracle, w);
        assert!(count_of(&wc, NOTED) >= 1, "`{w}` noted no delta on the columns it touched: {wc:#?}");
        let (count, sum, c) = answers(&g);
        let (want_count, want_sum, _) = answers(&oracle);
        assert_eq!(count, want_count, "after `{w}`: the count answered apart from a walk");
        assert_eq!(sum, want_sum, "after `{w}`: the sum answered apart from a walk");
        assert!(count_of(&c, FOLDED) >= 1, "after `{w}`: nothing was folded: {c:#?}");
        assert_eq!(count_of(&c, KEPT), 0, "after `{w}`: a column was gathered again: {c:#?}");
        assert_eq!(count_of(&c, RETIRED), 0, "after `{w}`: a column was retired: {c:#?}");
    }

    // A commit that touches neither the label nor the properties is stepped
    // past, folding nothing.
    let wc = commit(&g, "CREATE (:Other {p: 1})");
    commit(&oracle, "CREATE (:Other {p: 1})");
    let (count, sum, c) = answers(&g);
    let (want_count, want_sum, _) = answers(&oracle);
    assert_eq!((count, sum), (want_count, want_sum));
    assert_eq!(count_of(&c, KEPT), 0, "{c:#?} after {wc:#?}");
}

/// Past an eighth of the label pending, the column retires and the next read
/// walks the label again, answering as the oracle does.
#[test]
fn a_delta_past_an_eighth_of_the_label_retires_the_column() {
    let g = corpus(true);
    let oracle = corpus(false);
    answers(&g);
    answers(&g);
    let w = format!("MATCH (a:A) WHERE a.i < {} SET a.p = 9", MEMBERS / 8 + 10);
    let wc = commit(&g, &w);
    commit(&oracle, &w);
    assert!(count_of(&wc, PAST_BOUND) >= 1, "{wc:#?}");
    let (count, sum, c) = answers(&g);
    let (want_count, want_sum, _) = answers(&oracle);
    assert_eq!((count, sum), (want_count, want_sum));
    assert!(count_of(&c, KEPT) >= 1, "the retired column was not gathered again: {c:#?}");
}

// fold-lever begin
/// The control: with the fold off, a commit that touches the column retires
/// it, and the next read gathers it again.
#[test]
fn with_the_fold_off_a_touching_commit_retires_the_column() {
    let g = corpus(true);
    g.set_prop_column_fold(false);
    answers(&g);
    answers(&g);
    let wc = commit(&g, "MATCH (a:A {i: 7}) SET a.p = 4");
    assert_eq!(count_of(&wc, NOTED), 0);
    let (_, _, c) = answers(&g);
    assert!(count_of(&c, RETIRED) >= 1, "{c:#?}");
    assert!(count_of(&c, KEPT) >= 1, "{c:#?}");
}
// fold-lever end

/// A transaction that has written nothing reads its snapshot. Once a commit
/// has touched a cached column the graph no longer stands at the snapshot
/// (`Graph::stands_at`), so the transaction's session answers it from a view
/// of the snapshot (`Graph::view_at_snapshot`), as it did when the commit
/// retired the column. The view answers as the graph stood, the graph
/// answers from the folded column, and neither read moves the other's.
#[test]
fn a_transactions_snapshot_is_read_from_its_view_not_from_the_folded_column() {
    let g = std::sync::Arc::new(corpus(true));
    let oracle = corpus(false);
    answers(&g);
    answers(&g);
    let before = run(&g, COUNT);
    let (txn, at) = g.open_txn_at();
    assert!(g.stands_at(&at), "nothing has committed since the snapshot");

    // Five members gain what the count counts.
    let w = "MATCH (a:A) WHERE a.i IN [1, 6, 21, 26, 31] SET a.p = 4";
    let wc = commit(&g, w);
    commit(&oracle, w);
    assert!(count_of(&wc, NOTED) >= 1, "{wc:#?}");
    assert!(!g.stands_at(&at), "a commit that folds onto a column leaves the graph standing at the snapshot");

    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
    assert_eq!(run(&view, COUNT), before, "the view at the snapshot read the commit after it");
    let (after, c) = traced(&g, COUNT);
    assert_eq!(after, run(&oracle, COUNT));
    assert_ne!(after, before, "the write moved nothing the count reads");
    assert!(count_of(&c, FOLDED) >= 1, "{c:#?}");
    assert_eq!(count_of(&c, KEPT), 0, "{c:#?}");
    assert_eq!(run(&view, COUNT), before, "the view read the graph's folded column");
    assert_eq!(run(&g, COUNT), after, "the view's read moved the graph's column");
    drop(view);
    drop(hold);
    drop(txn);
}

/// A direct write, outside any transaction, is answered as a walk answers
/// it: it notes no delta, and the column it touched is not served stale.
#[test]
fn a_direct_write_is_answered_as_a_walk_answers_it() {
    let g = corpus(true);
    let oracle = corpus(false);
    answers(&g);
    answers(&g);
    for w in ["MATCH (a:A {i: 7}) SET a.p = 4", "CREATE (:A {i: 100001, p: 3})"] {
        run(&g, w);
        run(&oracle, w);
        let (count, sum, _) = answers(&g);
        let (want_count, want_sum, _) = answers(&oracle);
        assert_eq!((count, sum), (want_count, want_sum), "after the direct `{w}`");
    }
}
