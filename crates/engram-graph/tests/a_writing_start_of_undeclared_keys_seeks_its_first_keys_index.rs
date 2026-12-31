//! A writing statement's start whose map has several keys, none of them
//! declared, is sought by an undeclared key's index (ledger L-2480): its first
//! key's, or the key's that names fewer (ledger L-2755, held in
//! `a_map_of_several_keys_is_sought_by_the_narrowest.rs`).
//!
//! The matcher a writing statement takes (a MERGE, a MATCH that writes)
//! found such a start by walking its label: a MERGE by a multi-key map with
//! no declared index, `MERGE (t:Tally {owner: $owner, day: $day}) ON CREATE
//! SET t.n = 0 SET t.n = t.n + 1`, read every member's record, where the same
//! map in a read seeks its first key's index. It now seeks that index too,
//! and holds each node the index names to the whole pattern, as it holds a
//! walked member.
//!
//! Held here, each against the walk (`Graph::set_undeclared_map_seek(false)`):
//!   1. a transaction reads its own writes: a node it made or moved into the
//!      map is found, one it deleted or moved out of it is not;
//!   2. what a transaction registers under precision locking is the
//!      pattern's predicate, not the key it sought by: two racing MERGEs by
//!      the same keys leave one node, and a node sharing only the sought key
//!      refuses nothing;
//!   3. the index is built by the statement, never at its commit;
//!   4. another tenant's node, one a restricted session may not see, and an
//!      encrypted key are answered as the walk answers them;
//!   5. a writing statement's rows come in the walk's order;
//!   6. a commit made after the index was built is seen, and so is one still
//!      publishing;
//!
//! and what it saves: one MERGE reads about what the same map's read reads,
//! not the label.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SOUGHT: &str = "interp.pattern map sought an undeclared key's index";
const LOST: &str = "interp.pattern map's undeclared keys lost to the walk";
const UNSETTLED: &str =
    "interp.pattern map's undeclared keys left to the walk: a writer whose rows are visible had not recorded them";
const WALKED: &str = "interp.seed walked its label";
const BUILDS: &str = "graph.range index builds";
const GETS: &str = "store.gets";

/// The tally of one owner on one day: the shape this file is about.
const TALLY: &str = "MERGE (t:Tally {owner: $owner, day: $day}) ON CREATE SET t.n = 0 SET t.n = t.n + 1 RETURN t.n";

/// 1,671 tallies: 29 owners, 58 days, each pair once; tally `i` is owner
/// `i % 29`'s on day `i / 29`, its `n` is `i`. Past the seek's label floor,
/// with no index declared.
const TALLIES: i64 = 1_671;
const OWNERS: i64 = 29;

/// A statement's rows, and the counters its trace holds.
type Rows = Vec<Vec<Value>>;
type Counters = BTreeMap<String, u64>;

fn corpus(precision: bool) -> Arc<Graph> {
    corpus_in(Store::new(), Realm(1), precision)
}

fn corpus_in(store: Store, realm: Realm, precision: bool) -> Arc<Graph> {
    let g = Arc::new(Graph::new(store, realm, Namespace(1)));
    run(
        &g,
        &format!(
            "UNWIND range(0, {}) AS i CREATE (:Tally {{owner: 'owner-' + toString(i % {OWNERS}), day: 'day-' + toString(i / {OWNERS}), n: i}})",
            TALLIES - 1
        ),
        &BTreeMap::new(),
    );
    g.set_precision_locking(precision);
    g
}

/// The `n` of owner `o`'s tally on day `d` as the corpus made it.
fn n_of(o: i64, d: i64) -> i64 {
    d * OWNERS + o
}

fn p(owner: &str, day: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("owner".to_string(), Value::Str(owner.into())),
        ("day".to_string(), Value::Str(day.into())),
    ])
}

fn none() -> BTreeMap<String, Value> {
    BTreeMap::new()
}

fn run(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &q, params.clone())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

fn traced(g: &Graph, src: &str, params: &BTreeMap<String, Value>) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let (rows, t) = engram_observe::with_trace(|| run(g, src, params));
    (rows, t.counters().clone())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// How many tallies the pair names.
fn tallies(g: &Graph, owner: &str, day: &str) -> Vec<Vec<Value>> {
    run(g, "MATCH (t:Tally) WHERE t.owner = $owner AND t.day = $day RETURN count(t)", &p(owner, day))
}

/// Run `steps` in one explicit transaction, then commit it: each step's rows
/// and counters, and the commit's outcome.
fn in_txn(g: &Graph, steps: &[(&str, BTreeMap<String, Value>)]) -> (Result<(), GraphError>, Vec<(Rows, Counters)>) {
    let mut txn = g.open_txn();
    let mut out = Vec::new();
    for (src, params) in steps {
        let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
        let ((back, r), t) = engram_observe::with_trace(|| g.with_txn(txn, || run_stmt(g, &q, params.clone())));
        txn = back;
        let rows = r.unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows;
        out.push((rows, t.counters().clone()));
    }
    (g.commit_owned(txn), out)
}

/// The seek answered with the lever on, and the label was walked with it off.
fn sought(on: bool, c: &BTreeMap<String, u64>, what: &str) {
    if on {
        assert!(count(c, SOUGHT) >= 1, "{what}: the seek did not answer: {c:#?}");
        assert_eq!(count(c, WALKED), 0, "{what}: the label was walked: {c:#?}");
    } else {
        assert_eq!(count(c, SOUGHT), 0, "{what}: the lever is off: {c:#?}");
        assert!(count(c, WALKED) >= 1, "{what}: the control did not walk: {c:#?}");
    }
}

fn one(n: i64) -> Vec<Vec<Value>> {
    vec![vec![Value::Int(n)]]
}

// ── 1. A transaction reads its own writes ──────────────────────────────────

#[test]
fn a_merge_twice_in_one_transaction_makes_one_node() {
    for on in [true, false] {
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        let (r, steps) = in_txn(&g, &[(TALLY, p("owner-3", "day-new")), (TALLY, p("owner-3", "day-new"))]);
        r.expect("commits");
        assert_eq!(steps[0].0, one(1), "on {on}: the first MERGE creates");
        assert_eq!(steps[1].0, one(2), "on {on}: the second MERGE finds the first's node");
        sought(on, &steps[1].1, "the second MERGE");
        assert_eq!(tallies(&g, "owner-3", "day-new"), one(1), "on {on}: one node");
    }
}

#[test]
fn a_node_created_in_the_transaction_is_found_by_a_writing_match() {
    for on in [true, false] {
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        let (r, steps) = in_txn(
            &g,
            &[
                ("CREATE (:Tally {owner: $owner, day: $day, n: 40})", p("owner-3", "day-new")),
                ("MATCH (t:Tally {owner: $owner, day: $day}) SET t.n = t.n + 1 RETURN t.n", p("owner-3", "day-new")),
            ],
        );
        r.expect("commits");
        assert_eq!(steps[1].0, one(41), "on {on}: the node the transaction made is matched");
        sought(on, &steps[1].1, "the writing MATCH");
    }
}

#[test]
fn a_node_given_the_value_in_the_transaction_is_found_and_one_moved_away_is_not() {
    for on in [true, false] {
        // Moved into the map: owner-5's tally on day 9 becomes owner-moved's.
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        let (r, steps) = in_txn(
            &g,
            &[
                ("MATCH (t:Tally {owner: 'owner-5', day: 'day-9'}) SET t.owner = 'owner-moved'", none()),
                (TALLY, p("owner-moved", "day-9")),
            ],
        );
        r.expect("commits");
        assert_eq!(steps[1].0, one(n_of(5, 9) + 1), "on {on}: the node the transaction gave the value is found");
        sought(on, &steps[1].1, "the MERGE by the new value");
        assert_eq!(tallies(&g, "owner-moved", "day-9"), one(1));
        assert_eq!(tallies(&g, "owner-5", "day-9"), one(0));

        // Moved out of it: the index still names the node under its old
        // value; the MERGE reads it as the transaction left it, and creates.
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        let (r, steps) = in_txn(
            &g,
            &[
                ("MATCH (t:Tally {owner: 'owner-5', day: 'day-9'}) SET t.owner = 'owner-gone'", none()),
                (TALLY, p("owner-5", "day-9")),
            ],
        );
        r.expect("commits");
        assert_eq!(steps[1].0, one(1), "on {on}: the node moved away is not matched");
        sought(on, &steps[1].1, "the MERGE by the old value");
        assert_eq!(tallies(&g, "owner-5", "day-9"), one(1));
        assert_eq!(tallies(&g, "owner-gone", "day-9"), one(1));
    }
}

#[test]
fn a_node_deleted_in_the_transaction_is_merged_anew() {
    for on in [true, false] {
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        let (r, steps) = in_txn(
            &g,
            &[
                ("MATCH (t:Tally {owner: $owner, day: $day}) DELETE t", p("owner-6", "day-9")),
                (TALLY, p("owner-6", "day-9")),
            ],
        );
        r.expect("commits");
        assert_eq!(steps[1].0, one(1), "on {on}: the deleted node is not matched; a new one is made");
        sought(on, &steps[1].1, "the MERGE after the DELETE");
        assert_eq!(tallies(&g, "owner-6", "day-9"), one(1), "on {on}: one node, the new one");
    }
}

// ── 2. Precision: the pattern's predicate, not the sought key's ────────────

/// Arm the MERGE race hook: between the MERGE's empty match and its create,
/// `src` commits from another thread, outside the MERGE's transaction.
fn competitor(g: &Arc<Graph>, src: &'static str, params: BTreeMap<String, Value>) {
    let other = Arc::clone(g);
    g.set_merge_race_hook_for_test(Some(Arc::new(move |_: &Graph| {
        let other = Arc::clone(&other);
        let params = params.clone();
        std::thread::scope(|s| {
            s.spawn(move || run(&other, src, &params));
        });
    })));
}

#[test]
fn two_racing_merges_by_the_same_keys_leave_one_node() {
    // A node MADE with the pattern's values, and one CHANGED to them, between
    // the MERGE's empty match and its create.
    let races: [(&'static str, BTreeMap<String, Value>); 2] = [
        (TALLY, p("owner-3", "day-race")),
        ("MATCH (t:Tally {owner: 'owner-4', day: 'day-9'}) SET t.owner = 'owner-3', t.day = 'day-race'", none()),
    ];
    for (what, (src, params)) in ["made", "changed"].into_iter().zip(races) {
        let g = corpus(true);
        competitor(&g, src, params);
        let (r, steps) = in_txn(&g, &[(TALLY, p("owner-3", "day-race"))]);
        sought(true, &steps[0].1, what);
        let e = r.expect_err("the node the competitor committed is a phantom of the MERGE's pattern");
        assert!(matches!(e, GraphError::TxnConflict), "{what}: {e:?}");
        // The re-run finds the competitor's node.
        let (r, _) = in_txn(&g, &[(TALLY, p("owner-3", "day-race"))]);
        r.expect("the re-run commits");
        assert_eq!(tallies(&g, "owner-3", "day-race"), one(1), "{what}: one node");
    }
}

#[test]
fn a_node_sharing_only_the_sought_key_refuses_nothing() {
    // The MERGE sought by `owner`; a node of the same owner on another day,
    // and one of another owner on the same day, are no phantom of its
    // pattern.
    let others: [BTreeMap<String, Value>; 2] = [p("owner-3", "day-other"), p("owner-other", "day-race")];
    for params in others {
        let g = corpus(true);
        competitor(&g, "CREATE (:Tally {owner: $owner, day: $day, n: 0})", params.clone());
        let (r, steps) = in_txn(&g, &[(TALLY, p("owner-3", "day-race"))]);
        sought(true, &steps[0].1, "the MERGE");
        r.unwrap_or_else(|e| panic!("{params:?} refused the MERGE: {e:?}"));
        assert_eq!(tallies(&g, "owner-3", "day-race"), one(1));
    }
}

// ── 3. The build is the statement's, never the commit's ───────────────────

#[test]
fn the_index_is_built_by_the_statement_and_never_at_its_commit() {
    let g = corpus(true);
    let txn = g.open_txn();
    let q = parse_any(TALLY).expect("parse");
    let ((txn, r), t) = engram_observe::with_trace(|| g.with_txn(txn, || run_stmt(&g, &q, p("owner-3", "day-new"))));
    assert_eq!(r.expect("runs").rows, one(1));
    let c = t.counters();
    assert!(count(c, BUILDS) >= 1, "the statement builds the first key's index: {c:#?}");
    assert_eq!(count(c, SOUGHT), 1, "{c:#?}");
    let (r, t) = engram_observe::with_trace(|| g.commit_owned(txn));
    r.expect("commits");
    assert_eq!(count(t.counters(), BUILDS), 0, "the commit built an index: {:#?}", t.counters());
    // Built once: the next MERGE reads it.
    let (rows, c) = traced(&g, TALLY, &p("owner-3", "day-new"));
    assert_eq!(rows, one(2));
    assert_eq!(count(&c, BUILDS), 0, "{c:#?}");
}

// ── 4. Scope ───────────────────────────────────────────────────────────────

#[test]
fn another_tenants_node_is_not_matched() {
    for on in [true, false] {
        let store = Store::new();
        let mine = corpus_in(store.clone(), Realm(1), false);
        let theirs = corpus_in(store, Realm(2), false);
        mine.set_undeclared_map_seek(on);
        run(&theirs, "CREATE (:Tally {owner: 'owner-3', day: 'day-theirs', n: 90})", &none());
        let (rows, c) = traced(&mine, TALLY, &p("owner-3", "day-theirs"));
        assert_eq!(rows, one(1), "on {on}: the other tenant's node was matched");
        sought(on, &c, "the MERGE");
        assert_eq!(tallies(&theirs, "owner-3", "day-theirs"), one(1));
        assert_eq!(run(&theirs, "MATCH (t:Tally {owner: 'owner-3', day: 'day-theirs'}) RETURN t.n", &none()), one(90));
    }
}

#[test]
fn a_restricted_session_is_answered_what_the_walk_answers_it() {
    use std::collections::BTreeSet;

    use engram_graph::{AccessScope, Visibility, with_access};

    let hidden = |label: &str| AccessScope {
        labels: Visibility { only: None, hidden: BTreeSet::from([label.to_string()]) },
        ..AccessScope::default()
    };
    let denied = |prop: &str| AccessScope { denied_props: BTreeSet::from([prop.to_string()]), ..AccessScope::default() };
    let write = "MATCH (t:Tally {owner: $owner, day: $day}) SET t.seen = true RETURN t.n";
    let outcome = |on: bool, scope: AccessScope, params: BTreeMap<String, Value>| {
        let g = corpus(false);
        // Owner 7's tally on day 2 also carries a label the session may not see.
        run(&g, "MATCH (t:Tally {owner: 'owner-7', day: 'day-2'}) SET t:Sealed", &none());
        g.set_undeclared_map_seek(on);
        let q = parse_any(write).expect("parse");
        let (r, t) = engram_observe::with_trace(|| with_access(Some(Arc::new(scope)), || run_stmt(&g, &q, params)));
        let r = r.map(|r| r.rows).map_err(|e| format!("{e}"));
        let seen = run(&g, "MATCH (t:Tally) WHERE t.seen RETURN t.n ORDER BY t.n", &none());
        (r, seen, t.counters().clone())
    };
    let cases = [
        ("a node of a hidden label", hidden("Sealed"), p("owner-7", "day-2")),
        ("a node of no hidden label", hidden("Sealed"), p("owner-7", "day-3")),
        ("a denied property in the map", denied("day"), p("owner-7", "day-3")),
    ];
    for (what, scope, params) in cases {
        let (got, got_seen, _) = outcome(true, scope.clone(), params.clone());
        let (want, want_seen, _) = outcome(false, scope, params);
        assert_eq!(got, want, "{what}");
        assert_eq!(got_seen, want_seen, "{what}");
    }
    let (r, seen, _) = outcome(true, hidden("Sealed"), p("owner-7", "day-2"));
    assert_eq!(r, Ok(Vec::new()), "the hidden node was bound");
    assert!(seen.is_empty(), "the hidden node was written");
    let (r, seen, c) = outcome(true, hidden("Sealed"), p("owner-7", "day-3"));
    assert_eq!(r, Ok(one(n_of(7, 3))));
    assert_eq!(seen, one(n_of(7, 3)));
    sought(true, &c, "the restricted session's writing MATCH");
    let (r, _, _) = outcome(true, denied("day"), p("owner-7", "day-3"));
    assert!(r.as_ref().is_err_and(|e| e.contains("day")), "a denied property in the map is refused by name: {r:?}");
}

/// An encrypted key is served by no index: its seek declines and the label
/// is walked, each member judged by its decoded value, for a session that
/// may search and read it.
#[test]
fn an_encrypted_first_key_is_left_to_the_walk() {
    use std::collections::BTreeSet;

    use engram_crypto::column::Mode;
    use engram_crypto::{KeyRing, KeyRingConfig, LocalCustodian, MemoryKeyTable, SystemKeyRng};
    use engram_graph::{ColumnCatalog, ColumnDef, ColumnGrants, ColumnPhase};
    use engram_store::AtRest;

    let owner: BTreeSet<String> = BTreeSet::from(["owner".to_string()]);
    let grants = ColumnGrants { decrypt: owner.clone(), search: owner };
    let as_session = |g: &Graph, src: &str, params: &BTreeMap<String, Value>| {
        let (r, t) = engram_observe::with_trace(|| g.with_columns(&grants, || run(g, src, params)));
        (r.expect("the column's key").0, t.counters().clone())
    };
    for on in [true, false] {
        let rng = Arc::new(SystemKeyRng::new());
        let ring = Arc::new(KeyRing::new(
            Arc::new(LocalCustodian::new(vec![(1, [5; 32])], rng.clone())),
            Arc::new(MemoryKeyTable::new()),
            rng,
            KeyRingConfig::default(),
        ));
        ring.provision(Realm(1), 1).expect("tenant key");
        let key = ring.create_column_key(Realm(1), 1).expect("column key");
        let store = Store::with_at_rest(AtRest::new(Arc::clone(&ring), Arc::new(|| 1)));
        let g = Graph::new(store, Realm(1), Namespace(1));
        let mut cat = ColumnCatalog::default();
        cat.columns.insert(
            "owner".to_string(),
            ColumnDef { mode: Mode::Searchable, keys: vec![key], audit_reads: false, state: ColumnPhase::Active },
        );
        g.set_columns(cat).expect("encrypt `owner`");
        as_session(
            &g,
            &format!(
                "UNWIND range(0, {}) AS i CREATE (:Tally {{owner: 'owner-' + toString(i % {OWNERS}), day: 'day-' + toString(i / {OWNERS}), n: i}})",
                TALLIES - 1
            ),
            &none(),
        );
        g.set_undeclared_map_seek(on);
        let (rows, c) = as_session(&g, TALLY, &p("owner-3", "day-9"));
        assert_eq!(rows, one(n_of(3, 9) + 1), "on {on}: the encrypted key's node was not found");
        assert_eq!(count(&c, SOUGHT), 0, "on {on}: an index answered an encrypted key: {c:#?}");
        assert!(count(&c, WALKED) >= 1, "on {on}: {c:#?}");
        if on {
            assert!(count(&c, LOST) >= 1, "the decline is counted: {c:#?}");
        }
        let (n, _) = as_session(&g, "MATCH (t:Tally) WHERE t.owner = $owner AND t.day = $day RETURN count(t)", &p("owner-3", "day-9"));
        assert_eq!(n, one(1), "on {on}: a duplicate");
    }
}

// ── 5. Order ───────────────────────────────────────────────────────────────

/// Forty tallies share one pair, made after the corpus; in the transaction
/// a tally of a lower id is moved into the pair, which the index names
/// after the others (its overlay of the transaction's writes). The rows of
/// a writing MATCH and of a MERGE are the walk's, in its order.
#[test]
fn a_writing_statements_rows_come_in_the_walks_order() {
    let rows = |on: bool| {
        let g = corpus(false);
        run(&g, "UNWIND range(0, 39) AS i CREATE (:Tally {owner: 'owner-dup', day: 'day-dup', n: 10000 + i})", &none());
        g.set_undeclared_map_seek(on);
        let (r, steps) = in_txn(
            &g,
            &[
                ("MATCH (t:Tally {owner: 'owner-1', day: 'day-0'}) SET t.owner = 'owner-dup', t.day = 'day-dup'", none()),
                ("MATCH (t:Tally {owner: 'owner-dup', day: 'day-dup'}) SET t.hit = true RETURN t.n", none()),
                ("MERGE (t:Tally {owner: 'owner-dup', day: 'day-dup'}) RETURN t.n", none()),
            ],
        );
        r.expect("commits");
        sought(on, &steps[1].1, "the writing MATCH");
        sought(on, &steps[2].1, "the MERGE");
        (steps[1].0.clone(), steps[2].0.clone())
    };
    let want: Vec<Vec<Value>> = std::iter::once(1).chain(10_000..10_040).map(|n| vec![Value::Int(n)]).collect();
    let (on_match, on_merge) = rows(true);
    let (off_match, off_merge) = rows(false);
    assert_eq!(off_match, want, "the walk's order is the ids'");
    assert_eq!(on_match, off_match, "the writing MATCH's rows");
    assert_eq!(on_merge, off_merge, "the MERGE's rows");
}

// ── 6. Freshness ───────────────────────────────────────────────────────────

#[test]
fn a_commit_made_after_the_index_was_built_is_seen() {
    for on in [true, false] {
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        // The index is built.
        assert_eq!(run(&g, TALLY, &p("owner-3", "day-0")), vec![vec![Value::Int(3 + 1)]]);
        // Another session commits a node of a new pair and moves owner 8's
        // tally on day 9 into another.
        let other = Arc::clone(&g);
        std::thread::scope(|s| {
            s.spawn(move || {
                run(&other, "CREATE (:Tally {owner: 'owner-3', day: 'day-fresh', n: 70})", &none());
                run(&other, "MATCH (t:Tally {owner: 'owner-8', day: 'day-9'}) SET t.owner = 'owner-3', t.day = 'day-moved'", &none());
            });
        });
        let (rows, c) = traced(&g, TALLY, &p("owner-3", "day-fresh"));
        assert_eq!(rows, one(71), "on {on}: the node made after the build");
        sought(on, &c, "the MERGE after the commit");
        assert_eq!(run(&g, TALLY, &p("owner-3", "day-moved")), one(n_of(8, 9) + 1), "on {on}: the node moved after the build");
        assert_eq!(tallies(&g, "owner-3", "day-fresh"), one(1));
        assert_eq!(tallies(&g, "owner-3", "day-moved"), one(1));

        // In a transaction that wrote before another session committed a
        // node of the pair: its MERGE matches that node and makes none.
        let (r, c, _, n) = after_a_later_commit(on, "MERGE (t:Tally {owner: $owner, day: $day}) ON CREATE SET t.n = 0 RETURN t.n");
        assert_eq!(r, Ok(one(80)), "on {on}: the transaction reads the commit made since it wrote");
        sought(on, &c, "the MERGE in the transaction");
        assert_eq!(n, one(1), "on {on}: a duplicate");
    }
    // The transaction's commit, and a MERGE that writes the node it matches,
    // are answered as the walk answers them.
    for src in ["MERGE (t:Tally {owner: $owner, day: $day}) ON CREATE SET t.n = 0 RETURN t.n", TALLY] {
        let (r, _, committed, n) = after_a_later_commit(true, src);
        let (want, _, want_committed, want_n) = after_a_later_commit(false, src);
        assert_eq!((r, committed, n), (want, want_committed, want_n), "{src}");
    }
}

/// A transaction writes, another session then commits owner 3's tally of
/// `day-later`, and the transaction runs `src` by that pair: its outcome,
/// its counters, its commit's outcome (none where `src` failed), and the
/// pair's count after.
#[allow(clippy::type_complexity)]
fn after_a_later_commit(on: bool, src: &str) -> (Result<Rows, String>, Counters, Option<Result<(), String>>, Rows) {
    let g = corpus(false);
    g.set_undeclared_map_seek(on);
    let txn = g.open_txn();
    let first = parse_any(TALLY).expect("parse");
    let (txn, r) = g.with_txn(txn, || run_stmt(&g, &first, p("owner-3", "day-1")));
    r.expect("runs");
    let other = Arc::clone(&g);
    std::thread::scope(|s| {
        s.spawn(move || run(&other, "CREATE (:Tally {owner: 'owner-3', day: 'day-later', n: 80})", &none()));
    });
    let q = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let ((txn, r), t) = engram_observe::with_trace(|| g.with_txn(txn, || run_stmt(&g, &q, p("owner-3", "day-later"))));
    let r = r.map(|r| r.rows).map_err(|e| format!("{e}"));
    let committed = r.is_ok().then(|| g.commit_owned(txn).map_err(|e| format!("{e:?}")));
    (r, t.counters().clone(), committed, tallies(&g, "owner-3", "day-later"))
}

/// A commit still publishing: its rows are visible and the property's change
/// is not yet recorded (`Graph::set_commit_record_hook_for_test` holds it
/// there). A MERGE run in that window by the pair it moved a node into finds
/// that node, with the seek as with the walk.
#[test]
fn a_commit_still_publishing_is_seen() {
    let outcome = |on: bool| {
        let g = corpus(false);
        g.set_undeclared_map_seek(on);
        // The index is built, and current.
        assert_eq!(run(&g, TALLY, &p("owner-3", "day-0")), vec![vec![Value::Int(3 + 1)]]);
        let seen: Arc<Mutex<Option<(Rows, Counters)>>> = Arc::new(Mutex::new(None));
        let cell = Arc::clone(&seen);
        g.set_commit_record_hook_for_test(Some(Arc::new(move |g: &Graph| {
            let got = traced(g, TALLY, &p("owner-3", "day-moved"));
            *cell.lock().expect("the cell") = Some(got);
        })));
        let (r, _) = in_txn(
            &g,
            &[("MATCH (t:Tally {owner: 'owner-8', day: 'day-9'}) SET t.owner = 'owner-3', t.day = 'day-moved'", none())],
        );
        r.expect("commits");
        let (rows, c) = seen.lock().expect("the cell").take().expect("the hook ran");
        (rows, tallies(&g, "owner-3", "day-moved"), c)
    };
    let (rows, n, c) = outcome(true);
    assert_eq!(rows, one(n_of(8, 9) + 1), "the node a commit still publishing moved in was not found: {c:#?}");
    assert_eq!(n, one(1), "a duplicate");
    // Inside the window the writer cannot record (it is held there), so the
    // seek walks rather than read an index that is not current.
    assert!(count(&c, UNSETTLED) >= 1, "{c:#?}");
    let (off_rows, off_n, _) = outcome(false);
    assert_eq!((rows, n), (off_rows, off_n), "the seek answered other than the walk");
}

// ── The cost, and the lever ────────────────────────────────────────────────

/// One MERGE of an existing pair reads about what the same map's read reads,
/// the first key's members, and not the label; with the lever off it reads
/// the label.
#[test]
fn a_merge_reads_about_what_the_same_maps_read_reads() {
    let g = corpus(false);
    let read = "MATCH (t:Tally {owner: $owner, day: $day}) RETURN t.n";
    let params = p("owner-3", "day-9");
    // Warm: the read and the MERGE share the first key's index.
    run(&g, read, &params);
    run(&g, TALLY, &params);
    let (_, rc) = traced(&g, read, &params);
    let (_, mc) = traced(&g, TALLY, &params);
    g.set_undeclared_map_seek(false);
    let (_, wc) = traced(&g, TALLY, &params);
    let (read_gets, merge_gets, walk_gets) = (count(&rc, GETS), count(&mc, GETS), count(&wc, GETS));
    eprintln!("store.gets: read {read_gets}, merge {merge_gets}, merge walking {walk_gets}");
    sought(true, &mc, "the MERGE");
    let members = (TALLIES as u64).div_ceil(OWNERS as u64);
    assert!(walk_gets >= TALLIES as u64, "the control reads the label: {walk_gets}");
    assert!(
        merge_gets <= read_gets.max(members) + 8,
        "the MERGE read {merge_gets}, the read {read_gets}, the first key names {members}"
    );
    assert!(merge_gets * 10 < walk_gets, "the MERGE read {merge_gets} against the walk's {walk_gets}");
}

/// The build at three label sizes: what the first MERGE pays (it builds the
/// first key's index), what the next pays, and the walk's MERGE, in release.
/// Run on its own: `cargo test --release -p engram-graph --test
/// a_writing_start_of_undeclared_keys_seeks_its_first_keys_index -- --ignored
/// --nocapture`.
#[test]
#[ignore = "a measurement: run in release, alone"]
#[allow(clippy::disallowed_methods)]
fn measure_the_first_keys_build() {
    use std::time::Instant;

    for (label, others) in [(1_671i64, 0i64), (1_671, 8 * 1_671), (6_388, 0), (6_388, 8 * 6_388), (1_270_000, 0)] {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        // About 58 tallies an owner, as the corpus above.
        let owners = (label / 58).max(1);
        let mut at = 0i64;
        while at < label {
            let end = (at + 50_000).min(label) - 1;
            run(
                &g,
                &format!(
                    "UNWIND range({at}, {end}) AS i CREATE (:Tally {{owner: 'owner-' + toString(i % {owners}), day: 'day-' + toString(i / {owners}), n: i}})"
                ),
                &none(),
            );
            at = end + 1;
        }
        let mut at = 0i64;
        while at < others {
            let end = (at + 50_000).min(others) - 1;
            run(&g, &format!("UNWIND range({at}, {end}) AS i CREATE (:Other {{owner: 'owner-' + toString(i % 97), n: i}})"), &none());
            at = end + 1;
        }
        let params = p("owner-3", "day-9");
        let timed = |g: &Graph| {
            let t0 = Instant::now();
            let (_, c) = traced(g, TALLY, &params);
            (t0.elapsed(), c)
        };
        let (first, fc) = timed(&g);
        let (next, nc) = timed(&g);
        let bytes = g.memory_report().range_index_bytes;
        g.set_undeclared_map_seek(false);
        let (walk, wc) = timed(&g);
        eprintln!(
            "label {label} partition {}: first MERGE {:?} ({} build(s), {} gets), next {:?} ({} gets), walking {:?} ({} gets); index {} bytes",
            label + others,
            first,
            count(&fc, BUILDS),
            count(&fc, GETS),
            next,
            count(&nc, GETS),
            walk,
            count(&wc, GETS),
            bytes
        );
        assert!(count(&fc, SOUGHT) >= 1 && count(&nc, SOUGHT) >= 1);
    }
}
