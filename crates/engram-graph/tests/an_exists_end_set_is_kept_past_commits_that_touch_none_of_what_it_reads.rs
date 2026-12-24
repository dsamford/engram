//! An EXISTS body's end set is kept past the graph's commits that touched
//! none of what its walk reads, and walked again past those that did once
//! the rows asked since its last walk have paid for the walk (ledger L-2418,
//! L-2456).
//!
//! The end set was kept at the graph's commit vintage, and every commit of
//! the graph moved it: each ask after a commit walked the body again, and
//! the fifth left every later row to the matcher, on a graph written to
//! elsewhere as much as on one written where the body reads. A body's
//! labels, its hops' types and the keys it reads are now judged at an ask
//! after a commit: by their epochs, and a key by the entries its change log
//! holds since the walk, each judged by the labels of the node written. A
//! walk again is paid for by the rows asked since the last: each row earns
//! one, and a walk costs the rows its search handed back and the starts it
//! sought. Until it is paid for, the rows are the matcher's.
//!
//! Held here, each answer against the same body written with a WITH between
//! its two clauses, which the matcher answers row by row:
//!
//! - 1: another session's commits between the statement's morsels, to a
//!   label the body never reads, and setting the key the body reads on a
//!   label it never names: walked once, never read again;
//! - 2: the same between morsels where the body reads, a node and edge of
//!   its own labels and types, and its key set on a node of its own label:
//!   not kept;
//! - 3: a key written on another label, with a reader of the key's index
//!   catching it up and pruning its log in between: kept, the log held for
//!   the walk;
//! - 4: a write statement whose batches commit as it runs: kept where its
//!   writes touch nothing the body reads, not kept where each makes the next
//!   row true;
//! - 5: a writer on its own thread for the whole statement, and the same in
//!   a read-only transaction: never read again;
//! - 6: bodies that read what no log follows (an unindexed key, a
//!   relationship's property, an untyped hop, `labels(n)`,
//!   `properties(n)`): not kept past any commit, as before;
//! - 7: a writer touching the body every few rows of thousands: walked again
//!   as its rows pay, at most once a walk's cost of rows, and answering
//!   from the set for the whole statement;
//! - 8: the same for a body no log follows, under a commit every few rows;
//! - 9: a walk of next to no cost under a touch at every row, in a write
//!   statement committing as it runs: walked again at every row, and
//!   answering;
//! - 10: a write statement whose every batch takes away what makes the next
//!   row true, four ways (the second hop's edge deleted, the far node's
//!   label removed, its key set to another value or removed, the first
//!   hop's node deleted): each next row false, answered by the matcher
//!   while the walk is not paid for;
//! - 11: the same four taken away by another session between morsels, after
//!   the walk: read again;
//! - 12: a worker's part of the statement: the hold its end set takes on the
//!   graph's change logs ends with the call that ran the part, though its
//!   thread lives on;
//! - 13: a set whose key's log another reader pruned past its mark, its hold
//!   past what it is kept for: walked again at the next call's first ask,
//!   never kept by what the log still holds.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use engram_cypher::{Value, parse_any, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const WALKED: &str = "interp.exists body's end set walked once for the statement";
const ANSWERED: &str = "interp.exists body answered from its end set";
const REREAD: &str = "interp.exists body's end set read again after a commit of its graph";
const DEFERRED: &str =
    "interp.exists body's end set reread deferred: the rows asked since its last walk had not paid for it";
const KEPT: &str = "interp.exists body's end set kept past commits that touched none of what it reads";
const UNJUDGED: &str = "interp.exists body's end set reads what no change log follows: read again after any commit";
const SKIPPED: &str = "interp.exists body's end set cross-check skipped: a commit landed during it";
const LET_GO: &str = "interp.exists body's end set hold let go of as a worker's part of the statement ended";

/// A statement's rows.
type Rows = Vec<Vec<Value>>;
/// The counters a statement fired.
type Counters = BTreeMap<String, u64>;

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn run(g: &Graph, src: &str, p: &BTreeMap<String, Value>) -> (Rows, Counters) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, p.clone()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c.into_iter().collect())
}

fn count(c: &Counters, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn sorted(mut rows: Rows) -> Rows {
    rows.sort_by_key(|r| format!("{r:?}"));
    rows
}

fn trues(rows: &Rows) -> usize {
    rows.iter().filter(|r| r[1] == Value::Bool(true)).count()
}

/// 300 Brooks, as [`estate_of`] makes them.
fn estate() -> Graph {
    estate_of(300)
}

/// `brooks` Brooks, 200 Cobbles (a declared index on `id`, built, none on
/// `tint`) and a spare Cobble nothing grows near, 2,000 Basins each
/// HIBERNATES_IN one Brook and GROWS_NEAR eight Cobbles.
///
/// The index is built before the statements, as a serving graph's is: its
/// key's change log exists from its build, and a body that reads the key
/// is judged by it from its first walk. Built by that walk, the first set is
/// judged by nothing, and is walked once more after the next commit.
fn estate_of(brooks: i64) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let made = format!("UNWIND range(0, {}) AS i CREATE (:Brook {{chestnutBark: 'b-' + toString(1000 + i)}})", brooks - 1);
    let hibernate = format!(
        "MATCH (b:Brook) WITH collect(b) AS brooks UNWIND range(0, 1999) AS a \
         WITH brooks[a % {brooks}] AS b, a CREATE (:Basin {{cedarWhorl: a}})-[:HIBERNATES_IN]->(b)"
    );
    for q in [
        made.as_str(),
        "UNWIND range(0, 199) AS k CREATE (:Cobble {id: 'c-' + toString(k), tint: 't-' + toString(k % 50)})",
        "CREATE (:Cobble {id: 'spare-0', tint: 'spare'})",
        hibernate.as_str(),
        "MATCH (c:Cobble) WHERE c.tint <> 'spare' WITH collect(c) AS cobbles MATCH (art:Basin) \
         UNWIND range(0, 7) AS j WITH cobbles[(art.cedarWhorl * 7 + j * 13) % 200] AS mi, art \
         CREATE (art)-[:GROWS_NEAR]->(mi)",
    ] {
        run(&g, q, &none);
    }
    let index = parse_any("CREATE INDEX cobble_id FOR (c:Cobble) ON (c.id)").expect("parse the index");
    run_stmt(&g, &index, BTreeMap::new()).expect("the index");
    let (built, c) = run(&g, "MATCH (c:Cobble) WHERE c.id = 'c-0' RETURN count(c) AS n", &none);
    assert_eq!(built, vec![vec![Value::Int(1)]]);
    assert_eq!(count(&c, "graph.range index builds"), 1, "the fixture: the index was not built: {c:#?}");
    g
}

/// Five Cobble ids, and one of them alone.
fn params() -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("ids".to_string(), Value::List((0..5).map(|k| s(&format!("c-{}", (k * 37) % 200))).collect::<Vec<_>>().into())),
        ("one".to_string(), s("c-74")),
    ])
}

/// The body of two MATCHes joined at `art`, and the oracle's, a WITH
/// between them.
const BODY: &str = "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) \
                    WHERE mi.id IN $ids }";
const ORACLE: &str = "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) \
                      WHERE mi.id IN $ids }";
/// The same question as one path from the Cobble.
const ONE_PATH: &str = "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) WHERE mi.id IN $ids }";
/// The body from one Cobble, `$one`: about eighty Basins grow near it.
const REACH: &str = "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) \
                     WHERE mi.id = $one }";
const REACH_ORACLE: &str = "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art \
                            MATCH (art)-[:GROWS_NEAR]->(mi:Cobble) WHERE mi.id = $one }";

fn asked(body: &str) -> String {
    format!("MATCH (s:Brook) RETURN s.chestnutBark AS c, {body} AS e")
}

/// [`asked`] past an ordered WITH: the rows after it are held whole and
/// driven on the morsel executor, and the body asked in its parts, a morsel
/// of rows each. (With the graph's columnar scans off, as the rows then go
/// through the stage driver.)
fn asked_in_order(body: &str) -> String {
    format!("MATCH (s:Brook) WITH s ORDER BY s.chestnutBark WITH s.chestnutBark AS c, {body} AS e RETURN c, e")
}

/// When another session's writes run ([`AnotherSessionWritesBetweenMorsels`]).
#[derive(Clone, Copy)]
enum Writes {
    /// Before every morsel after a dispatch's first.
    BetweenMorsels,
    /// Once, before the first morsel after a dispatch's first once an end
    /// set was walked (it holds the graph's change logs for its key).
    OnceWalked,
    /// Once, before the first morsel of the first dispatch to begin once an
    /// end set was walked: between two calls.
    OnceWalkedBetweenCalls,
}

/// An executor that runs every morsel on the calling thread as a helper, a
/// thread that outlives the calls it helps as a pool's does, and lets
/// another session run `writes` before a morsel, as `when` says, on a
/// thread of its own, joined before the morsel starts: nothing commits
/// while a row asks. `width` sizes the morsels: a seed scan's window is cut
/// into `width` of them.
struct AnotherSessionWritesBetweenMorsels {
    graph: std::sync::Weak<Graph>,
    writes: Vec<String>,
    width: usize,
    when: Writes,
    commits: AtomicUsize,
    /// Each dispatch's morsels, in order.
    dispatches: std::sync::Mutex<Vec<usize>>,
    /// The counters the other session's writes fired.
    seen: std::sync::Mutex<Counters>,
}

impl AnotherSessionWritesBetweenMorsels {
    /// Whether the writes run before morsel `i`.
    fn writes_now(&self, g: &Graph, i: usize) -> bool {
        let walked = || g.change_logs_held_for_test() >= 1 && self.commits.load(Ordering::SeqCst) == 0;
        match self.when {
            Writes::BetweenMorsels => i >= 1,
            Writes::OnceWalked => i >= 1 && walked(),
            Writes::OnceWalkedBetweenCalls => i == 0 && walked(),
        }
    }
}

impl ScopedExec for AnotherSessionWritesBetweenMorsels {
    fn width(&self) -> usize {
        self.width
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.dispatches.lock().expect("the dispatches").push(n);
        for i in 0..n {
            let g = self.graph.upgrade().expect("the graph outlives its statements");
            if self.writes_now(&g, i) {
                let k = self.commits.fetch_add(1, Ordering::SeqCst);
                let p = BTreeMap::from([("i".to_string(), Value::Int(i64::try_from(k).expect("a count")))]);
                std::thread::scope(|sc| {
                    sc.spawn(|| {
                        for w in &self.writes {
                            let (_, c) = run(&g, w, &p);
                            let mut seen = self.seen.lock().expect("the counters seen");
                            for (k, v) in c {
                                *seen.entry(k).or_insert(0) += v;
                            }
                        }
                    })
                    .join()
                    .expect("another session's writes");
                });
            }
            drop(g);
            engram_graph::interp::run_as_a_helper_for_test(f, i);
        }
    }
}

/// What [`between_morsels_on`] saw: the rows as the statement returned them,
/// the oracle's rows (asked after, with no writer), the counters, how many
/// times the writes ran, each dispatch's morsels, and the counters the
/// writes fired.
struct Between {
    rows: Rows,
    want: Rows,
    c: Counters,
    commits: usize,
    dispatches: Vec<usize>,
    seen: Counters,
}

impl Between {
    /// The most morsels a dispatch had.
    fn most(&self) -> usize {
        self.dispatches.iter().copied().max().unwrap_or(0)
    }
}

/// `body` asked of every Brook of `g` while another session runs `writes`
/// between the statement's morsels, `width` sizing them.
fn between_morsels_on(g: Graph, body: &str, oracle: &str, writes: &[&str], width: usize) -> Between {
    between_morsels_with(g, (asked, body, oracle), writes, width, Writes::BetweenMorsels)
}

/// As [`between_morsels_on`], the statement `ask` makes of `body` and of
/// `oracle`, the writes run `when`.
fn between_morsels_with(
    g: Graph,
    (ask, body, oracle): (fn(&str) -> String, &str, &str),
    writes: &[&str],
    width: usize,
    when: Writes,
) -> Between {
    let g = Arc::new(g);
    let exec = Arc::new(AnotherSessionWritesBetweenMorsels {
        graph: Arc::downgrade(&g),
        writes: writes.iter().map(|w| (*w).to_string()).collect(),
        width,
        when,
        commits: AtomicUsize::new(0),
        dispatches: std::sync::Mutex::new(Vec::new()),
        seen: std::sync::Mutex::new(Counters::new()),
    });
    g.set_exec(Some(exec.clone()));
    g.set_parallel_min_rows(1);
    let (rows, c) = run(&g, &ask(body), &params());
    g.set_exec(None);
    let (want, _) = run(&g, &ask(oracle), &params());
    Between {
        rows,
        want,
        c,
        commits: exec.commits.load(Ordering::SeqCst),
        dispatches: exec.dispatches.lock().expect("the dispatches").clone(),
        seen: exec.seen.lock().expect("the counters seen").clone(),
    }
}

/// [`between_morsels_on`] the 300-Brook estate, four workers wide: the rows
/// and the oracle's sorted.
fn between_morsels(body: &str, oracle: &str, writes: Vec<&'static str>) -> (Rows, Rows, Counters, usize) {
    let b = between_morsels_on(estate(), body, oracle, &writes, 4);
    (sorted(b.rows), sorted(b.want), b.c, b.commits)
}

/// (1) COMMITS THAT TOUCH NOTHING THE BODY READS: a node of a label it never
/// names, and the key it reads set on such a node (the key's change log
/// moves, on a label the body never names). Walked once, every later row a
/// lookup, never read again.
#[test]
fn commits_elsewhere_between_morsels_leave_the_end_set_answering() {
    for (what, body, oracle) in [("two MATCHes", BODY, ORACLE), ("one path", ONE_PATH, ORACLE)] {
        for writes in [vec!["CREATE (:Elsewhere {k: $i})"], vec!["CREATE (:Elsewhere {id: 'c-37'})"]] {
            let (rows, want, c, commits) = between_morsels(body, oracle, writes.clone());
            assert!(commits >= 2, "the fixture: {commits} commits between morsels");
            assert_eq!(rows.len(), 300, "{what} {writes:?}");
            assert_eq!(rows, want, "{what} {writes:?}");
            let trues = trues(&rows);
            assert!(trues > 0 && trues < 300, "the fixture: {trues} Brooks reached");
            assert_eq!(count(&c, WALKED), 1, "{what} {writes:?}: {c:#?}");
            assert_eq!((count(&c, REREAD), count(&c, DEFERRED)), (0, 0), "{what} {writes:?}: {c:#?}");
            assert!(count(&c, KEPT) >= 1, "{what} {writes:?}: {c:#?}");
            // The first ask is the matcher's, the second walks.
            assert_eq!(count(&c, ANSWERED), 298, "{what} {writes:?}: {c:#?}");
            assert_eq!(count(&c, SKIPPED), 0, "{what} {writes:?}: {c:#?}");
        }
    }
}

/// (2) COMMITS WHERE THE BODY READS, none changing an answer: a Basin made
/// HIBERNATES_IN a Brook (its label and its type), and the key set on the
/// spare Cobble (its own label, its label unmoved). Never kept past one.
#[test]
fn commits_where_the_body_reads_read_its_end_set_again() {
    for writes in [
        vec!["MATCH (b:Brook {chestnutBark: 'b-1000'}) CREATE (:Basin {cedarWhorl: -1 - $i})-[:HIBERNATES_IN]->(b)"],
        vec!["MATCH (c:Cobble {tint: 'spare'}) SET c.id = 'spare-' + toString($i + 1)"],
    ] {
        let (rows, want, c, commits) = between_morsels(BODY, ORACLE, writes.clone());
        assert!(commits >= 2, "the fixture: {commits} commits between morsels");
        assert_eq!(rows, want, "{writes:?}");
        assert_eq!(count(&c, KEPT), 0, "{writes:?}: {c:#?}");
        // The budget: a walk from five Cobbles costs their four hundred
        // paths, more than the 300 rows asked, so the walk again waits on
        // them, and the rows after the first commit are the matcher's.
        assert!(count(&c, DEFERRED) >= 1, "{writes:?}: {c:#?}");
    }
}

/// (3) THE KEY'S LOG IS HELD FOR THE WALK: between morsels another session
/// sets the key on a label the body never names, a reader of the key's
/// index catches it up (which prunes the key's change log behind it), and
/// the key is set again. The body's mark in the log is kept by its hold, so
/// the entries since are judged, and the end set kept; pruned past it, the
/// end set would be read again. The fixture asserts the reader pruned.
#[test]
fn a_reader_pruning_the_keys_log_leaves_the_end_set_kept() {
    let b = between_morsels_on(
        estate(),
        BODY,
        ORACLE,
        &[
            "CREATE (:Elsewhere {id: 'c-37'})",
            "MATCH (c:Cobble) WHERE c.id = 'c-74' RETURN count(c) AS n",
            "CREATE (:Elsewhere {id: 'c-74'})",
        ],
        4,
    );
    let Between { rows, want, c, commits, seen, .. } = b;
    assert!(commits >= 2, "the fixture: {commits} commits between morsels");
    assert!(count(&seen, PRUNED) >= 1, "the fixture: the reader did not prune the key's log: {seen:#?}");
    assert_eq!(sorted(rows), sorted(want));
    assert_eq!(count(&c, WALKED), 1, "{c:#?}");
    assert_eq!((count(&c, REREAD), count(&c, DEFERRED)), (0, 0), "{c:#?}");
    assert!(count(&c, KEPT) >= 1, "{c:#?}");
}

/// (4) A WRITE STATEMENT WHOSE BATCHES COMMIT AS IT RUNS. Invocation `x`
/// asks the body of Brook `x`, then writes. Writing elsewhere, the end set
/// is kept; writing a Basin that makes Brook `x + 1` reach a Cobble asked
/// for, each next row is true, and the end set is never kept past it.
#[test]
fn a_statement_committing_as_it_runs_keeps_or_reads_again_by_what_it_writes() {
    let fresh = |g: &Graph| {
        run(g, "UNWIND range(0, 10) AS x CREATE (:Brook {chestnutBark: 'fresh-' + toString(x)})", &BTreeMap::new());
    };
    let src = |body: &str, brook: &str, write: &str| {
        format!(
            "UNWIND range(0, 9) AS x CALL {{ WITH x MATCH (s:Brook {{chestnutBark: {brook}}}) \
             WITH x, {body} AS e {write} RETURN e }} IN TRANSACTIONS OF 1 ROW RETURN x, e"
        )
    };
    // Brooks the estate made, some reaching a Cobble asked for; and the
    // fresh ones, each made to reach one by the invocation before it.
    let elsewhere = ("'b-' + toString(1000 + 7 * x)", "CREATE (:Elsewhere {k: x})");
    let next_true = (
        "'fresh-' + toString(x)",
        "MATCH (t:Brook {chestnutBark: 'fresh-' + toString(x + 1)}), (mi:Cobble {id: $one}) \
         CREATE (t)<-[:HIBERNATES_IN]-(:Basin {cedarWhorl: -100 - x})-[:GROWS_NEAR]->(mi)",
    );
    for ((brook, write), kept) in [(elsewhere, true), (next_true, false)] {
        let g = estate();
        fresh(&g);
        let (rows, c) = run(&g, &src(BODY, brook, write), &params());
        let o = estate();
        fresh(&o);
        let (want, _) = run(&o, &src(ORACLE, brook, write), &params());
        assert_eq!(rows.len(), 10, "{write}");
        assert_eq!(rows, want, "{write}");
        assert!(count(&c, WALKED) >= 1, "{write}: the lane was not taken: {c:#?}");
        let trues = trues(&want);
        if kept {
            assert!(trues > 0 && trues < 10, "the fixture: {trues} Brooks reached");
            assert_eq!((count(&c, REREAD), count(&c, DEFERRED)), (0, 0), "{write}: {c:#?}");
            assert!(count(&c, KEPT) >= 1, "{write}: {c:#?}");
        } else {
            assert_eq!(trues, 9, "the fixture: each invocation makes the next Brook true: {want:?}");
            assert_eq!(count(&c, KEPT), 0, "{write}: {c:#?}");
            // The budget: one row asked a commit, against a walk of four
            // hundred paths, so every row after a touch is the matcher's.
            assert!(count(&c, DEFERRED) >= 1, "{write}: {c:#?}");
        }
    }
}

/// Run `f` while another session commits `write` on a thread of its own,
/// from before `f` starts until it returns, at least once; with how many
/// times it committed.
fn with_a_writer<T>(g: &Arc<Graph>, write: &str, f: impl FnOnce() -> T) -> (T, usize) {
    let done = AtomicBool::new(false);
    let started = std::sync::Barrier::new(2);
    std::thread::scope(|sc| {
        let writer = sc.spawn(|| {
            let mut n = 0usize;
            started.wait();
            loop {
                let p = BTreeMap::from([("i".to_string(), Value::Int(i64::try_from(n).expect("a count")))]);
                run(g, write, &p);
                n += 1;
                if done.load(Ordering::SeqCst) {
                    return n;
                }
            }
        });
        started.wait();
        let out = f();
        done.store(true, Ordering::SeqCst);
        (out, writer.join().expect("the writer"))
    })
}

/// (5) A WRITER ON ITS OWN THREAD FOR THE WHOLE STATEMENT, to a label the
/// body never reads, and the same statement inside a read-only transaction
/// on its snapshot. Whatever the interleaving, the end set is never read
/// again, and the rows are the oracle's.
#[test]
fn a_writer_elsewhere_for_the_whole_statement_never_reads_it_again() {
    let src = format!("MATCH (s:Brook) WHERE {BODY} RETURN s.chestnutBark AS c ORDER BY c");
    let oracle = format!("MATCH (s:Brook) WHERE {ORACLE} RETURN s.chestnutBark AS c ORDER BY c");
    let g = Arc::new(estate());
    let (want, _) = run(&g, &oracle, &params());
    assert!(!want.is_empty() && want.len() < 300, "the fixture: {} Brooks", want.len());
    let ((rows, c), commits) = with_a_writer(&g, "CREATE (:Elsewhere {k: $i})", || run(&g, &src, &params()));
    assert!(commits >= 1, "the fixture: the writer never committed");
    assert_eq!(rows, want);
    assert!(count(&c, WALKED) <= 1, "{c:#?}");
    assert_eq!((count(&c, REREAD), count(&c, DEFERRED)), (0, 0), "{c:#?}");

    let q = parse_statement(&src).expect("parse");
    let (txn, _at) = g.open_txn_at();
    let ((txn, (r, c)), commits) = with_a_writer(&g, "CREATE (:Elsewhere {k: $i})", || {
        g.with_txn(txn, || engram_observe::with_counters(|| run_query(&g, &q, params())))
    });
    g.rollback_owned(txn);
    assert!(commits >= 1, "the fixture: the writer never committed");
    let c: Counters = c.into_iter().collect();
    assert_eq!(r.expect("the read in the transaction").rows, want);
    assert!(count(&c, WALKED) <= 1, "in the transaction: {c:#?}");
    assert_eq!((count(&c, REREAD), count(&c, DEFERRED)), (0, 0), "in the transaction: {c:#?}");
}

/// (6) BODIES THAT READ WHAT NO LOG FOLLOWS keep today's rule: not kept past
/// any commit of the graph, here commits elsewhere between morsels.
#[test]
fn bodies_that_read_what_no_log_follows_are_read_again_after_any_commit() {
    let cases = [
        (
            "an unindexed key",
            "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) WHERE mi.id IN $ids AND art.cedarWhorl >= 0 }",
            "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) \
             WHERE mi.id IN $ids AND art.cedarWhorl >= 0 }",
        ),
        (
            "a relationship's property",
            "EXISTS { MATCH (mi:Cobble)<-[g:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) WHERE mi.id IN $ids AND g.w IS NULL }",
            "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (mi:Cobble)<-[g:GROWS_NEAR]-(art) \
             WHERE mi.id IN $ids AND g.w IS NULL }",
        ),
        (
            "an untyped hop",
            "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[]->(s) WHERE mi.id IN $ids }",
            "EXISTS { MATCH (art:Basin)-[]->(s) WITH art MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) WHERE mi.id IN $ids }",
        ),
        (
            "labels(n)",
            "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) WHERE mi.id IN $ids AND size(labels(art)) = 1 }",
            "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) \
             WHERE mi.id IN $ids AND size(labels(art)) = 1 }",
        ),
        (
            "properties(n)",
            "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) \
             WHERE mi.id IN $ids AND properties(art).cedarWhorl >= 0 }",
            "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) \
             WHERE mi.id IN $ids AND properties(art).cedarWhorl >= 0 }",
        ),
    ];
    for (what, body, oracle) in cases {
        let (rows, want, c, commits) = between_morsels(body, oracle, vec!["CREATE (:Elsewhere {k: $i})"]);
        assert!(commits >= 2, "the fixture: {commits} commits between morsels");
        assert_eq!(rows, want, "{what}");
        assert!(count(&c, WALKED) >= 1, "{what}: the lane was not taken: {c:#?}");
        assert!(count(&c, UNJUDGED) >= 1, "{what}: {c:#?}");
        assert_eq!(count(&c, KEPT), 0, "{what}: {c:#?}");
        // The budget: a walk from five Cobbles costs more than the 300 rows
        // asked, so after the first commit the rows are the matcher's.
        assert!(count(&c, DEFERRED) >= 1, "{what}: {c:#?}");
    }
}

/// The bounds the budget holds a statement under writes to. Of `asked`
/// rows, the walks (the first and each again, each counted as walked) are
/// at most one, and one more for each `cost` of rows asked: no walk costs
/// less than `cost`. The
/// set answered more rows than the morsels of the first five commits hold,
/// so it answered past the fifth, where a statement's four walks again
/// ended.
fn within_the_budget(what: &str, b: &Between, cost: u64) {
    let asked = b.rows.len() as u64;
    let per = asked.div_ceil(b.most() as u64);
    assert!(b.commits >= 100 && per <= 8, "the fixture: {} commits, {per} rows a morsel: {:?}", b.commits, b.dispatches);
    let walks = count(&b.c, WALKED);
    assert!(walks >= 1, "{what}: the lane was not taken: {:#?}", b.c);
    assert!(walks <= 1 + asked / cost, "{what}: {walks} walks of at least {cost} for {asked} rows: {:#?}", b.c);
    assert!(count(&b.c, REREAD) > 4, "{what}: walked again no more than the four of before: {:#?}", b.c);
    let answered = count(&b.c, ANSWERED);
    assert!(
        answered > 5 * per,
        "{what}: the set answered {answered} of {asked} rows, no more than five morsels of {per} hold: {:#?}",
        b.c
    );
}

/// (7) A WRITER TOUCHING THE BODY EVERY FEW ROWS OF THOUSANDS: a Basin made
/// HIBERNATES_IN a node of another label before every morsel of six rows
/// of a stage after an ordered WITH, 3,000 Brooks asked. The set is walked again as the rows asked pay for it,
/// at most once a walk's cost of rows, and answers for the whole statement;
/// the rows between a touch and the walk it waits for are the matcher's.
#[test]
fn a_writer_touching_the_body_every_few_rows_never_stops_it_answering_from_its_set() {
    let g = estate_of(3000);
    g.set_columnar_scans(false);
    let b = between_morsels_with(
        g,
        (asked_in_order, REACH, REACH_ORACLE),
        &["CREATE (:Basin {cedarWhorl: -1 - $i})-[:HIBERNATES_IN]->(:Elsewhere)"],
        64,
        Writes::BetweenMorsels,
    );
    assert_eq!(b.rows.len(), 3000);
    assert_eq!(sorted(b.rows.clone()), sorted(b.want.clone()));
    let reached = trues(&b.want) as u64;
    assert!(reached > 10, "the fixture: {reached} Brooks reached");
    // A walk hands back a row for each Brook it reaches, at least, and
    // seeks one start.
    within_the_budget("a touch every few rows", &b, reached + 1);
    assert!(count(&b.c, DEFERRED) >= 1, "{:#?}", b.c);
    assert_eq!(count(&b.c, KEPT), 0, "{:#?}", b.c);
}

/// (8) A BODY NO LOG FOLLOWS UNDER A COMMIT EVERY FEW ROWS: the same rows,
/// the body reading an unindexed key. Walked again after any commit, on the
/// same budget.
#[test]
fn a_body_no_log_follows_under_constant_commits_is_read_again_on_the_same_budget() {
    let g = estate_of(3000);
    g.set_columnar_scans(false);
    let b = between_morsels_with(
        g,
        (
            asked_in_order,
            "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) \
             WHERE mi.id = $one AND art.cedarWhorl >= 0 }",
            "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) \
             WHERE mi.id = $one AND art.cedarWhorl >= 0 }",
        ),
        &["CREATE (:Elsewhere {k: $i})"],
        64,
        Writes::BetweenMorsels,
    );
    assert_eq!(b.rows.len(), 3000);
    assert_eq!(sorted(b.rows.clone()), sorted(b.want.clone()));
    let reached = trues(&b.want) as u64;
    assert!(reached > 10, "the fixture: {reached} Brooks reached");
    within_the_budget("an unindexed key", &b, reached + 1);
    assert!(count(&b.c, UNJUDGED) >= 1, "{:#?}", b.c);
    assert!(count(&b.c, DEFERRED) >= 1, "{:#?}", b.c);
    assert_eq!(count(&b.c, KEPT), 0, "{:#?}", b.c);
}

/// (9) A WALK OF NEXT TO NO COST UNDER A TOUCH AT EVERY ROW: the spare
/// Cobble, which no Basin grows near, is one start and no path. A write
/// statement whose batches commit as it runs asks the body of a Brook and
/// makes a Basin, each invocation: every row after the second walks again,
/// paid for by its own ask, and is answered by that walk.
#[test]
fn a_cheap_walk_touched_at_every_row_is_read_again_and_answers() {
    let body = "EXISTS { MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art:Basin)-[:HIBERNATES_IN]->(s) WHERE mi.id = 'spare-0' }";
    let oracle = "EXISTS { MATCH (art:Basin)-[:HIBERNATES_IN]->(s) WITH art MATCH (mi:Cobble)<-[:GROWS_NEAR]-(art) \
                  WHERE mi.id = 'spare-0' }";
    let src = |body: &str| {
        format!(
            "UNWIND range(0, 199) AS x CALL {{ WITH x MATCH (s:Brook {{chestnutBark: 'b-' + toString(1000 + x)}}) \
             WITH x, {body} AS e CREATE (:Basin {{cedarWhorl: -1 - x}}) RETURN e }} IN TRANSACTIONS OF 1 ROW RETURN x, e"
        )
    };
    let (rows, c) = run(&estate(), &src(body), &params());
    let (want, _) = run(&estate(), &src(oracle), &params());
    assert_eq!(want.len(), 200, "the fixture");
    assert_eq!(rows, want);
    // The first ask is the matcher's and the second walks; each after is
    // touched by the invocation before it, walks again, its own ask paying,
    // and is answered by that walk.
    assert_eq!(count(&c, DEFERRED), 0, "{c:#?}");
    assert_eq!(count(&c, REREAD), 198, "{c:#?}");
    assert_eq!(count(&c, WALKED), 199, "{c:#?}");
}

/// The four ways a write takes away what makes a Brook reach the Cobble
/// `$one`, each of the paths `path` matches, which names the Basin `a`, its
/// GROWS_NEAR `g` and the Cobble `c`: the second hop's edge deleted, the
/// Cobble's label removed, its key set to another value, its key removed,
/// and the first hop's Basin deleted.
fn taken_away(path: &str) -> [(&'static str, String); 5] {
    [
        ("the second hop's edge deleted", format!("MATCH {path} DELETE g")),
        ("the far node's label removed", format!("MATCH {path} REMOVE c:Cobble")),
        ("the far key set to another value", format!("MATCH {path} SET c.id = 'gone'")),
        ("the far key removed", format!("MATCH {path} REMOVE c.id")),
        ("the first hop's node deleted", format!("MATCH {path} DETACH DELETE a")),
    ]
}

/// (10) A WRITE STATEMENT WHOSE EVERY BATCH TAKES AWAY WHAT MAKES THE NEXT
/// ROW TRUE. Eleven fresh Brooks, each HIBERNATES_IN of a Basin of its own
/// that GROWS_NEAR a Cobble of its own with the key `$one`. Invocation `x`
/// asks the body of Brook `x`, then takes away Brook `x + 1`'s path, each of
/// the four ways: every row after the first is false. The set walked before
/// a batch holds the next Brook, and is never answered from after it: the
/// walk again is not paid for by one row, and the row is the matcher's.
#[test]
fn a_statement_taking_away_the_next_rows_reach_as_it_runs_answers_false() {
    let fresh = |g: &Graph| {
        run(
            g,
            "UNWIND range(0, 10) AS x CREATE (:Brook {chestnutBark: 'fresh-' + toString(x)})\
             <-[:HIBERNATES_IN]-(:Basin {cedarWhorl: -100 - x})-[:GROWS_NEAR]->(:Cobble {id: 'c-74', tint: 'fresh'})",
            &BTreeMap::new(),
        );
    };
    let next = "(:Brook {chestnutBark: 'fresh-' + toString(x + 1)})<-[:HIBERNATES_IN]-(a:Basin)-[g:GROWS_NEAR]->(c:Cobble)";
    let src = |body: &str, write: &str| {
        format!(
            "UNWIND range(0, 9) AS x CALL {{ WITH x MATCH (s:Brook {{chestnutBark: 'fresh-' + toString(x)}}) \
             WITH x, {body} AS e {write} RETURN e }} IN TRANSACTIONS OF 1 ROW RETURN x, e"
        )
    };
    let want: Rows = (0..10).map(|x| vec![Value::Int(x), Value::Bool(x == 0)]).collect();
    for (what, write) in taken_away(next) {
        let g = estate();
        fresh(&g);
        let (rows, c) = run(&g, &src(REACH, &write), &params());
        let o = estate();
        fresh(&o);
        let (oracle, _) = run(&o, &src(REACH_ORACLE, &write), &params());
        assert_eq!(oracle, want, "the fixture, {what}: {write}");
        assert_eq!(rows, want, "{what}: {write}: {c:#?}");
        assert!(count(&c, WALKED) >= 1, "{what}: the lane was not taken: {c:#?}");
        assert_eq!(count(&c, KEPT), 0, "{what}: {c:#?}");
        assert!(count(&c, DEFERRED) >= 1, "{what}: no row was left to the matcher after a touch: {c:#?}");
    }
}

/// Ten late Brooks, made last and asked last, each reaching the Cobble
/// `$one` through a Basin and a Cobble of their own.
const LATE: &str = "UNWIND range(0, 9) AS x CREATE (:Brook {chestnutBark: 'late-' + toString(x)})\
                    <-[:HIBERNATES_IN]-(:Basin {cedarWhorl: -200 - x})-[:GROWS_NEAR]->(:Cobble {id: 'c-74', tint: 'late'})";

/// (11) THE SAME FOUR, BY ANOTHER SESSION BETWEEN MORSELS. Ten late Brooks,
/// made last and asked last, each reach the Cobble `$one` through a Basin
/// and a Cobble of their own. Once the set has been walked, holding them,
/// another session takes their paths away between two morsels, each of the
/// four ways. They are false, and the set is read again.
#[test]
fn another_session_taking_away_reach_between_morsels_reads_the_set_again() {
    for (what, write) in taken_away("(a:Basin)-[g:GROWS_NEAR]->(c:Cobble {tint: 'late'})") {
        let g = estate();
        run(&g, LATE, &BTreeMap::new());
        let b = between_morsels_with(g, (asked, REACH, REACH_ORACLE), &[write.as_str()], 4, Writes::OnceWalked);
        assert_eq!(b.rows.len(), 310, "{what}");
        let late = |r: &Vec<Value>| matches!(&r[0], Value::Str(c) if c.starts_with("late-"));
        assert!(b.rows[300..].iter().all(late), "the fixture: the late Brooks are not asked last: {:?}", &b.rows[290..]);
        assert_eq!(b.commits, 1, "the fixture: the paths were not taken away after a walk: {:?}", b.dispatches);
        assert_eq!(sorted(b.rows.clone()), sorted(b.want.clone()), "{what}: {write}");
        assert!(b.rows[300..].iter().all(|r| r[1] == Value::Bool(false)), "{what}: {:?}", &b.rows[300..]);
        assert_eq!(count(&b.c, KEPT), 0, "{what}: {:#?}", b.c);
        assert!(count(&b.c, REREAD) >= 1, "{what}: {:#?}", b.c);
    }
}

/// What the helpers of [`OnAHelperThatOutlivesTheCall`] have done: the
/// calls begun, the latest call whose helper lingers past it, whether the
/// test has let them go, and whether the latest call's helper has gone.
#[derive(Default, Clone, Copy, Debug)]
struct Lingering {
    calls: u64,
    lingers: u64,
    let_go: bool,
    last_gone: bool,
}

/// The helpers' [`Lingering`], and each call's holds on the graph's change
/// logs as its helper saw them once its parts were done.
#[derive(Default)]
struct Linger {
    state: std::sync::Mutex<Lingering>,
    woken: std::sync::Condvar,
    held: std::sync::Mutex<Vec<u32>>,
}

impl Linger {
    /// Wait, at most `secs` seconds, until `until` holds.
    fn wait(&self, secs: u64, until: impl Fn(&Lingering) -> bool) -> Lingering {
        let mut s = self.state.lock().expect("the linger");
        while !until(&s) {
            let (next, waited) = self
                .woken
                .wait_timeout(s, std::time::Duration::from_secs(secs))
                .expect("the linger");
            s = next;
            if waited.timed_out() {
                break;
            }
        }
        *s
    }

    fn set<T>(&self, f: impl FnOnce(&mut Lingering) -> T) -> T {
        let out = f(&mut self.state.lock().expect("the linger"));
        self.woken.notify_all();
        out
    }
}

/// Set on a helper's thread after its parts, so registered after every
/// thread-local its parts used, and dropped before them as the thread ends:
/// it keeps the helper's memos alive past the call that ran its parts,
/// until the next call begins or the test lets it go, as a pool's thread
/// outlives the calls it helps. (Not until the end of the statement: a
/// thread's end can hold up the start of another's, on Windows.)
struct Lingers {
    linger: Arc<Linger>,
    call: u64,
}

impl Drop for Lingers {
    fn drop(&mut self) {
        let call = self.call;
        self.linger.set(|s| s.lingers = s.lingers.max(call));
        let s = self.linger.wait(30, |s| s.let_go || s.calls > call);
        if s.calls == call {
            self.linger.set(|s| s.last_gone = true);
        }
    }
}

thread_local! {
    static LINGERS: std::cell::RefCell<Option<Lingers>> = const { std::cell::RefCell::new(None) };
}

/// An executor that runs each call's morsels on a thread of its own, which
/// lives on past the call ([`Lingers`]); a call from a part runs where it
/// is.
struct OnAHelperThatOutlivesTheCall {
    graph: std::sync::Weak<Graph>,
    linger: Arc<Linger>,
    caller: std::thread::ThreadId,
}

impl ScopedExec for OnAHelperThatOutlivesTheCall {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        if std::thread::current().id() != self.caller {
            for i in 0..n {
                f(i);
            }
            return;
        }
        let call = self.linger.set(|s| {
            s.calls += 1;
            s.calls
        });
        std::thread::scope(|sc| {
            sc.spawn(|| {
                for i in 0..n {
                    f(i);
                }
                let held = self.graph.upgrade().map_or(0, |g| g.change_logs_held_for_test());
                self.linger.held.lock().expect("the holds").push(held);
                LINGERS.with(|l| *l.borrow_mut() = Some(Lingers { linger: Arc::clone(&self.linger), call }));
            });
        });
    }
}

/// (12) A WORKER'S HOLD ON THE LOGS ENDS WITH THE CALL THAT RAN ITS PART.
/// Every call's morsels run on a helper thread that lives on past the
/// call, its memos with it, and the stage after an ordered WITH asks its
/// body in the parts. The end set they walk reads a key, and
/// holds the graph's change logs for it; once the statement has returned,
/// with its last call's helper still alive, no hold is left on them.
#[test]
fn a_workers_hold_on_the_change_logs_ends_with_the_call_that_ran_its_part() {
    let g = Arc::new(estate());
    g.set_columnar_scans(false);
    let linger = Arc::new(Linger::default());
    /// Lets the helpers go however the test ends.
    struct LetThemGo(Arc<Linger>);
    impl Drop for LetThemGo {
        fn drop(&mut self) {
            self.0.set(|s| s.let_go = true);
        }
    }
    let _go = LetThemGo(Arc::clone(&linger));
    g.set_exec(Some(Arc::new(OnAHelperThatOutlivesTheCall {
        graph: Arc::downgrade(&g),
        linger: Arc::clone(&linger),
        caller: std::thread::current().id(),
    })));
    g.set_parallel_min_rows(1);
    let (rows, c) = run(&g, &asked_in_order(BODY), &params());
    let s = linger.wait(30, |s| s.calls >= 1 && s.lingers == s.calls);
    let held = linger.held.lock().expect("the holds").clone();
    assert!(
        s.calls >= 1 && s.lingers == s.calls && !s.last_gone,
        "the fixture: the last call's helper did not outlive it: {s:?}"
    );
    assert!(
        held.last().is_some_and(|&h| h >= 1),
        "the fixture: the last call's parts held no change log: {held:?}"
    );
    assert_eq!(
        g.change_logs_held_for_test(),
        0,
        "a worker's end set held the graph's change logs past the call that ran its part: {held:?} {c:#?}"
    );
    assert!(count(&c, LET_GO) >= 1, "{c:#?}");
    g.set_exec(None);
    let (want, _) = run(&g, &asked_in_order(ORACLE), &params());
    assert_eq!(rows, want);
}

/// The counter of a hold on a change log let go of past what its view could
/// use (`Graph::snapshot_log_floor_in`).
const HOLD_LAPSED: &str = "graph.a transaction's hold on a change log lapsed: more changed than its view could use";
/// A change log's entries dropped behind a published snapshot.
const PRUNED: &str = "derived.change log pruned";

/// (13) A SET WHOSE KEY'S LOG WAS PRUNED PAST ITS MARK IS WALKED AGAIN. The
/// body is asked in the parts of a stage after an ordered WITH, on a thread
/// that outlives the calls it helps. Once the set is walked, and before the
/// next call begins, another session takes the late Brooks' reach away by
/// their Cobbles' key, sets the key on 1,000 nodes of a label the body never
/// names, more entries since the set's mark than its hold on the key's log
/// is kept for, and reads a node by the key's index, which catches the
/// index up and prunes the log past the mark: the entries since it are gone, the one
/// that took the reach away with them. The next call's first ask finds the
/// log no longer reaching the mark and walks again, and the late Brooks are
/// false. Judged by what the log still holds, nothing on a label the body
/// names, the set would be kept and answer them true.
#[test]
fn an_end_set_whose_keys_log_was_pruned_past_its_mark_is_walked_again() {
    let g = estate();
    run(&g, LATE, &BTreeMap::new());
    g.set_columnar_scans(false);
    let b = between_morsels_with(
        g,
        (asked_in_order, REACH, REACH_ORACLE),
        &[
            "MATCH (c:Cobble {tint: 'late'}) SET c.id = 'gone'",
            "UNWIND range(1, 1000) AS k CREATE (:Elsewhere {id: 'e-' + toString(k)})",
            "MATCH (c:Cobble {id: 'c-74'}) RETURN c.tint AS t",
        ],
        4,
        Writes::OnceWalkedBetweenCalls,
    );
    assert_eq!(b.commits, 1, "the fixture: no call began after the walk: {:?}", b.dispatches);
    assert!(
        count(&b.seen, HOLD_LAPSED) >= 1 && count(&b.seen, PRUNED) >= 1,
        "the fixture: the reader did not prune the key's log past the set's hold: {:#?}",
        b.seen
    );
    assert_eq!(b.rows.len(), 310);
    let late = |r: &Vec<Value>| matches!(&r[0], Value::Str(c) if c.starts_with("late-"));
    assert!(b.rows[300..].iter().all(late), "the fixture: the late Brooks are not asked last: {:?}", &b.rows[290..]);
    assert_eq!(b.rows, b.want);
    assert!(b.rows[300..].iter().all(|r| r[1] == Value::Bool(false)), "{:?}", &b.rows[300..]);
    assert_eq!(count(&b.c, KEPT), 0, "{:#?}", b.c);
    assert!(count(&b.c, REREAD) >= 1, "{:#?}", b.c);
}
