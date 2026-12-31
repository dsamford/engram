//! A READ OF A KNOWN SET OF IDS' VALUES IS COUNTED BY ITS ROAD (ledger
//! L-2590).
//!
//! A start sought by an index binds its starts from the properties it
//! demands. Where no cached column holds them, they are read for exactly the
//! sought ids on one of these roads, which `engram_graph::counters::
//! COLUMN_GATHERS` and `COLUMN_GATHER_IDS` count, one count a read:
//!
//! * a gather of every property at once, one point read per id, split over
//!   the statement's executor (`split`), or serial: in a transaction that has
//!   written (`serial_in_txn`), with no executor wider than one
//!   (`serial_no_executor`), or under the 1,024 ids a split is worth
//!   (`serial_under_min`);
//! * a gather of one property, one point read per id, on one thread
//!   (`per_property`), which few roads still take;
//! * a walk of the ids' span, one property at a time (`span_walk`), where the
//!   ids lie close together.
//!
//! The relationship properties the memo lacks are gathered together (ledger
//! L-2777).
//!
//! The counters are the process's, so the tests here take one lock and run
//! one at a time, each reading them before and after what it measures.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use engram_cypher::{Value, parse_any};
use engram_graph::counters::{COLUMN_GATHER_IDS, COLUMN_GATHER_ROADS, COLUMN_GATHERS};
use engram_graph::{Graph, GraphTxn, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The tests here one at a time: the counters they read are the process's.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// The road's index in [`COLUMN_GATHER_ROADS`].
fn road(name: &str) -> usize {
    COLUMN_GATHER_ROADS
        .iter()
        .position(|r| *r == name)
        .unwrap_or_else(|| panic!("no road {name}"))
}

/// Members of `:A`: more than eight times any seek here, so that no seek's
/// starts are read by walking the label whole.
const MEMBERS: i64 = 20_000;

/// `g = 'many'` on every tenth member (2,000, spread over the label), `g =
/// 'few'` on every fiftieth from one below 15,000 (300), and `h = 'dense'` on
/// the 2,000 members from 5,000, side by side. `x` and `y` on every member.
fn graph() -> Arc<Graph> {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    // No cached column serves a start here: each read is one of the roads.
    g.set_prop_column_budget(0);
    for ddl in [
        "CREATE INDEX a_g IF NOT EXISTS FOR (n:A) ON (n.g)",
        "CREATE INDEX a_h IF NOT EXISTS FOR (n:A) ON (n.h)",
    ] {
        stmt(&g, ddl, BTreeMap::new());
    }
    stmt(
        &g,
        "UNWIND range(0, $n - 1) AS i CREATE (:A {i: i, x: i % 97, y: i % 13, \
         g: CASE WHEN i % 10 = 0 THEN 'many' WHEN i % 50 = 1 AND i < 15000 THEN 'few' ELSE null END, \
         h: CASE WHEN i >= 5000 AND i < 7000 THEN 'dense' ELSE null END})",
        BTreeMap::from([("n".to_string(), Value::Int(MEMBERS))]),
    );
    Arc::new(g)
}

/// A statement through `run_stmt`, as a server runs it: with its meter.
fn stmt(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Vec<Vec<Value>> {
    let s = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &s, params)
        .unwrap_or_else(|e| panic!("run `{src}`: {e:?}"))
        .rows
}

/// The start sought by `key = value`, judged and ordered: on the general
/// road, whose starts are bound from the properties they demand.
fn seek(key: &str, value: &str) -> (String, BTreeMap<String, Value>) {
    (
        format!(
            "MATCH (a:A {{{key}: $v}}) WITH DISTINCT a WHERE a.y >= 0 RETURN a.x AS x ORDER BY x LIMIT 5"
        ),
        BTreeMap::from([("v".to_string(), Value::Str(value.to_string()))]),
    )
}

/// What each road's two counters moved by while `run` ran.
fn moved(run: impl FnOnce()) -> (Vec<u64>, Vec<u64>) {
    let read = |cs: &[std::sync::atomic::AtomicU64]| -> Vec<u64> {
        cs.iter().map(|c| c.load(Ordering::Relaxed)).collect()
    };
    let (gathers, ids) = (read(&COLUMN_GATHERS), read(&COLUMN_GATHER_IDS));
    run();
    let (gathers2, ids2) = (read(&COLUMN_GATHERS), read(&COLUMN_GATHER_IDS));
    (
        gathers2.iter().zip(&gathers).map(|(a, b)| a - b).collect(),
        ids2.iter().zip(&ids).map(|(a, b)| a - b).collect(),
    )
}

/// Four scoped threads claiming morsels.
struct FourThreads {
    calls: AtomicUsize,
}

impl ScopedExec for FourThreads {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let cursor = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..4.min(n.max(1)) {
                s.spawn(|| {
                    loop {
                        let i = cursor.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        f(i);
                    }
                });
            }
        });
    }
}

fn shared() -> &'static Arc<Graph> {
    static G: OnceLock<Arc<Graph>> = OnceLock::new();
    G.get_or_init(graph)
}

/// 300 starts spread over the label: one gather, serial, under the split's
/// minimum, of their 300 ids.
#[test]
fn a_seek_of_a_few_hundred_ids_is_gathered_serially_under_the_split_minimum() {
    let _one = one_at_a_time();
    let g = shared();
    let (src, p) = seek("g", "few");
    let (gathers, ids) = moved(|| {
        stmt(g, &src, p);
    });
    let r = road("serial_under_min");
    assert!(
        gathers[r] >= 1,
        "the seek's starts were not counted as gathered under the minimum: {gathers:?}"
    );
    assert!(
        ids[r] >= 300,
        "the gather under the minimum was not counted with its 300 ids: {ids:?}"
    );
    assert_eq!(
        gathers[road("split")],
        0,
        "a gather of 300 ids was split: {gathers:?}"
    );
}

/// 2,000 starts spread over the label, no executor installed: one gather,
/// serial, for want of one.
#[test]
fn a_seek_of_two_thousand_ids_with_no_executor_is_gathered_serially() {
    let _one = one_at_a_time();
    let g = shared();
    g.set_exec(None);
    let (src, p) = seek("g", "many");
    let (gathers, ids) = moved(|| {
        stmt(g, &src, p);
    });
    let r = road("serial_no_executor");
    assert!(
        gathers[r] >= 1,
        "the seek's starts were not counted as gathered with no executor: {gathers:?}"
    );
    assert!(
        ids[r] >= 2000,
        "the gather was not counted with its 2,000 ids: {ids:?}"
    );
    assert_eq!(
        gathers[road("split")],
        0,
        "a gather with no executor was counted split: {gathers:?}"
    );
}

/// The same seek beside an executor four wide: split over its workers.
#[test]
fn the_same_seek_beside_an_executor_is_split_over_its_workers() {
    let _one = one_at_a_time();
    let g = shared();
    let exec = Arc::new(FourThreads {
        calls: AtomicUsize::new(0),
    });
    g.set_exec(Some(exec.clone()));
    let (src, p) = seek("g", "many");
    let (gathers, ids) = moved(|| {
        stmt(g, &src, p);
    });
    g.set_exec(None);
    let r = road("split");
    assert!(
        gathers[r] >= 1,
        "the seek's starts were not counted as split: {gathers:?}"
    );
    assert!(
        ids[r] >= 2000,
        "the split gather was not counted with its 2,000 ids: {ids:?}"
    );
    assert!(
        exec.calls.load(Ordering::Relaxed) >= 1,
        "the executor was never asked"
    );
    assert_eq!(
        gathers[road("serial_no_executor")],
        0,
        "a gather beside an executor was counted serial: {gathers:?}"
    );
}

/// A label no index serves, its 3,000 members one in twelve of the nodes
/// made, eleven others between each two: scattered, so that its values are
/// read a member at a time and not by walking their span, which a walk leaves
/// past eight entries a member.
fn scattered() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_prop_column_budget(0);
    let between = ", (:Between {x: i % 5, y: i % 7})".repeat(11);
    let made = format!("UNWIND range(0, 2999) AS i CREATE (:S {{i: i, x: i % 97, y: i % 13}}){between}");
    stmt(&g, &made, BTreeMap::new());
    g
}

/// A writing statement whose start the label's every member is read for.
const SWEEP: &str = "MATCH (s:S) WHERE s.x < 30 AND s.y <> 5 AND NOT s.y IN [1, 2] SET s.z = 1 RETURN count(s) AS n";

/// One whose clause keeps a scan of its label for its rows, which reads its
/// columns in a transaction that has written elsewhere too (ledger L-2519).
const JOIN: &str = "UNWIND [3, 7, 11] AS v MATCH (s:S) WHERE s.x = v AND s.y <> 5 SET s.z = 1 RETURN count(s) AS n";

/// What the roads counted of `write` in a transaction, four workers
/// installed or none, after each of `first` ran in it, a statement each; and
/// what it answered and left written.
fn swept(write: &str, exec: bool, first: &[&str]) -> (Vec<u64>, Vec<Vec<Vec<Value>>>) {
    let g = scattered();
    if exec {
        g.set_exec(Some(Arc::new(FourThreads {
            calls: AtomicUsize::new(0),
        })));
    }
    let mut txn: GraphTxn = g.open_txn();
    for q in first {
        txn = g.with_txn(txn, || stmt(&g, q, BTreeMap::new())).0;
    }
    let mut ran = None;
    let (gathers, _) = moved(|| ran = Some(g.with_txn(txn, || stmt(&g, write, BTreeMap::new()))));
    let (txn, answered) = ran.expect("it ran");
    g.commit_owned(txn).expect("commit");
    g.set_exec(None);
    let left = stmt(&g, "MATCH (s:S) WHERE s.z = 1 RETURN count(s) AS n, sum(s.i) AS s", BTreeMap::new());
    (gathers, vec![answered, left])
}

/// The same seek in a transaction that has written nothing: split, as
/// outside one (ledger L-2684).
#[test]
fn a_seek_in_a_transaction_that_has_written_nothing_is_split() {
    let _one = one_at_a_time();
    let g = shared();
    g.set_exec(Some(Arc::new(FourThreads {
        calls: AtomicUsize::new(0),
    })));
    let (src, p) = seek("g", "many");
    let (gathers, ids) = moved(|| drop(g.with_txn(g.open_txn(), || stmt(g, &src, p))));
    g.set_exec(None);
    assert!(
        gathers[road("split")] >= 1 && ids[road("split")] >= 2000,
        "a gather in a transaction that has written nothing ran on one thread: {gathers:?} {ids:?}"
    );
}

/// And in one that has written: on the statement's thread, for the
/// transaction's sake, with the answer and the writes it has with no worker.
#[test]
fn a_sweep_in_a_transaction_that_has_written_is_read_on_its_thread() {
    let _one = one_at_a_time();
    let first = ["CREATE (:S {i: 5000, x: 1, y: 3})"];
    let (gathers, got) = swept(SWEEP, true, &first);
    assert_eq!(
        gathers[road("split")],
        0,
        "a gather in a transaction that has written was split: {gathers:?}"
    );
    assert_eq!(got, swept(SWEEP, false, &first).1, "beside the executor it wrote other nodes");
}

/// What it wrote may come to nothing, and lie some statements back: it has
/// written all the same.
#[test]
fn a_transaction_whose_writes_came_to_nothing_has_written() {
    let _one = one_at_a_time();
    let first = ["CREATE (:Z {i: 2})", "MATCH (z:Z {i: 2}) DELETE z", "MATCH (z:Z) RETURN count(z) AS n"];
    let (gathers, got) = swept(JOIN, true, &first);
    assert_eq!(
        gathers[road("split")],
        0,
        "a transaction that made a node and deleted it was taken for one that has written nothing: {gathers:?}"
    );
    assert!(gathers[road("serial_in_txn")] >= 1, "not counted as gathered serially: {gathers:?}");
    assert_eq!(got, swept(JOIN, false, &first).1, "beside the executor it wrote other nodes");
}

/// A FOLLOWER'S REPLAY has written nothing at its start: its `BEGIN` reads
/// whether its place is applied, and the place is written as it commits.
#[test]
fn a_replays_place_read_at_its_begin_is_no_write() {
    let _one = one_at_a_time();
    let g = shared();
    g.set_exec(Some(Arc::new(FourThreads {
        calls: AtomicUsize::new(0),
    })));
    let stream = g.follower_stream("issuer", "subject", "stream").expect("the stream");
    let (txn, applied) = g.with_txn(g.open_txn(), || g.follower_seq_applied(&stream, 7));
    assert!(!applied.expect("the check"), "the fixture");
    let (src, p) = seek("g", "many");
    let mut kept = None;
    let (gathers, _) = moved(|| {
        let s = parse_any(&src).expect("parse");
        let (back, r) = g.with_txn(txn, || run_stmt(g, &s, p.clone()));
        r.expect("the replay's read");
        kept = Some(back);
    });
    drop(kept);
    g.set_exec(None);
    assert!(gathers[road("split")] >= 1, "a replay that has written nothing gathered on one thread: {gathers:?}");
}

/// A WRITING STATEMENT'S START OVER A LABEL NO INDEX SERVES is gathered as a
/// read's is, and writes what it writes on one thread (ledger L-2684).
#[test]
fn a_writing_statements_start_over_a_label_is_gathered_across_the_executor() {
    let _one = one_at_a_time();
    let (split, across) = swept(SWEEP, true, &[]);
    let (serial, alone) = swept(SWEEP, false, &[]);
    assert!(
        split[road("split")] >= 1,
        "a writing statement's start over a label was not gathered across the executor: {split:?}"
    );
    assert_eq!(serial[road("split")], 0, "{serial:?}");
    assert_eq!(across, alone, "split and serial wrote other nodes");
    let (joined, across) = swept(JOIN, true, &[]);
    assert!(joined[road("split")] >= 1, "the premise: the join gathers its label too: {joined:?}");
    assert_eq!(across, swept(JOIN, false, &[]).1, "split and serial joined other nodes");
}

/// 2,000 starts side by side: their span is read a property at a time.
#[test]
fn a_seek_whose_ids_lie_close_together_is_read_by_walking_their_span() {
    let _one = one_at_a_time();
    let g = shared();
    let (src, p) = seek("h", "dense");
    let (gathers, ids) = moved(|| {
        stmt(g, &src, p);
    });
    let r = road("span_walk");
    assert!(
        gathers[r] >= 1,
        "the seek's starts were not counted as read by their span: {gathers:?}"
    );
    assert!(
        ids[r] >= 2000,
        "the span walk was not counted with its entries: {ids:?}"
    );
}

/// A relationship property the memo of earlier reads lacks is gathered from
/// the relationships' records, with whatever else is asked of them.
#[test]
fn a_relationship_property_the_memo_lacks_is_gathered_from_the_records() {
    let _one = one_at_a_time();
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    stmt(
        &g,
        "UNWIND range(0, 39) AS i CREATE (:At {k: i})-[:T {since: i % 7, w: i}]->(:Bt {k: i})",
        BTreeMap::new(),
    );
    let (gathers, ids) = moved(|| {
        stmt(
            &g,
            "MATCH (a:At)-[r:T]->(b:Bt) RETURN a.k AS ak, r.since AS s, r.w AS w ORDER BY r.w LIMIT 100",
            BTreeMap::new(),
        );
    });
    let r = road("serial_under_min");
    assert!(
        gathers[r] >= 1,
        "the relationships' property was not counted as gathered from their records: {gathers:?}"
    );
    assert!(
        ids[r] >= 40,
        "the gather was not counted with its ids: {ids:?}"
    );
}
