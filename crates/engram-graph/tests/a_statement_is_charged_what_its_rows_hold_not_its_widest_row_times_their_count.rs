#![allow(clippy::disallowed_methods)]
//! A statement is charged what its rows hold, not its widest row times their
//! count (ledger L-2094).
//!
//! On a loaded server the statement memory bound refused a statement for holding
//! 11,687 MB while the whole process held 15,554 MB and that statement had
//! grown it by 278 MB: `MATCH (s:Brook) WHERE … RETURN s.chestnutBark,
//! s.title, s.summary, s.chestnutGrain ORDER BY s.acornHue DESC LIMIT ?`.
//! A place that materialises charged its `n` rows at `n` times the largest
//! row it had sized, so one story whose summary ran to megabytes stood for
//! every story after it; a list another holder shares was charged to every
//! row as if each owned a copy; and the projection held every story that
//! passed its filter to keep the twenty an ORDER BY with a LIMIT returns.
//! Now each row is sized as it comes and summed, a shared list is charged
//! once by the place that holds the rows sharing it, and the projection keeps
//! its best rows as it goes.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{STATEMENT_POOL, STATEMENT_SHARE_FLOOR, last_statement_peak};
use engram_graph::{Graph, QueryResult, RunError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MIB: u64 = 1024 * 1024;

static PROCESS: Mutex<()> = Mutex::new(());

/// A governed ceiling with a statement pool and share floor, put back when
/// dropped.
struct Pool {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64),
}

impl Pool {
    fn of(pool: u64, floor: u64) -> Pool {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(1000, Relaxed),
            STATEMENT_POOL.swap(pool, Relaxed),
            STATEMENT_SHARE_FLOOR.swap(floor, Relaxed),
        );
        Pool { _held: held, was }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        STATEMENT_POOL.store(self.was.1, Relaxed);
        STATEMENT_SHARE_FLOOR.store(self.was.2, Relaxed);
    }
}

fn run_with(g: &Graph, src: &str, params: BTreeMap<String, Value>) -> Result<QueryResult, RunError> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, params)
}

/// Stories in the label.
const STORIES: i64 = 3_000;

/// A story's summary: a kilobyte.
const SUMMARY: usize = 1_000;

/// The first story's summary: eight megabytes, the widest row by far.
const WIDE: usize = 8 << 20;

/// The label `Brook`: [`STORIES`] stories of a title and a summary of
/// [`SUMMARY`] bytes, the first of them [`WIDE`] bytes, each with a status
/// and a time it was last updated.
fn stories() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("wide".to_string(), Value::Str("w".repeat(WIDE)));
    run_with(
        &g,
        "CREATE (:Brook {chestnutBark: 0, title: 'the first', summary: $wide, status: 'live', acornHue: 0})",
        params,
    )
    .expect("the wide story");
    let mut params = BTreeMap::new();
    params.insert("summary".to_string(), Value::Str("s".repeat(SUMMARY)));
    run_with(
        &g,
        &format!(
            "UNWIND range(1, {STORIES}) AS i CREATE (:Brook {{chestnutBark: i, title: 'a story ' + toString(i), \
             summary: $summary, status: CASE WHEN i % 10 = 0 THEN 'gone' ELSE 'live' END, acornHue: i}})"
        ),
        params,
    )
    .expect("the stories");
    g
}

/// A STATEMENT ONCE REFUSED IS CHARGED WHAT IT HOLDS. Its rows hold
/// some megabytes — the wide story's summary, and twenty stories kept of an
/// ORDER BY with a LIMIT, or at most every story's kilobyte — and under a
/// share of 64 MiB it was refused, charged at its widest row times its rows.
/// It is answered, its meter at most a small multiple of what its rows hold.
#[test]
fn the_shape_engram_0_refused_is_answered_and_charged_within_a_bound_of_what_it_holds() {
    let g = stories();
    let _pool = Pool::of(64 * MIB, 64 * MIB);
    let mut params = BTreeMap::new();
    params.insert("cutoff".to_string(), Value::Int(-1));
    params.insert("existing".to_string(), Value::List(std::sync::Arc::new(vec![Value::Int(5), Value::Int(7)])));
    let (r, trace) = engram_observe::with_trace(|| {
        run_with(
            &g,
            "MATCH (s:Brook) WHERE s.status <> 'gone' AND s.acornHue > $cutoff AND NOT s.chestnutBark IN \
             $existing RETURN s.chestnutBark, s.title, s.summary ORDER BY s.acornHue DESC LIMIT 20",
            params,
        )
    });
    let peak = last_statement_peak();
    let rows = r.unwrap_or_else(|e| {
        panic!(
            "a statement holding some megabytes was refused under a share of 64 MiB: {e:?} (its meter's peak {} MB)",
            peak / MIB
        )
    });
    assert_eq!(rows.rows.len(), 20, "the twenty newest");
    assert!(
        trace
            .counters()
            .get("interp.columnar projection kept its best rows of an ORDER BY with a LIMIT")
            .copied()
            .unwrap_or(0)
            > 0,
        "the projection held every story that passed its filter to keep twenty"
    );
    assert_eq!(rows.rows[0][0], Value::Int(STORIES - 1), "newest first: story 3,000 is gone, 2,999 the newest");
    // What its rows can hold at the most: every story's summary and the wide
    // one's, with their titles and handles.
    let most = (WIDE + (STORIES as usize) * (SUMMARY + 256)) as u64;
    assert!(
        peak <= 2 * most,
        "the statement was charged {} MB at its peak, where its rows hold {} MB at the most",
        peak / MIB,
        most / MIB
    );
}

/// A LIST EVERY ROW SHARES IS CHARGED ONCE. A list bound once and carried
/// into every row of an UNWIND is one list on the heap, shared by every row:
/// charged whole to every row, ten thousand rows of a list of a thousand
/// values were charged as ten thousand lists.
#[test]
fn a_list_every_row_shares_is_charged_once_not_once_a_row() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let _pool = Pool::of(1024 * MIB, 1024 * MIB);
    let r = run_with(
        &g,
        "WITH range(1, 1000) AS l UNWIND range(1, 10000) AS i WITH i, l ORDER BY i DESC RETURN i, size(l) AS n",
        BTreeMap::new(),
    )
    .expect("answered");
    assert_eq!(r.rows.len(), 10_000);
    let peak = last_statement_peak();
    // Ten thousand rows of an integer and a handle, and the list once: a few
    // megabytes. Charged once a row, the list alone is 10,000 x 1,000 values.
    let list_once_a_row = 10_000u64 * 1_000 * std::mem::size_of::<Value>() as u64;
    assert!(
        peak < list_once_a_row / 10,
        "rows sharing one list were charged {} MB at the statement's peak: the list once a row ({} MB)",
        peak / MIB,
        list_once_a_row / MIB
    );
    // And at least once: the list is the statement's alone. Against the same
    // statement with an empty list in its place (the review of L-2094): the
    // rows' own bytes are some thirty times the list's, so a peak above the
    // list's bytes alone held whether the list was charged or not.
    let empty = run_with(
        &g,
        "WITH [] AS l UNWIND range(1, 10000) AS i WITH i, l ORDER BY i DESC RETURN i, size(l) AS n",
        BTreeMap::new(),
    )
    .expect("answered");
    assert_eq!(empty.rows.len(), 10_000);
    let control = last_statement_peak();
    let list = 1_000 * std::mem::size_of::<Value>() as u64;
    assert!(
        peak >= control + list,
        "rows sharing one list were charged {peak} bytes at the peak, and the same rows sharing an empty list \
         {control}: less than the list's {list} bytes more"
    );
}

/// Lists in [`lists_only_the_statements_rows_share`]'s statements: a power
/// of two, as the rows holding them are. A place moves its statement's meter
/// at each doubling of the rows it holds, so its last rows are charged at
/// the next; at a power of two that is its last row.
const LISTS: u64 = 1_024;

/// A statement of [`LISTS`] rows, each holding a list of a thousand values
/// that nothing but the statement's rows holds: twice in its own row, and,
/// in the review's shape, once in each of two rows an UNWIND made of it.
fn lists_only_the_statements_rows_share() -> [String; 2] {
    [
        format!(
            "UNWIND range(1, {LISTS}) AS i WITH i, range(1, 1000) AS l WITH i, l, l AS m ORDER BY i DESC \
             RETURN i, size(l) + size(m) AS n"
        ),
        format!(
            "UNWIND range(1, {LISTS}) AS i WITH i, range(1, 1000) AS l UNWIND [1, 2] AS j WITH i, l, j ORDER BY j, i \
             RETURN i, j, size(l) AS n"
        ),
    ]
}

/// LISTS ONLY THE STATEMENT'S OWN ROWS SHARE ARE CHARGED AT LEAST ONCE (the
/// review of L-2094). A list another holder shares was charged at its handle,
/// and so was a list whose every holder is a row of the statement: two rows
/// an UNWIND made of one, a row that names it twice. A thousand lists of a
/// thousand values, held by nothing else, were charged nothing. Each is
/// charged once by the place holding the rows that share it.
#[test]
fn lists_only_the_statements_rows_share_are_charged_at_least_once() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let _pool = Pool::of(1024 * MIB, 1024 * MIB);
    let lists = LISTS * 1_000 * std::mem::size_of::<Value>() as u64;
    for src in lists_only_the_statements_rows_share() {
        let r = run_with(&g, &src, BTreeMap::new()).unwrap_or_else(|e| panic!("`{src}`: {e:?}"));
        assert!(!r.rows.is_empty());
        let peak = last_statement_peak();
        assert!(
            peak >= lists,
            "`{src}` held {} MB of lists only its rows share, and was charged {} MB at its peak",
            lists / MIB,
            peak / MIB
        );
    }
}

/// MANY LISTS ONLY THE STATEMENT'S ROWS SHARE, PAST ITS SHARE, ARE REFUSED
/// (the review of L-2094). Charged nothing, a statement held its lists past
/// its share of the statement pool and was never refused, nor chosen by the
/// reclaim as the statement holding most.
#[test]
fn lists_only_the_statements_rows_share_past_its_share_are_refused() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let lists = LISTS * 1_000 * std::mem::size_of::<Value>() as u64;
    let _pool = Pool::of(lists / 4, lists / 4);
    for src in lists_only_the_statements_rows_share() {
        match run_with(&g, &src, BTreeMap::new()) {
            Err(RunError::StatementMemory { .. }) => {}
            other => panic!(
                "`{src}` held {} MB of lists past its share of {} MB, and was {:?}",
                lists / MIB,
                lists / 4 / MIB,
                other.map(|r| r.rows.len())
            ),
        }
    }
}

/// Nodes of `:Doc`, each holding a list property of a thousand values.
const DOCS: i64 = 1_000;

/// A COLUMNAR PROJECTION OF A LIST PROPERTY IS CHARGED ITS VALUES (the review
/// of L-2094). The projection binds each property into its scope and each
/// projected value into it again for the order, and sized the row while those
/// copies of the list's handle were held: every list it materialised was
/// charged at its handle, as if another holder kept it — a loaded server's
/// `RETURN s.chestnutGrain` among them. A thousand lists of a thousand values
/// are charged at least once, and past the statement's share refused.
#[test]
fn a_columnar_projection_of_a_list_property_is_charged_its_values() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run_with(&g, &format!("UNWIND range(1, {DOCS}) AS i CREATE (:Doc {{k: i, scores: range(1, 1000)}})"), BTreeMap::new())
        .expect("the docs");
    let lists = DOCS as u64 * 1_000 * std::mem::size_of::<Value>() as u64;
    let src = "MATCH (d:Doc) RETURN d.scores AS s ORDER BY d.k DESC";
    {
        let _pool = Pool::of(1024 * MIB, 1024 * MIB);
        let (r, trace) = engram_observe::with_trace(|| run_with(&g, src, BTreeMap::new()));
        let peak = last_statement_peak();
        assert_eq!(r.expect("answered").rows.len(), DOCS as usize);
        assert!(
            trace.counters().get("interp.columnar projection scans").copied().unwrap_or(0) > 0,
            "the premise: the columnar projection answered"
        );
        assert!(
            peak >= lists,
            "a projection of {} MB of list values was charged {} MB at its peak",
            lists / MIB,
            peak / MIB
        );
    }
    let _pool = Pool::of(lists / 4, lists / 4);
    match run_with(&g, src, BTreeMap::new()) {
        Err(RunError::StatementMemory { .. }) => {}
        other => panic!(
            "a projection holding {} MB of list values past its share of {} MB was {:?}",
            lists / MIB,
            lists / 4 / MIB,
            other.map(|r| r.rows.len())
        ),
    }
}
