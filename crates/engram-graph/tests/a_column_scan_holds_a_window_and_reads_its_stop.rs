#![allow(clippy::disallowed_methods)]
//! A column read over a store that pages holds a window of the node
//! partition, not the partition; a statement's column read, a vector index's
//! build — over nodes or relationships, over a store that pages or one that
//! does not — and a property's statistics end within a window once their
//! statement is stopped; a vector index's build is named at its size while
//! it runs, and stops when the server tells builds to stop; a column read
//! past its statement's share falls back to its per-member read; the
//! relationship endpoint check, a relationship constraint's population and a
//! degree table read their partitions as they stream; and the property
//! working set's rebuild of a presence column decodes no value (ledger
//! L-2099).
//!
//! On a loaded server (build 1030) every column read went through a map of every
//! visible record of its span: a paged segment carries no column blocks. A
//! vector index's build and a property's statistics read their column over
//! every node with no budget, held the whole partition, and read no stop;
//! two or three of them overlapping held 10 to 15 GB with their statements'
//! meters at 0 MB, and the kernel killed the server in its third wave. At the
//! warm's end the property working set's rebuild took the process from 13 to
//! 19.8 GB with no client, and 7 GB went when it ended: its presence columns
//! decoded every member's value — an embedding, a body — to keep its id.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::build_budget::BUILD_STOP;
use engram_graph::interp::MEMORY_MAX_MB;
use engram_graph::stmt_memory::{
    HolderKind, STATEMENT_BOUND_REFUSALS, STATEMENT_POOL, STATEMENT_SHARE_FLOOR, StatementName, named_holders,
    with_statement_name,
};
use engram_graph::{
    Dir, Graph, GraphError, RunError, builds_in_flight, run_stmt, set_statement_read_race_hook_for_test, with_cancel,
};
use engram_key::{Namespace, Realm};
use engram_store::{Store, take_column_scan_rows_peak};

/// The tests here install a store's window hook and read process-wide build
/// figures: one at a time.
static PROCESS: Mutex<()> = Mutex::new(());

/// A directory removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!("engram-column-window-graph-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("a scratch directory");
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_with(g: &Graph, q: &str, params: BTreeMap<String, Value>) -> Result<Vec<Vec<Value>>, RunError> {
    run_stmt(g, &parse_any(q).expect("parses"), params).map(|r| r.rows)
}

fn run(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_with(g, q, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"))
}

/// Items in the store.
const N: i64 = 1_000;

/// A node record's body of several kilobytes no read here asks for, as
/// A loaded server's are about 1.75 KB: a read that held every record would hold
/// 4 MB of them here, and a window of four 16 KiB blocks a few dozen.
const BODY: usize = 4_000;

/// Blocks a window spans here: a few records each.
const WINDOW_BLOCKS: usize = 4;

/// [`N`] items with an integer `p`, an embedding `e` of four coordinates —
/// item 7's alone pointing at `[0, 0, 1, 0]` — and a body of [`BODY`]
/// bytes, written through one graph into a store then paged, with versions
/// in its tail; and a second graph over the same store, opened after, with
/// the label's membership built and windows of [`WINDOW_BLOCKS`] blocks.
fn items(tag: &str) -> (Scratch, Store, Arc<Graph>) {
    let dir = Scratch::new(tag);
    let store = Store::new();
    {
        let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
        run_with(
            &writer,
            &format!(
                "UNWIND range(1, {N}) AS i CREATE (:Item {{p: i, body: $body, e: CASE WHEN i = 7 THEN \
                 [0.0, 0.0, 1.0, 0.0] ELSE [toFloat(1 + i % 5), toFloat(1 + i % 3), 0.0, 1.0] END}})"
            ),
            BTreeMap::from([("body".to_string(), Value::Str("x".repeat(BODY)))]),
        )
        .expect("the items");
        let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
        run(&writer, "CREATE (:Item {p: -1, e: [5.0, 1.0, 0.0, 1.0], body: 'y'})");
        run(&writer, "MATCH (n:Item {p: 9}) SET n.q = 1");
    }
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    g.members_any(&["Item".to_string()]).expect("the label's membership");
    store.set_span_window_blocks(WINDOW_BLOCKS);
    (dir, store, g)
}

/// The most records a read here may hold at once: the tail's versions and
/// two windows' rows, a few dozen, against the [`N`] the partition holds.
fn bound(store: &Store) -> u64 {
    store.tail_versions() as u64 + (N / 10) as u64
}

/// Set `flag` at the first window edge of any span walk of `store`'s, and
/// count the edges in `edges`.
fn stop_at_the_first_edge(store: &Store, flag: &Arc<AtomicBool>, edges: &Arc<AtomicU64>) {
    let (flag, edges) = (Arc::clone(flag), Arc::clone(edges));
    store.set_span_window_hook(Some(Arc::new(move || {
        edges.fetch_add(1, SeqCst);
        flag.store(true, SeqCst);
    })));
}

/// A PROPERTY'S STATISTICS OVER LARGE BODIES HOLD A WINDOW, NOT THE
/// PARTITION. Built over every node's column of `p`, with versions in the
/// tail, the read holds the tail's rows and a window of the paged segment's
/// at its peak, and counts every member.
#[test]
fn property_statistics_over_large_bodies_hold_a_window_not_the_partition() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = items("stats");
    let _ = take_column_scan_rows_peak();
    let s = g.property_stats("Item", "p").expect("reads").expect("a sketch");
    let peak = take_column_scan_rows_peak();
    assert_eq!((s.rows, s.non_null), (N as u64 + 1, N as u64 + 1), "every member, and its value");
    assert!(
        peak <= bound(&store),
        "a property's statistics over {} nodes of {BODY} bytes held {peak} records at once: the partition, not a \
         window",
        N + 1
    );
}

/// A STOPPED STATEMENT'S PROPERTY STATISTICS END WITHIN A WINDOW. The
/// statement's flag set at the read's first window edge, the build reads it
/// at its next look and ends, cancelled, nothing of it kept.
#[test]
fn a_stopped_statements_property_statistics_end_within_a_window() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = items("stats-stop");
    let (flag, edges) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    stop_at_the_first_edge(&store, &flag, &edges);
    let got = with_cancel(Some(Arc::clone(&flag)), || g.property_stats("Item", "p"));
    store.set_span_window_hook(None);
    assert!(
        matches!(got, Err(GraphError::Cancelled)),
        "a statement stopped at the read's first window edge built its statistics anyway: {got:?}"
    );
    let crossed = edges.load(SeqCst);
    assert!(crossed <= 2, "the stopped read crossed {crossed} window edges: it read on past its stop");
    // Nothing kept: asked again, unstopped, they are built in full.
    let s = g.property_stats("Item", "p").expect("reads").expect("a sketch");
    assert_eq!(s.non_null, N as u64 + 1);
}

/// The best match of `[0, 0, 1, 0]` by cosine: item 7, and its score.
fn query(g: &Graph) -> Result<Vec<Vec<Value>>, RunError> {
    run_with(
        g,
        "CALL db.index.vector.queryNodes('emb', 1, $q) YIELD node, score RETURN node.p, score",
        BTreeMap::from([(
            "q".to_string(),
            Value::List(vec![Value::Float(0.0), Value::Float(0.0), Value::Float(1.0), Value::Float(0.0)].into()),
        )]),
    )
}

/// What a vector index's build of four coordinates measures one row it
/// keeps at: its id, its vector's header and its place in the build's map,
/// and four coordinates of four bytes.
const VECTOR_ROW: u64 = 64 + 4 * 4;

/// A VECTOR INDEX BUILT OVER LARGE BODIES HOLDS A WINDOW, AND IS NAMED
/// WHILE IT BUILDS. Its build reads every node's embedding as a column: it
/// holds the tail's rows and a window of the segment's at its peak, not the
/// partition, and while it reads it holds a reservation, named on the memory
/// line as a build in flight, with what it measured it holds: at a window
/// edge past the first, the rows it has kept so far at what each costs it,
/// and what its read holds, a window's records at most. It answers as
/// before.
#[test]
fn a_vector_index_built_over_large_bodies_holds_a_window_and_is_named_while_it_builds() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = items("vector");
    run(&g, "CREATE VECTOR INDEX emb FOR (n:Item) ON n.e");
    let (seen, measured) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    {
        let (seen, measured) = (Arc::clone(&seen), Arc::clone(&measured));
        store.set_span_window_hook(Some(Arc::new(move || {
            let now = builds_in_flight();
            seen.fetch_max(now.builds, SeqCst);
            measured.fetch_max(now.measured, SeqCst);
        })));
    }
    let _ = take_column_scan_rows_peak();
    let rows = query(&g).expect("a vector query");
    let peak = take_column_scan_rows_peak();
    store.set_span_window_hook(None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], Value::Int(7), "the best match by cosine");
    assert!(
        peak <= bound(&store),
        "a vector index's build over {} nodes of {BODY} bytes held {peak} records at once",
        N + 1
    );
    assert!(
        seen.load(SeqCst) >= 1,
        "the vector index's build read every node's embedding holding no reservation: the memory line could not \
         name it"
    );
    // A window's records at most besides the rows kept: a few dozen of
    // `BODY` bytes, against the megabytes the partition holds.
    let most = (N as u64 + 1) * VECTOR_ROW + bound(&store) * (BODY as u64 + 256);
    let measured = measured.load(SeqCst);
    assert!(
        measured >= VECTOR_ROW && measured <= most,
        "the vector index's build was named at {measured} bytes at its window edges, where it held from one row's \
         {VECTOR_ROW} bytes to {most}"
    );
}

/// A VECTOR INDEX BUILT OVER A STORE THAT PAGES NO SEGMENT IS MEASURED AND
/// STOPPED AS IT READS (ledger L-2099's review). Over a store in memory — a
/// `--data-dir` server's, an embedded database's — the build's column read
/// collected the column whole and handed it over at the end, asking its look
/// only while it resolved the rows in row form: over rows compacted into
/// column blocks it read no stop, and the build was measured at the rows it
/// had kept when it last looked, none. The read streams as over a store that
/// pages, and the look is asked every 1,024 rows: a statement whose flag is
/// set as its build is first measured with a row in hand ends cancelled, and
/// the next builds the index in full.
#[test]
fn a_vector_index_built_over_a_store_that_pages_no_segment_is_measured_and_stopped_as_it_reads() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let store = Store::new();
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    run(
        &g,
        "UNWIND range(1, 30000) AS i CREATE (:Item {p: i, e: CASE WHEN i = 7 THEN [0.0, 0.0, 1.0, 0.0] ELSE \
         [toFloat(1 + i % 5), toFloat(1 + i % 3), 0.0, 1.0] END})",
    );
    store.seal().expect("seal");
    let _ = store.compact_all();
    assert!(store.columnar_stats().1 >= 30_000, "the premise: the nodes are column blocks");
    assert_eq!(store.resident_segment_count(), store.segment_count(), "the premise: no segment pages");
    run(&g, "CREATE VECTOR INDEX emb FOR (n:Item) ON n.e");
    // Scored exactly: what is read here is the build's column read, and an
    // approximate search's answer is not the same over every build.
    g.set_vector_exact_max(100_000);
    // The label's membership built first: the only build the stopped
    // statement measures is its vector index's.
    g.members_any(&["Item".to_string()]).expect("the label's membership");
    // The statement's flag set from the build's first measure of a row it
    // kept, read where the build reads its stops: its reservation.
    let flag = Arc::new(AtomicBool::new(false));
    let (got, trace) = engram_observe::with_trace(|| {
        let flag = Arc::clone(&flag);
        with_cancel(Some(Arc::clone(&flag)), || {
            let watch = std::thread::spawn({
                let flag = Arc::clone(&flag);
                move || {
                    let began = std::time::Instant::now();
                    while builds_in_flight().measured < VECTOR_ROW && began.elapsed() < std::time::Duration::from_secs(30) {
                        std::thread::yield_now();
                    }
                    flag.store(true, SeqCst);
                }
            });
            let got = query(&g);
            let _ = watch.join();
            got
        })
    });
    let rows_read = trace.counters().get("store.column scans stopped by their caller").copied().unwrap_or(0);
    assert!(
        matches!(got, Err(RunError::Cancelled)) && rows_read >= 1,
        "a statement stopped while its vector index's build read a store that pages no segment ran on: {got:?}, \
         its column read stopped {rows_read} time(s); counters {:?}",
        trace.counters().iter().filter(|(k, _)| k.contains("build") || k.contains("column")).collect::<Vec<_>>()
    );
    let rows = query(&g).expect("a vector query");
    assert_eq!(rows[0][0], Value::Int(7), "built in full by the next statement");
}

/// A STATEMENT'S VECTOR INDEX BUILD STOPS WHEN THE SERVER TELLS BUILDS TO
/// STOP (ledger L-2099's review). Past 95% of the ceiling and rising the
/// server tells every build in flight to stop, and every partition-wide
/// build read that whoever ran it — but a vector index's build a statement
/// ran, which read its statement's stop alone and built on until the reclaim
/// stopped the statement. It stops, publishing nothing, and its statement,
/// which has no other way to answer, is answered with the transient refusal
/// for memory; once builds may run again, the next statement builds it.
#[test]
fn a_statements_vector_index_build_stops_when_the_server_tells_builds_to_stop() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, _store, g) = items("vector-builds-stop");
    run(&g, "CREATE VECTOR INDEX emb FOR (n:Item) ON n.e");
    // A governed ceiling, so the statement runs under a meter, and builds
    // told to stop.
    let was = MEMORY_MAX_MB.swap(100_000, SeqCst);
    BUILD_STOP.store(true, SeqCst);
    let got = query(&g);
    BUILD_STOP.store(false, SeqCst);
    MEMORY_MAX_MB.store(was, SeqCst);
    assert!(
        matches!(got, Err(RunError::StatementMemory { .. })),
        "a statement's vector index build read on past the server's stop of builds: {got:?}"
    );
    let rows = query(&g).expect("a vector query");
    assert_eq!(rows[0][0], Value::Int(7), "built in full by the next statement");
}

/// A COLUMN READ PAST ITS STATEMENT'S SHARE FALLS BACK, AND ITS STATEMENT
/// ANSWERS (ledger L-2099's review: degrade, never stop). A label's read of
/// a column charges what it holds to its statement's meter as it walks; past
/// the statement's share it was stopped, and the statement refused, where
/// the same read declined at its byte budget and the members were read one
/// by one. Here fifteen hundred items are made after the store paged, so the
/// write tail holds fifteen hundred records of [`BODY`] bytes past the paged
/// segment's last, and the statement's share is 1 MiB: a read of presence
/// reads them in one window of the tail (ledger L-2102), about 6 MB, and at
/// its look at its 1,024th row is past its share, while the rest of the
/// statement holds well under it. The read declines to the per-member read,
/// and the statement answers, refused by nothing: no refusal past a share is
/// counted, as the server's reclaim reads that count as statements refused
/// for want of the pool.
#[test]
fn a_column_read_past_its_statements_share_falls_back_and_its_statement_answers() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = items("share");
    run_with(
        &g,
        "UNWIND range(1, 1500) AS i CREATE (:Item {p: 10000 + i, body: $body})",
        BTreeMap::from([("body".to_string(), Value::Str("x".repeat(BODY)))]),
    )
    .expect("the items past the paged segment");
    assert!(store.tail_versions() >= 1_500, "the premise: the tail holds fifteen hundred large records");
    // No column cached: the statement reads the column.
    g.set_prop_column_budget(0);
    let was = MEMORY_MAX_MB.swap(100_000, SeqCst);
    let pool = STATEMENT_POOL.swap(1, SeqCst);
    let floor = STATEMENT_SHARE_FLOOR.swap(1 << 20, SeqCst);
    let refusals = STATEMENT_BOUND_REFUSALS.load(SeqCst);
    let (got, trace) = engram_observe::with_trace(|| {
        run_with(&g, "MATCH (n:Item) WHERE n.body IS NOT NULL RETURN count(n) AS c", BTreeMap::new())
    });
    STATEMENT_SHARE_FLOOR.store(floor, SeqCst);
    STATEMENT_POOL.store(pool, SeqCst);
    MEMORY_MAX_MB.store(was, SeqCst);
    assert_eq!(
        got.as_ref().ok(),
        Some(&vec![vec![Value::Int(N + 1 + 1_500)]]),
        "a statement whose column read passed its share was refused, not answered by its per-member read: {got:?}"
    );
    let declined = trace
        .counters()
        .get("graph.a column read past its statement's share declined to its per-member read")
        .copied()
        .unwrap_or(0);
    assert!(declined >= 1, "the fixture: no column read passed its statement's share");
    assert_eq!(
        STATEMENT_BOUND_REFUSALS.load(SeqCst),
        refusals,
        "a read that declined to its per-member read was counted as a statement refused past its share"
    );
}

/// A STOPPED STATEMENT'S COLUMN READ ENDS WITHIN A WINDOW. A label's read of
/// a column, by value — a columnar aggregate's — and by presence, reads its
/// statement's stop at each window and every 1,024 rows: its flag set at the
/// read's first window edge, the read ends at its next look, and the
/// statement ends cancelled. Unstopped, each answers in full.
#[test]
fn a_stopped_statements_column_read_ends_within_a_window() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = items("read-stop");
    for q in [
        "MATCH (n:Item) RETURN sum(n.p) AS s",
        "MATCH (n:Item) WHERE n.body IS NOT NULL RETURN count(n) AS c",
    ] {
        let (flag, edges) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
        stop_at_the_first_edge(&store, &flag, &edges);
        let (got, trace) = engram_observe::with_trace(|| {
            with_cancel(Some(Arc::clone(&flag)), || run_with(&g, q, BTreeMap::new()))
        });
        store.set_span_window_hook(None);
        assert!(matches!(got, Err(RunError::Cancelled)), "a statement stopped at its read's first window edge ran on: {q}: {got:?}");
        let crossed = edges.load(SeqCst);
        assert!(crossed <= 2, "the stopped read crossed {crossed} window edges: {q}");
        let stopped = trace.counters().get("graph.a column read was stopped with its statement").copied().unwrap_or(0);
        assert!(stopped >= 1, "the fixture: the statement's column read was not what its stop ended: {q}");
    }
    assert_eq!(run(&g, "MATCH (n:Item) RETURN sum(n.p) AS s"), vec![vec![Value::Int(500_500 - 1)]]);
    assert_eq!(
        run(&g, "MATCH (n:Item) WHERE n.body IS NOT NULL RETURN count(n) AS c"),
        vec![vec![Value::Int(N + 1)]]
    );
}

/// [`N`] relationships of type `SIM`, each with an embedding `e` — relationship
/// 7's alone pointing at `[0, 0, 1, 0]` — and a body of [`BODY`] bytes,
/// written into a store then paged, with versions in its tail; a second graph
/// over it, windows of [`WINDOW_BLOCKS`] blocks.
fn links(tag: &str) -> (Scratch, Store, Arc<Graph>) {
    let dir = Scratch::new(tag);
    let store = Store::new();
    {
        let writer = Graph::new(store.clone(), Realm(1), Namespace(1));
        run_with(
            &writer,
            &format!(
                "UNWIND range(1, {N}) AS i CREATE (:A {{k: i}})-[:SIM {{k: i, body: $body, e: CASE WHEN i = 7 THEN \
                 [0.0, 0.0, 1.0, 0.0] ELSE [toFloat(1 + i % 5), toFloat(1 + i % 3), 0.0, 1.0] END}}]->(:B {{k: i}})"
            ),
            BTreeMap::from([("body".to_string(), Value::Str("x".repeat(BODY)))]),
        )
        .expect("the links");
        let _cache = store.into_paged(&dir.0, 1 << 20).expect("the store paged");
        run(&writer, "MATCH (a:A {k: 9})-[r:SIM]->() SET r.q = 1");
    }
    assert!(store.tail_versions() > 0, "the premise: the tail holds versions");
    let g = Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)));
    store.set_span_window_blocks(WINDOW_BLOCKS);
    (dir, store, g)
}

/// The best match of `[0, 0, 1, 0]` by cosine among the relationships.
fn rel_query(g: &Graph) -> Result<Vec<Vec<Value>>, RunError> {
    run_with(
        g,
        "CALL db.index.vector.queryRelationships('remb', 1, $q) YIELD relationship RETURN relationship.k",
        BTreeMap::from([(
            "q".to_string(),
            Value::List(vec![Value::Float(0.0), Value::Float(0.0), Value::Float(1.0), Value::Float(0.0)].into()),
        )]),
    )
}

/// A RELATIONSHIP VECTOR INDEX BUILT OVER LARGE BODIES HOLDS A WINDOW, AND
/// A STOPPED STATEMENT'S ENDS WITHIN ONE. Its build reads every
/// relationship's embedding as a column: it holds the tail's rows and a
/// window of the segment's at its peak, not the partition; its statement's
/// flag set at the build's first window edge, it reads it at its next look,
/// publishes nothing, and the statement ends cancelled; the next builds it.
#[test]
fn a_relationship_vector_index_build_holds_a_window_and_a_stopped_one_ends_within_it() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = links("rel-vector");
    run(&g, "CREATE VECTOR INDEX remb FOR ()-[r:SIM]-() ON r.e");
    let (flag, edges) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    stop_at_the_first_edge(&store, &flag, &edges);
    let got = with_cancel(Some(Arc::clone(&flag)), || rel_query(&g));
    store.set_span_window_hook(None);
    assert!(
        matches!(got, Err(RunError::Cancelled)),
        "a statement stopped at its relationship vector build's first window edge ran on: {got:?}"
    );
    let crossed = edges.load(SeqCst);
    assert!(crossed <= 2, "the stopped build crossed {crossed} window edges: it read on past its stop");
    let _ = take_column_scan_rows_peak();
    let rows = rel_query(&g).expect("a relationship vector query");
    let peak = take_column_scan_rows_peak();
    assert_eq!(rows[0][0], Value::Int(7), "built in full by the next statement");
    assert!(
        peak <= bound(&store),
        "a relationship vector index's build over {N} relationships of {BODY} bytes held {peak} records at once"
    );
}

/// A STOPPED STATEMENT'S VECTOR INDEX BUILD ENDS WITHIN A WINDOW. Its flag
/// set at the build's first window edge, the build reads it at its next
/// look, publishes nothing, and the statement ends cancelled; the next
/// statement builds it in full.
#[test]
fn a_stopped_statements_vector_index_build_ends_within_a_window() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, store, g) = items("vector-stop");
    run(&g, "CREATE VECTOR INDEX emb FOR (n:Item) ON n.e");
    let (flag, edges) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    stop_at_the_first_edge(&store, &flag, &edges);
    let got = with_cancel(Some(Arc::clone(&flag)), || query(&g));
    store.set_span_window_hook(None);
    assert!(
        matches!(got, Err(RunError::Cancelled)),
        "a statement stopped at its vector build's first window edge ran on: {got:?}"
    );
    let crossed = edges.load(SeqCst);
    assert!(crossed <= 2, "the stopped build crossed {crossed} window edges: it read on past its stop");
    let rows = query(&g).expect("a vector query");
    assert_eq!(rows[0][0], Value::Int(7), "built in full by the next statement");
}

/// THE PROPERTY WORKING SET'S REBUILD OF A PRESENCE COLUMN DECODES NO VALUE.
/// A presence column keeps its members' ids alone: rebuilt at the warm's end
/// over a property of large values, it asks each member's record whether the
/// property is there, and decodes no value, where it decoded every member's
/// value and held them all to keep their ids. A column of values is still
/// gathered as before. Both answer as a statement's read does.
#[test]
fn the_property_working_sets_rebuild_of_a_presence_column_decodes_no_value() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, _store, g) = items("warm");
    let (kept, trace) = engram_observe::with_trace(|| {
        g.warm_prop_columns(&[("Item".to_string(), "body".to_string(), true)])
    });
    assert_eq!(kept, 1, "the presence column was rebuilt and kept");
    let counters = trace.counters();
    assert_eq!(
        counters.get("graph.column record-gather").copied().unwrap_or(0),
        0,
        "the rebuild of a presence column over a property of {BODY}-byte values decoded every member's value to \
         keep its id"
    );
    assert!(counters.get("graph.column presence point-gather").copied().unwrap_or(0) >= 1);
    assert_eq!(
        run(&g, "MATCH (n:Item) WHERE n.body IS NOT NULL RETURN count(n) AS c"),
        vec![vec![Value::Int(N + 1)]]
    );
    let kept = g.warm_prop_columns(&[("Item".to_string(), "p".to_string(), false)]);
    assert_eq!(kept, 1, "a column of values is rebuilt as before");
    assert_eq!(run(&g, "MATCH (n:Item) WHERE n.p > 990 RETURN count(n) AS c"), vec![vec![Value::Int(10)]]);
}

/// A STATEMENT IS NAMED ON ITS METER WHILE IT RUNS (ledger L-2072). Run
/// with a name — what the Bolt session gives each statement it runs: its
/// connection, its text and when it began — a statement's meter carries it
/// while it runs, so the server's lines beside the memory line and the
/// stop's can name the statement holding the memory, and no meter carries
/// it once the statement has ended.
#[test]
fn a_statement_is_named_on_its_meter_while_it_runs() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    // A governed ceiling, so each statement runs under a meter.
    let was = MEMORY_MAX_MB.swap(100_000, SeqCst);
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "CREATE (:Item {p: 1})");
    const TEXT: &str = "MATCH (n:Item) WHERE n.p = 1 RETURN n.p";
    let seen: Arc<Mutex<Vec<(u64, String, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let seen = Arc::clone(&seen);
        set_statement_read_race_hook_for_test(Some(Box::new(move |_: &Graph| {
            let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
            for h in named_holders() {
                if let (HolderKind::Statement, Some(name)) = (h.look.kind, h.name.as_ref()) {
                    seen.push((name.conn, name.text.to_string(), name.began_ms));
                }
            }
        })));
    }
    let name = Arc::new(StatementName {
        conn: 42,
        text: Arc::from(TEXT),
        began_ms: 7,
        digest: [0; 8],
    });
    let rows = with_statement_name(Some(name), || run(&g, TEXT));
    set_statement_read_race_hook_for_test(None);
    let after = named_holders().into_iter().filter(|h| h.name.is_some()).count();
    MEMORY_MAX_MB.store(was, SeqCst);
    assert_eq!(rows, vec![vec![Value::Int(1)]]);
    let seen = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert!(
        seen.contains(&(42, TEXT.to_string(), 7)),
        "a statement run with a name was not named on its meter while it ran: {seen:?}"
    );
    assert_eq!(after, 0, "a meter named a statement after it ended");
}

/// THE RELATIONSHIP ENDPOINT CHECK READS ITS RELATIONSHIPS AS THEY STREAM,
/// AND READS ITS STOP (ledger L-2099). It read every relationship record of
/// the store into memory before it checked one, and read no stop. It reads
/// them as the partition streams, a part at a time, and answers as before;
/// a statement stopped before it begins ends it at its first look.
#[test]
fn the_relationship_endpoint_check_reads_its_relationships_as_they_stream() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, _store, g) = links("endpoints");
    let (bad, trace) = engram_observe::with_trace(|| g.verify_rel_endpoints());
    assert_eq!(bad.expect("the check"), Vec::<u64>::new(), "every relationship's endpoints exist");
    assert_eq!(
        trace.counters().get("store.scan rows resolved").copied().unwrap_or(0),
        0,
        "the endpoint check read every relationship record into memory first"
    );
    let stopped = with_cancel(Some(Arc::new(AtomicBool::new(true))), || g.verify_rel_endpoints());
    assert!(matches!(stopped, Err(GraphError::Cancelled)), "a stopped statement's endpoint check ran on: {stopped:?}");
}

/// A RELATIONSHIP CONSTRAINT'S POPULATION IS READ AS IT STREAMS (ledger
/// L-2099). Its relationships of the type were found by reading every
/// relationship record of the store, of every type, into memory to keep the
/// ids of one; each record's type is read in place as the partition streams,
/// and the constraint is enforced over the same population as before.
#[test]
fn a_relationship_constraints_population_is_read_as_it_streams() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, _store, g) = links("constraint");
    let (made, trace) = engram_observe::with_trace(|| {
        run_with(&g, "CREATE CONSTRAINT sim_k FOR ()-[r:SIM]-() REQUIRE r.k IS UNIQUE", BTreeMap::new())
    });
    made.expect("the constraint over a population with no duplicate");
    assert_eq!(
        trace.counters().get("store.scan rows resolved").copied().unwrap_or(0),
        0,
        "the constraint read every relationship record into memory to find those of its type"
    );
    let dup = run_with(&g, "MATCH (a:A {k: 1}), (b:B {k: 2}) CREATE (a)-[:SIM {k: 1}]->(b)", BTreeMap::new());
    assert!(dup.is_err(), "the constraint does not hold over the population it was built from: {dup:?}");
}

/// A DEGREE TABLE'S BUILD STOPS WHEN BUILDS ARE TOLD TO, AND THE NODE'S OWN
/// COUNT ANSWERS (ledger L-2099). It collected every adjacency row of its
/// side before it counted one, with no reservation and no stop. Past 95% of
/// the ceiling and rising, told to stop, it ends within 1,024 rows,
/// publishing nothing, and the degree asked for is answered by the node's own
/// count; once builds may run again it is built, and answers the same.
#[test]
fn a_degree_tables_build_stops_when_builds_are_told_to_and_the_nodes_own_count_answers() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let (_dir, _store, g) = links("degree");
    g.set_degree_table_after(0);
    let rows = run(&g, "MATCH (a:A {k: 9}) RETURN id(a) AS id");
    let Value::Int(node) = rows[0][0] else {
        panic!("an id: {rows:?}");
    };
    BUILD_STOP.store(true, SeqCst);
    let (n, trace) = engram_observe::with_trace(|| g.count_adjacent_memo(node as u64, Dir::Both, &None));
    BUILD_STOP.store(false, SeqCst);
    let counters = trace.counters();
    assert_eq!(n, 1, "the node's own count");
    assert_eq!(
        counters.get("graph.degree tables built").copied().unwrap_or(0),
        0,
        "a degree table was built and published past the server's stop of builds"
    );
    assert!(
        counters
            .get("graph.a derived build was stopped part way for memory and published nothing")
            .copied()
            .unwrap_or(0)
            >= 1,
        "the degree table's build read no stop"
    );
    let (n, trace) = engram_observe::with_trace(|| g.count_adjacent_memo(node as u64, Dir::Both, &None));
    assert_eq!(n, 1, "answered from the table");
    assert_eq!(trace.counters().get("graph.degree tables built").copied().unwrap_or(0), 1, "built once builds may run");
}

/// THE PROPERTY WORKING SET'S REBUILD STOPS A COLUMN'S GATHER PAST THE
/// BUDGET (ledger L-2103). A values column was gathered whole, every member's
/// value, before the cache was asked whether it fits; one past the
/// property-column budget was held whole for its gather and let go of. It is
/// gathered a part at a time, its bytes summed as each part returns, and
/// ends past the budget: it holds at most the budget and a part, keeps
/// nothing, and the warm goes on to the next column, which it keeps.
#[test]
fn the_working_sets_rebuild_stops_a_columns_gather_past_the_budget() {
    let _one = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut params = BTreeMap::new();
    params.insert("v".to_string(), Value::Str("v".repeat(100)));
    run_with(&g, "UNWIND range(1, 100000) AS i CREATE (:W {v: $v, w: i})", params).expect("the label");
    // A megabyte: the column of `v` holds some eighteen.
    g.set_prop_column_budget(1 << 20);
    let want = vec![
        ("W".to_string(), "v".to_string(), false),
        ("W".to_string(), "w".to_string(), false),
    ];
    let (kept, trace) = engram_observe::with_trace(|| g.warm_prop_columns(&want));
    let counted = |name: &str| trace.counters().get(name).copied().unwrap_or(0);
    let gathered = counted("graph.column entries gathered");
    assert_eq!(kept, 0, "neither column fits a megabyte: `w` holds 100,000 integers of 80 bytes and more");
    assert!(
        gathered <= 50_000,
        "the rebuild gathered {gathered} entries for two columns past a budget of a megabyte: it gathered each \
         column whole before it asked whether it fits"
    );
    // A budget `w` fits: the warm goes on past `v` and keeps it.
    g.set_prop_column_budget(16 << 20);
    assert_eq!(g.warm_prop_columns(&want), 1, "the next column, which fits, is kept");
}
