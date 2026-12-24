#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! A stop whose memory leaves no room for the refresh and the warm repairs,
//! never rebuilds, its stale derived bases before it persists, and the next
//! start keeps every current adjacency table and walks a direction only for
//! its untyped table (ledger L-2523).
//!
//! A relationship written after the last read of one direction left that
//! direction's tables behind their epoch at such a stop: the persist left
//! them out, and the start walked the whole side to build them again, over
//! every current table it had just adopted. The stop now brings every base
//! behind its epoch current from the change logs first
//! (`Graph::repair_derived_for_stop`), as a server's checkpoint does over
//! half its memory ceiling; one the logs cannot carry is left out with its
//! reason, and the start's walk of its side keeps the typed tables that are
//! current. A type whose table the file did not hold is read, after the start,
//! from its side's untyped table kept to its type, and its table is left to the
//! build thread.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Dir, Graph, WarmDirection, WarmWalk, WarmWalkEnd, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEPT: &str = "graph.warm kept an adopted adjacency direction";
const BUILT: &str = "graph.adjacency tables built";
const REPAIRED: &str = "graph.derived stop repair brought an adjacency table current";
const NODE_CEILING: &str = "graph.derived stop repair left a table past the node ceiling";
const SERVED: &str = "graph.adjacency typed row served from the untyped table";
const NEVER_BUILT: &str = "graph.adjacency typed row served from the untyped table: the type's table was never built";
const WALKED: &str = "graph.adjacency visit walked the store";
const ASKED: &str = "graph.adjacency table asked of the build thread";
const PAST_THE_CAP: &str = "graph.adjacency typed row served from the untyped table: past the asks cap";

/// One test at a time: the last reads `ADJ_TABLES_BUILT`, which is
/// process-wide, across a warm, and every other test here builds tables.
static SERIAL: Mutex<()> = Mutex::new(());

struct TmpDir(std::path::PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let mut p = std::env::temp_dir();
        p.push(format!("engram-stoprepair-{}-{}-{}", tag, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        TmpDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stmt(g: &Graph, src: &str) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let txn = g.open_txn();
    let (txn, r) = g.with_txn(txn, || run_query(g, &q, BTreeMap::new()));
    match r {
        Ok(_) => g.commit_owned(txn).unwrap_or_else(|e| panic!("commit {src}: {e:?}")),
        Err(e) => {
            g.rollback_owned(txn);
            panic!("run {src}: {e:?}");
        }
    }
}

/// The rows `src` answers, read by `g`.
fn read(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

/// The one integer `src` answers, read by `g`.
fn int(g: &Graph, src: &str) -> i64 {
    match read(g, src).first().and_then(|r| r.first()) {
        Some(Value::Int(n)) => *n,
        other => panic!("{src}: {other:?}"),
    }
}

/// Every `:Item`'s id.
fn ids(g: &Graph) -> Vec<u64> {
    read(g, "MATCH (n:Item) RETURN id(n) ORDER BY n.id")
        .into_iter()
        .map(|r| match r[0] {
            Value::Int(i) => i as u64,
            ref v => panic!("an id: {v:?}"),
        })
        .collect()
}

fn graph_on(store: &Store) -> Arc<Graph> {
    Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

/// Thirty-two `:Item` nodes, a `HOLDS` from the first to each other one and
/// fifteen `LINK`s between others, sealed in several segments.
fn build(g: &Graph, s: &Store) {
    g.set_degree_table_after(0);
    for i in 0..32i64 {
        stmt(g, &format!("CREATE (:Item {{id: {i}}})"));
        if i % 8 == 7 {
            s.seal();
        }
    }
    for i in 1..32i64 {
        stmt(g, &format!("MATCH (a:Item {{id: 0}}), (b:Item {{id: {i}}}) CREATE (a)-[:HOLDS]->(b)"));
        if i % 8 == 0 {
            s.seal();
        }
    }
    for i in 1..16i64 {
        stmt(g, &format!("MATCH (a:Item {{id: {i}}}), (b:Item {{id: {}}}) CREATE (a)-[:LINK]->(b)", (i + 5) % 32));
    }
    s.seal();
}

/// Every neighbourhood of `nodes`, out and in, of every type and of each.
type Answers = Vec<(u64, Dir, Option<Vec<u32>>, Vec<u64>)>;

fn answers(g: &Graph, nodes: &[u64]) -> Answers {
    let sets = [None, g.type_tokens_peek(&["HOLDS".to_string()]), g.type_tokens_peek(&["LINK".to_string()])];
    let mut out = Vec::new();
    for &n in nodes {
        for dir in [Dir::Out, Dir::In] {
            for types in &sets {
                let mut peers: Vec<u64> = g.adjacent_slim(n, dir, types).iter().map(|e| e.peer).collect();
                peers.sort_unstable();
                out.push((n, dir, types.clone(), peers));
            }
        }
    }
    out
}

/// What a graph that adopted nothing answers over `store`'s rows.
fn rebuilt(store: &Store, nodes: &[u64]) -> Answers {
    let g = graph_on(store);
    g.set_degree_table_after(0);
    answers(&g, nodes)
}

/// A server's checkpoint before its persist: the tail sealed and spilled, and
/// the log checkpointed behind the spill.
fn seal_and_spill(store: &Store, dir: &std::path::Path, cache: &Arc<engram_store::paged::BlockCache>) {
    store.seal();
    let (_, below) = store.spill_sealed_into_reporting(dir, cache).expect("spill");
    if let Some(below) = below {
        match store.checkpoint_wal(below) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {}
            Err(e) => panic!("checkpoint the log: {e}"),
        }
    }
}

/// A start of `dir`, whose log is `wal`: what it adopted, the counters its
/// adoption moved, its store and the graph that adopted.
fn restart(dir: &std::path::Path, wal: &std::path::Path) -> (usize, BTreeMap<String, u64>, Store, Arc<Graph>) {
    let (store, _cache) = Store::open_paged_dir_with_wal(dir, 8 << 20, wal).expect("reopen");
    let g = graph_on(&store);
    let (adopted, tr) = engram_observe::with_trace(|| g.adopt_derived_sidecar(dir));
    (adopted, tr.counters().clone(), store, g)
}

fn count(c: &BTreeMap<String, u64>, key: &str) -> u64 {
    c.get(key).copied().unwrap_or(0)
}

/// THE CASE: a relationship written, only the out direction read since, and
/// a stop over half the memory ceiling. The stop repairs the in direction's
/// untyped table and both of `HOLDS`' from the change logs, builds nothing,
/// and leaves nothing out; the next start adopts every table, and its warm
/// keeps both directions with no walk and no table built. The adopted tables
/// answer as the store's rows do.
#[test]
fn a_stop_repairs_the_direction_no_statement_read_and_the_start_walks_neither() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("case");
    let wal = dir.path().join("engram.wal");
    let (nodes, truth, repair, stop, at_stop) = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let first = g.warm();
        assert_eq!(
            first.tables + first.adopted_tables,
            6,
            "the premise: the untyped table and one a type, each direction: {first:?}"
        );
        stmt(&g, "MATCH (a:Item {id: 3}), (b:Item {id: 4}) CREATE (a)-[:HOLDS]->(b)");
        let nodes = ids(&g);
        for &n in &nodes {
            let _ = g.adjacent_slim(n, Dir::Out, &None);
        }
        assert_eq!(
            g.adj_table_current_for_test(b'I', &None),
            Some(false),
            "the premise: the in direction's untyped table is behind its epoch at the stop"
        );
        seal_and_spill(&store, dir.path(), &cache);
        let (repair, tr) = engram_observe::with_trace(|| g.repair_derived_for_stop(&|| false));
        let stop = g.persist_derived_at_stop_within(dir.path(), 0, u64::MAX);
        store.sync_pending().expect("the closing sync");
        (nodes.clone(), answers(&g, &nodes), repair, stop, tr.counters().clone())
    };
    assert_eq!(repair.stopped, None, "the repair stopped: {repair}");
    assert!(repair.adjacency_repaired >= 3, "the in untyped table and `HOLDS`' two were not all repaired: {repair}");
    assert_eq!(
        (repair.left_log_floor, repair.left_node_ceiling, repair.left_cost, repair.left_behind, repair.not_reached),
        (0, 0, 0, 0, 0),
        "the repair left a base behind: {repair}"
    );
    assert_eq!(count(&at_stop, REPAIRED), repair.adjacency_repaired as u64, "{at_stop:?}");
    assert_eq!(count(&at_stop, BUILT), 0, "the stop's repair built a table: {at_stop:?}");
    assert!(stop.written, "the stop wrote no file: {stop:?}");
    assert_eq!(stop.left_out, 0, "the stop left a base out after its repair: {stop:?}");

    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the next start adopted nothing: {at_start:?}");
    let (report, warmed) = engram_observe::with_trace(|| r.warm());
    let kept = WarmDirection { kept: 3, ..WarmDirection::default() };
    assert_eq!(
        (report.phases.adjacency_out, report.phases.adjacency_in),
        (kept, kept),
        "the start's warm walked, or did not keep every adopted table: {report:?}"
    );
    assert_eq!(report.tables, 0, "the start's warm built a table: {report:?}");
    assert_eq!(count(warmed.counters(), BUILT), 0, "the start's warm built a table: {:?}", warmed.counters());
    assert_eq!(count(warmed.counters(), KEPT), 2, "a direction was not kept: {:?}", warmed.counters());
    assert_eq!(answers(&r, &nodes), truth, "the adopted bases answer otherwise than the process that wrote them");
    assert_eq!(answers(&r, &nodes), rebuilt(&store, &nodes), "and otherwise than the rows the store holds");
}

/// THE REPAIR UNDER STEADY WRITES: a writer commits relationships while the
/// stop repairs, and on after it. What the repair published, and what the
/// persist wrote of it, the next start adopts, catches up over the writes
/// the log holds, and answers as the store's rows do.
#[test]
fn a_stops_repair_under_steady_writes_leaves_a_file_the_next_start_answers_truly_from() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("writes");
    let wal = dir.path().join("engram.wal");
    let (nodes, repair, written) = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let _ = g.warm();
        stmt(&g, "MATCH (a:Item {id: 3}), (b:Item {id: 4}) CREATE (a)-[:HOLDS]->(b)");
        let nodes = ids(&g);
        seal_and_spill(&store, dir.path(), &cache);
        let done = AtomicBool::new(false);
        let (repair, written) = std::thread::scope(|s| {
            let writer = s.spawn(|| {
                let mut written = 0i64;
                while written < 8 || !done.load(Ordering::Relaxed) {
                    stmt(
                        &g,
                        &format!(
                            "MATCH (a:Item {{id: {}}}), (b:Item {{id: {}}}) CREATE (a)-[:LINK]->(b)",
                            written % 32,
                            (written * 7 + 3) % 32
                        ),
                    );
                    written += 1;
                }
                written
            });
            let repair = g.repair_derived_for_stop(&|| false);
            done.store(true, Ordering::Relaxed);
            (repair, writer.join().expect("the writer"))
        });
        let stop = g.persist_derived_at_stop_within(dir.path(), 0, u64::MAX);
        assert!(stop.written, "the stop wrote no file: {stop:?}");
        store.sync_pending().expect("the closing sync");
        (nodes, repair, written)
    };
    assert_eq!(repair.stopped, None, "the repair stopped: {repair}");
    assert_eq!(
        repair.left_log_floor + repair.left_node_ceiling + repair.left_cost,
        0,
        "the logs could not carry a repair of a write or two: {repair}"
    );
    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the next start adopted nothing: {at_start:?}");
    assert_eq!(
        int(&r, "MATCH (:Item)-[:LINK]->(:Item) RETURN count(*)"),
        15 + written,
        "the premise: the start's store holds every write"
    );
    let _ = r.warm();
    assert_eq!(answers(&r, &nodes), rebuilt(&store, &nodes), "the start answers otherwise than the rows the store holds");
}

/// A TABLE PAST THE NODE CEILING IS LEFT OUT WITH ITS REASON. A burst of
/// `LINK`s between new nodes, more than a repair holds, with the cost gate
/// off, leaves the untyped tables and `LINK`'s behind past repair: the stop
/// leaves those four out and says why, and writes `HOLDS`' tables, current.
/// The next start walks each direction once, for the untyped table and
/// `LINK`'s, and keeps `HOLDS`' as adopted.
#[test]
fn a_table_past_the_node_ceiling_is_left_out_with_its_reason_and_the_start_walks_its_side_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("ceiling");
    let wal = dir.path().join("engram.wal");
    let (nodes, repair, stop, at_stop) = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let _ = g.warm();
        g.set_adj_cost_repair(false);
        stmt(&g, "UNWIND range(0, 4199) AS i CREATE (:Item {id: 100000 + i})-[:LINK]->(:Item {id: 200000 + i})");
        let nodes = ids(&g);
        seal_and_spill(&store, dir.path(), &cache);
        let (repair, tr) = engram_observe::with_trace(|| g.repair_derived_for_stop(&|| false));
        let stop = g.persist_derived_at_stop_within(dir.path(), 0, u64::MAX);
        store.sync_pending().expect("the closing sync");
        (nodes, repair, stop, tr.counters().clone())
    };
    assert_eq!(repair.left_node_ceiling, 4, "the untyped tables and `LINK`'s were not left past the node ceiling: {repair}");
    assert_eq!(repair.adjacency_repaired, 0, "a table past the node ceiling was repaired: {repair}");
    assert_eq!(repair.stopped, None, "the repair stopped: {repair}");
    assert_eq!(count(&at_stop, NODE_CEILING), 4, "{at_stop:?}");
    assert_eq!(count(&at_stop, BUILT), 0, "the stop's repair built a table: {at_stop:?}");
    assert!(repair.to_string().contains("4 past the node ceiling"), "the stop's line does not say why: {repair}");
    assert!(stop.written, "the stop wrote no file: {stop:?}");
    assert_eq!(
        stop.left_out,
        repair.left_node_ceiling + repair.left_behind,
        "the stop left out otherwise than what its repair left behind: {stop:?}, {repair}"
    );

    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the next start adopted nothing: {at_start:?}");
    let (report, warmed) = engram_observe::with_trace(|| r.warm());
    let walked = WarmDirection {
        kept: 1,
        rebuilt: 2,
        walk: Some((WarmWalk::UntypedMissing, WarmWalkEnd::Built)),
        ..WarmDirection::default()
    };
    assert_eq!(
        (report.phases.adjacency_out, report.phases.adjacency_in),
        (walked, walked),
        "each direction is not one walk for the untyped table and `LINK`'s beside `HOLDS`' kept: {report:?}"
    );
    assert_eq!(count(warmed.counters(), BUILT), 0, "the warm counted its builds as built after the start: {:?}", warmed.counters());
    assert_eq!(answers(&r, &nodes), rebuilt(&store, &nodes), "the start answers otherwise than the rows the store holds");
}

/// Every node's rows of the type `t`, out and in, in the order served, each
/// as its peer, its type's token and its relationship.
fn typed_rows(g: &Graph, nodes: &[u64], t: &str) -> Vec<Vec<(u64, u32, u64)>> {
    let types = g.type_tokens_peek(&[t.to_string()]);
    assert!(matches!(&types, Some(tt) if !tt.is_empty()), "the premise: `{t}` is minted");
    nodes
        .iter()
        .flat_map(|&n| {
            [Dir::Out, Dir::In].map(|d| {
                g.adjacent_slim(n, d, &types).iter().map(|a| (a.peer, a.type_token, a.rel)).collect::<Vec<_>>()
            })
        })
        .collect()
}

/// A TYPE WHOSE TABLE THE FILE DID NOT HOLD IS READ FROM THE UNTYPED TABLE.
/// Readers of every relationship build the untyped tables, and none expands
/// `HOLDS` or `LINK`; `NEXT` is written after, and the stop repairs the
/// untyped tables over it. The file holds the untyped tables alone, and the
/// start's warm keeps both directions with no walk. With a build thread, the
/// first expand of each type, out and in, walks nothing and builds nothing:
/// it is answered from the untyped table kept to the type, the rows a fresh
/// build answers, each row counted as one whose type's table was never built,
/// and each table is asked of the thread once. The thread then publishes the
/// six, and they answer the same rows.
#[test]
fn a_type_whose_table_the_file_did_not_hold_is_read_from_the_untyped_table_with_no_walk() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TmpDir::new("unheld");
    let wal = dir.path().join("engram.wal");
    let types = ["HOLDS", "LINK", "NEXT"];
    let (nodes, repair, stop) = {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let nodes = ids(&g);
        for &n in &nodes {
            for side in [Dir::Out, Dir::In] {
                let _ = g.adjacent_slim(n, side, &None);
            }
        }
        for i in 0..6i64 {
            stmt(&g, &format!("MATCH (a:Item {{id: {i}}}), (b:Item {{id: {}}}) CREATE (a)-[:NEXT]->(b)", i + 1));
        }
        for tag in [b'O', b'I'] {
            assert_eq!(g.adj_table_current_for_test(tag, &None), Some(false), "the premise: the untyped table is behind `NEXT`");
            for t in types {
                let tokens = g.type_tokens_peek(&[t.to_string()]);
                assert_eq!(g.adj_table_current_for_test(tag, &tokens), None, "the premise: no `{t}` table is published");
            }
        }
        seal_and_spill(&store, dir.path(), &cache);
        let repair = g.repair_derived_for_stop(&|| false);
        let stop = g.persist_derived_at_stop_within(dir.path(), 0, u64::MAX);
        store.sync_pending().expect("the closing sync");
        (nodes, repair, stop)
    };
    assert_eq!(repair.adjacency_repaired, 2, "the untyped tables were not both repaired: {repair}");
    assert!(stop.written, "the stop wrote no file: {stop:?}");
    assert_eq!(stop.left_out, 0, "the stop left a base out after its repair: {stop:?}");

    let (adopted, at_start, store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the next start adopted nothing: {at_start:?}");
    let report = r.warm();
    let kept = WarmDirection { kept: 1, ..WarmDirection::default() };
    assert_eq!(
        (report.phases.adjacency_out, report.phases.adjacency_in),
        (kept, kept),
        "the start's warm walked, or built a typed table: {report:?}"
    );
    r.set_degree_table_after(0);
    r.set_adj_build_on_thread(true);

    let (served, trace) = engram_observe::with_trace(|| types.map(|t| typed_rows(&r, &nodes, t)));
    let trace = trace.counters().clone();
    assert_eq!(count(&trace, WALKED), 0, "a first expand walked the store: {trace:?}");
    assert_eq!(count(&trace, BUILT), 0, "a first expand built a table: {trace:?}");
    assert!(count(&trace, SERVED) > 0, "no row was served from the untyped table: {trace:?}");
    assert_eq!(
        count(&trace, NEVER_BUILT),
        count(&trace, SERVED),
        "a row of a type whose table was never built was not counted so: {trace:?}"
    );
    assert_eq!(count(&trace, ASKED), 6, "each type's table, each direction, was not asked of the thread once: {trace:?}");
    let fresh = graph_on(&store);
    fresh.set_degree_table_after(0);
    assert_eq!(
        served,
        types.map(|t| typed_rows(&fresh, &nodes, t)),
        "the untyped table kept to a type answers otherwise than a fresh build of its table"
    );

    assert_eq!(r.bring_asked_adj_tables_current(&|| false), (0, 6), "the build thread did not publish the six tables");
    let (tabled, trace) = engram_observe::with_trace(|| types.map(|t| typed_rows(&r, &nodes, t)));
    let trace = trace.counters().clone();
    assert_eq!(
        count(&trace, SERVED) + count(&trace, WALKED) + count(&trace, BUILT),
        0,
        "a read past the published tables: {trace:?}"
    );
    assert_eq!(tabled, served, "the tables the build thread published answer otherwise than the untyped table");
}

/// The rows of the type `t` out of `node`, in the order served, each as its
/// peer, its type's token and its relationship.
fn out_of(g: &Graph, node: u64, t: &str) -> Vec<(u64, u32, u64)> {
    let types = g.type_tokens_peek(&[t.to_string()]);
    assert!(matches!(&types, Some(tt) if !tt.is_empty()), "the premise: `{t}` is minted");
    g.adjacent_slim(node, Dir::Out, &types).iter().map(|a| (a.peer, a.type_token, a.rel)).collect()
}

/// PAST THE CAP OF TABLES ASKED OF THE BUILD THREAD, A TYPE IS STILL READ
/// FROM THE UNTYPED TABLE. The out direction's untyped table is current and
/// no typed table is built; with a build thread and the cap lowered to one,
/// `HOLDS`, `LINK` and `NEXT` are expanded once each, out of one node. The
/// first is asked of the thread; the other two are past the cap and asked of
/// no one. None walks the store or builds a table, and each answers the rows
/// a fresh build answers. The thread then builds the one table asked.
#[test]
fn past_the_asks_cap_a_type_is_still_read_from_the_untyped_table_with_no_walk() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let s = Store::new();
    let g = graph_on(&s);
    build(&g, &s);
    for i in 0..6i64 {
        stmt(&g, &format!("MATCH (a:Item {{id: {i}}}), (b:Item {{id: {}}}) CREATE (a)-[:NEXT]->(b)", i + 1));
    }
    let nodes = ids(&g);
    for &n in &nodes {
        let _ = g.adjacent_slim(n, Dir::Out, &None);
    }
    assert_eq!(g.adj_table_current_for_test(b'O', &None), Some(true), "the premise: the untyped table is current");
    // `:Item` 0 holds every other; 1 links to 6, and is next to 2.
    let reads = [("HOLDS", 0usize), ("LINK", 1), ("NEXT", 1)];
    for (t, _) in reads {
        let tokens = g.type_tokens_peek(&[t.to_string()]);
        assert_eq!(g.adj_table_current_for_test(b'O', &tokens), None, "the premise: no `{t}` table is published");
    }
    g.set_adj_build_on_thread(true);
    g.set_adj_asks_cap_for_test(1);

    let (served, trace) = engram_observe::with_trace(|| reads.map(|(t, id)| out_of(&g, nodes[id], t)));
    let trace = trace.counters().clone();
    assert_eq!(count(&trace, WALKED), 0, "an expand walked the store: {trace:?}");
    assert_eq!(count(&trace, BUILT), 0, "an expand built a table: {trace:?}");
    assert_eq!(count(&trace, SERVED), 3, "an expand was not served from the untyped table: {trace:?}");
    assert_eq!(count(&trace, NEVER_BUILT), 3, "{trace:?}");
    assert_eq!(count(&trace, ASKED), 1, "not one table, the first, was asked of the thread: {trace:?}");
    assert_eq!(count(&trace, PAST_THE_CAP), 2, "the two types past the cap were not counted so: {trace:?}");
    assert!(served.iter().all(|rows| !rows.is_empty()), "the premise: each expand has rows: {served:?}");
    let fresh = graph_on(&s);
    fresh.set_degree_table_after(0);
    assert_eq!(
        served,
        reads.map(|(t, id)| out_of(&fresh, nodes[id], t)),
        "the untyped table kept to a type answers otherwise than a fresh build of its table"
    );
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1), "the build thread built other than the one table asked");
}

/// Whether main 516's warm built a direction's tables, as its code decided
/// it (main 516, `crates/engram-graph/src/lib.rs`, the direction loop from
/// line 22050). Lines 22075-22091 catch up from the change log each table
/// behind its epoch; lines 22092-22126 keep the direction with no build
/// where its untyped table is published and current and every typed table
/// published is current; line 22134 builds the rest by
/// `build_adj_tables_all_types` (line 29932), which builds nothing with a
/// zero entry budget (29934), past the build line (29938), or on a side
/// that holds no row (30011). Every case here is under the build line, and
/// the one table a case leaves behind its epoch, `LINK`'s, is past the
/// repair's node cap (`ADJ_REPAIR_MAX`, line 3370) with the cost gate off,
/// so the catch-up moves nothing and the rule reads the tables as the warm
/// finds them.
fn walked_by_516(g: &Graph, tag: u8, budget: bool, rows: bool) -> bool {
    let typed_current = ["HOLDS", "LINK"]
        .iter()
        .filter_map(|t| g.type_tokens_peek(&[t.to_string()]).filter(|tt| !tt.is_empty()))
        .all(|tt| g.adj_table_current_for_test(tag, &Some(tt)) != Some(false));
    let kept = g.adj_table_current_for_test(tag, &None) == Some(true) && typed_current;
    !kept && budget && rows
}

/// Whether a warm walked a direction's span.
fn walked(d: &WarmDirection) -> bool {
    matches!(d.walk, Some((_, WarmWalkEnd::Built | WarmWalkEnd::Stopped)))
}

/// A paged graph of [`build`]'s rows with no table published.
fn unwarmed(tag: &str) -> (TmpDir, Arc<Graph>) {
    let dir = TmpDir::new(tag);
    let wal = dir.path().join("engram.wal");
    let (store, _cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
    let g = graph_on(&store);
    build(&g, &store);
    (dir, g)
}

/// A start of a paged graph of [`build`]'s rows over the file its stop
/// persisted, with no stop repair: warmed, then `then` done before the stop.
fn restarted_after(tag: &str, then: impl FnOnce(&Graph)) -> (TmpDir, Arc<Graph>) {
    let dir = TmpDir::new(tag);
    let wal = dir.path().join("engram.wal");
    {
        let (store, cache) = Store::open_paged_dir_with_wal(dir.path(), 8 << 20, &wal).expect("open");
        let g = graph_on(&store);
        build(&g, &store);
        let _ = g.warm();
        then(&g);
        seal_and_spill(&store, dir.path(), &cache);
        assert!(g.persist_derived_at_stop_within(dir.path(), 0, u64::MAX).written, "the stop wrote no file");
        store.sync_pending().expect("the closing sync");
    }
    let (adopted, at_start, _store, r) = restart(dir.path(), &wal);
    assert!(adopted > 0, "the start adopted nothing: {at_start:?}");
    (dir, r)
}

/// A START WALKS NO DIRECTION MAIN 516'S START DID NOT, AND EVERY ONE IT DID
/// WHERE NO UNTYPED TABLE WAS CURRENT. Main 516's rule ([`walked_by_516`])
/// is read off each case's tables before its warm, and set beside the
/// directions the warm walks: with no file; with a file holding both
/// directions current; with a file a stop wrote with the in direction
/// stale, so without it; on an empty graph; with relationships and the
/// tables off; and with the untyped tables current and `LINK`'s past
/// repair, the one case 516 walked and this warm does not. A warm says its
/// builds on its line alone, as 516's did: `graph.adjacency tables built`
/// and `ADJ_TABLES_BUILT` do not move, and a direction walked says what it
/// rebuilt.
#[test]
fn a_start_walks_only_directions_main_516_walked_and_all_of_them_where_no_untyped_table_was_current() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    struct Case {
        what: &'static str,
        g: Arc<Graph>,
        budget: bool,
        rows: bool,
        by_516: [bool; 2],
        now: [bool; 2],
        _dir: Option<TmpDir>,
    }
    let mut cases = Vec::new();

    let (dir, g) = unwarmed("subset-none");
    cases.push(Case { what: "no file", g, budget: true, rows: true, by_516: [true, true], now: [true, true], _dir: Some(dir) });

    let (dir, g) = restarted_after("subset-both", |_| {});
    let what = "a file with both directions current";
    cases.push(Case { what, g, budget: true, rows: true, by_516: [false, false], now: [false, false], _dir: Some(dir) });

    let (dir, g) = restarted_after("subset-one", |g| {
        let holds = g.type_tokens_peek(&["HOLDS".to_string()]);
        stmt(g, "MATCH (a:Item {id: 3}), (b:Item {id: 4}) CREATE (a)-[:HOLDS]->(b)");
        for n in ids(g) {
            let _ = g.adjacent_slim(n, Dir::Out, &None);
            let _ = g.adjacent_slim(n, Dir::Out, &holds);
        }
        assert_eq!(g.adj_table_current_for_test(b'O', &None), Some(true), "the premise: the out direction is current");
        assert_eq!(g.adj_table_current_for_test(b'O', &holds), Some(true), "the premise: and `HOLDS`' out table");
        assert_eq!(g.adj_table_current_for_test(b'I', &None), Some(false), "the premise: the in direction is stale");
    });
    assert_eq!(g.adj_table_current_for_test(b'I', &None), None, "the premise: the file left the in direction out");
    let what = "a file with the in direction stale at the stop";
    cases.push(Case { what, g, budget: true, rows: true, by_516: [false, true], now: [false, true], _dir: Some(dir) });

    let g = graph_on(&Store::new());
    cases.push(Case { what: "an empty graph", g, budget: true, rows: false, by_516: [false, false], now: [false, false], _dir: None });

    let (dir, g) = unwarmed("subset-off");
    g.set_adj_table_max_entries(0);
    let what = "relationships with the tables off";
    cases.push(Case { what, g, budget: false, rows: true, by_516: [false, false], now: [false, false], _dir: Some(dir) });

    let (dir, g) = unwarmed("subset-typed");
    let _ = g.warm();
    g.set_adj_cost_repair(false);
    stmt(&g, "UNWIND range(0, 4199) AS i CREATE (:Item {id: 100000 + i})-[:LINK]->(:Item {id: 200000 + i})");
    let first = ids(&g)[0];
    let link = g.type_tokens_peek(&["LINK".to_string()]);
    for (tag, side) in [(b'O', Dir::Out), (b'I', Dir::In)] {
        assert!(g.let_go_of_adj_table_for_test(tag, &[]), "the premise: an untyped table to let go of");
        let _ = g.adjacent_slim(first, side, &None);
        assert_eq!(g.adj_table_current_for_test(tag, &None), Some(true), "the premise: a reader built the untyped table");
        assert_eq!(g.adj_table_current_for_test(tag, &link), Some(false), "the premise: `LINK`'s table is behind");
    }
    let what = "the untyped tables current and `LINK`'s past repair";
    cases.push(Case { what, g, budget: true, rows: true, by_516: [true, true], now: [false, false], _dir: Some(dir) });

    for case in &cases {
        let by_516 = [b'O', b'I'].map(|tag| walked_by_516(&case.g, tag, case.budget, case.rows));
        let untyped_current = [b'O', b'I'].map(|tag| case.g.adj_table_current_for_test(tag, &None) == Some(true));
        assert_eq!(by_516, case.by_516, "{}: the premise: main 516's rule walks otherwise", case.what);
        let built_before = engram_graph::counters::ADJ_TABLES_BUILT.load(Ordering::Relaxed);
        let (report, trace) = engram_observe::with_trace(|| case.g.warm());
        let built_after = engram_graph::counters::ADJ_TABLES_BUILT.load(Ordering::Relaxed);
        let now = [walked(&report.phases.adjacency_out), walked(&report.phases.adjacency_in)];
        for (((side, is), was), current) in ["out", "in"].iter().zip(now).zip(by_516).zip(untyped_current) {
            assert!(!is || was, "{}: the {side} direction was walked where main 516 walked it not: {report:?}", case.what);
            assert!(
                current || is == was,
                "{}: the {side} direction, with no untyped table current, was walked otherwise than main 516 walked it: \
                 {report:?}",
                case.what
            );
        }
        assert_eq!(now, case.now, "{}: the directions walked: {report:?}", case.what);
        // THE WARM'S BUILDS ARE ITS LINE'S: neither counter of tables built
        // moves, walk or none, and a direction walked says what it rebuilt.
        assert_eq!(count(trace.counters(), BUILT), 0, "{}: the warm counted a table built: {report:?}", case.what);
        assert_eq!(built_after, built_before, "{}: the warm moved `ADJ_TABLES_BUILT`: {report:?}", case.what);
        for (d, is) in [report.phases.adjacency_out, report.phases.adjacency_in].iter().zip(now) {
            assert_eq!(d.rebuilt > 0, is, "{}: a direction's rebuilt tables and its walk disagree: {report:?}", case.what);
        }
    }
}
