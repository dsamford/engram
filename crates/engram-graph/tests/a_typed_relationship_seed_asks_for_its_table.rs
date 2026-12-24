//! Every relationship of a type is read from the type's adjacency table,
//! and the table is asked for (ledger L-2287).
//!
//! Two readers take every relationship of named types. The RELATIONSHIP
//! POPULATION (`Graph::rel_members`) is behind an aggregate over `MATCH
//! ()-[r:T]->()` and a writer's hop from a start its pattern leaves alone;
//! the SEED driven from a type's relationships (`Graph::for_each_rel`) is
//! behind the plain read. With no table the population walked every key of
//! the store's out side, on the statement's thread, at its first use and
//! again after every change of the type (it is current only at its types'
//! adjacency epoch), and the seed read every relationship record. The seed
//! used a table that happened to be held, the population used none, and
//! neither asked for one. On a loaded server (2026-11-12) a population of 1,509
//! relationships took 20.8 s to build, one of 2,753 8.1 s, one of 1,963,354
//! 31.6 s.
//!
//! Held here: where the partition holds as many relationships as the
//! admission gate asks probes of (`set_degree_table_after`, 1,024 by
//! default), such a reader asks for the types' out-side table. On a graph
//! with no build thread the population builds it at its first reading and
//! reads from it; the seed, which may stop at its first rows, builds it
//! only for a type small beside the store and otherwise walks a table that
//! is held. With a build thread the first reading takes its old road and
//! asks, and the thread builds. After that the population is built from
//! the table, the types' rows alone, at every change of the type, a burst
//! of writes across hundreds of sources included, and the seed walks it. A
//! partition under the gate, a gate held shut, a type past the entry budget
//! and a transaction that has written are read as they were and build
//! nothing; a transaction that has written nothing reads its snapshot's.
//! Every answer is what the same statement answers with the ask switched
//! off (`Graph::set_rel_seed_table_ask(false)`), which is main.
//!
//! The type the cases read is the partition's dense one, past the share of
//! ledger L-2283, so that nothing but these readers asks for its table.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const VIA_TABLE: &str = "graph.rel-driven seed walked the adjacency table";
const VIA_SCAN: &str = "graph.rel-driven seed scanned the whole partition";
const POP_BUILT: &str = "graph.relationship populations built";
const POP_FROM_TABLE: &str = "graph.relationship population read from its types' adjacency table";
const POP_WALKED: &str = "graph.relationship population adjacency rows walked";
const ASKED: &str =
    "graph.a type's adjacency table was asked of the build thread by a reader of all its relationships";
const NOT_FOR_A_SEED: &str = "graph.a type's adjacency table was not built for a seed that may stop at its first rows";
const PAST_THE_BUDGET: &str =
    "graph.a type's adjacency table was not asked for: its relationships are past the entry budget";
const ASKED_OF_THE_THREAD: &str = "graph.adjacency table asked of the build thread";
const TABLES_BUILT: &str = "graph.adjacency tables built";

/// The population's road: the sum of the dense type's starts' ids and their
/// number. An aggregate beside the count, so the count store does not
/// answer it.
const DENSE: &str = "MATCH (a)-[r:common]->(b) RETURN sum(a.id) AS s, count(r) AS n";
/// The seed's road: every relationship of the dense type, read plainly.
const SEED: &str = "MATCH (a)-[r:common]->(b) RETURN a.id, b.id";
/// The seed's road under a LIMIT its first relationships meet.
const SEED_OF_A_FEW: &str = "MATCH (a)-[r:common]->(b) RETURN a.id, b.id LIMIT 25";
const RARE: &str = "MATCH (a)-[r:RARE]->(b) RETURN a.id, r.w, b.id ORDER BY r.w";
const ONE_MORE: &str = "MATCH (a:N {id: 5}), (b:N {id: 9}) CREATE (a)-[:common]->(b)";

fn counted(g: &Graph, src: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    let (r, c) = engram_observe::with_counters(|| run_query(g, &q, BTreeMap::new()));
    (r.unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows, c)
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

fn sorted(mut rows: Vec<Vec<Value>>) -> Vec<Vec<Value>> {
    rows.sort_by_key(|r| format!("{r:?}"));
    rows
}

/// `common + 1` nodes in a chain of `common` relationships, made first so
/// that they hold the low relationship ids, and four `RARE` relationships
/// after them, `w` 0 to 3. Nothing is warmed: no table is held.
fn haystack(common: usize) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let ns: Vec<u64> = (0..=common as i64)
        .map(|i| g.create_node(&["N".into()], &BTreeMap::from([("id".to_string(), Value::Int(i))])).expect("node"))
        .collect();
    for w in ns.windows(2) {
        g.create_rel(w[0], "common", w[1], &BTreeMap::new()).expect("common");
    }
    for i in 0..4usize {
        let props = BTreeMap::from([("w".to_string(), Value::Int(i as i64))]);
        g.create_rel(ns[i * 3], "RARE", ns[i * 3 + 1], &props).expect("rare");
    }
    g
}

/// What makes a haystack and says how long its chain is.
type Make<'a> = &'a dyn Fn() -> (Graph, i64);

/// The haystack with the ask off: what main does.
fn main_of(common: usize) -> Graph {
    let g = haystack(common);
    g.set_rel_seed_table_ask(false);
    g
}

/// What `DENSE` answers over a chain of `common` relationships.
fn the_chain(common: i64) -> Vec<Vec<Value>> {
    vec![vec![Value::Int(common * (common - 1) / 2), Value::Int(common)]]
}

/// The chain of two thousand and one relationship more, from node 5.
fn the_chain_and_one() -> Vec<Vec<Value>> {
    vec![vec![Value::Int(2_000 * 1_999 / 2 + 5), Value::Int(2_001)]]
}

fn the_four() -> Vec<Vec<Value>> {
    (0..4i64).map(|i| vec![Value::Int(i * 3), Value::Int(i), Value::Int(i * 3 + 1)]).collect()
}

/// ON A GRAPH WITH NO BUILD THREAD THE POPULATION BUILDS THE TABLE AT ITS
/// FIRST READING, AND BOTH READERS READ IT. FAILING FIRST is the arm with
/// the ask off, which is main: its population walks every key of the out
/// side, its seed reads every relationship of the partition, and nothing is
/// built.
#[test]
fn a_bare_graph_builds_the_table_once_and_both_readers_read_it() {
    let g = haystack(2_000);
    let (rows, c) = counted(&g, DENSE);
    assert_eq!(rows, the_chain(2_000));
    assert_eq!(count(&c, TABLES_BUILT), 1, "{c:#?}");
    assert_eq!(count(&c, POP_FROM_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, POP_BUILT), 1, "{c:#?}");
    assert_eq!(count(&c, POP_WALKED), 0, "the out side was walked: {c:#?}");
    // The population is kept: a second reading builds nothing.
    let (again, c) = counted(&g, DENSE);
    assert_eq!(again, rows);
    assert_eq!(count(&c, POP_BUILT) + count(&c, POP_WALKED) + count(&c, TABLES_BUILT), 0, "{c:#?}");
    // The seed walks the table that is held.
    let (seeded, c) = counted(&g, SEED);
    assert_eq!(seeded.len(), 2_000);
    assert_eq!(count(&c, VIA_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_SCAN) + count(&c, TABLES_BUILT), 0, "{c:#?}");

    let main = main_of(2_000);
    let (orows, oc) = counted(&main, DENSE);
    assert_eq!(orows, rows);
    assert_eq!(count(&oc, POP_WALKED), 2_004, "the premise: main walks every key of the out side: {oc:#?}");
    assert_eq!(count(&oc, POP_FROM_TABLE) + count(&oc, TABLES_BUILT) + count(&oc, ASKED), 0, "{oc:#?}");
    for run_no in 1..=2 {
        let (oseeded, oc) = counted(&main, SEED);
        assert_eq!(sorted(oseeded), sorted(seeded.clone()), "run {run_no}");
        assert_eq!(count(&oc, VIA_SCAN), 1, "the premise: main's seed scans at run {run_no}: {oc:#?}");
        assert_eq!(count(&oc, VIA_TABLE) + count(&oc, TABLES_BUILT) + count(&oc, ASKED), 0, "{oc:#?}");
    }
}

/// ON A GRAPH WITH NO BUILD THREAD THE SEED BUILDS NO TABLE OF A LARGE TYPE.
/// A plain read may stop at its first relationships: `.. LIMIT 25` over a
/// type of two thousand is met by the scan's first records, and a build
/// would walk the whole out side before the first row. So the seed reads
/// the store, as it did, at every run; a type small beside the store, which
/// the scan must cross most of the partition to find, is built for; and a
/// table the population has built is the seed's to walk.
#[test]
fn a_bare_graphs_seed_builds_no_table_of_a_large_type() {
    let g = haystack(2_000);
    for run_no in 1..=2 {
        for (src, n) in [(SEED_OF_A_FEW, 25usize), (SEED, 2_000)] {
            let (rows, c) = counted(&g, src);
            assert_eq!(rows.len(), n, "run {run_no}: {src}");
            assert_eq!(count(&c, VIA_SCAN), 1, "run {run_no}: {src}: {c:#?}");
            assert_eq!(count(&c, NOT_FOR_A_SEED), 1, "run {run_no}: {src}: {c:#?}");
            assert_eq!(count(&c, VIA_TABLE) + count(&c, TABLES_BUILT), 0, "run {run_no}: {src}: {c:#?}");
        }
    }
    // Four relationships among two thousand nodes: built for, and walked.
    let (rows, c) = counted(&g, RARE);
    assert_eq!(rows, the_four());
    assert_eq!(count(&c, TABLES_BUILT), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_SCAN), 0, "{c:#?}");
    // The population builds the large type's table; the seed then walks it.
    assert_eq!(counted(&g, DENSE).0, the_chain(2_000));
    let (rows, c) = counted(&g, SEED_OF_A_FEW);
    assert_eq!(rows.len(), 25);
    assert_eq!(count(&c, VIA_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_SCAN) + count(&c, NOT_FOR_A_SEED), 0, "{c:#?}");
}

/// AFTER A CHANGE OF THE TYPE THE POPULATION IS BUILT FROM THE TABLE, NOT
/// FROM THE SIDE, and it holds the change: a relationship made between two
/// readings is in the second, and one deleted is not in the third. FAILING
/// FIRST is main, which walks every key of the out side again at each.
#[test]
fn after_a_change_of_the_type_the_population_is_built_from_the_table() {
    let delete = "MATCH (:N {id: 5})-[r:common]->(:N {id: 9}) DELETE r";
    let g = haystack(2_000);
    assert_eq!(counted(&g, DENSE).0, the_chain(2_000));
    counted(&g, ONE_MORE);
    let (rows, c) = counted(&g, DENSE);
    assert_eq!(rows, the_chain_and_one());
    assert_eq!(count(&c, POP_BUILT), 1, "{c:#?}");
    assert_eq!(count(&c, POP_FROM_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, POP_WALKED) + count(&c, TABLES_BUILT), 0, "{c:#?}");
    counted(&g, delete);
    let (rows, c) = counted(&g, DENSE);
    assert_eq!(rows, the_chain(2_000));
    assert_eq!(count(&c, POP_FROM_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, POP_WALKED) + count(&c, TABLES_BUILT), 0, "{c:#?}");

    let main = main_of(2_000);
    assert_eq!(counted(&main, DENSE).0, the_chain(2_000));
    counted(&main, ONE_MORE);
    let (orows, oc) = counted(&main, DENSE);
    assert_eq!(orows, the_chain_and_one());
    assert_eq!(count(&oc, POP_WALKED), 2_005, "the premise: main walks the out side again: {oc:#?}");
    counted(&main, delete);
    let (orows, oc) = counted(&main, DENSE);
    assert_eq!(orows, the_chain(2_000));
    assert_eq!(count(&oc, POP_WALKED), 2_004, "the premise: and again: {oc:#?}");
}

/// A BURST OF WRITES ACROSS THREE HUNDRED SOURCES IS REPAIRED, NOT WALKED.
/// A reader's repair of a stale table is declined past a ceiling priced for
/// a hop, whose decline costs one node's row: three hundred changed sources
/// are past it. Declined to this reader, the price is the whole side, at
/// every reading until a thread or a pass repairs the table, and on a graph
/// with neither for ever. The repair is priced against the partition's
/// relationships instead: twelve thousand here, which the repair is under.
/// Both readers then read the table, and what they read holds the burst.
#[test]
fn a_burst_of_writes_across_three_hundred_sources_is_repaired_not_walked() {
    let burst = "MATCH (a:N) WHERE a.id < 300 MATCH (b:N {id: a.id + 6000}) CREATE (a)-[:common]->(b)";
    let want = vec![vec![Value::Int(12_000 * 11_999 / 2 + 299 * 300 / 2), Value::Int(12_300)]];
    for on_thread in [false, true] {
        let g = haystack(12_000);
        g.set_adj_build_on_thread(on_thread);
        assert_eq!(counted(&g, DENSE).0, the_chain(12_000), "a build thread {on_thread}");
        if on_thread {
            assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1), "the thread's work");
        }
        counted(&g, burst);
        let (rows, c) = counted(&g, DENSE);
        assert_eq!(rows, want, "a build thread {on_thread}");
        assert_eq!(count(&c, POP_FROM_TABLE), 1, "a build thread {on_thread}: {c:#?}");
        assert_eq!(count(&c, POP_WALKED), 0, "a build thread {on_thread}: the out side was walked: {c:#?}");
        let (seeded, c) = counted(&g, SEED);
        assert_eq!(seeded.len(), 12_300, "a build thread {on_thread}");
        assert_eq!(count(&c, VIA_TABLE), 1, "a build thread {on_thread}: {c:#?}");
        assert_eq!(count(&c, VIA_SCAN), 0, "a build thread {on_thread}: {c:#?}");
    }
    let main = main_of(12_000);
    assert_eq!(counted(&main, DENSE).0, the_chain(12_000));
    counted(&main, burst);
    let (orows, oc) = counted(&main, DENSE);
    assert_eq!(orows, want);
    assert_eq!(count(&oc, POP_WALKED), 12_304, "the premise: main walks the out side again: {oc:#?}");
}

/// WITH A BUILD THREAD THE FIRST READING WALKS AND ASKS, AND THE READINGS
/// AFTER THE THREAD'S WORK READ THE TABLE. No table is built on the
/// statement's thread.
#[test]
fn with_a_build_thread_the_first_reading_asks_and_the_next_read_the_table() {
    let g = haystack(2_000);
    g.set_adj_build_on_thread(true);
    let (rows, c) = counted(&g, DENSE);
    assert_eq!(rows, the_chain(2_000));
    assert_eq!(count(&c, POP_WALKED), 2_004, "{c:#?}");
    assert_eq!(count(&c, ASKED), 1, "{c:#?}");
    assert_eq!(count(&c, ASKED_OF_THE_THREAD), 1, "{c:#?}");
    assert_eq!(count(&c, POP_FROM_TABLE) + count(&c, TABLES_BUILT), 0, "{c:#?}");
    // The seed, before the thread has worked: it scans, and asks for the
    // table already asked for.
    let (seeded, c) = counted(&g, SEED);
    assert_eq!(seeded.len(), 2_000);
    assert_eq!(count(&c, VIA_SCAN), 1, "{c:#?}");
    assert_eq!(count(&c, ASKED), 1, "{c:#?}");
    assert_eq!(count(&c, ASKED_OF_THE_THREAD) + count(&c, TABLES_BUILT), 0, "{c:#?}");

    let (_, built) = g.bring_asked_adj_tables_current(&|| false);
    assert_eq!(built, 1, "the thread's work: the table of the type, built once");
    let (seeded_again, c) = counted(&g, SEED);
    assert_eq!(sorted(seeded_again), sorted(seeded));
    assert_eq!(count(&c, VIA_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_SCAN) + count(&c, ASKED), 0, "{c:#?}");
    // One relationship more of the type: the population is built again,
    // from the table.
    counted(&g, ONE_MORE);
    let (after, c) = counted(&g, DENSE);
    assert_eq!(after, the_chain_and_one());
    assert_eq!(count(&c, POP_FROM_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, POP_WALKED), 0, "the out side was walked after a write: {c:#?}");
    let (seeded, c) = counted(&g, SEED);
    assert_eq!(seeded.len(), 2_001);
    assert_eq!(count(&c, VIA_SCAN), 0, "every relationship of the partition was read after a write: {c:#?}");
}

/// A TYPE THE SHARE OF LEDGER L-2283 CHOOSES IS ASKED FOR ONCE, whoever
/// asks first: four relationships in two thousand nodes. The thread is
/// asked for one table, and the seed after its work walks it.
#[test]
fn a_type_under_the_share_is_asked_for_once() {
    let g = haystack(2_000);
    g.set_adj_build_on_thread(true);
    let (rows, c) = counted(&g, RARE);
    assert_eq!(rows, the_four());
    assert_eq!(count(&c, ASKED_OF_THE_THREAD), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_TABLE) + count(&c, TABLES_BUILT), 0, "{c:#?}");
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1));
    let (again, c) = counted(&g, RARE);
    assert_eq!(again, rows);
    assert_eq!(count(&c, VIA_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, VIA_SCAN) + count(&c, ASKED_OF_THE_THREAD), 0, "{c:#?}");
}

/// A PATTERN OF TWO TYPES IS ONE TABLE, HOWEVER IT NAMES THEM. A table is
/// kept under its types' tokens, sorted and without repeats, and its build
/// keeps an entry by a binary search of them: asked for under the tokens as
/// a statement wrote them, `RARE|common` (the later minted first) would
/// build a table without `RARE`'s relationships and read it, and
/// `RARE|common|RARE` a second table. Named either way round, and with one
/// named twice, the rows are main's on both roads, one table is built, and
/// it is the table a hop from a bound node over the two types uses.
#[test]
fn a_pattern_of_two_types_asks_for_one_table_however_it_names_them() {
    const REUSED: &str = "graph.adjacency tables reused";
    let by_type = |types: &str| {
        format!("MATCH (a)-[r:{types}]->(b) RETURN type(r) AS t, count(r) AS n, sum(a.id) AS s ORDER BY t")
    };
    let plainly = |types: &str| format!("MATCH (a)-[r:{types}]->(b) RETURN type(r), a.id, b.id");
    let want = vec![
        vec![Value::Str("RARE".into()), Value::Int(4), Value::Int(18)],
        vec![Value::Str("common".into()), Value::Int(2_000), Value::Int(2_000 * 1_999 / 2)],
    ];
    let orders = ["RARE|common", "common|RARE", "RARE|common|RARE"];
    let main = main_of(2_000);
    let mut every_row = Vec::new();
    for types in orders {
        assert_eq!(counted(&main, &by_type(types)).0, want, "the premise: main's rows for {types}");
        let (rows, oc) = counted(&main, &plainly(types));
        assert_eq!(rows.len(), 2_004, "{types}");
        assert_eq!(count(&oc, VIA_SCAN), 1, "the premise: main's seed scans for {types}: {oc:#?}");
        every_row = sorted(rows);
    }

    // No build thread: built once, at the population's first reading, and
    // read by every naming on both roads.
    let g = haystack(2_000);
    for (n, types) in orders.into_iter().enumerate() {
        let (rows, c) = counted(&g, &by_type(types));
        assert_eq!(rows, want, "{types}");
        assert_eq!(count(&c, TABLES_BUILT), u64::from(n == 0), "{types}: {c:#?}");
        assert_eq!(count(&c, POP_FROM_TABLE), u64::from(n == 0), "{types}: a population under another key: {c:#?}");
        assert_eq!(count(&c, POP_WALKED), 0, "{types}: {c:#?}");
        let (rows, c) = counted(&g, &plainly(types));
        assert_eq!(sorted(rows), every_row, "{types}");
        assert_eq!(count(&c, VIA_TABLE), 1, "{types}: {c:#?}");
        assert_eq!(count(&c, VIA_SCAN) + count(&c, TABLES_BUILT), 0, "{types}: {c:#?}");
    }
    // The table a hop from a bound node over the two types uses: with the
    // gate open at the first probe it builds nothing, and uses one held.
    g.set_degree_table_after(0);
    let (hop, c) = counted(&g, "MATCH (a:N {id: 0})-[r:common|RARE]->(b) RETURN count(r) AS n, 1 AS one");
    assert_eq!(hop, [vec![Value::Int(2), Value::Int(1)]]);
    assert_eq!(count(&c, TABLES_BUILT), 0, "the hop built a table of its own: {c:#?}");
    assert!(count(&c, REUSED) >= 1, "the hop used no table that was held: {c:#?}");

    // With a build thread: asked for once, under one key, and built once.
    let g = haystack(2_000);
    g.set_adj_build_on_thread(true);
    for (n, types) in orders.into_iter().enumerate() {
        let (rows, c) = counted(&g, &plainly(types));
        assert_eq!(sorted(rows), every_row, "{types}");
        assert_eq!(count(&c, VIA_SCAN), 1, "{types}: {c:#?}");
        assert_eq!(count(&c, ASKED_OF_THE_THREAD), u64::from(n == 0), "{types}: asked under another key: {c:#?}");
    }
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1), "one table, built once");
    for types in orders {
        let (rows, c) = counted(&g, &plainly(types));
        assert_eq!(sorted(rows), every_row, "{types}");
        assert_eq!(count(&c, VIA_TABLE), 1, "{types}: {c:#?}");
        assert_eq!(count(&c, VIA_SCAN) + count(&c, ASKED_OF_THE_THREAD), 0, "{types}: {c:#?}");
        let (rows, c) = counted(&g, &by_type(types));
        assert_eq!(rows, want, "{types}");
        assert_eq!(count(&c, POP_WALKED), 0, "{types}: {c:#?}");
    }
}

/// WHAT THE GATE DOES NOT ADMIT IS READ AS IT WAS, AND BUILDS NOTHING: a
/// partition of fewer relationships than the gate asks probes of, and a
/// gate held shut (`set_degree_table_after(u64::MAX)`), with a build thread
/// and without, by both readers.
#[test]
fn what_the_gate_does_not_admit_is_read_as_it_was_and_builds_nothing() {
    let small = || (haystack(60), 60i64);
    let shut = || {
        let g = haystack(2_000);
        g.set_degree_table_after(u64::MAX);
        (g, 2_000i64)
    };
    let cases: [(&str, Make); 2] = [("a partition under the gate", &small), ("a gate held shut", &shut)];
    for (what, make) in cases {
        for on_thread in [false, true] {
            let (g, common) = make();
            g.set_adj_build_on_thread(on_thread);
            let (rows, c) = counted(&g, DENSE);
            assert_eq!(rows, the_chain(common), "{what}, a build thread {on_thread}");
            assert_eq!(count(&c, POP_WALKED), common as u64 + 4, "{what}, a build thread {on_thread}: {c:#?}");
            for run_no in 1..=2 {
                let (seeded, sc) = counted(&g, SEED);
                assert_eq!(seeded.len(), common as usize, "{what}, a build thread {on_thread}, run {run_no}");
                assert_eq!(count(&sc, VIA_SCAN), 1, "{what}, a build thread {on_thread}, run {run_no}: {sc:#?}");
                for c in [&c, &sc] {
                    assert_eq!(
                        count(c, VIA_TABLE)
                            + count(c, POP_FROM_TABLE)
                            + count(c, TABLES_BUILT)
                            + count(c, ASKED)
                            + count(c, NOT_FOR_A_SEED)
                            + count(c, ASKED_OF_THE_THREAD),
                        0,
                        "{what}, a build thread {on_thread}, run {run_no}: {c:#?}"
                    );
                }
            }
            assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 0), "{what}: a table was asked of the thread");
        }
    }
}

/// A TYPE PAST THE TABLE ENTRY BUDGET IS ASKED FOR NO TABLE. A build of it
/// would walk the side until it held the budget's entries, publish nothing,
/// and be asked for again at the next reading. Its relationships are
/// counted by the statistics before anything is asked: both readers read
/// as they did, and nothing is built or asked of the thread, at the first
/// run and the second. A type within the budget is still asked for.
#[test]
fn a_type_past_the_entry_budget_is_asked_for_no_table() {
    for on_thread in [false, true] {
        let g = haystack(2_000);
        g.set_adj_table_max_entries(1_000);
        g.set_adj_build_on_thread(on_thread);
        for run_no in 1..=2 {
            for (what, src, n) in [("the population", DENSE, 1usize), ("the seed", SEED, 2_000)] {
                let (rows, c) = counted(&g, src);
                assert_eq!(rows.len(), n, "{what}, a build thread {on_thread}, run {run_no}");
                assert!(count(&c, PAST_THE_BUDGET) >= 1, "{what}, a build thread {on_thread}, run {run_no}: {c:#?}");
                assert_eq!(
                    count(&c, VIA_TABLE)
                        + count(&c, POP_FROM_TABLE)
                        + count(&c, TABLES_BUILT)
                        + count(&c, ASKED)
                        + count(&c, ASKED_OF_THE_THREAD),
                    0,
                    "{what}, a build thread {on_thread}, run {run_no}: {c:#?}"
                );
            }
            assert_eq!(counted(&g, DENSE).0, the_chain(2_000));
        }
        assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 0), "a table was asked of the thread");
        // Four relationships are within a budget of a thousand.
        assert_eq!(counted(&g, RARE).0, the_four());
        if on_thread {
            assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 1), "the small type's table");
        }
        let (rows, c) = counted(&g, RARE);
        assert_eq!(rows, the_four());
        assert_eq!(count(&c, VIA_TABLE), 1, "a build thread {on_thread}: {c:#?}");
    }
}

/// A WRITER'S HOP FROM A START ITS PATTERN LEAVES ALONE READS THE TABLE TOO
/// (ledger L-2246): `MATCH ()-[x:common]->() SET ..` is driven from the
/// population, and leaves what main's leaves.
#[test]
fn a_writers_hop_from_a_start_left_alone_reads_the_table_too() {
    let write = "MATCH ()-[x:common]->() SET x.seen = true RETURN count(x)";
    let seen = "MATCH ()-[x:common]->() WHERE x.seen RETURN count(x) AS n, 1 AS one";
    let g = haystack(2_000);
    let (rows, c) = counted(&g, write);
    assert_eq!(rows, [vec![Value::Int(2_000)]]);
    assert_eq!(count(&c, POP_FROM_TABLE), 1, "{c:#?}");
    assert_eq!(count(&c, POP_WALKED), 0, "{c:#?}");
    let main = main_of(2_000);
    let (orows, oc) = counted(&main, write);
    assert_eq!(orows, rows);
    assert_eq!(count(&oc, POP_WALKED), 2_004, "the premise: main walks the out side: {oc:#?}");
    assert_eq!(count(&oc, POP_FROM_TABLE), 0, "{oc:#?}");
    assert_eq!(counted(&g, seen).0, [vec![Value::Int(2_000), Value::Int(1)]]);
    assert_eq!(counted(&main, seen).0, [vec![Value::Int(2_000), Value::Int(1)]]);
}

/// A TRANSACTION THAT HAS WRITTEN IS READ WITH ITS OWN ROWS, AND FROM NO
/// TABLE: a table is of committed state. It builds nothing, and asks for
/// nothing.
#[test]
fn a_transaction_that_has_written_is_read_with_its_own_rows_and_from_no_table() {
    let g = haystack(2_000);
    g.begin_txn().expect("begin");
    counted(&g, ONE_MORE);
    let (rows, c) = counted(&g, DENSE);
    let (seeded, sc) = counted(&g, SEED);
    g.commit_txn().expect("commit");
    assert_eq!(rows, the_chain_and_one());
    assert_eq!(seeded.len(), 2_001);
    for c in [&c, &sc] {
        assert_eq!(
            count(c, VIA_TABLE) + count(c, POP_FROM_TABLE) + count(c, TABLES_BUILT) + count(c, ASKED),
            0,
            "{c:#?}"
        );
    }
}

/// A TRANSACTION THAT HAS WRITTEN NOTHING READS ITS SNAPSHOT'S. Another
/// session commits a relationship of the type after the transaction's
/// snapshot; the graph has moved, so the transaction's statements are
/// answered from a view of the snapshot (`Graph::view_at_snapshot`), whose
/// table is its graph's carried back to the snapshot. Both readers answer
/// the snapshot through the view, the population from the view's table, and
/// the graph goes on answering the commit; alike with the ask off, which
/// walks the snapshot's side.
#[test]
fn a_transaction_that_has_written_nothing_reads_its_snapshots_table() {
    for ask in [true, false] {
        let g = std::sync::Arc::new(haystack(2_000));
        g.set_rel_seed_table_ask(ask);
        assert_eq!(counted(&g, DENSE).0, the_chain(2_000), "the ask {ask}");
        let (txn, at) = g.open_txn_at();
        // Another session's commit, after the snapshot.
        counted(&g, ONE_MORE);
        assert_eq!(counted(&g, DENSE).0, the_chain_and_one(), "the ask {ask}");
        assert!(!g.stands_at(&at), "the graph has moved past the snapshot");

        let (view, hold) = g.view_at_snapshot(&at).expect("the view");
        view.set_rel_seed_table_ask(ask);
        let (rows, c) = counted(&view, DENSE);
        assert_eq!(rows, the_chain(2_000), "the ask {ask}: the view read the commit after its snapshot");
        if ask {
            assert_eq!(count(&c, POP_FROM_TABLE), 1, "the view's population was not read from its table: {c:#?}");
            assert_eq!(count(&c, POP_WALKED), 0, "the view walked its snapshot's side: {c:#?}");
        } else {
            assert_eq!(count(&c, POP_FROM_TABLE), 0, "{c:#?}");
        }
        let (seeded, _) = counted(&view, SEED);
        assert_eq!(seeded.len(), 2_000, "the ask {ask}: the view's seed read the commit after its snapshot");
        // The view's reading moved nothing of the graph's.
        assert_eq!(counted(&g, DENSE).0, the_chain_and_one(), "the ask {ask}");
        assert_eq!(counted(&g, SEED).0.len(), 2_001, "the ask {ask}");
        drop(view);
        drop(hold);
        drop(txn);
    }
}

/// A VIEW OF A TRANSACTION'S SNAPSHOT BUILDS NO TABLE OF ITS OWN. Where its
/// graph holds none of the type (here the graph's first reading asked a
/// build thread, which has not worked), a build on the view would walk a
/// side of the span at the snapshot for a table that goes with the view.
/// The view's readers take the road they had: the population walks the
/// snapshot's side, the seed scans, both answer the snapshot, nothing is
/// built on the view and nothing more is asked of the thread. FAILING
/// FIRST: the view built the table (found by the graph crate's own
/// `a_view_whose_graph_holds_only_typed_tables_counts_from_one_table_of_each_type`).
#[test]
fn a_view_whose_graph_holds_no_table_of_the_type_builds_none() {
    const VIEW_BUILT_NONE: &str =
        "graph.a view built no adjacency table for a reader of all its relationships: its graph holds none";
    let g = std::sync::Arc::new(haystack(2_000));
    g.set_adj_build_on_thread(true);
    let (rows, c) = counted(&g, DENSE);
    assert_eq!(rows, the_chain(2_000));
    assert_eq!(count(&c, ASKED_OF_THE_THREAD), 1, "the premise: the graph asked, and holds no table: {c:#?}");
    let (txn, at) = g.open_txn_at();
    counted(&g, ONE_MORE);
    let (view, hold) = g.view_at_snapshot(&at).expect("the view");
    let (rows, c) = counted(&view, DENSE);
    assert_eq!(rows, the_chain(2_000), "the view read the commit after its snapshot");
    assert_eq!(count(&c, VIEW_BUILT_NONE), 1, "{c:#?}");
    assert!(count(&c, POP_WALKED) >= 2_004, "the premise: the view's population walks its snapshot's side: {c:#?}");
    assert_eq!(
        count(&c, TABLES_BUILT) + count(&c, POP_FROM_TABLE) + count(&c, ASKED_OF_THE_THREAD),
        0,
        "the view built or asked for a table: {c:#?}"
    );
    let (seeded, c) = counted(&view, SEED);
    assert_eq!(seeded.len(), 2_000, "the view's seed read the commit after its snapshot");
    assert_eq!(count(&c, TABLES_BUILT) + count(&c, VIA_TABLE) + count(&c, ASKED_OF_THE_THREAD), 0, "{c:#?}");
    drop(view);
    drop(hold);
    drop(txn);
}
