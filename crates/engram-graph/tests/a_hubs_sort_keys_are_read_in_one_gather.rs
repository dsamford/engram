#![allow(clippy::disallowed_methods)]
//! The properties a page is ordered by are read of a hub's many ends in ONE
//! gather over the executor, whether the ends lie close together or apart
//! (ledger L-2779).
//!
//! `MATCH (:Record {id: $x})-[:HOLDS]->(:Set)-[:HOLDS]->(v:Item) RETURN ..
//! ORDER BY v.chrom, v.pos LIMIT 200`: made together, the items' span is within
//! eight times their number, and the first key's walk read every row of it on
//! the statement's thread until it passed its byte budget and gave up; then each
//! item's record was read for that key alone; and all of it again for the next.
//!
//! Held here: which road is taken, by the counters of the roads; that a few
//! small records on one thread keep the walk; and that every road gives the
//! rows, the order, the ties and the nulls the general plan gives.
//!
//! The counters are the process's, so the tests take one lock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_cypher::{Value, parse_statement};
use engram_graph::counters::{COLUMN_GATHER_IDS, COLUMN_GATHER_ROADS, COLUMN_GATHERS};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

#[path = "support/morsel_exec.rs"]
mod morsel_exec;
use morsel_exec::TestExec;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

/// The hub's items.
const ITEMS: usize = 3_000;

/// A graph in segment files, and their directory, which goes with it.
struct Filed {
    g: Graph,
    store: Store,
    dir: PathBuf,
}

impl Drop for Filed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `chrom` of 24 names, on none of every seventh item; `pos` one of 40, so
/// that each stands on many, a float on every fifth and none on every
/// eleventh; `n`, which tells the items apart.
fn item(i: usize, wide: usize) -> BTreeMap<String, Value> {
    let mut p = BTreeMap::from([("n".to_string(), Value::Int(i as i64))]);
    let at = i * 7_919 % 1_000;
    if i % 7 != 3 {
        p.insert("chrom".to_string(), Value::Str(format!("c{:02}", at % 24)));
    }
    if i % 11 != 5 {
        let pos = at as i64 % 40;
        p.insert("pos".to_string(), if i.is_multiple_of(5) { Value::Float(pos as f64 + 0.5) } else { Value::Int(pos) });
    }
    if wide > 0 {
        p.insert("body".to_string(), Value::Str("w".repeat(wide)));
    }
    p
}

/// One Record holds a Set of [`ITEMS`] Items, made side by side, each with a
/// text of `wide` bytes. Ten times as many Items stand past them, so that the
/// hub's are not worth reading the label whole for.
fn filed(wide: usize) -> Filed {
    static MADE: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engram-one-gather-{}-{}",
        std::process::id(),
        MADE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let record = g.create_node(&["Record".into()], &BTreeMap::from([("id".to_string(), Value::Int(1))])).expect("record");
    let set = g.create_node(&["Set".into()], &none).expect("set");
    let items: Vec<u64> = (0..ITEMS).map(|i| g.create_node(&["Item".into()], &item(i, wide)).expect("item")).collect();
    g.create_rel(record, "HOLDS", set, &none).expect("holds");
    for v in items {
        g.create_rel(set, "HOLDS", v, &none).expect("holds");
    }
    for _ in 0..ITEMS * 10 {
        g.create_node(&["Item".into()], &none).expect("an item of nobody's");
    }
    let _cache = store.into_paged(&dir, 64 << 20).expect("into paged");
    // No column is kept from one statement for the next: each reads.
    g.set_prop_column_budget(0);
    Filed { g, store, dir }
}

fn rows(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run {src}: {e}")).rows
}

/// By a road's name, the reads it made and their ids.
type Roads = BTreeMap<&'static str, (u64, u64)>;

/// The rows of `src`, and the roads it took.
fn by_road(g: &Graph, src: &str) -> (Vec<Vec<Value>>, Roads) {
    let read = || -> Vec<(u64, u64)> {
        COLUMN_GATHERS
            .iter()
            .zip(&COLUMN_GATHER_IDS)
            .map(|(n, ids)| (n.load(Ordering::Relaxed), ids.load(Ordering::Relaxed)))
            .collect()
    };
    let before = read();
    let out = rows(g, src);
    let moved = COLUMN_GATHER_ROADS
        .iter()
        .zip(read().into_iter().zip(before))
        .map(|(road, (now, then))| (*road, (now.0 - then.0, now.1 - then.1)))
        .filter(|(_, (n, _))| *n > 0)
        .collect();
    (out, moved)
}

/// From the one Record by its label alone: a key asked of it would be read, and
/// counted, as well.
const WALK: &str = "MATCH (:Record)-[:HOLDS]->(:Set)-[:HOLDS]->(v:Item)";

fn page() -> String {
    format!("{WALK} RETURN v.chrom AS chrom, v.pos AS pos, v.n AS n ORDER BY v.chrom, v.pos LIMIT 200")
}

/// BOTH KEYS FROM ONE READ OF EACH RECORD, over the executor: where the walk
/// would be the longer way, and where it would give up part way.
#[test]
fn both_sort_keys_are_read_in_one_gather() {
    let _one = one_at_a_time();
    let f = filed(100);
    f.g.set_exec(Some(Arc::new(TestExec(4))));
    let (_, roads) = by_road(&f.g, &page());
    assert_eq!(roads.get("span_walk"), None, "the span was walked for a sort key: {roads:?}");
    assert_eq!(roads.get("per_property"), None, "a sort key was read by itself: {roads:?}");
    assert_eq!(roads.get("split"), Some(&(1, ITEMS as u64)), "both keys come from one read of each item: {roads:?}");
}

/// A WALK THAT WILL DECLINE IS NOT BEGUN, on one thread either: the files say
/// how much it would read.
#[test]
fn a_walk_past_its_bytes_is_not_begun() {
    let _one = one_at_a_time();
    let f = filed(400);
    f.g.set_exec(Some(Arc::new(TestExec(1))));
    let (want, roads) = by_road(&f.g, &page());
    assert_eq!(roads.get("span_walk").map(|r| r.0), Some(2), "the premise: within its bytes one thread walks: {roads:?}");
    // The records are over a megabyte together.
    f.store.set_column_scan_byte_budget(1 << 18);
    let ((got, roads), c) = engram_observe::with_counters(|| by_road(&f.g, &page()));
    assert_eq!(c.get("store.column scans"), None, "a walk was begun that could only give up: {c:#?}");
    assert_eq!(roads.get("serial_no_executor"), Some(&(1, ITEMS as u64)), "{roads:?}");
    assert_eq!(got, want);
}

/// A FEW SMALL RECORDS CLOSE TOGETHER, ASKED FOR BY ONE THREAD, ARE WALKED: a
/// point read of each costs more than the row the walk goes through.
#[test]
fn small_records_close_together_are_walked_by_one_thread() {
    let _one = one_at_a_time();
    let f = filed(0);
    f.g.set_exec(Some(Arc::new(TestExec(1))));
    let (one, roads) = by_road(&f.g, &page());
    assert_eq!(roads.get("span_walk").map(|r| r.0), Some(2), "one thread read each small record by itself: {roads:?}");
    assert_eq!(roads.len(), 1, "{roads:?}");
    // And by several they are gathered.
    f.g.set_exec(Some(Arc::new(TestExec(4))));
    let (several, roads) = by_road(&f.g, &page());
    assert_eq!(roads.get("split"), Some(&(1, ITEMS as u64)), "{roads:?}");
    assert_eq!(one, several);
}

/// EVERY ROAD ANSWERS ALIKE, and as the general plan does: the rows, their
/// order, which of the ties are on the page, and where the nulls stand.
#[test]
fn rows_order_ties_and_nulls_are_as_they_were() {
    let _one = one_at_a_time();
    let f = filed(200);
    let ret = "RETURN v.chrom AS chrom, v.pos AS pos, v.n AS n";
    let statements = [
        page(),
        format!("{WALK} {ret} ORDER BY v.chrom DESC, v.pos DESC LIMIT 700"),
        format!("{WALK} {ret} ORDER BY v.pos, v.chrom DESC SKIP 150 LIMIT 90"),
        format!("{WALK} {ret} ORDER BY v.pos DESC LIMIT 400"),
        format!("{WALK} WHERE v.pos > 20 {ret} ORDER BY v.chrom, v.pos LIMIT 300"),
        format!("{WALK} RETURN v.chrom AS chrom, min(v.pos) AS least, count(v.n) AS n ORDER BY chrom"),
        format!("{WALK} RETURN DISTINCT v.chrom AS chrom, v.pos AS pos ORDER BY chrom, pos LIMIT 100"),
    ];
    let mut nulls = 0usize;
    for src in &statements {
        f.g.set_columnar_scans(false);
        let want = rows(&f.g, src);
        f.g.set_columnar_scans(true);
        nulls += want.iter().flatten().filter(|v| matches!(v, Value::Null)).count();
        for (road, width, holds) in [("gathered", 4, 256 << 20), ("walked", 1, 256 << 20), ("too much to walk", 1, 1 << 16)] {
            f.g.set_exec(Some(Arc::new(TestExec(width))));
            f.store.set_column_scan_byte_budget(holds);
            assert_eq!(rows(&f.g, src), want, "{road}: other rows than the general plan's: {src}");
        }
    }
    assert!(nulls > 100, "the premise: absent keys are on the pages: {nulls}");
}
