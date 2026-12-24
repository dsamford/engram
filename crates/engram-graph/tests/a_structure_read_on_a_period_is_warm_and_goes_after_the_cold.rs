#![allow(clippy::disallowed_methods)]
//! A structure read on a period is warm for its period, and the reclaim
//! takes it after the cold (ledger L-2398).
//!
//! On a loaded server (build 1077) a label's property columns, read every
//! minute, were cold for half of every minute: a structure was hot only
//! while a statement had sought it within the last thirty seconds. At each
//! hourly burst the reclaim's first pass took them among the largest cold
//! structures, while 1.4 to 2.1 GB of cold adjacency no statement had read
//! for minutes waited behind the column rung; the next minute's statements
//! walked the label of 1.23M members again, and ran 17 to 60 s against 1.4
//! to 2.3 s with the columns held.
//!
//! Now a structure's stamp carries, beside the use epoch a statement last
//! sought it in, the last two gaps between distinct statement reads of it,
//! each of `RECLAIM_PERIOD_MIN` to `RECLAIM_PERIOD_MAX` epochs. The longer
//! of the two is its PERIOD. Idle past the hot window but under one and a
//! half periods, it is WARM: the first pass passes it over, counted, and
//! the warm pass (`Graph::reclaim_warm`) takes it, under the hot tier's
//! floor too. A declared index is never warm. Every answer is the same.
//!
//! The ceiling (which installs a statement's meter, and with it the stamps)
//! and the reclaim's thresholds are the process's, so every test here sets
//! them under one lock and puts them back; at this scale the hot window is
//! 10 epochs, the least gap 5 and the cap 100.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;

use engram_cypher::{Value, parse_any};
use engram_graph::counters::RECLAIM_KEPT_WARM;
use engram_graph::interp::{MEMORY_MAX_MB, MEMORY_PUBLISHED_SINCE_SAMPLE, MEMORY_RSS_MB};
use engram_graph::{
    Graph, RECLAIM_HOT_EPOCHS, RECLAIM_HOT_TIER_FLOOR, RECLAIM_PERIOD_MAX, RECLAIM_PERIOD_MIN, RECLAIM_SMALL_FLOOR,
    ReclaimRung, advance_use_epoch, run_stmt,
};
use engram_key::{Namespace, Realm};
use engram_store::Store;

static PROCESS: Mutex<()> = Mutex::new(());

/// The hot window at this scale, in epochs.
const HOT: u32 = 10;
/// The least gap that makes a period, in epochs.
const MIN: u32 = 5;
/// The longest gap that makes a period, in epochs.
const MAX: u32 = 100;

/// A governed ceiling with room for every build, and the reclaim's floor,
/// hot window and period bounds at this file's scale, put back when
/// dropped. Taken before a test's graph is made, so the graph is dropped
/// first, under the lock.
struct Governed {
    _held: std::sync::MutexGuard<'static, ()>,
    was: (u64, u64, u64, u64, u32, u32, u32),
}

impl Governed {
    fn new() -> Governed {
        let held = PROCESS.lock().unwrap_or_else(|e| e.into_inner());
        let was = (
            MEMORY_MAX_MB.swap(100_000, Relaxed),
            MEMORY_RSS_MB.swap(0, Relaxed),
            MEMORY_PUBLISHED_SINCE_SAMPLE.swap(0, Relaxed),
            RECLAIM_SMALL_FLOOR.swap(1024, Relaxed),
            RECLAIM_HOT_EPOCHS.swap(HOT, Relaxed),
            RECLAIM_PERIOD_MIN.swap(MIN, Relaxed),
            RECLAIM_PERIOD_MAX.swap(MAX, Relaxed),
        );
        Governed { _held: held, was }
    }
}

impl Drop for Governed {
    fn drop(&mut self) {
        MEMORY_MAX_MB.store(self.was.0, Relaxed);
        MEMORY_RSS_MB.store(self.was.1, Relaxed);
        MEMORY_PUBLISHED_SINCE_SAMPLE.store(self.was.2, Relaxed);
        RECLAIM_SMALL_FLOOR.store(self.was.3, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.was.4, Relaxed);
        RECLAIM_PERIOD_MIN.store(self.was.5, Relaxed);
        RECLAIM_PERIOD_MAX.store(self.was.6, Relaxed);
    }
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new())
        .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
        .rows
}

/// Move the use epoch on `n` times, as `n` wakes of the server's reclaim.
fn epochs(n: u32) {
    for _ in 0..n {
        advance_use_epoch();
    }
}

/// The nodes of the fixture's label.
const NODES: i64 = 5_000;

/// A filtered count over the label, walking its `v` column, which it keeps
/// (no index, so no seek answers it).
const READ: &str = "MATCH (n:C) WHERE n.v > 3 RETURN count(n)";

/// `NODES` `:C` nodes with a `v` of `i % 7` and a `k` of `i`.
fn fixture() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, &format!("UNWIND range(1, {NODES}) AS i CREATE (:C {{v: i % 7, k: i}})"));
    g
}

/// The statement's read of the column, with its answer checked: the same
/// whether the column was kept or let go of.
fn read(g: &Graph) {
    let expected = (1..=NODES).filter(|i| i % 7 > 3).count() as i64;
    assert_eq!(run(g, READ), vec![vec![Value::Int(expected)]], "the count moved");
}

/// A COLUMN READ ON A PERIOD IS PASSED OVER BY THE COLD PASS WHILE WARM, AND
/// TAKEN ONCE COLD. Read every 40 epochs, a column 20 epochs idle is past
/// the hot window of 10 but under one and a half periods, 60: the first
/// pass passes it over, counted as kept warm, and the hot tier does not take
/// it, not being hot. At 60 epochs idle it is cold, and the first pass takes
/// it.
#[test]
fn a_column_read_on_a_period_is_passed_over_by_the_cold_pass_while_warm_and_taken_once_cold() {
    let _governed = Governed::new();
    let g = fixture();
    read(&g);
    epochs(40);
    read(&g);
    epochs(40);
    read(&g);
    let held = g.memory_report().prop_columns;
    assert!(held >= 1, "the fixture: the read kept its column");
    let r = g.reclaimable();
    assert_eq!((r.columns, r.warm.columns), (0, 0), "a column just read was counted cold or warm: {r:?}");
    epochs(HOT + 10);
    let r = g.reclaimable();
    assert_eq!(r.columns, 0, "a column read every 40 epochs was cold 20 epochs after its last read: {r:?}");
    assert!(r.warm.columns >= 1024, "a column read every 40 epochs was not warm 20 epochs after its last read: {r:?}");
    assert_eq!(r.warm_at(ReclaimRung::Columns), r.warm.columns);
    let kept = RECLAIM_KEPT_WARM.load(Relaxed);
    assert_eq!(g.reclaim(ReclaimRung::Columns, u64::MAX).structures, 0, "the cold pass took a warm column");
    assert!(RECLAIM_KEPT_WARM.load(Relaxed) > kept, "the cold pass passed a warm column over uncounted");
    assert_eq!(g.reclaim_hot(ReclaimRung::Columns, u64::MAX).structures, 0, "the hot tier took a column not hot");
    assert_eq!(g.memory_report().prop_columns, held, "a warm column was let go of");
    epochs(40);
    let r = g.reclaimable();
    assert_eq!(r.warm.columns, 0, "a column 60 epochs idle, one and a half periods, was still warm: {r:?}");
    assert!(r.columns >= 1024, "a column 60 epochs idle was not counted cold: {r:?}");
    assert!(g.reclaim(ReclaimRung::Columns, u64::MAX).structures >= 1, "the cold pass kept a cold column");
    assert!(g.memory_report().prop_columns < held, "the cold column is still held");
    read(&g);
}

/// THE WARM PASS TAKES A WARM COLUMN, UNDER THE HOT TIER'S FLOOR TOO. Warm
/// is not hot: a hot structure under 64 MiB is kept until nothing else is
/// left, but a warm one, of any size above the small floor, goes in the warm
/// pass, before any statement is refused or stopped. The answer is the same.
#[test]
fn the_warm_pass_takes_a_warm_column_under_the_hot_tiers_floor() {
    let _governed = Governed::new();
    let g = fixture();
    read(&g);
    epochs(40);
    read(&g);
    epochs(HOT + 10);
    let r = g.reclaimable();
    assert!(
        r.warm.columns >= 1024 && r.warm.columns < RECLAIM_HOT_TIER_FLOOR.load(Relaxed),
        "the fixture: a warm column under the hot tier's floor: {r:?}"
    );
    let taken = g.reclaim_warm(ReclaimRung::Columns, 1);
    assert!(taken.structures >= 1 && taken.alone > 0, "the warm pass kept a warm column: {taken:?}");
    assert_eq!(g.reclaimable().warm.columns, 0, "a warm column is still held");
    read(&g);
}

/// A DECLARED INDEX IS NEVER WARM. Sought on a period, it is counted cold
/// once past the hot window, where the declared rung takes it after
/// statements, as before: held warm, nothing but the hot tier could take
/// it, and the warm pass never asks the declared rung.
#[test]
fn a_declared_index_sought_on_a_period_is_never_warm() {
    let _governed = Governed::new();
    let g = fixture();
    run(&g, "CREATE INDEX c_k FOR (n:C) ON (n.k)");
    let _ = g.warm();
    const SEEK: &str = "MATCH (n:C {k: 7}) RETURN n.v";
    assert_eq!(run(&g, SEEK), vec![vec![Value::Int(0)]]);
    epochs(40);
    assert_eq!(run(&g, SEEK), vec![vec![Value::Int(0)]]);
    epochs(HOT + 10);
    let r = g.reclaimable();
    assert!(r.declared_index >= 1024, "a declared index sought on a period was not counted cold: {r:?}");
    assert_eq!(r.warm_at(ReclaimRung::DeclaredIndexes), 0, "a declared index was counted warm: {r:?}");
    assert_eq!(g.reclaim_warm(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 0, "the warm pass took a declared index");
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 1, "the declared rung kept it");
    assert_eq!(run(&g, SEEK), vec![vec![Value::Int(0)]]);
}

/// ONE READ, OR READS CLOSER THAN THE LEAST GAP, MAKE NO PERIOD: what is
/// read once, or by one statement's reads or statements started together,
/// is judged by the hot window alone, and is cold once past it.
#[test]
fn one_read_or_reads_closer_than_the_least_gap_make_no_period() {
    let _governed = Governed::new();
    let once = fixture();
    read(&once);
    epochs(HOT);
    let r = once.reclaimable();
    assert!(r.columns >= 1024 && r.warm.columns == 0, "a column read once was not cold past the hot window: {r:?}");
    let close = fixture();
    read(&close);
    epochs(MIN - 1);
    read(&close);
    epochs(MIN - 1);
    read(&close);
    epochs(HOT);
    let r = close.reclaimable();
    assert!(
        r.columns >= 1024 && r.warm.columns == 0,
        "a column read {} epochs apart, under the least gap, was not cold past the hot window: {r:?}",
        MIN - 1
    );
}

/// THE PERIOD IS THE LONGER OF THE LAST TWO GAPS. A column read every 60
/// epochs, then once more 6 epochs later — an hourly statement's read beside
/// the minute's — keeps its 90 epochs warm: one short gap does not shrink
/// the window when the burst comes. After two short gaps in a row the long
/// one has left the two the stamp keeps, and the short window holds: cold
/// 30 epochs after.
#[test]
fn one_short_gap_keeps_the_long_window_and_two_make_the_short_one() {
    let _governed = Governed::new();
    let one = fixture();
    for _ in 0..2 {
        read(&one);
        epochs(60);
    }
    read(&one);
    epochs(6);
    read(&one);
    epochs(30);
    let r = one.reclaimable();
    assert!(r.warm.columns >= 1024 && r.columns == 0, "one short gap shrank the long window: {r:?}");
    let two = fixture();
    for _ in 0..2 {
        read(&two);
        epochs(60);
    }
    read(&two);
    for _ in 0..2 {
        epochs(6);
        read(&two);
    }
    epochs(30);
    let r = two.reclaimable();
    assert!(r.columns >= 1024 && r.warm.columns == 0, "two short gaps kept the long window: {r:?}");
}

/// A GAP PAST THE CAP MAKES NO PERIOD: what is read less often than the cap
/// is judged by the hot window alone. Were the gap counted at the cap, 100
/// epochs, the column would be warm until 150 epochs idle.
#[test]
fn a_gap_past_the_cap_makes_no_period() {
    let _governed = Governed::new();
    let g = fixture();
    for _ in 0..2 {
        read(&g);
        epochs(MAX + 50);
    }
    read(&g);
    epochs(HOT + 10);
    let r = g.reclaimable();
    assert!(r.columns >= 1024 && r.warm.columns == 0, "a gap past the cap made a period: {r:?}");
}
