#![allow(non_snake_case)]
//! P3 — a columnar group-by folds across the executor
//! (`Graph::set_parallel_group_fold`) and answers exactly as the serial fold.
//!
//! The rows split into contiguous morsels in production order; each worker
//! folds its own first-seen groups, and the partials merge in morsel order.
//! What the engine is held to, for every grouping shape (a node key, a
//! primitive column key, several keys, a float key with NaN, no key):
//!
//! * the same rows IN THE SAME ORDER — a group's place is its first row's,
//!   and no statement here sorts, so first-seen order is compared directly;
//! * every collected list in production order, a DISTINCT count's sets
//!   unioned, a min or max keeping the first of equal values (`1` before
//!   `1.0`);
//! * on real threads and on an inline executor four morsels wide;
//! * a float `sum` or `avg` keeps the serial fold (addition is not
//!   associative), and says so;
//! * the lever off, or no executor, folds serially.
//!
//! Rows are compared as their Debug renderings, so a NaN compares equal to
//! itself and `1` never equals `1.0`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, ScopedExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// Four scoped threads claiming morsels.
struct ThreadedExec;

impl ScopedExec for ThreadedExec {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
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

/// Width four, run inline in REVERSE morsel order: the merge must not depend
/// on the order the morsels ran in.
struct Backwards;

impl ScopedExec for Backwards {
    fn width(&self) -> usize {
        4
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        for i in (0..n).rev() {
            f(i);
        }
    }
}

const FOLDED: &str = "interp.pipeline group fold ran on the executor";
const KEPT_SERIAL: &str = "interp.pipeline group fold kept serial: a site does not merge exactly";
const AGGREGATE: &str = "interp.pipeline aggregate runs";

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// 2,000 `:P`: `id`; `g` in 0..40; `s` one of 50 strings; `f` a float, NaN
/// one time in 13 and -0.0 one in 17; `m` 1 or 1.0 (equal values of two
/// types). Each has three `:R` to seeded others.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let mut ids = Vec::new();
    for i in 0..2_000u64 {
        let r = splitmix(i);
        let mut p = BTreeMap::new();
        p.insert("id".to_string(), Value::Int(i as i64));
        p.insert("g".to_string(), Value::Int((r % 40) as i64));
        p.insert("s".to_string(), Value::Str(format!("s{}", (r >> 8) % 50)));
        let f = if i % 13 == 0 {
            f64::NAN
        } else if i % 17 == 0 {
            -0.0
        } else {
            ((r >> 16) % 7) as f64 / 2.0
        };
        p.insert("f".to_string(), Value::Float(f));
        p.insert(
            "m".to_string(),
            if (r >> 3).is_multiple_of(2) { Value::Int(1) } else { Value::Float(1.0) },
        );
        ids.push(g.create_node(&["P".to_string()], &p).expect("node"));
    }
    for (i, id) in ids.iter().enumerate() {
        for k in 0..3u64 {
            let to = ids[(splitmix(i as u64 * 3 + k) % 2_000) as usize];
            g.create_rel(*id, "R", to, &BTreeMap::new()).expect("rel");
        }
    }
    g
}

/// `(rows as rendered, trace counters)`.
fn run(g: &Graph, src: &str) -> (String, BTreeMap<String, u64>) {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    let (rows, t) = engram_observe::with_trace(|| {
        run_query(g, &q, BTreeMap::new())
            .unwrap_or_else(|e| panic!("run `{src}`: {e}"))
            .rows
    });
    (format!("{rows:?}"), t.counters().iter().map(|(k, v)| (k.clone(), *v)).collect())
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// Every grouping shape the columnar reduce has, with aggregates whose
/// partials merge exactly.
const MERGING: &[&str] = &[
    // A node key (the raw-id fast path).
    "MATCH (a:P)-[:R]->(b:P) RETURN b.id AS b, count(*) AS c, collect(a.id) AS from",
    "MATCH (a:P)-[:R]->(b:P) RETURN b, count(*) AS c",
    // A primitive column key (the native-key path).
    "MATCH (a:P)-[:R]->(b:P) RETURN b.g AS g, count(*) AS c, collect(a.id) AS ids, min(a.s) AS lo, max(a.id) AS hi",
    // Several keys (the native multi-key path), and a DISTINCT count.
    "MATCH (a:P)-[:R]->(b:P) RETURN b.g AS g, a.s AS s, count(DISTINCT a) AS n, collect(b.id) AS to",
    // A float key: NaN never equals itself, -0.0 and 0.0 group together (the
    // general path, with its NaN nonce).
    "MATCH (a:P)-[:R]->(b:P) RETURN b.f AS f, count(*) AS c, collect(a.id) AS ids",
    // Equal values of two types: min and max keep the first seen.
    "MATCH (a:P)-[:R]->(b:P) RETURN b.g AS g, min(a.m) AS lo, max(a.m) AS hi, collect(a.m) AS ms",
    // No key at all.
    "MATCH (a:P)-[:R]->(b:P) RETURN count(*) AS c, count(DISTINCT b) AS n, min(a.f) AS lo, max(b.s) AS hi, size(collect(a.id)) AS k",
];

#[test]
fn every_grouping_shape_folds_on_the_executor_exactly_as_alone() {
    let g = graph();
    g.set_parallel_min_rows(1);
    g.set_parallel_group_fold(true);
    for q in MERGING {
        g.set_exec(None);
        let (alone, c) = run(&g, q);
        assert!(count(&c, AGGREGATE) >= 1, "`{q}` must run on the columnar aggregate: {c:?}");
        assert_eq!(count(&c, FOLDED), 0, "no executor, no executor fold");
        for (name, exec) in [
            ("threads", Arc::new(ThreadedExec) as Arc<dyn ScopedExec>),
            ("backwards", Arc::new(Backwards) as Arc<dyn ScopedExec>),
        ] {
            g.set_exec(Some(exec));
            let (shared, c) = run(&g, q);
            assert_eq!(count(&c, FOLDED), 1, "{name}: `{q}` folded on the executor: {c:?}");
            assert_eq!(shared, alone, "{name}: `{q}`");
        }
    }
    g.set_exec(None);
}

#[test]
fn a_float_sum_keeps_the_serial_fold_and_the_lever_off_folds_alone() {
    let g = graph();
    g.set_parallel_min_rows(1);
    g.set_parallel_group_fold(true);
    let q = "MATCH (a:P)-[:R]->(b:P) RETURN b.g AS g, sum(a.f) AS total, avg(a.f) AS mean, count(*) AS c";
    g.set_exec(None);
    let (alone, _) = run(&g, q);
    g.set_exec(Some(Arc::new(ThreadedExec)));
    let (shared, c) = run(&g, q);
    assert_eq!(shared, alone);
    assert_eq!(count(&c, FOLDED), 0);
    assert!(count(&c, KEPT_SERIAL) >= 1, "{c:?}");
    // The lever off: an executor, and still the serial fold.
    g.set_parallel_group_fold(false);
    let q = MERGING[2];
    let (off, c) = run(&g, q);
    assert_eq!(count(&c, FOLDED), 0);
    g.set_exec(None);
    assert_eq!(off, run(&g, q).0);
}

#[test]
fn a_fold_inside_a_transaction_stays_on_the_calling_thread() {
    let g = graph();
    g.set_parallel_min_rows(1);
    g.set_parallel_group_fold(true);
    g.set_exec(Some(Arc::new(ThreadedExec)));
    let q = MERGING[0];
    let (outside, _) = run(&g, q);
    let txn = g.open_txn();
    let (txn, (inside, c)) = g.with_txn(txn, || run(&g, q));
    assert_eq!(count(&c, FOLDED), 0, "a transaction's overlays are thread-local");
    assert_eq!(inside, outside);
    drop(txn);
    g.set_exec(None);
}
