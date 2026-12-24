//! `count(DISTINCT a)` after an UNWIND of a list on the scanned node stays in
//! the columnar stage and counts each member once in each group (ledger
//! L-2414). L-2412 left the call as written there, and the stage declined
//! the whole statement to the general path; the stage now makes it a member
//! count, which a group advances only for a member other than the last it
//! counted. That holds because the stage walks one member at a time and a
//! member's rows all reach its fold before the next member's, and because
//! the workers' shares are cut by members, so partials hold disjoint members
//! and merge by adding.
//!
//! Every form is answered on this thread, on the workers, and with the
//! columnar paths off, each against counts made in the test from the data it
//! wrote. On the workers it runs twice: over 40 members on eight workers, so
//! a share is five members and most lists are longer than that, and over
//! 3,900 on four. The lists run from none to seven elements with repeats,
//! some members have no list and some an empty one, and a second list is
//! unwound inside the first.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, QueryResult, ScopedExec, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const MEMBERS: &str = "interp.columnar count distinct after an UNWIND counted each member once";
const STARRED: &str = "interp.columnar count distinct of the scanned variable counted its members";
const ON_WORKERS: &str = "interp.columnar stage folded its survivors on the workers";

const N: i64 = 4000;

/// Runs morsels on real threads, counting the morsels it was given.
struct Threads(usize, AtomicUsize);

impl ScopedExec for Threads {
    fn width(&self) -> usize {
        self.0
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        self.1.fetch_add(n, Ordering::Relaxed);
        std::thread::scope(|sc| {
            for w in 0..self.0 {
                sc.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += self.0;
                    }
                });
            }
        });
    }
}

fn run(g: &Graph, src: &str) -> QueryResult {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}"))
}

fn traced(g: &Graph, src: &str) -> (QueryResult, BTreeMap<String, u64>) {
    let (r, trace) = engram_observe::with_trace(|| run(g, src));
    (r, trace.counters().clone())
}

fn general(g: &Graph, src: &str) -> QueryResult {
    g.set_columnar_scans(false);
    let r = run(g, src);
    g.set_columnar_scans(true);
    r
}

/// Member `i`'s `tags`: none for one in eleven, an empty list for one in
/// thirteen, else `i % 8` elements of six values, which repeat in a list
/// of three or more.
fn tags(i: i64) -> Option<Vec<String>> {
    if i % 11 == 0 {
        return None;
    }
    if i % 13 == 0 {
        return Some(Vec::new());
    }
    Some((0..i % 8).map(|j| format!("t{}", (i * 3 + j * j) % 6)).collect())
}

/// Member `i`'s `cat`: one value twice for one in five, empty for one in
/// five, else one to three of four values.
fn cat(i: i64) -> Vec<String> {
    match i % 5 {
        0 => vec!["c0".to_string(), "c0".to_string()],
        1 => Vec::new(),
        _ => (0..1 + i % 3).map(|j| format!("c{}", (i + j) % 4)).collect(),
    }
}

fn list(v: Vec<String>) -> Value {
    Value::List(v.into_iter().map(Value::Str).collect::<Vec<_>>().into())
}

/// `N` `:A`, `x` from 0, each with its `tags` and `cat`.
fn graph() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    for i in 0..N {
        let mut m = BTreeMap::new();
        m.insert("x".to_string(), Value::Int(i));
        if let Some(t) = tags(i) {
            m.insert("tags".to_string(), list(t));
        }
        m.insert("cat".to_string(), list(cat(i)));
        g.create_node(&["A".into()], &m).expect("node");
    }
    g
}

/// The scan over the members with `lo <= x < hi`.
fn window(lo: i64, hi: i64) -> String {
    format!("MATCH (a:A) WHERE a.x >= {lo} AND a.x < {hi}")
}

fn int(n: usize) -> Value {
    Value::Int(i64::try_from(n).expect("count"))
}

/// Rows of `[key.., count]`, from each key's set of members, in key order.
fn counted<K: Ord>(per: &BTreeMap<K, BTreeSet<i64>>, key: impl Fn(&K) -> Vec<Value>) -> Vec<Vec<Value>> {
    per.iter()
        .map(|(k, m)| {
            let mut r = key(k);
            r.push(int(m.len()));
            r
        })
        .collect()
}

/// Per value of `tags`, the members in the window whose list names it.
fn per_tag(lo: i64, hi: i64) -> BTreeMap<String, BTreeSet<i64>> {
    let mut per: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for i in lo..hi {
        for t in tags(i).unwrap_or_default() {
            per.entry(t).or_default().insert(i);
        }
    }
    per
}

/// The forms over the window, and what each must answer.
fn cases(lo: i64, hi: i64) -> Vec<(String, Vec<Vec<Value>>)> {
    let per = per_tag(lo, hi);
    let keyed = counted(&per, |t| vec![Value::Str(t.clone())]);
    let doubled: Vec<Vec<Value>> = per
        .iter()
        .map(|(t, m)| vec![Value::Str(t.clone()), int(2 * m.len())])
        .collect();
    let without = |drop: &str| -> Vec<Vec<Value>> {
        keyed.iter().filter(|r| r[0] != Value::Str(drop.to_string())).cloned().collect()
    };
    let mut per_third: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
    let mut with_a_list = BTreeSet::new();
    let mut per_pair: BTreeMap<(String, String), BTreeSet<i64>> = BTreeMap::new();
    for i in lo..hi {
        let t = tags(i).unwrap_or_default();
        if !t.is_empty() {
            per_third.entry(i % 3).or_default().insert(i);
            with_a_list.insert(i);
        }
        for a in &t {
            for c in cat(i) {
                per_pair.entry((a.clone(), c)).or_default().insert(i);
            }
        }
    }
    let unwound = format!("{} UNWIND coalesce(a.tags, []) AS t", window(lo, hi));
    vec![
        // keyed by the element
        (format!("{unwound} RETURN t AS key, count(DISTINCT a) AS n ORDER BY key"), keyed.clone()),
        // keyed by another value of the member
        (
            format!("{unwound} RETURN a.x % 3 AS k, count(DISTINCT a) AS n ORDER BY k"),
            counted(&per_third, |k| vec![Value::Int(*k)]),
        ),
        // unkeyed
        (format!("{unwound} RETURN count(DISTINCT a) AS n"), vec![vec![int(with_a_list.len())]]),
        // aggregated in a WITH, filtered after it
        (
            format!("{unwound} WITH t, count(DISTINCT a) AS n WHERE t <> 't5' RETURN t AS key, n ORDER BY key"),
            without("t5"),
        ),
        // nested in an item
        (format!("{unwound} RETURN t AS key, count(DISTINCT a) * 2 AS n ORDER BY key"), doubled),
        // a WHERE on the element inside the chain
        (
            format!("{unwound} WITH a, t WHERE t <> 't0' RETURN t AS key, count(DISTINCT a) AS n ORDER BY key"),
            without("t0"),
        ),
        // a second UNWIND inside the first
        (
            format!(
                "{unwound} UNWIND coalesce(a.cat, []) AS c \
                 RETURN t AS key, c AS sub, count(DISTINCT a) AS n ORDER BY key, sub"
            ),
            counted(&per_pair, |(t, c)| vec![Value::Str(t.clone()), Value::Str(c.clone())]),
        ),
    ]
}

fn counter(c: &BTreeMap<String, u64>, name: &str) -> u64 {
    c.get(name).copied().unwrap_or(0)
}

/// Each form, on this thread: the stage takes it and makes its member count
/// once, never fix 86's `count(*)`, and answers as the data says and as the
/// general path does.
#[test]
fn a_member_count_after_an_unwind_counts_each_member_once_on_one_thread() {
    let g = graph();
    for (src, want) in cases(100, N) {
        assert_eq!(general(&g, &src).rows, want, "the general path, `{src}`");
        let _ = run(&g, &src);
        let (got, c) = traced(&g, &src);
        assert_eq!(got.rows, want, "`{src}`: {c:?}");
        assert_eq!(counter(&c, MEMBERS), 1, "`{src}` took the member count: {c:?}");
        assert_eq!(counter(&c, STARRED), 0, "`{src}`: {c:?}");
        assert_eq!(counter(&c, ON_WORKERS), 0, "`{src}`: {c:?}");
    }
}

/// Each form on the workers: 40 members on eight workers, a share of five
/// members and lists of up to seven elements; then 3,900 on four. The same
/// answers, folded on the workers and merged.
#[test]
fn b_a_member_count_after_an_unwind_counts_each_member_once_on_the_workers() {
    let g = graph();
    for (lo, hi, width) in [(100, 140, 8), (100, N, 4)] {
        let threads = Arc::new(Threads(width, AtomicUsize::new(0)));
        g.set_exec(Some(Arc::clone(&threads) as Arc<dyn ScopedExec>));
        g.set_parallel_min_rows(2);
        for (src, want) in cases(lo, hi) {
            let _ = run(&g, &src);
            let (got, c) = traced(&g, &src);
            assert_eq!(got.rows, want, "`{src}` on {width} workers: {c:?}");
            assert_eq!(counter(&c, MEMBERS), 1, "`{src}` took the member count: {c:?}");
            assert_eq!(counter(&c, ON_WORKERS), 1, "`{src}` folded on the workers: {c:?}");
        }
        g.set_exec(None);
        assert!(threads.1.load(Ordering::Relaxed) > 1, "the stages ran on {width} workers");
    }
}

/// An unaliased count keeps the header it was written with, on each path.
#[test]
fn c_an_unaliased_member_count_keeps_its_header() {
    let g = graph();
    let src = format!("{} UNWIND coalesce(a.tags, []) AS t RETURN t, count(DISTINCT a) ORDER BY t", window(100, N));
    let want = counted(&per_tag(100, N), |t| vec![Value::Str(t.clone())]);
    let header = vec!["t".to_string(), "count(DISTINCT a)".to_string()];
    let off = general(&g, &src);
    assert_eq!((off.columns, off.rows), (header.clone(), want.clone()), "the general path");
    let _ = run(&g, &src);
    let (got, c) = traced(&g, &src);
    assert_eq!(counter(&c, MEMBERS), 1, "{c:?}");
    assert_eq!((got.columns, got.rows), (header.clone(), want.clone()), "on one thread");
    let threads = Arc::new(Threads(4, AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&threads) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    let (got, c) = traced(&g, &src);
    g.set_exec(None);
    assert_eq!(counter(&c, ON_WORKERS), 1, "{c:?}");
    assert_eq!((got.columns, got.rows), (header, want), "on the workers");
}
