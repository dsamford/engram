//! A transaction looks for a value, finds none and makes it, over and over, while two
//! threads keep making that very value, about five hundred nodes a second together. None is
//! let through beside another's that stood committed before its own commit began. With
//! precision locking off some are, which is what shows that the count could see one.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, GraphError, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

type Params = BTreeMap<String, Value>;

const ADDERS: u32 = 2;
/// Between two of one adder's nodes: two adders at this make five hundred a second.
const APART: Duration = Duration::from_millis(4);
/// Between the look and the making.
const THINK: Duration = Duration::from_millis(2);
/// How long a run counts.
const RUN: Duration = Duration::from_secs(2);
/// How long it may take to come to anything to count, on a slow machine.
const PATIENCE: Duration = Duration::from_secs(30);
/// Fewer made than this in [`RUN`] say too little, and the run goes on.
const ENOUGH: usize = 20;

const MAKE: &str = "CREATE (:Job {k: $k, status: $w})";
const LOOKS: [(&str, &str); 2] = [
    ("by a WHERE", "MATCH (n:Job) WHERE n.status = $w RETURN n.k AS k"),
    ("by a map", "MATCH (n:Job {status: $w}) RETURN n.k AS k"),
];

fn run(g: &Graph, src: &str, params: &Params) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_stmt(g, &stmt, params.clone()).unwrap_or_else(|e| panic!("run {src}: {e:?}")).rows
}

fn graph(locking: bool) -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = Params::new();
    run(&g, "CREATE INDEX job_status FOR (n:Job) ON (n.status)", &none);
    run(&g, "UNWIND range(1, 500) AS k CREATE (:Job {k: k, status: 'done'})", &none);
    for _ in 0..2 {
        run(&g, "MATCH (n:Job {status: 'none'}) RETURN n.k", &none);
    }
    g.set_precision_locking(locking);
    g
}

/// Set as it goes, by a panic too: no thread is left at work.
struct Stops<'s>(&'s AtomicBool);

impl Drop for Stops<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

/// How one run ended, as its messages show it.
#[derive(Debug)]
#[allow(dead_code)] // the counts not asserted are printed
struct Told {
    /// The values looked for.
    looked: i64,
    /// Those it was told there was none of and made.
    made: usize,
    /// The transactions refused.
    refused: usize,
    /// Of those made, the ones another's node of the value stood committed before.
    missed: usize,
}

/// Look and make by `look` while others make the same, until `enough` of what it has come
/// to so far, or [`PATIENCE`].
fn looks_and_makes(g: &Graph, look: &str, enough: &dyn Fn(Duration, &Told) -> bool) -> Told {
    let (stop, wanted, next) = (AtomicBool::new(false), AtomicI64::new(0), AtomicI64::new(1_000));
    // Of each value, when the first of another's nodes stood committed.
    let stood: Mutex<BTreeMap<i64, Instant>> = Mutex::default();
    let asks = |k: i64, value: i64| -> Params {
        BTreeMap::from([("k".to_string(), Value::Int(k)), ("w".to_string(), Value::Str(format!("want-{value}")))])
    };
    std::thread::scope(|s| {
        let _stops = Stops(&stop);
        for _ in 0..ADDERS {
            s.spawn(|| {
                while !stop.load(Relaxed) {
                    let value = wanted.load(Relaxed);
                    let params = asks(next.fetch_add(1, Relaxed), value);
                    let (txn, _) = g.with_txn(g.open_txn(), || run(g, MAKE, &params));
                    g.commit_owned(txn).expect("an add looks for nothing and is never refused");
                    let now = Instant::now();
                    stood.lock().unwrap_or_else(|e| e.into_inner()).entry(value).or_insert(now);
                    std::thread::sleep(APART);
                }
            });
        }
        let began = Instant::now();
        let mut told = Told { looked: 0, made: 0, refused: 0, missed: 0 };
        while began.elapsed() < PATIENCE && !enough(began.elapsed(), &told) {
            let value = wanted.fetch_add(1, Relaxed) + 1;
            told.looked += 1;
            // Refused, it runs again and finds what refused it.
            for _ in 0..3 {
                let params = asks(-1, value);
                let (txn, rows) = g.with_txn(g.open_txn(), || run(g, look, &params));
                if !rows.is_empty() {
                    g.rollback_owned(txn);
                    break;
                }
                std::thread::sleep(THINK);
                let (txn, _) = g.with_txn(txn, || run(g, MAKE, &params));
                let commits = Instant::now();
                match g.commit_owned(txn) {
                    Ok(()) => {
                        told.made += 1;
                        let first = stood.lock().unwrap_or_else(|e| e.into_inner()).get(&value).copied();
                        told.missed += usize::from(first.is_some_and(|first| first < commits));
                        break;
                    }
                    Err(GraphError::TxnConflict) => told.refused += 1,
                    Err(e) => panic!("the commit failed otherwise than by a conflict: {e:?}"),
                }
            }
        }
        told
    })
}

#[test]
fn a_value_others_keep_making_is_made_by_none_who_saw_it_missing() {
    for (how, look) in LOOKS {
        let told = looks_and_makes(&graph(true), look, &|ran, told| ran >= RUN && told.made >= ENOUGH);
        println!("COUNT {how}: {told:?}");
        assert!(told.made > 0, "{how}: none was made, so nothing was counted: {told:?}");
        assert_eq!(told.missed, 0, "{how}: made beside another's that stood before its commit: {told:?}");
        // The control: held to nothing, one is let through soon.
        let told = looks_and_makes(&graph(false), look, &|_, told| told.missed > 0);
        println!("COUNT {how}, precision locking off: {told:?}");
        assert!(told.missed > 0, "{how}: the control: with nothing held none was missed, so the count sees nothing: {told:?}");
    }
}
