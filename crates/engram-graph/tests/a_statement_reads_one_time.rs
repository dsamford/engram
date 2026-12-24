#![allow(clippy::disallowed_methods)]
//! A statement reads one time (ledger L-2669): the graph's clock read once,
//! as the statement starts, for every row of it, on its thread and on every
//! worker, as Neo4j's `timestamp()` and its temporal functions, by the
//! statement clock, give one value through a statement. The graph's clock is
//! one per graph, which a server sets before each message any session sends:
//! another session moving it while a long statement runs moved the time the
//! statement's later rows read. The next statement reads the clock as it has
//! moved.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, ScopedExec, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The graph's clock as the statement starts.
const WALL: i64 = 1_800_000_000_000;

/// Where another session moves it while the statement runs.
const LATER: i64 = WALL + 60_000;

/// Runs morsels on real threads, counting them, and moves the graph's clock
/// before it runs them, as another session's message does.
struct Mover(Weak<Graph>, AtomicUsize);

impl ScopedExec for Mover {
    fn width(&self) -> usize {
        4
    }
    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        if let Some(g) = self.0.upgrade() {
            g.set_wall_ms(LATER);
        }
        self.1.fetch_add(n, Ordering::Relaxed);
        std::thread::scope(|sc| {
            for w in 0..4 {
                sc.spawn(move || {
                    let mut i = w;
                    while i < n {
                        f(i);
                        i += 4;
                    }
                });
            }
        });
    }
}

fn rows(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e:?}")).rows
}

#[test]
fn every_row_of_a_statement_reads_the_time_it_started_at() {
    let g = Arc::new(Graph::new(Store::new(), Realm(1), Namespace(1)));
    g.set_wall_ms(WALL);
    rows(&g, "UNWIND range(1, 200) AS i CREATE (:P {id: i})-[:R]->(:Q {id: i})");
    let mover = Arc::new(Mover(Arc::downgrade(&g), AtomicUsize::new(0)));
    g.set_exec(Some(Arc::clone(&mover) as Arc<dyn ScopedExec>));
    g.set_parallel_min_rows(2);
    g.set_wall_ms(WALL);
    let answered = rows(
        &g,
        "MATCH (n:P) RETURN n.id AS id, [(n)-[:R]->(q) | timestamp()] AS t, timestamp() AS s ORDER BY id",
    );
    assert!(mover.1.load(Ordering::Relaxed) > 1, "the premise: the rows ran on the workers, the clock moved first");
    assert_eq!(answered.len(), 200, "a row a node");
    for row in &answered {
        let on_workers = match row.get(1) {
            Some(Value::List(l)) => l.to_vec(),
            other => panic!("not a list: {other:?}"),
        };
        assert_eq!(on_workers, vec![Value::Int(WALL)], "a row read the clock as another session moved it: {row:?}");
        assert_eq!(row.get(2), Some(&Value::Int(WALL)), "the statement's thread read the moved clock: {row:?}");
    }
    g.set_exec(None);
    // The next statement reads the clock as it has moved.
    assert_eq!(rows(&g, "RETURN timestamp()"), vec![vec![Value::Int(LATER)]], "the next statement's time");
}
