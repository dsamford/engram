//! How long a commit publishes is told: from the moment a reader can see it until it has ended, by a clock given, in
//! the thresholds it reached and no other; one a commit, a direct write one for all its rows, and a commit that is
//! refused as well. The clock moves only where the test moves it: within the commit, held in its window.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use engram_cypher::Value;
use engram_graph::counters::{
    COMMITS_PUBLISHING_AT_LEAST as AT_LEAST, COMMITS_PUBLISHING_AT_LEAST_US as AT_LEAST_US, COMMITS_PUBLISHING_MICROS as MICROS,
    COMMITS_PUBLISHING_PARTS as PARTS, COMMITS_PUBLISHING_TIMED as TIMED,
};
use engram_graph::{Graph, GraphError, set_spent_clock};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The time, in microseconds.
static NOW: AtomicU64 = AtomicU64::new(1);

/// What was told of whole commits: how many, their microseconds, and the thresholds with how many reached each.
#[derive(Debug, PartialEq, Eq)]
struct Told {
    commits: u64,
    micros: u64,
    reached: Vec<u64>,
}

/// What `f` has told, and nothing of a wait for a lock nobody else takes.
fn told(f: impl FnOnce()) -> Told {
    let read = |part: usize| {
        let reached = AT_LEAST[part].iter().map(|n| n.load(SeqCst)).collect::<Vec<_>>();
        (TIMED[part].load(SeqCst), MICROS[part].load(SeqCst), reached)
    };
    let (before, waits) = (read(0), read(1));
    f();
    assert_eq!(read(1), waits, "a wait for the column cache's lock was told, and there was none");
    let now = read(0);
    let reached = now.2.iter().zip(&before.2).map(|(now, was)| now - was).collect();
    Told { commits: now.0 - before.0, micros: now.1 - before.1, reached }
}

/// `commits` of which `slow` published for `micros`, the others for no time.
fn expected(commits: u64, slow: u64, micros: u64) -> Told {
    let reached = AT_LEAST_US.iter().map(|at| if micros >= *at { slow } else { 0 }).collect();
    Told { commits, micros: slow * micros, reached }
}

/// The next commit of `g` publishes for `micros`.
fn held_for(g: &Graph, micros: u64) {
    g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
        NOW.fetch_add(micros, SeqCst);
    })));
}

fn write(g: &Graph, id: u64, v: i64) {
    g.set_prop(true, id, "v", &Value::Int(v)).expect("the write");
}

/// The clock and the counts are the process's: one test in this file.
#[test]
fn a_commit_is_told_by_how_long_a_reader_could_see_it_publish() {
    assert_eq!(PARTS, ["whole", "column_cache_lock"]);
    assert!(AT_LEAST_US.windows(2).all(|two| two[0] < two[1]), "the thresholds ascend");
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let reed = |v: i64| g.create_node(&["Reed".to_string()], &BTreeMap::from([("v".to_string(), Value::Int(v))])).expect("a reed");
    // No clock: nothing is measured, and nothing told.
    let nothing = told(|| {
        reed(1);
    });
    assert_eq!(nothing, expected(0, 0, 0), "told with no clock given");
    set_spent_clock(Box::new(|| NOW.load(SeqCst)));
    let id = reed(2);

    // 30 ms reaches 25 ms and not 50; 10 us its threshold itself; 9 us none.
    // Each writes a value of its own: one the reed holds already is no write, and its commit publishes nothing.
    for (v, micros) in [(10, 30_000), (11, 10), (12, 9), (13, 10_000_000)] {
        held_for(&g, micros);
        let commit = told(|| {
            g.begin_txn().expect("begin");
            write(&g, id, v);
            // Before it publishes, no reader waits for it.
            NOW.fetch_add(7_000, SeqCst);
            g.commit_txn().expect("commit");
            NOW.fetch_add(7_000, SeqCst);
        });
        assert_eq!(commit, expected(1, 1, micros), "a commit that published for {micros} us");
    }

    // A direct write puts several rows, and is one: held at the first of them it puts.
    held_for(&g, 2_000);
    let direct = told(|| {
        reed(4);
    });
    assert_eq!(direct, expected(1, 1, 2_000), "a direct write of several rows was not told as one");

    // Refused, it was seen to publish all the same: the second of two that write one property.
    let conflict = told(|| {
        let (one, two) = (g.open_txn(), g.open_txn());
        let (one, _) = g.with_txn(one, || write(&g, id, 5));
        let (two, _) = g.with_txn(two, || write(&g, id, 6));
        g.commit_owned(one).expect("the first stands");
        assert!(matches!(g.commit_owned(two), Err(GraphError::TxnConflict)), "the premise: the second is refused");
    });
    assert_eq!(conflict, expected(2, 0, 0), "a commit that was refused");

    // One that writes nothing publishes nothing.
    let read = told(|| {
        g.begin_txn().expect("begin");
        g.commit_txn().expect("commit");
    });
    assert_eq!(read, expected(0, 0, 0), "a commit that wrote nothing");
}
