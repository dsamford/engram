#![allow(clippy::disallowed_methods)]
//! A statement that asks its conditions a batch at a time over the cache's columns, and is not given one of them, has
//! the reason told: the cache doesn't hold it, a commit publishes, a commit went past it, or nothing is kept.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engram_cypher::{Value, parse_statement};
use engram_graph::counters::{
    PROP_COLUMN_LINE_UP_WHYS as WHYS, PROP_COLUMN_LINE_UPS_NOT_SERVED as NOT_LINED_UP,
    PROP_COLUMN_READS_WALKED_WITH_A_COLUMN_HELD as NOT_SERVED,
};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const PATIENCE: Duration = Duration::from_secs(60);
const LIST: &str = "MATCH (e:Reed) WHERE e.n < 2 AND e.m > 3 RETURN e.k AS k ORDER BY k";
/// Tests one property for its presence alone.
const BY_PRESENCE: &str = "MATCH (e:Reed) WHERE e.n < 2 AND e.p IS NULL RETURN e.k AS k ORDER BY k";

fn ask(g: &Graph, q: &str) -> Vec<Vec<Value>> {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows
}

/// What `asking` gives, and the reasons told meanwhile, each with how often.
fn told<T>(asking: impl FnOnce() -> T) -> (T, Vec<(&'static str, u64)>) {
    let now = || NOT_LINED_UP.iter().map(|n| n.load(SeqCst)).collect::<Vec<_>>();
    let before = now();
    let got = asking();
    let moved = now().into_iter().zip(before).map(|(now, was)| now - was);
    (got, WHYS.into_iter().zip(moved).filter(|(_, n)| *n > 0).collect())
}

/// The counters are the process's: one test in this file.
#[test]
fn each_reason_is_told_as_itself() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    g.set_prop_column_restamp(true);
    g.set_prop_column_fold(true);
    for k in 0..3_000i64 {
        let props = [("k", k), ("n", k % 10), ("m", k % 7)].map(|(p, v)| (p.to_string(), Value::Int(v)));
        g.create_node(&["Reed".to_string()], &BTreeMap::from(props)).expect("a reed");
    }
    ask(&g, "MATCH (e:Reed) WHERE e.k = 7 SET e.p = 1");

    let (want, why) = told(|| ask(&g, LIST));
    assert_eq!(why, [("not_held", 1)], "a column the cache doesn't hold");
    let (rows, why) = told(|| ask(&g, LIST));
    assert_eq!((rows == want, why), (true, vec![]), "held, and lined up");
    let (_, why) = told(|| ask(&g, BY_PRESENCE));
    assert_eq!(why, [("not_held", 1)], "a column of presence the cache doesn't hold");

    // Held back by a commit that publishes, let go of once a column was not served.
    let id = g.members_ids(Some("Reed")).expect("members")[5];
    let ((there, came), (go, gone)) = (channel::<()>(), channel::<()>());
    let hold = (Mutex::new(there), Mutex::new(gone));
    let g = &g;
    let (rows, why) = told(|| {
        std::thread::scope(|s| {
            s.spawn(move || {
                g.begin_txn().expect("begin");
                g.set_prop(true, id, "m", &Value::Int(1)).expect("the write");
                g.set_commit_window_hook_for_test(Some(Arc::new(move |_: &Graph, _: u64| {
                    let _ = hold.0.lock().expect("the sender").send(());
                    let _ = hold.1.lock().expect("the receiver").recv_timeout(PATIENCE);
                })));
                g.commit_txn().expect("commit");
            });
            came.recv_timeout(PATIENCE).expect("the commit is held");
            let before = NOT_SERVED.load(SeqCst);
            let asked = s.spawn(move || ask(g, LIST));
            while NOT_SERVED.load(SeqCst) == before && !asked.is_finished() {
                std::thread::yield_now();
            }
            let _ = go.send(());
            asked.join().expect("the statement")
        })
    });
    assert_eq!(why, [("publishing", 1)], "a commit that published");
    assert_eq!(rows, want, "`m` of a reed whose `n` is 5 changes no answer");

    // With the re-stamp off a commit goes past the columns and notes nothing on them.
    ask(g, LIST);
    g.set_prop_column_restamp(false);
    g.create_node(&["Stone".to_string()], &BTreeMap::new()).expect("a stone");
    let (_, why) = told(|| ask(g, LIST));
    assert_eq!(why, [("behind", 1)], "a commit that noted nothing");

    g.set_prop_column_budget(0);
    let (rows, why) = told(|| ask(g, LIST));
    assert!(matches!(why.as_slice(), [("keeps_nothing" | "not_held", 1)]), "nothing is kept: {why:?}");
    assert_eq!(rows, want);
}
