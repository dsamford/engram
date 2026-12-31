//! Whole columns copied for a statement are told by a name of their own among what it spent: lined up with their
//! label's nodes, at each asking where the cache has no room to keep the copy, and once where it has. So are conditions
//! asked one node at a time.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use engram_cypher::{Value, parse_statement};
use engram_graph::counters::JUDGED_ONE_AT_A_TIME;
use engram_graph::{Graph, SPENT_KINDS, SpentOn, run_query, set_spent_clock, take_spent};
use engram_key::{Namespace, Realm};
use engram_store::Store;

/// The clock and the counter are the process's.
static ONE: Mutex<()> = Mutex::new(());
/// The time, in microseconds: a millisecond later each time it is read.
static NOW: AtomicU64 = AtomicU64::new(1);

const REEDS: u64 = 5_000;
/// A condition no column evaluates for a batch: a sum. Every node is judged by itself.
const BY_THE_NODE: &str = "MATCH (e:Reed) WHERE e.n + e.m > 9 RETURN e.k AS k ORDER BY k";
const BY_BATCHES: &str = "MATCH (e:Reed) WHERE e.n > 3 AND e.m < 5 RETURN e.k AS k ORDER BY k";
/// Its first condition is the general plan's; the start's filter takes the second, whose label is no column.
const BY_A_FILTER: &str = "MATCH (e:Reed) WHERE any(x IN $some WHERE toString(e.k) <> x) AND (e:Tall OR e.n + e.m > 9) \
                           RETURN e.k AS k ORDER BY k";

fn ask(g: &Graph, q: &str) -> (usize, [u64; SPENT_KINDS], u64) {
    let parsed = parse_statement(q).unwrap_or_else(|e| panic!("`{q}`: {e}"));
    let _ = take_spent();
    let before = JUDGED_ONE_AT_A_TIME.load(SeqCst);
    let some = BTreeMap::from([("some".to_string(), Value::List(vec![Value::Str("none".into())].into()))]);
    let rows = run_query(g, &parsed, some).unwrap_or_else(|e| panic!("`{q}`: {e:?}")).rows;
    (rows.len(), take_spent(), JUDGED_ONE_AT_A_TIME.load(SeqCst) - before)
}

#[test]
fn whole_copies_and_conditions_asked_one_node_at_a_time_are_told() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    set_spent_clock(Box::new(|| NOW.fetch_add(1_000, SeqCst)));
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_columnar_scans(true);
    for k in 0..REEDS as i64 {
        let props = [("k", k), ("n", k % 7), ("m", k % 11)].map(|(p, v)| (p.to_string(), Value::Int(v)));
        g.create_node(&["Reed".to_string()], &BTreeMap::from(props)).expect("a reed");
    }
    g.create_node(&["Tall".to_string()], &BTreeMap::new()).expect("a node");
    let copies = |spent: &[u64; SPENT_KINDS]| spent[SpentOn::ColumnCopy as usize];

    let (found, spent, judged) = ask(&g, BY_THE_NODE);
    assert!(found > 0, "the premise");
    assert_eq!(judged, REEDS, "the premise: a sum is asked one node at a time");
    assert!(spent[SpentOn::OneAtATime as usize] >= 1_000, "conditions asked one node at a time were told as nothing: {spent:?}");
    assert_eq!(copies(&spent), 0, "nothing was lined up: {spent:?}");

    // Held now, and no room beside them for a copy: made at each asking.
    g.set_prop_column_budget(g.memory_report().prop_column_bytes);
    for _ in 0..2 {
        let (found, spent, judged) = ask(&g, BY_BATCHES);
        assert!(found > 0, "the premise");
        assert_eq!((judged, spent[SpentOn::OneAtATime as usize]), (0, 0), "the premise: judged by batches");
        assert!(copies(&spent) >= 2_000, "the copies were told as nothing: {spent:?}");
    }
    // With room they are kept: made once.
    g.set_prop_column_budget(1 << 30);
    assert!(copies(&ask(&g, BY_BATCHES).1) >= 2_000, "the copies were told as nothing, made to be kept");
    assert_eq!(copies(&ask(&g, BY_BATCHES).1), 0, "copies that were kept were told as made");

    // By the general plan's start filter too.
    let (_, spent, judged) = ask(&g, BY_A_FILTER);
    assert_eq!(judged, REEDS, "the premise: the filter asks one node at a time");
    assert!(spent[SpentOn::OneAtATime as usize] >= 1_000, "conditions a filter asked were told as nothing: {spent:?}");
}
