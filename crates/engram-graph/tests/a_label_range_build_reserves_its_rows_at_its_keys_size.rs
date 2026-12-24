//! A label's range build reserves a row at what its keys hold, sampled from
//! its members (ledger L-1984), not at a short string's fixed 40 bytes: a
//! column of numbers holds nothing on the heap and reserved a third over
//! what its rows take, and one of 200-byte strings reserved half of it, a
//! build that grows past what the memory ceiling admitted it at.
//!
//! The sample is read as the build reads its rows, the record from the store
//! and the key from the record: no node is projected, so none is counted as
//! materialised by a statement that only sought. The slot keeps it, so a
//! build declined at every statement reads it once, until its label has
//! doubled.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use engram_cypher::{Value, parse_any};
use engram_graph::{Graph, builds_in_flight_named, run_stmt, set_build_reserved_hook_for_test};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const SAMPLED: &str = "graph.range build sampled its keys' size";
const MATERIALISED: &str = "graph.projected node materialisations";

/// The reservation hook is the process's: one test at a time.
static HOOK: Mutex<()> = Mutex::new(());

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let stmt = parse_any(src).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    run_stmt(g, &stmt, BTreeMap::new()).unwrap_or_else(|e| panic!("run `{src}`: {e}")).rows
}

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A seek of `(:label).k` for a value nobody carries: what the build of its
/// index reserved, seen while it ran (0 where none ran), and the statement's
/// counters.
fn sought(g: &Graph, label: &str) -> (u64, BTreeMap<String, u64>) {
    let seen: Arc<Mutex<u64>> = Arc::default();
    let what = format!("the range index over (:{label}).k");
    fn arm(seen: Arc<Mutex<u64>>, what: String) {
        let again = (Arc::clone(&seen), what.clone());
        set_build_reserved_hook_for_test(Some(Box::new(move || {
            for b in builds_in_flight_named() {
                if b.what.starts_with(&what) {
                    *seen.lock().unwrap_or_else(|e| e.into_inner()) = b.reserved;
                }
            }
            arm(Arc::clone(&again.0), again.1.clone());
        })));
    }
    arm(Arc::clone(&seen), what);
    let src = format!("MATCH (n:{label}) WHERE n.k = 'none' RETURN count(n)");
    let (rows, trace) = engram_observe::with_trace(|| run(g, &src));
    set_build_reserved_hook_for_test(None);
    assert_eq!(rows, vec![vec![Value::Int(0)]], "nobody carries the value");
    let r = *seen.lock().unwrap_or_else(|e| e.into_inner());
    (r, trace.counters().clone())
}

/// `rows` more members of `label`, `k` a string of about 200 bytes on each.
fn long(g: &Graph, label: &str, from: u64, rows: u64) {
    let to = from + rows - 1;
    run(
        g,
        &format!(
            "UNWIND range({from}, {to}) AS i \
             CREATE (:{label} {{k: 'k' + toString(i) + '-' + reduce(s = '', x IN range(1, 196) | s + 'x')}})"
        ),
    );
}

/// A BUILD RESERVES ITS ROWS AT WHAT ITS KEYS HOLD: about 200 bytes a key of
/// long strings, 40 of ids of 36 characters, none of numbers, beside the
/// entry twice (48 bytes each, the body held in it: ledger L-2392). The fixed
/// allowance makes all three 136 a row. The sample projects no node.
#[test]
fn a_label_range_build_reserves_its_rows_at_what_its_keys_hold() {
    const ROWS: u64 = 2_000;
    let _held = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    long(&g, "Long", 1, ROWS);
    run(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:Num {{k: i}})"));
    run(&g, &format!("UNWIND range(1, {ROWS}) AS i CREATE (:Id {{k: '0f8fad5b-d9cb-469f-a165-7086' + toString(10000000 + i)}})"));
    for label in ["Long", "Num", "Id"] {
        run(&g, &format!("CREATE INDEX {}_k FOR (n:{label}) ON (n.k)", label.to_lowercase()));
    }
    let (long, at_long) = sought(&g, "Long");
    let (num, at_num) = sought(&g, "Num");
    let (id, at_id) = sought(&g, "Id");
    assert!(num > 0 && long > 0 && id > 0, "the builds were not seen: {long} {num} {id}");
    assert!(long >= ROWS * 290, "a build over keys of about 200 bytes reserved {long} for {ROWS} rows");
    assert!(num <= ROWS * 110, "a build over numbers reserved {num} for {ROWS} rows");
    assert_eq!(
        id,
        ROWS * 136,
        "a build over ids of 36 characters, 40 bytes on the heap and the body in the entry, for {ROWS} rows"
    );
    for (what, c) in [("Long", &at_long), ("Num", &at_num), ("Id", &at_id)] {
        assert_eq!(count(c, SAMPLED), 1, "{what}: its keys were not sampled once: {c:#?}");
        assert_eq!(count(c, MATERIALISED), 0, "{what}: the sample was counted as nodes materialised: {c:#?}");
        assert_eq!(count(c, "graph.range index builds"), 1, "{what}: the premise, one build: {c:#?}");
    }
}

/// THE SLOT KEEPS ITS SAMPLE UNTIL ITS LABEL HAS DOUBLED. A build its graph's
/// share declines reads its keys at the first statement and not at the next;
/// once the label holds more than twice the rows sampled, the keys are read
/// again, and the build reserves at what they hold now.
#[test]
fn a_declined_build_reads_its_sample_once_until_its_label_has_doubled() {
    let _held = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(&g, "UNWIND range(1, 1000) AS i CREATE (:S {k: 's' + toString(i)})");
    run(&g, "CREATE INDEX s_k FOR (n:S) ON (n.k)");
    // A share nothing fits: every build is declined, and its seek scans.
    g.set_derived_index_budget(1);
    let (reserved, first) = sought(&g, "S");
    assert_eq!((reserved, count(&first, "graph.range index builds")), (0, 0), "the premise: the build is declined");
    assert_eq!(count(&first, SAMPLED), 1, "the first ask did not sample the keys: {first:#?}");
    let (_, second) = sought(&g, "S");
    assert_eq!(count(&second, "graph.range index builds"), 0, "the premise: declined again");
    assert_eq!(count(&second, SAMPLED), 0, "a declined build read its sample again at the next statement: {second:#?}");
    // 1,500 more, of long keys: the label is past twice what was sampled.
    long(&g, "S", 1001, 1500);
    g.set_derived_index_budget(1 << 30);
    let (reserved, third) = sought(&g, "S");
    assert_eq!(count(&third, "graph.range index builds"), 1, "the premise: with a share to fit, it is built: {third:#?}");
    assert_eq!(count(&third, SAMPLED), 1, "a label that had doubled was not sampled again: {third:#?}");
    // Nine of the sixteen read are long keys: over 200 bytes a row, where
    // the first sample's short keys made it 112.
    assert!(reserved >= 2_500 * 200, "the build reserved {reserved} for 2,500 rows, at its first sample's short keys");
}
