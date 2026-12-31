//! Indexes whose count of what they left out is not known, built again
//! ([`crate::recount`]): with what is written meanwhile, over what a reader
//! still carries, never part way, and a composite after its parts; and one
//! dropped and created again.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;

use engram_cypher::Value;
use engram_key::{Namespace, Realm};
use engram_store::{IndexDef, IndexKey, LEFT_OUT_NOT_KNOWN, PropertyId, RangeIndex};

use crate::derived::{Slot, set_at_a_look_for_test};
use crate::{BuiltAgain, Graph, Ranged, range_key, run_query, run_stmt, with_cancel};

/// The members a build reads: two looks of its, at 1,024 and 2,048.
const N: i64 = 3_000;

fn ok(g: &Graph, q: &str) {
    let s = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// Crates numbered by `p`, two of them with a boolean there, both indexes held.
fn fixture(ddl: &str, props: &[&str]) -> Arc<Graph> {
    let g = Arc::new(Graph::new(engram_store::Store::new(), Realm(1), Namespace(1)));
    ok(&g, ddl);
    ok(&g, &format!("UNWIND range(1, {N}) AS i CREATE (:A {{p: CASE WHEN i <= 2 THEN true ELSE i END, q: 'q' + toString(i)}})"));
    for p in props {
        assert!(g.ensure_range_index_scoped(p, Some("A")).is_some(), "the fixture: the index over {p}");
        uncount(&g, p);
    }
    g
}

fn slot_of(g: &Graph, prop: &str) -> (u32, u32, Arc<Slot<Ranged>>) {
    let label = g.token_peek("lbl:", &g.labels, "A").expect("the label");
    let token = g.token_peek("prop:", &g.props, prop).expect("the property");
    let slot = g.range_cache.load().get(&range_key(Some(label), token)).cloned().expect("its slot");
    (label, token, slot)
}

/// Put in the place of the index over `prop` what a file of an earlier version
/// holds of it: no value with no order, and no count of them.
fn uncount(g: &Graph, prop: &str) {
    let (_, token, slot) = slot_of(g, prop);
    let held = slot.load().expect("the index");
    let entries: Vec<(IndexKey, Vec<u8>)> = held
        .value
        .index
        .live_entries()
        .filter(|(k, _)| !matches!(k, IndexKey::Unordered(_)))
        .map(|(k, b)| (k.clone(), b.to_vec()))
        .collect();
    let old = RangeIndex::from_entries(IndexDef::new(token, PropertyId(token)), held.at, entries, LEFT_OUT_NOT_KNOWN);
    slot.retract();
    assert!(slot.publish(held.at, Arc::new(Ranged::scanned(Arc::new(old), held.at))), "the fixture: the old index stands");
}

/// How many nodes the index names for `p = value`: `None` where it may lack one.
fn found(g: &Graph, value: Value) -> Option<usize> {
    g.index_probe_eq_scoped("p", &value, None, Some("A")).expect("a probe").map(|ids| ids.len())
}

fn visit(g: &Graph) -> BuiltAgain {
    g.build_again_one_not_counted(&|| true)
}

fn on_another_thread(g: &Arc<Graph>, f: impl FnOnce(&Graph) + Send + 'static) {
    let g = Arc::clone(g);
    std::thread::spawn(move || f(&g)).join().expect("the other thread");
}

/// WHAT IS WRITTEN AS IT IS BUILT IS IN IT. While the build reads, a node is
/// made and another changed, and a reader carries the old index past the
/// build's point and serves by it. The new one, put in its place, has both.
#[test]
fn an_index_built_again_has_what_was_written_meanwhile() {
    let g = fixture("CREATE INDEX a_p FOR (n:A) ON (n.p)", &["p"]);
    assert_eq!((found(&g, Value::Bool(true)), found(&g, Value::Int(9))), (None, Some(1)), "the premise: it may lack a boolean");
    assert_eq!(g.build_again_one_not_counted(&|| false), BuiltAgain::default(), "it was begun though it may not");

    let (writer, mut written) = (Arc::clone(&g), false);
    set_at_a_look_for_test(Some(Box::new(move || {
        if !std::mem::replace(&mut written, true) {
            on_another_thread(&writer, |g| {
                ok(g, "CREATE (:A {p: true, q: 'made'})");
                ok(g, "MATCH (n:A {q: 'q9'}) SET n.p = 90000");
                assert_eq!((found(g, Value::Int(9)), found(g, Value::Int(90_000))), (Some(0), Some(1)), "the old index serves");
                assert_eq!(found(g, Value::Bool(true)), None, "the new index stands before it is built");
            });
        }
    })));
    let done = visit(&g);
    set_at_a_look_for_test(None);
    assert_eq!(done, BuiltAgain { begun: Some(1), built: true, ..BuiltAgain::default() });
    assert_eq!(found(&g, Value::Bool(true)), Some(3), "a write that landed as it was built is not in it");
    assert_eq!((found(&g, Value::Int(9)), found(&g, Value::Int(90_000))), (Some(0), Some(1)), "a change is not in it");
    let (rows, fresh) = g.range_index_rows_and_a_build_for_test("p", Some("A")).expect("the index");
    assert_eq!(rows, fresh, "it answers otherwise than one built now");
    assert_eq!(visit(&g), BuiltAgain { ended: Some(1), ..BuiltAgain::default() });
    assert_eq!(visit(&g), BuiltAgain::default(), "the pass ended twice");
}

/// A READER THAT HELD THE OLD ONE as the new was put in its place carries it
/// over a write and publishes it, newer than the new: it is not kept.
#[test]
fn what_a_reader_carried_from_the_old_index_does_not_replace_the_new_one() {
    let g = fixture("CREATE INDEX a_p FOR (n:A) ON (n.p)", &["p"]);
    let (label, token, slot) = slot_of(&g, "p");
    let old = slot.load().expect("the old index");
    assert!(visit(&g).built, "the premise: it was built again");
    ok(&g, "CREATE (:A {p: 90000})");
    assert!(g.range_index_caught_up(token, Some(label), &slot, &old).is_some(), "the premise: the old one was carried");
    assert_eq!(found(&g, Value::Bool(true)), Some(2), "the old index is back in the new one's place");
    assert_eq!(found(&g, Value::Int(90_000)), Some(1));
}

/// A STOP PART WAY LEAVES NOTHING: the old index stands and serves, no part of
/// the new one does, and the next visit builds it whole.
#[test]
fn a_stop_part_way_leaves_the_old_index_as_it_was() {
    let g = fixture("CREATE INDEX a_p FOR (n:A) ON (n.p)", &["p"]);
    let (_, _, slot) = slot_of(&g, "p");
    let old = slot.load().expect("the old index");
    let stop = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&stop);
    set_at_a_look_for_test(Some(Box::new(move || told.store(true, SeqCst))));
    let done = with_cancel(Some(Arc::clone(&stop)), || visit(&g));
    set_at_a_look_for_test(None);
    assert!(stop.load(SeqCst), "the premise: the stop came as it was built");
    assert_eq!((done.built, done.ended), (false, None), "a build stopped part way was put in place");
    assert!(Arc::ptr_eq(&old, &slot.load().expect("an index")), "the old index was touched");
    assert_eq!(found(&g, Value::Int(9)), Some(1), "the old index no longer serves");
    assert!(visit(&g).built, "it was not begun again");
    assert_eq!(found(&g, Value::Bool(true)), Some(2));
}

/// UNDER A LOAD THAT OUTRUNS ITS CHANGE LOG an index is built and given up three
/// times, and then left as it is: its label is not read for ever. The load is
/// written and read: readers carry the old index past the build's point, and by the
/// build's end the log no longer reaches back to it. Where none reads, the old one
/// stands no later than the new, which takes its place.
#[test]
fn an_index_that_is_given_up_is_not_tried_for_ever() {
    let g = fixture("CREATE INDEX a_p FOR (n:A) ON (n.p)", &["p"]);
    let (mut builds, mut said) = (0, Vec::new());
    for _ in 0..5 {
        // More changes than the log holds, once in each build, a sixteenth of it at a time.
        let (writer, began) = (Arc::clone(&g), Arc::new(AtomicBool::new(false)));
        let told = Arc::clone(&began);
        set_at_a_look_for_test(Some(Box::new(move || {
            if !told.swap(true, SeqCst) {
                on_another_thread(&writer, |g| {
                    let part = g.prop_log_cap_for_test("p").expect("the log") / 16 + 1;
                    for _ in 0..17 {
                        ok(g, &format!("UNWIND range(1, {part}) AS i CREATE (:A {{p: 100000 + i}})"));
                        assert_eq!(found(g, Value::Int(9)), Some(1), "the premise: a reader carried the old index");
                    }
                });
            }
        })));
        // As if there were room again: what a server's visit waits for.
        crate::build_budget::room_moved();
        let done = visit(&g);
        set_at_a_look_for_test(None);
        assert!(!done.built, "the premise: the log no longer reaches the build's point");
        builds += u32::from(began.load(SeqCst));
        said.extend(done.given_up);
    }
    assert_eq!(builds, 3, "an index that is given up is built again at every visit");
    // Said once, as it is given up, and counted among those still to be built.
    assert_eq!(said, [1], "an index that is given up is not told of, or at every visit");
    assert_eq!(g.recounts_for_test(), (1, 1), "the figures: to be built again, and of them given up");
}

/// A COMPOSITE COMES RIGHT WITH ITS PARTS: derived from parts that were not
/// counted it is not either, and is derived again once both are, without a
/// restart and without a write.
#[test]
fn a_composite_is_derived_again_once_its_parts_are_counted() {
    let g = fixture("CREATE INDEX a_pq FOR (n:A) ON (n.p, n.q)", &["p", "q"]);
    let props = ["p".to_string(), "q".to_string()];
    let probe = |g: &Graph| {
        let values = [Value::Bool(true), Value::Str("q1".into())];
        g.index_probe_composite("A", &props, &values, None).expect("a probe").map(|ids| ids.len())
    };
    assert!(g.ensure_composite_index("A", &props).is_some(), "the premise: the composite is held");
    assert_eq!(probe(&g), None, "the premise: it may lack a node");
    let visits: Vec<BuiltAgain> = (0..4).map(|_| visit(&g)).collect();
    let built = BuiltAgain { built: true, ..BuiltAgain::default() };
    let began = BuiltAgain { begun: Some(3), ..built };
    let ended = BuiltAgain { ended: Some(3), ..BuiltAgain::default() };
    assert_eq!(visits, [began, built, built, ended]);
    assert_eq!(probe(&g), Some(1), "the composite kept the count its parts had");
}

/// DROPPED AND CREATED AGAIN, AN INDEX IS WHOLE: built from the records, and
/// not the one held in memory before, with no visit of the thread's.
#[test]
fn an_index_dropped_and_created_again_is_built_from_the_records() {
    let g = fixture("CREATE INDEX a_p FOR (n:A) ON (n.p)", &["p"]);
    assert_eq!(found(&g, Value::Bool(true)), None, "the premise: it may lack a boolean");
    ok(&g, "DROP INDEX a_p");
    ok(&g, "CREATE INDEX a_p FOR (n:A) ON (n.p)");
    assert_eq!(found(&g, Value::Bool(true)), Some(2), "the index held before the drop serves again");

    // Another declaration of the label's names the property still: the index
    // it is not counted in goes all the same, and a counted one stays.
    ok(&g, "CREATE INDEX a_pq FOR (n:A) ON (n.p, n.q)");
    uncount(&g, "p");
    ok(&g, "DROP INDEX a_p");
    assert_eq!(found(&g, Value::Bool(true)), Some(2), "an index with no count of what it lacks outlived its drop");
    let (_, _, slot) = slot_of(&g, "p");
    let counted = slot.load().expect("the index");
    ok(&g, "CREATE INDEX a_p FOR (n:A) ON (n.p)");
    ok(&g, "DROP INDEX a_p");
    let after = slot_of(&g, "p").2.load().expect("the composite's part");
    assert!(Arc::ptr_eq(&counted, &after), "a composite's part went with another declaration's drop");
    let all = engram_cypher::parse_statement("MATCH (n:A) WHERE n.p = true RETURN count(n) AS n").expect("parses");
    let rows = run_query(&g, &all, BTreeMap::new()).expect("a count").rows;
    assert_eq!(rows, vec![vec![Value::Int(2)]]);
}
