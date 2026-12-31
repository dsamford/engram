//! A start's range indexes built a label at a time ([`crate::warm_ranges`]):
//! what one built alone holds, from one reading of the label; with what is
//! written meanwhile, stopped part way, and with room for some of them.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::SeqCst;

use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::derived::set_at_a_look_for_test;
use crate::{Graph, ScopedExec, run_stmt, with_cancel};

/// An executor as wide as it says: on threads, or one call after another on
/// this one, where a test counts what they do.
struct Wide {
    width: usize,
    on_threads: bool,
}

impl ScopedExec for Wide {
    fn width(&self) -> usize {
        self.width
    }

    fn for_each(&self, n: usize, f: &(dyn Fn(usize) + Sync)) {
        if !self.on_threads {
            return (0..n).for_each(f);
        }
        std::thread::scope(|s| {
            for first in 0..self.width {
                s.spawn(move || (first..n).step_by(self.width).for_each(f));
            }
        });
    }
}

fn wide(g: &Graph, on_threads: bool) {
    g.set_exec(Some(Arc::new(Wide { width: 6, on_threads })));
}

/// READ IN PARTS, side by side, each index is the one built alone, and no record
/// is read by two of them.
#[test]
fn a_label_read_in_parts_gives_the_indexes_of_one_reading() {
    let store = store();
    let alone = on(&store);
    alone.set_warm_by_label_for_test(false);
    alone.warm();
    for on_threads in [false, true] {
        let g = on(&store);
        wide(&g, on_threads);
        let (_, t) = engram_observe::with_trace(|| g.warm_ranges_by_label());
        let count = |k: &str| t.counters().get(k).copied().unwrap_or(0);
        // Three of the larger label's, by 1,024 nodes; the other is read whole.
        assert_eq!((count(ONCE), count(PARTS)), (2, 3), "the premise: a label was read in parts");
        for which in ALL {
            assert_eq!(image(&g, which), image(&alone, which), "{which:?} is another index than the one built alone");
        }
    }
}

/// A STOP IS THE WHOLE LABEL'S: the part that hears it ends, those after it are not
/// begun, and nothing is published.
#[test]
fn a_stop_ends_every_part_of_a_labels_reading() {
    let g = with_members(&store());
    wide(&g, false);
    let stop = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&stop);
    set_at_a_look_for_test(Some(Box::new(move || told.store(true, SeqCst))));
    let (_, t) = engram_observe::with_trace(|| with_cancel(Some(Arc::clone(&stop)), || g.warm_ranges_by_label()));
    set_at_a_look_for_test(None);
    assert_eq!(held(&g), [false; 4], "an index of a reading that was stopped is held");
    let gets = t.counters().get("store.gets").copied().unwrap_or(0);
    // The first part's, and the few that say how long a key is.
    assert!((1_000..1_500).contains(&gets), "parts were begun after the stop: {gets} records were read");
}

const PARTS: &str = "graph.a label's reading for its range indexes was cut in parts";

/// The members of the larger label: two looks of a reading's, at 1,024 and 2,048.
const N: usize = 3_000;
const OF_B: usize = 1_100;

const ALL: [(&str, &str); 4] = [("A", "p"), ("A", "q"), ("A", "r"), ("B", "p")];
const ONCE: &str = "graph.a label's records read once for all its missing range indexes";
const RECORDS: &str = "graph.records read for a label's range indexes";
const BUILDS: &str = "graph.range index builds";

fn ok(g: &Graph, q: &str) {
    let s = engram_cypher::parse_any(q).unwrap_or_else(|e| panic!("{q}: {e}"));
    run_stmt(g, &s, BTreeMap::new()).unwrap_or_else(|e| panic!("{q}: {e}"));
}

/// Two labels under four declared indexes, none of them built: numbers, texts and
/// what has no order, some without a value, and some taken out of their label.
fn store() -> Store {
    let store = Store::new();
    let g = Graph::new(store.clone(), Realm(1), Namespace(1));
    let long = "a long text ".repeat(40);
    ok(
        &g,
        &format!(
            "UNWIND range(1, {N}) AS i CREATE (:A {{i: i, p: i * 7919 % 600, r: '{long}' + toString(i), \
             q: CASE i % 4 WHEN 0 THEN null WHEN 1 THEN i % 3 = 0 ELSE 'q' + toString(i) END}})"
        ),
    );
    ok(&g, &format!("UNWIND range(1, {OF_B}) AS i CREATE (:B {{p: toFloat(i) / 4}})"));
    ok(&g, "MATCH (n:A {p: 5}) REMOVE n:A");
    ok(&g, "CREATE INDEX a_p FOR (n:A) ON (n.p)");
    ok(&g, "CREATE INDEX a_qr FOR (n:A) ON (n.q, n.r)");
    ok(&g, "CREATE INDEX b_p FOR (n:B) ON (n.p)");
    store
}

fn on(store: &Store) -> Arc<Graph> {
    Arc::new(Graph::new(store.clone(), Realm(1), Namespace(1)))
}

/// [`on`], the labels' members read: the next look a test hears is a record's.
fn with_members(store: &Store) -> Arc<Graph> {
    let g = on(store);
    for label in ["A", "B"] {
        assert!(g.members(Some(label)).expect("members").len() > 1_024, "the premise: a look comes as (:{label}) is read");
    }
    g
}

fn held(g: &Graph) -> Vec<bool> {
    ALL.iter().map(|(l, p)| g.range_index_held_without_a_build(p, Some(l))).collect()
}

fn image(g: &Graph, (label, prop): (&str, &str)) -> Vec<u8> {
    g.range_index_for_test(prop, Some(label)).expect("the index").to_bytes()
}

/// THE SAME INDEXES, READ ONCE: each is, byte for byte, the one built alone,
/// and the records of a label with three are read as many times as it has nodes.
#[test]
fn a_labels_indexes_are_those_built_alone_from_one_reading() {
    let store = store();
    let (together, alone) = (on(&store), on(&store));
    alone.set_warm_by_label_for_test(false);
    let (one, t) = engram_observe::with_trace(|| together.warm());
    let other = alone.warm();
    let count = |k: &str| t.counters().get(k).copied().unwrap_or(0);
    let of_a = together.members(Some("A")).expect("members").len();
    assert_eq!((count(ONCE), count(BUILDS)), (2, 4), "a reading for each label, and an index for each declared property");
    assert_eq!(count(RECORDS), (of_a + OF_B) as u64, "a label's records were read more than once");
    assert_eq!((one.phases.range_built, other.phases.range_built), (4, 4));
    assert_eq!((one.phases.range_built_no_file, one.phases.composite), (4, other.phases.composite));
    for which in ALL {
        assert_eq!(image(&together, which), image(&alone, which), "{which:?} is another index than the one built alone");
    }
}

/// WHAT LANDS WHILE A LABEL IS READ IS IN ITS INDEXES at the next look: a node
/// made, one changed, one taken out of the label.
#[test]
fn a_write_that_lands_as_a_label_is_read_is_in_its_indexes() {
    let g = with_members(&store());
    let (writer, mut written) = (Arc::clone(&g), false);
    set_at_a_look_for_test(Some(Box::new(move || {
        if !std::mem::replace(&mut written, true) {
            let g = Arc::clone(&writer);
            // By a property none of them is over: a seek by theirs waits for them.
            let write = move || {
                ok(&g, "CREATE (:A {p: 90000, q: 'made', r: 'made'})");
                ok(&g, "MATCH (n:A {i: 6}) SET n.p = 90001");
                ok(&g, "MATCH (n:A {i: 7}) REMOVE n:A");
            };
            std::thread::spawn(write).join().expect("the writer");
        }
    })));
    g.warm_ranges_by_label();
    set_at_a_look_for_test(None);
    for (label, prop) in ALL {
        let (rows, fresh) = g.range_index_rows_and_a_build_for_test(prop, Some(label)).expect("the index");
        assert_eq!(rows, fresh, "a write that landed as (:{label}) was read is not in its index over {prop}");
    }
}

/// STOPPED PART WAY, no index of the label is published, half read or whole; and
/// the next pass builds them all.
#[test]
fn a_stop_as_a_label_is_read_publishes_none_of_its_indexes() {
    let g = with_members(&store());
    let stop = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&stop);
    set_at_a_look_for_test(Some(Box::new(move || told.store(true, SeqCst))));
    with_cancel(Some(Arc::clone(&stop)), || g.warm_ranges_by_label());
    set_at_a_look_for_test(None);
    assert!(stop.load(SeqCst), "the premise: the stop came as it read");
    assert_eq!(held(&g), [false; 4], "an index of a reading that was stopped is held");
    g.warm_ranges_by_label();
    assert_eq!(held(&g), [true; 4]);
}

/// ROOM FOR SOME OF THEM: the graph's share holds the two of short values and
/// not the one of long texts. The two are built together, and the third is not.
#[test]
fn an_index_there_is_no_room_for_does_not_keep_the_others_from_being_built() {
    let g = on(&store());
    g.set_derived_index_budget(1 << 20);
    let (_, t) = engram_observe::with_trace(|| g.warm_ranges_by_label());
    assert_eq!(t.counters().get(ONCE), Some(&2), "a label was read again for an index there is no room for");
    assert_eq!(held(&g), [true, true, false, true], "the index over long texts has no room in the graph's share");
}

/// AN INDEX THAT IS BUILT AND NOT KEPT IS NOT BUILT AGAIN: its property is
/// encrypted as the label is read, so it is never published, and it goes on being
/// missing. The start ends, by the count of its readings: no more than there are
/// indexes. (A start that did not would be stopped here at its twentieth.)
#[test]
fn a_start_ends_though_an_index_it_built_is_not_kept() {
    let g = on(&store());
    let stop = Arc::new(AtomicBool::new(false));
    fn arm(g: Arc<Graph>, stop: Arc<AtomicBool>, readings: usize) {
        crate::set_build_reserved_hook_for_test(Some(Box::new(move || {
            let gone = crate::ColumnDef {
                mode: engram_crypto::column::Mode::Randomized,
                keys: Vec::new(),
                audit_reads: false,
                state: crate::ColumnPhase::Shredded,
            };
            let columns = [("p".to_string(), gone)].into_iter().collect();
            g.set_columns(crate::ColumnCatalog { columns }).expect("the property is encrypted");
            stop.store(readings >= 20, SeqCst);
            arm(Arc::clone(&g), Arc::clone(&stop), readings + 1);
        })));
    }
    arm(Arc::clone(&g), Arc::clone(&stop), 1);
    let (_, t) = engram_observe::with_trace(|| with_cancel(Some(Arc::clone(&stop)), || g.warm_ranges_by_label()));
    crate::set_build_reserved_hook_for_test(None);
    let readings = t.counters().get(ONCE).copied().unwrap_or(0);
    assert!((1..=ALL.len() as u64).contains(&readings), "a start reads a label for ever: {readings} readings for {} indexes", ALL.len());
    assert_eq!(held(&g), [false, true, true, false], "the others are built, and the encrypted property's are not kept");
}

/// HOW FAR IT IS is told while it runs, and nothing after.
#[test]
fn a_warm_says_how_many_indexes_it_has_built() {
    let g = on(&store());
    assert_eq!(g.warm_progress(), None);
    let said: Rc<RefCell<BTreeSet<String>>> = Rc::default();
    let (hears, asked) = (Rc::clone(&said), Arc::clone(&g));
    set_at_a_look_for_test(Some(Box::new(move || hears.borrow_mut().extend(asked.warm_progress()))));
    g.warm();
    set_at_a_look_for_test(None);
    let said = said.borrow();
    for line in ["building range indexes: 0 of 4", "building range indexes: 3 of 4"] {
        assert!(said.contains(line), "a warm does not say how far it is: {said:?}");
    }
    assert_eq!(g.warm_progress(), None, "a warm that ended is told of");
}
