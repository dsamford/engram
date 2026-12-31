//! What the memory reclaim may take of an index over relationships: one that nobody has in hand, and
//! not one a statement holds or a build is making.
//!
//! In the crate because a seek has its index in hand for microseconds, and no statement can be stopped
//! there: the test takes it as the seek does.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_any};
use engram_key::{Namespace, Realm};
use engram_store::Store;

use crate::{Graph, ReclaimRung, run_stmt};

/// Declares the index `ddl` says, which the build thread asks for before it makes one.
fn declare(g: &Graph, ddl: &str) {
    run_stmt(g, &parse_any(ddl).expect("parse"), BTreeMap::new()).expect("declared");
}

/// Enough for an index to be past what the reclaim passes over as small: a mebibyte.
const LINKS: i64 = 30_000;

#[test]
fn an_index_over_relationships_in_hand_is_left_and_one_let_go_of_is_made_again() {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str| g.create_node(&[label.to_string()], &BTreeMap::new()).expect("a node");
    let (from, to) = (node("From"), node("To"));
    let ids: Vec<u64> = (0..LINKS)
        .map(|i| g.create_rel(from, "LINK", to, &BTreeMap::from([("p".to_string(), Value::Int(i))])).expect("a relationship"))
        .collect();
    let five = Graph::equality_probes(&Value::Int(5)).expect("a key");
    let sought = || g.rels_by_value("LINK", "p", &five, false, 10).expect("sought").expect("an index answers");
    assert_eq!(sought(), [ids[5]]);
    let t = g.token_peek("typ:", &g.types, "LINK").expect("a type");
    let p = g.token_peek("prop:", &g.props, "p").expect("a property");
    let may_go = || g.reclaimable().at(ReclaimRung::DeclaredIndexes);
    let held = g.rel_indexes_held().1 as u64;
    assert_eq!((may_go(), held > 1 << 20), (held, true), "the reclaim is not told of an index over relationships");

    // In a statement's hand.
    let in_hand = g.rel_index(t, p, "LINK", "p", true).expect("had").expect("held");
    assert_eq!(may_go(), 0, "an index a statement holds is offered to the reclaim");
    assert_eq!(g.reclaim(ReclaimRung::DeclaredIndexes, u64::MAX).structures, 0);
    assert_eq!(g.let_go_of_rel_index((t, p)), None, "picked before the statement took it, and taken from it");
    drop(in_hand);
    // Being made.
    let slot = g.rel_index_cache.load().get(&(t, p)).cloned().expect("its slot");
    let making = slot.enter_build();
    assert_eq!((may_go(), g.let_go_of_rel_index((t, p))), (0, None), "an index a build is making was let go of");
    drop(making);

    let gone = g.reclaim(ReclaimRung::DeclaredIndexes, 1);
    assert_eq!((gone.structures, gone.freed, gone.alone), (1, held, held), "nothing had it in hand");
    assert_eq!((may_go(), g.rel_indexes_held()), (0, (0, 0)));
    assert_eq!(g.declared_let_go(), 0, "a restore waits for an index no warm makes");
    assert_eq!(sought(), [ids[5]], "made again by the next seek");
    assert_eq!(may_go(), held);
}

/// ONE AT A TIME FOLDS WHAT WAS WRITTEN into an index's base, which copies all of it: whoever seeks
/// meanwhile is answered from the base and what was written beside it.
#[test]
fn one_at_a_time_folds_what_was_written_into_an_index() {
    const FOLDED: &str = "index.overlay folds";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let node = |label: &str| g.create_node(&[label.to_string()], &BTreeMap::new()).expect("a node");
    let (from, to) = (node("From"), node("To"));
    let link = |i: i64| g.create_rel(from, "LINK", to, &BTreeMap::from([("p".to_string(), Value::Int(i))])).expect("a relationship");
    for i in 0..100 {
        link(i);
    }
    let key = Graph::equality_probes(&Value::Int(1_000)).expect("a key");
    let sought = || {
        let (ids, c) = engram_observe::with_counters(|| g.rels_by_value("LINK", "p", &key, false, 10).expect("sought").expect("an index answers"));
        (ids.len(), c.get(FOLDED).copied().unwrap_or(0))
    };
    assert_eq!(sought(), (0, 0), "made, and nothing written since");
    // Each counts twice, as taken away and as given.
    for i in 100..2_400 {
        link(i);
    }
    let t = g.token_peek("typ:", &g.types, "LINK").expect("a type");
    let p = g.token_peek("prop:", &g.props, "p").expect("a property");
    let slot = g.rel_index_cache.load().get(&(t, p)).cloned().expect("its slot");
    let another_folds = slot.enter_build();
    assert_eq!([sought(), sought()], [(1, 0), (1, 0)], "a second copy of an index was made beside another's fold of it");
    drop(another_folds);
    assert_eq!([sought(), sought()], [(1, 1), (1, 0)], "folded once, and kept");
}

/// THE THREAD FOLDS a large one where there is a thread: the statement that finds it due asks for it and
/// goes on, and the thread's fold is kept though nothing was written since.
#[test]
fn a_large_index_is_folded_by_the_thread_that_is_there_for_it() {
    const FOLDED: &str = "index.overlay folds";
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    declare(&g, "CREATE INDEX FOR ()-[r:LINK]-() ON (r.p)");
    g.set_index_build_on_thread(true);
    g.index_asks.set_stays_up_to(0);
    let node = |label: &str| g.create_node(&[label.to_string()], &BTreeMap::new()).expect("a node");
    let (from, to) = (node("From"), node("To"));
    let links = |range: std::ops::Range<i64>| {
        for i in range {
            g.create_rel(from, "LINK", to, &BTreeMap::from([("p".to_string(), Value::Int(i))])).expect("a relationship");
        }
    };
    links(0..100);
    let key = Graph::equality_probes(&Value::Int(1_000)).expect("a key");
    let flag = || Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let sought = || {
        let ask = || g.rels_by_value("LINK", "p", &key, false, 10).expect("sought").map(|ids| ids.len());
        let (found, c) = engram_observe::with_counters(|| crate::with_cancel(flag(), ask));
        (found, c.get(FOLDED).copied().unwrap_or(0))
    };
    let by_the_thread = || {
        let (_, c) = engram_observe::with_counters(|| crate::with_cancel(flag(), || g.build_asked_range_indexes(&|| false)));
        c.get(FOLDED).copied().unwrap_or(0)
    };
    assert_eq!((sought(), by_the_thread(), sought()), ((None, 0), 0, (Some(0), 0)), "the premise: the thread made it");
    links(100..2_400);
    assert_eq!([sought(), sought()], [(Some(1), 0), (Some(1), 0)], "a statement folded a large index");
    assert_eq!([by_the_thread(), by_the_thread()], [1, 0], "the thread folds what was asked for, once");
    links(2_400..2_410);
    assert_eq!((sought(), by_the_thread()), ((Some(1), 0), 0), "the thread's fold was not kept");
}

/// A FOLD HEARS A STOP, and what it was to fold is there as it was.
#[test]
fn a_fold_that_is_stopped_leaves_the_index_as_it_was() {
    use engram_store::{IndexDef, IndexKey, RangeIndex};
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let entry = |i: i64| (IndexKey::Int(i), i.to_be_bytes().to_vec());
    let index = RangeIndex::from_entries(IndexDef::new(1, engram_store::record::PropertyId(1)), 1, (0..100).map(entry).collect(), 0);
    let changes: BTreeMap<Vec<u8>, Option<IndexKey>> = (100..3_000).map(entry).map(|(key, body)| (body, Some(key))).collect();
    let index = index.with_changes_folding_at(&changes, 2, usize::MAX).expect("carried");
    let folded_under = |stopped: bool| {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(stopped));
        let index = crate::with_cancel(Some(flag), || g.folded(index.clone()));
        (index.len(), index.overlay_len() > 0)
    };
    assert_eq!(folded_under(true), (3_000, true), "a fold went on past its statement's stop");
    assert_eq!(folded_under(false), (3_000, false));
}

/// WITH A THREAD TO BUILD THEM no statement makes an index that costs more than a second: it asks, is
/// answered without, and finds it the next time; and so with a point index. A small one it makes
/// itself, and so does a caller no one can stop, for whom no thread may ever come.
#[test]
fn a_statement_leaves_a_large_index_to_the_thread_that_is_there_for_it() {
    const BUILT: &str = "graph.relationship index built";
    const POINTS: &str = "graph.point index built";
    let graph = |on_a_thread: bool, stays: u64| {
        let g = Graph::new(Store::new(), Realm(1), Namespace(1));
        declare(&g, "CREATE INDEX FOR ()-[r:LINK]-() ON (r.p)");
        declare(&g, "CREATE POINT INDEX FOR (n:Place) ON (n.at)");
        g.set_index_build_on_thread(on_a_thread);
        g.index_asks.set_stays_up_to(stays);
        let p = |v: Value| BTreeMap::from([("p".to_string(), v)]);
        let at = |i: i64| Value::Point(engram_cypher::PointValue::new(engram_cypher::Srid::Cartesian, &[i as f64, 0.0]).expect("a point"));
        let nodes: Vec<u64> = (0..100).map(|i| g.create_node(&["Place".to_string()], &BTreeMap::from([("at".to_string(), at(i))])).expect("a node")).collect();
        for i in 0..100 {
            g.create_rel(nodes[0], "LINK", nodes[1], &p(Value::Int(i))).expect("a relationship");
        }
        g
    };
    let five = Graph::equality_probes(&Value::Int(5)).expect("a key");
    let near = crate::point_index::of_a_box(
        &engram_cypher::PointValue::new(engram_cypher::Srid::Cartesian, &[4.5, -1.0]).expect("a point"),
        &engram_cypher::PointValue::new(engram_cypher::Srid::Cartesian, &[6.5, 1.0]).expect("a point"),
    )
    .expect("one system");
    // How many of each are found, `None` where the index is not there; and how many were made here.
    let ask = |g: &Graph| {
        let (found, c) = engram_observe::with_counters(|| {
            let rels = g.rels_by_value("LINK", "p", &five, false, 10).expect("asked").map(|ids| ids.len());
            (rels, g.nodes_in("at", &near, 50).expect("asked").map(|ids| ids.len()))
        });
        (found, [BUILT, POINTS].map(|k| c.get(k).copied().unwrap_or(0)))
    };
    let stoppable = |f: &mut dyn FnMut()| crate::with_cancel(Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))), f);

    let g = graph(true, 0);
    stoppable(&mut || {
        assert_eq!(ask(&g), ((None, None), [0, 0]), "a statement made an index the build thread is there for");
        assert_eq!(ask(&g), ((None, None), [0, 0]), "asked again, and still without");
    });
    stoppable(&mut || assert_eq!(g.build_asked_range_indexes(&|| false), 2, "the thread makes what was asked, each once"));
    stoppable(&mut || assert_eq!(g.build_asked_range_indexes(&|| false), 0, "and nothing is asked any more"));
    stoppable(&mut || {
        let ((rels, places), made) = ask(&g);
        assert_eq!((rels, made), (Some(1), [0, 0]), "found by what the thread made");
        assert!(places.is_some_and(|n| (2..10).contains(&n)), "{places:?}");
    });

    for (g, may_be_stopped, why) in [
        (graph(true, 1_000), true, "a small one stays with its statement"),
        (graph(false, 0), true, "there is no thread"),
        (graph(true, 0), false, "no one can stop it"),
    ] {
        let mut check = || {
            let ((rels, places), made) = ask(&g);
            assert_eq!((rels, places.is_some(), made), (Some(1), true, [1, 1]), "{why}");
        };
        if may_be_stopped { stoppable(&mut check) } else { check() }
    }
}
