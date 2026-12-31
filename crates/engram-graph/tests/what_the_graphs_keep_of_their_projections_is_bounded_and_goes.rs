//! The projections graph algorithms ran over are kept for the statements after, and what is kept is told
//! in the memory report, held to one bound for every graph of the process, and let go of: under memory
//! pressure, once its graph has committed, and for another's room, where a realm that holds no more than
//! its part loses nothing to one that builds without end. The next run builds it again, to the same answer.
//!
//! The bound and the reclaim's floors are the process's, so the tests run one at a time.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, MutexGuard, PoisonError};

use engram_cypher::{Value, parse_any};
use engram_graph::algo::{kept_projections_held, reclaim_kept_projections, set_kept_projection_bound};
use engram_graph::{Graph, RECLAIM_HOT_EPOCHS, RECLAIM_SMALL_FLOOR, ReclaimRung, run_stmt};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const BUILT: &str = "algo.graph built";
const REUSED: &str = "algo.graph reused across statements: nothing committed since its build";

/// A projection of [`chain`], weighted: forty ids and as many row starts of 8 bytes, thirty-nine
/// targets of 4 and as many weights of 8. SSSP asks no reverse.
const ONE: usize = 40 * 8 + 40 * 8 + 39 * 4 + 39 * 8;
/// And the room it is given: with its reverse, whether that is built or not.
const ROOM: u64 = 2 * ONE as u64;

const SSSP: &str = "MATCH (s:P {id: 0}) CALL engram.algo.sssp.stream({nodeLabels: ['P'], relationshipTypes: ['W'], \
    orientation: 'NATURAL', relationshipWeightProperty: 'w', sourceNode: id(s)}) YIELD node, distance \
    RETURN node.id AS id, distance ORDER BY id";

/// One test at a time, with floors a small projection can pass; both put back.
struct Alone {
    floors: (u64, u32),
    _one: MutexGuard<'static, ()>,
}

fn alone() -> Alone {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    set_kept_projection_bound(1 << 30);
    assert_eq!(kept_projections_held(), (0, 0), "a graph that went left a projection behind");
    Alone { floors: (RECLAIM_SMALL_FLOOR.swap(1, Relaxed), RECLAIM_HOT_EPOCHS.swap(0, Relaxed)), _one: one }
}

impl Drop for Alone {
    fn drop(&mut self) {
        RECLAIM_SMALL_FLOOR.store(self.floors.0, Relaxed);
        RECLAIM_HOT_EPOCHS.store(self.floors.1, Relaxed);
    }
}

fn told(g: &Graph, q: &str) -> (Vec<Vec<Value>>, BTreeMap<String, u64>) {
    let stmt = parse_any(q).unwrap_or_else(|e| panic!("parse `{q}`: {e}"));
    let (out, trace) = engram_observe::with_trace(|| run_stmt(g, &stmt, BTreeMap::new()));
    let out = out.unwrap_or_else(|e| panic!("run `{q}`: {e}"));
    (out.rows, trace.counters().iter().map(|(k, v)| (k.to_string(), *v)).collect())
}

/// Forty nodes in a line, the step from the i-th weighing 1 + i.
fn chain(realm: u32, namespace: u32) -> Graph {
    let g = Graph::new(Store::new(), Realm(realm), Namespace(namespace));
    told(&g, "UNWIND range(0, 39) AS i CREATE (:P {id: i})");
    told(&g, "UNWIND range(0, 38) AS i MATCH (a:P {id: i}), (b:P {id: i + 1}) CREATE (a)-[:W {w: 1.0 + i}]->(b)");
    g
}

/// The answer, and whether it came of a projection kept before: else one was built.
fn run(g: &Graph) -> (Vec<Vec<Value>>, bool) {
    let (rows, counted) = told(g, SSSP);
    let count = |what: &str| counted.get(what).copied().unwrap_or(0);
    assert_eq!(count(BUILT) + count(REUSED), 1, "{counted:?}");
    (rows, count(REUSED) == 1)
}

fn reported(g: &Graph) -> (usize, usize) {
    let r = g.memory_report();
    (r.kept_projections, r.kept_projection_bytes)
}

#[test]
fn a_kept_projection_is_in_the_report_and_goes_under_pressure() {
    let _alone = alone();
    let g = chain(1, 1);
    assert_eq!(reported(&g), (0, 0));
    let (answer, reused) = run(&g);
    assert!(!reused);
    assert_eq!(reported(&g), (1, ONE), "the report moves by what was kept");
    assert_eq!(kept_projections_held(), (1, ONE), "and the process's figure with it");
    assert!(run(&g).1, "the control: the next run is served the kept one");

    let went = reclaim_kept_projections(u64::MAX);
    assert_eq!((went.structures, went.alone), (1, ONE as u64), "the reclaim takes a projection nobody reads");
    assert_eq!(reported(&g), (0, 0), "what went is in the report no longer");
    assert_eq!(run(&g), (answer, false), "the next run builds it again, to the same answer");
}

#[test]
fn a_projection_from_before_a_commit_goes_at_the_next_look() {
    let _alone = alone();
    let g = chain(1, 1);
    run(&g);
    assert_eq!(g.let_go_of_outdated_projections(), (0, 0), "the control: one that stands stays");
    assert_eq!(g.unread_reclaimable().outdated, 0);
    told(&g, "MATCH (:P {id: 38})-[r:W]->(:P {id: 39}) SET r.w = 100.0");
    assert_eq!(reported(&g).0, 1, "a commit lets go of nothing itself");
    assert_eq!(g.unread_reclaimable().at(ReclaimRung::Columns), ONE as u64, "a reclaim's first look finds it");
    let went = g.reclaim_unread(ReclaimRung::Columns, 1);
    assert_eq!((went.structures, reported(&g)), (1, (0, 0)), "one from before a commit goes at the reclaim's first look");
    // And at the server's look over its graphs, with no pressure.
    run(&g);
    told(&g, "MATCH (:P {id: 38})-[r:W]->(:P {id: 39}) SET r.w = 39.0");
    assert_eq!(g.let_go_of_outdated_projections(), (1, ONE as u64));
}

#[test]
fn many_graphs_stay_under_the_one_bound_and_the_oldest_goes() {
    let _alone = alone();
    set_kept_projection_bound(3 * ROOM + ROOM / 2);
    let graphs: Vec<Graph> = (1..=10).map(|realm| chain(realm, 1)).collect();
    let first = run(&graphs[0]).0;
    for g in &graphs[1..] {
        assert_eq!(run(g).0, first, "a run answers whatever is kept");
        assert!(kept_projections_held().0 <= 3, "ten graphs keep no more than the one bound: {:?}", kept_projections_held());
    }
    assert_eq!(kept_projections_held(), (3, 3 * ONE));
    assert!(run(&graphs[9]).1 && run(&graphs[7]).1, "the last three are there");
    assert!(!run(&graphs[0]).1, "the oldest went");
    // Three more, built and then read in one order: whichever of the two is gone by, they are kept.
    for g in &graphs[4..7] {
        run(g);
    }
    assert!(graphs[4..7].iter().all(|g| run(g).1), "the premise: the last three built are kept");
    // One read since stays, though it was built before the others: the next takes the room of
    // the one read longest ago.
    assert!(run(&graphs[4]).1);
    run(&graphs[3]);
    assert!(run(&graphs[4]).1, "one read a moment ago went before one that was not");
    assert!(!run(&graphs[5]).1, "the one read longest ago stayed");
    // One larger than the bound serves its own statement.
    set_kept_projection_bound(ROOM - 1);
    drop(graphs);
    let g = chain(1, 1);
    assert_eq!(run(&g), (first, false));
    assert_eq!(kept_projections_held(), (0, 0));
}

/// A realm runs over graph after graph; another keeps its one.
#[test]
fn a_realm_that_builds_without_end_pushes_out_its_own() {
    let _alone = alone();
    set_kept_projection_bound(3 * ROOM + ROOM / 2);
    let quiet = chain(1, 1);
    run(&quiet);
    let busy: Vec<Graph> = (1..=6).map(|namespace| chain(2, namespace)).collect();
    for g in &busy {
        run(g);
    }
    assert_eq!(kept_projections_held().0, 3);
    assert!(run(&quiet).1, "a realm that holds less than its part lost its projection to a busier one");
    assert!(run(&busy[5]).1 && run(&busy[4]).1 && !run(&busy[0]).1);
}

#[test]
fn a_graph_that_goes_gives_its_room_back() {
    let _alone = alone();
    set_kept_projection_bound(ROOM);
    let g = chain(1, 1);
    run(&g);
    drop(g);
    assert_eq!(kept_projections_held(), (0, 0), "a graph's projections go with it");
    let other = chain(1, 2);
    run(&other);
    assert!(run(&other).1, "and their room with them");
}
