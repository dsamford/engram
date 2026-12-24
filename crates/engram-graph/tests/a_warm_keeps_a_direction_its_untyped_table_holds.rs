//! A warm keeps every current adjacency table and walks a direction only for
//! its untyped table (ledger L-2523).
//!
//! The untyped table of a side holds every relationship of it, and every
//! table of the side, typed or not, is built by a walk of the side's whole
//! span. A warm walked a direction whole, over every table it had just
//! adopted, for one table of it behind its epoch. Now a direction whose
//! untyped table is current, or caught up, is kept with no walk: a typed
//! table of it whose repair is refused is let go of, its rows are served from
//! the untyped table kept to its type, and the build thread is asked for it.
//! A direction whose untyped table cannot be caught up is walked once, for the
//! untyped table and the typed ones not current, and a current typed table is
//! kept as it is; a stop ends that walk. The warm's line says it, direction by
//! direction.
//!
//! Every assertion reads the warm's or the reader's own trace, never a
//! process-wide counter, so the tests run beside one another.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use engram_cypher::Value;
use engram_graph::{Dir, Graph, RepairRefusal, SlimAdj, WarmDirection, WarmWalk, WarmWalkEnd, with_cancel};
use engram_key::{Namespace, Realm};
use engram_store::Store;

const KEPT: &str = "graph.warm kept an adopted adjacency direction";
const BUILT: &str = "graph.adjacency tables built";
const ONE_PASS: &str = "graph.adjacency tables built in one pass";
const LET_GO: &str = "graph.warm let go of an adjacency table it could not bring current";
const SERVED: &str = "graph.adjacency typed row served from the untyped table";
const WALKED: &str = "graph.adjacency visit walked the store";
const STOPPED: &str = "graph.adjacency table build ended by a stop";

/// More relationships of one type, each between two new nodes, than a
/// repair holds changed nodes for, with the cost gate off: a table that
/// covers the type is refused its repair by the node ceiling.
const BURST: usize = 4_200;

fn count(c: &BTreeMap<String, u64>, k: &str) -> u64 {
    c.get(k).copied().unwrap_or(0)
}

/// A graph, its nodes, and its two types' tokens.
struct Fixture {
    g: Graph,
    nodes: Vec<u64>,
    holds: Option<Vec<u32>>,
    link: Option<Vec<u32>>,
}

/// Three hundred `:Pallet`s, each `HOLDS` an `:Item` and every fifth `LINK`s
/// to it as well, warmed: the untyped table and one a type, each direction.
fn fixture() -> Fixture {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    g.set_degree_table_after(0);
    let none: BTreeMap<String, Value> = BTreeMap::new();
    let mut nodes = Vec::new();
    for i in 0..300u64 {
        let pallet = g.create_node(&["Pallet".to_string()], &none).expect("a pallet");
        let item = g.create_node(&["Item".to_string()], &none).expect("an item");
        g.create_rel(pallet, "HOLDS", item, &none).expect("HOLDS");
        if i.is_multiple_of(5) {
            g.create_rel(pallet, "LINK", item, &none).expect("LINK");
        }
        nodes.extend([pallet, item]);
    }
    let first = g.warm();
    assert_eq!(
        first.tables + first.adopted_tables,
        6,
        "the premise: the untyped table and one a type, each direction: {first:?}"
    );
    let holds = g.type_tokens_peek(&["HOLDS".to_string()]);
    let link = g.type_tokens_peek(&["LINK".to_string()]);
    assert!(holds.is_some() && link.is_some(), "the premise: both types are minted");
    Fixture { g, nodes, holds, link }
}

/// `BURST` `LINK`s, each from a new `:Pallet` to a new `:Item`, with the
/// cost gate off: every table covering `LINK`, the untyped ones among them,
/// is behind its epoch past the node ceiling, and `HOLDS`' are current.
fn burst(f: &mut Fixture) {
    f.g.set_adj_cost_repair(false);
    let none: BTreeMap<String, Value> = BTreeMap::new();
    for _ in 0..BURST {
        let pallet = f.g.create_node(&["Pallet".to_string()], &none).expect("a pallet");
        let item = f.g.create_node(&["Item".to_string()], &none).expect("an item");
        f.g.create_rel(pallet, "LINK", item, &none).expect("LINK");
        f.nodes.extend([pallet, item]);
    }
    for tag in [b'O', b'I'] {
        assert_eq!(f.g.adj_table_current_for_test(tag, &f.holds), Some(true), "the premise: `HOLDS` is current");
        assert_eq!(f.g.adj_table_current_for_test(tag, &f.link), Some(false), "the premise: `LINK` is behind");
    }
}

/// Every node's rows of `types`, out, in and both ways, in the order served.
fn rows(g: &Graph, nodes: &[u64], types: &Option<Vec<u32>>) -> Vec<Vec<SlimAdj>> {
    nodes
        .iter()
        .flat_map(|&n| [Dir::Out, Dir::In, Dir::Both].map(|d| g.adjacent_slim(n, d, types)))
        .collect()
}

/// The same rows as a graph over the same store that adopted nothing and
/// warmed nothing reads them: each table built by its first reader.
fn from_the_store(g: &Graph, nodes: &[u64], types: &Option<Vec<u32>>) -> Vec<Vec<SlimAdj>> {
    let fresh = Graph::new(g.shared_store(), Realm(1), Namespace(1));
    fresh.set_degree_table_after(0);
    rows(&fresh, nodes, types)
}

/// ONLY TYPED TABLES PAST REPAIR: the direction is kept with no walk. The
/// untyped tables are current, built again after the burst as a build thread
/// builds them, and `LINK`'s are behind past the node ceiling. The warm keeps
/// the untyped and `HOLDS` tables of each direction, lets go of `LINK`'s, and
/// builds nothing. A `LINK` expand is then answered from the untyped table
/// kept to `LINK`, with no walk and no table built, the rows the store
/// holds; the build thread, asked by the warm, then publishes `LINK`'s tables
/// in a walk of its own, and they answer the same rows.
#[test]
fn a_typed_table_past_repair_is_let_go_of_and_served_from_the_untyped_table_with_no_walk() {
    let mut f = fixture();
    burst(&mut f);
    let g = &f.g;
    g.set_adj_build_on_thread(true);
    // The untyped tables brought current alone, by the build thread.
    for tag in [b'O', b'I'] {
        assert!(g.let_go_of_adj_table_for_test(tag, &[]), "the premise: an untyped table to let go of");
    }
    assert_eq!(g.bring_asked_adj_tables_current(&|| false), (0, 2), "the premise: the untyped tables built again");
    for tag in [b'O', b'I'] {
        assert_eq!(g.adj_table_current_for_test(tag, &None), Some(true), "the premise: the untyped table is current");
    }

    let (report, trace) = engram_observe::with_trace(|| g.warm());
    let trace = trace.counters().clone();
    let kept = WarmDirection { kept: 2, retracted: 1, ..WarmDirection::default() };
    assert_eq!(
        (report.phases.adjacency_out, report.phases.adjacency_in),
        (kept, kept),
        "each direction keeps its untyped and `HOLDS` tables, lets go of `LINK`'s and walks nothing: {report:?}"
    );
    assert_eq!(report.tables, 0, "the warm built a table: {report:?}");
    assert_eq!(count(&trace, BUILT), 0, "the warm built a table: {trace:?}");
    assert_eq!(count(&trace, KEPT), 2, "a direction was not kept: {trace:?}");
    assert_eq!(count(&trace, LET_GO), 2, "`LINK`'s two tables were not let go of: {trace:?}");
    for tag in [b'O', b'I'] {
        assert_eq!(g.adj_table_current_for_test(tag, &f.link), None, "a table behind its epoch was left published");
        assert_eq!(g.adj_table_current_for_test(tag, &f.holds), Some(true), "a current typed table was let go of");
    }
    let said = report.phases.to_string();
    assert!(
        said.contains(
            "adjacency out 2 kept, 0 repaired, 1 retracted and 0 rebuilt in 0 ms, \
             adjacency in 2 kept, 0 repaired, 1 retracted and 0 rebuilt in 0 ms, property"
        ),
        "a direction kept with no walk says what it kept and let go of, and no walk: {said}"
    );

    let (served, trace) = engram_observe::with_trace(|| rows(g, &f.nodes, &f.link));
    let trace = trace.counters().clone();
    assert!(count(&trace, SERVED) > 0, "no `LINK` row was served from the untyped table: {trace:?}");
    assert_eq!(count(&trace, WALKED), 0, "a `LINK` expand walked the store: {trace:?}");
    assert_eq!(count(&trace, BUILT), 0, "a `LINK` expand built a table: {trace:?}");
    assert_eq!(served, from_the_store(g, &f.nodes, &f.link), "the untyped table kept to `LINK` answers other rows");

    assert_eq!(
        g.bring_asked_adj_tables_current(&|| false),
        (0, 2),
        "the build thread did not publish the `LINK` tables the warm let go of"
    );
    let (tabled, trace) = engram_observe::with_trace(|| rows(g, &f.nodes, &f.link));
    let trace = trace.counters().clone();
    assert_eq!(count(&trace, SERVED), 0, "a row was served from the untyped table past its own table: {trace:?}");
    assert_eq!(tabled, served, "the `LINK` tables answer other rows than the untyped table kept to `LINK`");
}

/// THE UNTYPED TABLE PAST REPAIR: one walk a direction, for it and `LINK`'s,
/// and `HOLDS`' table, current, kept as it is, its stamp unchanged. The line
/// says why the direction was walked.
#[test]
fn an_untyped_table_past_repair_walks_its_side_once_and_keeps_the_current_typed_table() {
    let mut f = fixture();
    let held: Vec<u64> = [b'O', b'I']
        .iter()
        .map(|&tag| f.g.adj_table_parts_for_test(tag, &f.holds).expect("`HOLDS` is published").at)
        .collect();
    burst(&mut f);
    let g = &f.g;

    let (report, trace) = engram_observe::with_trace(|| g.warm());
    let trace = trace.counters().clone();
    let walked = WarmDirection {
        kept: 1,
        rebuilt: 2,
        walk: Some((WarmWalk::UntypedRefused(RepairRefusal::NodeCeiling), WarmWalkEnd::Built)),
        ..WarmDirection::default()
    };
    assert_eq!(
        (report.phases.adjacency_out, report.phases.adjacency_in),
        (walked, walked),
        "each direction keeps `HOLDS`' table and walks once for the untyped and `LINK`'s: {report:?}"
    );
    assert_eq!(count(&trace, ONE_PASS), 2, "not one walk a direction: {trace:?}");
    assert_eq!(count(&trace, BUILT), 0, "the warm counted its builds as built after the start: {trace:?}");
    assert_eq!(count(&trace, KEPT), 0, "a direction whose untyped table was past repair was kept: {trace:?}");
    for (&tag, &at) in [b'O', b'I'].iter().zip(&held) {
        assert_eq!(
            g.adj_table_parts_for_test(tag, &f.holds).expect("`HOLDS` is published").at,
            at,
            "`HOLDS`' current table was built again"
        );
        assert_eq!(g.adj_table_current_for_test(tag, &None), Some(true));
        assert_eq!(g.adj_table_current_for_test(tag, &f.link), Some(true));
    }
    let said = report.phases.to_string();
    assert!(
        said.contains(
            "adjacency out 1 kept, 0 repaired, 0 retracted and 2 rebuilt in 0 ms (walked: the untyped table's \
             repair refused, more nodes changed than a repair holds)"
        ),
        "the line does not say why the direction was walked: {said}"
    );
    for types in [None, f.holds.clone(), f.link.clone()] {
        assert_eq!(rows(g, &f.nodes, &types), from_the_store(g, &f.nodes, &types), "{types:?} answers otherwise");
    }
}

/// THE WALK HONOURS A STOP: the statement running the warm stopped, its walk
/// of each direction ends with nothing published, and the tables behind
/// their epoch are let go of rather than left published stale; `HOLDS`'
/// current table is kept. Readers then build what they need, and answer the
/// rows the store holds.
#[test]
fn a_stop_ends_the_warms_walk_with_nothing_published() {
    let mut f = fixture();
    burst(&mut f);
    let g = &f.g;

    let stopped = Arc::new(AtomicBool::new(true));
    let (report, trace) = engram_observe::with_trace(|| with_cancel(Some(stopped), || g.warm()));
    let trace = trace.counters().clone();
    let ended = WarmDirection {
        kept: 1,
        retracted: 2,
        walk: Some((WarmWalk::UntypedRefused(RepairRefusal::NodeCeiling), WarmWalkEnd::Stopped)),
        ..WarmDirection::default()
    };
    assert_eq!(
        (report.phases.adjacency_out, report.phases.adjacency_in),
        (ended, ended),
        "a stopped walk published a table, or left one behind its epoch published: {report:?}"
    );
    assert_eq!(count(&trace, STOPPED), 2, "a walk did not end at its stop: {trace:?}");
    assert_eq!(count(&trace, BUILT), 0, "a stopped walk built a table: {trace:?}");
    for tag in [b'O', b'I'] {
        assert_eq!(g.adj_table_current_for_test(tag, &f.holds), Some(true), "the current table was let go of");
        assert_eq!(g.adj_table_current_for_test(tag, &None), None, "a stale table was left published");
        assert_eq!(g.adj_table_current_for_test(tag, &f.link), None, "a stale table was left published");
    }
    let said = report.phases.to_string();
    assert!(
        said.contains(
            "adjacency in 1 kept, 0 repaired, 2 retracted and 0 rebuilt in 0 ms (walk stopped: the untyped table's \
             repair refused, more nodes changed than a repair holds)"
        ),
        "the line does not say the walk was stopped: {said}"
    );
    for types in [None, f.holds.clone(), f.link.clone()] {
        assert_eq!(rows(g, &f.nodes, &types), from_the_store(g, &f.nodes, &types), "{types:?} answers otherwise");
    }
}
