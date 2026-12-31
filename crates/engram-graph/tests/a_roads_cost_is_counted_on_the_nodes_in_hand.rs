//! What a road costs is counted on the very nodes it begins at, from the tables
//! held, and nothing is built to learn it; where there is no number none is made
//! up; and another road is taken only where it is cheaper by its numbers' margin.

use std::collections::BTreeMap;

use engram_cypher::{Expr, parse_statement};
use engram_graph::planner_cost::{
    Allowance, Choice, How, MARGIN_GUESSED, Pick, Probed, Side, Size, Work, cheaper, fan_of, kept_by,
    rows_in_the_store, rows_of,
};
use engram_graph::{Dir, Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn run(g: &Graph, q: &str) {
    run_query(g, &parse_statement(q).expect("parses"), BTreeMap::new()).expect("answers");
}

/// 400 shelves with three boxes each and one with 5,000; and the tables of their
/// relationships held, or none.
fn world([shelf, holds, bx]: [&str; 3], tables: bool) -> (Graph, Vec<u64>, Option<Vec<u32>>) {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    run(
        &g,
        &format!(
            "UNWIND range(1, 400) AS i CREATE (s:{shelf} {{n: i}}) WITH s UNWIND range(1, 3) AS j CREATE (s)-[:{holds}]->(:{bx})"
        ),
    );
    run(&g, &format!("CREATE (s:{shelf} {{n: 0}}) WITH s UNWIND range(1, 5000) AS j CREATE (s)-[:{holds}]->(:{bx})"));
    if tables {
        g.set_degree_table_after(0);
        for dir in ["-[r:TYPE]->", "<-[r:TYPE]-"] {
            run(&g, &format!("MATCH (s:{shelf}){}(b) RETURN count(b) AS n", dir.replace("TYPE", holds)));
        }
        let ids = g.members_ids(Some(shelf)).expect("members");
        let types = Some(vec![g.type_token_peek(holds).expect("the type")]);
        for id in ids.iter() {
            g.adjacent_slim_for_each(*id, Dir::Both, &types, |_| ());
        }
    }
    let types = Some(vec![g.type_token_peek(holds).expect("the type")]);
    let ids = g.members_ids(Some(shelf)).expect("members").to_vec();
    (g, ids, types)
}

const NAMES: [[&str; 3]; 2] = [["Shelf", "HOLDS", "Box"], ["Person", "LIKES", "Post"]];

fn measured(rows: u64) -> Option<Size> {
    Some(Size { rows, how: How::Measured, at_least: false })
}

/// One node with most of the relationships is seen; the average of its label is
/// not told from three hundred others'.
#[test]
fn a_node_with_many_relationships_is_counted_and_not_averaged() {
    for names in NAMES {
        let (g, ids, types) = world(names, true);
        assert_eq!(rows_of(&g, &ids, Dir::Out, &types, u64::MAX), measured(6_200), "the rows of the nodes in hand");
        assert_eq!(rows_of(&g, &ids, Dir::In, &types, u64::MAX), measured(0));
        assert_eq!(rows_of(&g, &ids, Dir::Both, &types, u64::MAX), measured(6_200));
        let few: Vec<u64> =
            ids.iter().copied().filter(|id| rows_of(&g, &[*id], Dir::Out, &types, u64::MAX) == measured(3)).collect();
        assert_eq!(few.len(), 400, "one node in 401 has more");
        assert_eq!(
            rows_of(&g, &[few[0], few[0]], Dir::Out, &types, u64::MAX),
            measured(6),
            "a node that stands twice is walked twice"
        );
        let labels = [names[0].to_string()];
        let fan = fan_of(&g, &labels, Dir::Out, &[names[1].to_string()], &[]).expect("an average");
        assert!((15.0..16.0).contains(&fan), "the average of 6,200 over 401 nodes: {fan}");
        assert_eq!(rows_of(&g, &[], Dir::Out, &types, u64::MAX), measured(0));
        assert_eq!(rows_of(&g, &ids, Dir::Out, &Some(Vec::new()), u64::MAX), measured(0), "a type nothing ever wrote");
    }
}

/// No table held: no number, and none after the asking either. A few nodes may be
/// counted in the store.
#[test]
fn where_no_table_is_held_there_is_no_number_and_none_is_built() {
    let (g, ids, types) = world(NAMES[0], false);
    for _ in 0..3 {
        assert_eq!(rows_of(&g, &ids, Dir::Out, &types, u64::MAX), None, "a table was built to learn a cost");
    }
    assert_eq!(rows_in_the_store(&g, &ids, Dir::Out, &types, u64::MAX), None, "401 nodes were counted in the store");
    // An average there is all the same: every relationship of the type over the nodes.
    let fan = |types: &[&str]| {
        fan_of(&g, &["Shelf".to_string()], Dir::Out, &types.iter().map(ToString::to_string).collect::<Vec<_>>(), &[])
    };
    assert_eq!(fan(&["HOLDS"]), Some(6_200.0 / 401.0));
    assert_eq!(fan(&["NOTHING_WROTE"]), Some(0.0));
    assert_eq!(fan_of(&g, &["Nobody".to_string()], Dir::Out, &[], &[]), None);
    assert_eq!(rows_of(&g, &ids, Dir::Out, &types, u64::MAX), None, "a table was built for an average");
    let hub = *ids.last().expect("the last made");
    assert_eq!(rows_in_the_store(&g, &[ids[0], hub], Dir::Out, &types, u64::MAX), measured(5_003));
    assert_eq!(rows_in_the_store(&g, &[ids[0], hub], Dir::Both, &None, u64::MAX), measured(5_003));
    let some = rows_in_the_store(&g, &[hub], Dir::Out, &types, 100).expect("counted");
    assert!(some.at_least && some.rows > 100 && some.rows < 200, "counted past its limit: {some:?}");
}

#[test]
fn a_count_ends_at_its_limit_and_says_so() {
    let (g, ids, types) = world(NAMES[0], true);
    let some = rows_of(&g, &ids, Dir::Out, &types, 90).expect("counted");
    assert!(some.at_least, "a count that ended early is told as whole");
    assert!((91..200).contains(&some.rows), "{some:?}");
}

/// More nodes than are counted one by one: a stride of them, told as a sample.
#[test]
fn of_very_many_nodes_a_stride_is_counted_and_called_a_sample() {
    let (g, ids, types) = world(NAMES[0], true);
    let light: Vec<u64> = ids[..400].to_vec();
    let many: Vec<u64> = light.iter().copied().cycle().take(200_000).collect();
    let got = rows_of(&g, &many, Dir::Out, &types, u64::MAX).expect("counted");
    assert_eq!(
        got,
        Size { rows: 600_000, how: How::Sampled, at_least: false },
        "a stride is told as a count of every node"
    );
}

/// Sketches: what is held fresh is used, and none is made.
#[test]
fn what_a_map_keeps_is_known_by_a_sketch_that_is_held_and_by_no_other() {
    let (g, ..) = world(NAMES[0], false);
    let labels = ["Shelf".to_string()];
    let map = Expr::Map(vec![("n".to_string(), Expr::Int(7))].into_iter().collect());
    g.set_planner_statistics(true);
    for _ in 0..2 {
        assert_eq!(kept_by(&g, &labels, &map), None, "a sketch was made to learn a cost");
    }
    g.property_stats("Shelf", "n").expect("reads").expect("a sketch");
    let kept = kept_by(&g, &labels, &map).expect("by the sketch");
    assert!(kept.rows <= 10 && kept.how == How::Average, "one shelf in 401 has this number: {kept:?}");
    g.set_planner_statistics(false);
    assert_eq!(kept_by(&g, &labels, &map), None);
}

fn side(entries: u64, how: How) -> Option<Side> {
    Some(Side { work: Work::NONE.walk(0, entries), how })
}

#[test]
fn another_road_is_taken_only_past_the_margin_of_the_worse_number() {
    use How::{Average, Measured, Sampled};
    use Pick::{Other, Written};
    assert_eq!(MARGIN_GUESSED, 4);
    for (written, its, other, others, want) in [
        (1_000, Measured, 799, Measured, Other),
        (1_000, Measured, 800, Measured, Written),
        (1_000, Measured, 1_000, Measured, Written),
        (1_000, Measured, 300, Sampled, Written),
        (1_000, Sampled, 300, Measured, Written),
        (1_000, Measured, 250, Average, Written),
        (1_000, Average, 249, Measured, Other),
        (0, Measured, 0, Measured, Written),
    ] {
        let got = cheaper(side(written, its), side(other, others));
        assert_eq!(got, want, "a road of {other} {others:?} beside the written one of {written} {its:?}");
    }
    let known = side(1_000_000, Measured);
    assert_eq!(cheaper(known, None), Written, "a road of no known cost was taken");
    assert_eq!(cheaper(None, side(1, Measured)), Written, "a road was taken beside one of no known cost");
}

#[test]
fn an_allowance_once_overspent_gives_nothing_more() {
    let road = Work::NONE.walk(0, 400);
    let a = Allowance::to_learn(road);
    assert!(a.spend(Work::NONE.walk(0, 60)) && a.spend(Work::NONE.walk(0, 40)), "a quarter of the road is its own");
    let b = Allowance::to_walk(road);
    assert!(!b.spend(Work::NONE.walk(0, 801)));
    assert!(!b.spend(Work::NONE.walk(0, 1)), "an allowance that was overspent went on giving");
    assert_eq!(b.left(), Work::NONE);
}

#[test]
fn work_adds_up_and_never_wraps() {
    let one = Work::NONE.walk(3, 100);
    assert_eq!(one.and(one), Work::NONE.walk(6, 200));
    assert_eq!(Work::NONE.walk(0, u64::MAX).and(one).tenths(), u64::MAX);
    assert_eq!(Work::NONE.walk(0, 100).share(1, 4), Work::NONE.walk(0, 25));
    assert_eq!(one.share(1, 0), one);
    // A set twice as large is one halving dearer.
    let asks = |n: usize| Work::NONE.probes(1_000, Probed::Sorted(n)).tenths();
    assert_eq!(asks(4_096) - asks(2_048), asks(2_048) - asks(1_024));
    assert!(Work::NONE.sorted(1).tenths() > 0 && asks(0) > 0);
}

/// What EXPLAIN says of a choice: both costs and by what they were had.
#[test]
fn a_choice_tells_both_costs_and_where_they_come_from() {
    let choice = |written_side, other_side| Choice {
        written: "from the start",
        other: "from the far end",
        written_side,
        other_side,
    };
    assert_eq!(
        choice(side(9_000, How::Measured), side(200, How::Average)).to_string(),
        "from the far end (200 entries, by averages), not from the start (9000 entries, measured)"
    );
    assert_eq!(
        choice(side(9_000, How::Measured), None).to_string(),
        "from the start (9000 entries, measured), not from the far end (cost not known)"
    );
}
