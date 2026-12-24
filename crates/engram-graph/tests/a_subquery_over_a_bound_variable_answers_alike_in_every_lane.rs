//! A subquery over a bound variable answers alike in every lane and rewrite
//! (ledger L-2435).
//!
//! The lanes and rewrites that ask what an expression reads asked the
//! expression's free variables, which never look inside an `EXISTS`, a
//! `COUNT`, a pattern predicate or a pattern comprehension. A variable read
//! only inside one was taken for unread, and the subquery met it unbound:
//! a hop aggregate's `EXISTS` over its two ends asked only whether the start
//! had such an edge to any node; a columnar scan's pattern to a node carried
//! from an earlier clause asked whether the row had such an edge to any
//! node; a `WITH` filter over a name its projection invents was moved before
//! the projection; and a count folded over a chain dropped the chain an
//! `EXISTS` beside it read. A top-k pushed below a grouping dropped a
//! variable an OPTIONAL MATCH's `EXISTS` read; a comprehension's walk
//! pinned to its start was served to rows whose `COUNT` in its pattern's
//! map answered otherwise; a sort key read in a `COUNT` was computed before
//! the node's properties were there, and over a row without the column it
//! named, an alias shadowing a bound name included; and a grouping key read
//! in a pattern comprehension inside a list comprehension was carried
//! without its properties. Each is asked here with the columnar lanes and
//! the count fold on and off, each against its answer worked out by hand. A
//! sort key read in a subquery after a grouping projection is L-2433's.

use std::collections::BTreeMap;

use engram_cypher::{Value, parse_statement};
use engram_graph::{Graph, run_query};
use engram_key::{Namespace, Realm};
use engram_store::Store;

fn node(g: &Graph, label: &str, n: i64) -> u64 {
    g.create_node(&[label.to_string()], &BTreeMap::from([("n".to_string(), Value::Int(n))])).expect("node")
}

/// Three pilots, four crates, two depots and two voyages: pilot 0 hauls
/// crates 0 and 1, pilot 1 crate 2 and pilot 2 crate 3; pilot 0 stamped
/// crates 0 and 2; crate 0 is stowed in depot 10 and crate 2 in depot 11;
/// pilot 0 sailed voyage 5 and pilot 1 voyage 0.
fn estate() -> Graph {
    let g = Graph::new(Store::new(), Realm(1), Namespace(1));
    let none = BTreeMap::new();
    let pilots: Vec<u64> = (0..3).map(|p| node(&g, "Pilot", p)).collect();
    let crates: Vec<u64> = (0..4).map(|c| node(&g, "Crate", c)).collect();
    let depots: Vec<u64> = [10, 11].into_iter().map(|d| node(&g, "Depot", d)).collect();
    let voyages: Vec<u64> = [0, 5].into_iter().map(|v| node(&g, "Voyage", v)).collect();
    for (p, c) in [(0, 0), (0, 1), (1, 2), (2, 3)] {
        g.create_rel(pilots[p], "HAULS", crates[c], &none).expect("hauls");
    }
    for (p, c) in [(0, 0), (0, 2)] {
        g.create_rel(pilots[p], "STAMPED", crates[c], &none).expect("stamped");
    }
    for (c, d) in [(0, 0), (2, 1)] {
        g.create_rel(crates[c], "STOWED_IN", depots[d], &none).expect("stowed");
    }
    for (p, v) in [(0, 1), (1, 0)] {
        g.create_rel(pilots[p], "SAILED", voyages[v], &none).expect("sailed");
    }
    g
}

fn run(g: &Graph, src: &str) -> Vec<Vec<Value>> {
    let q = parse_statement(src).unwrap_or_else(|e| panic!("parse {src}: {e}"));
    run_query(g, &q, BTreeMap::new()).unwrap_or_else(|e| panic!("{src}: {e}")).rows
}

/// Asks `src` with the columnar lanes and the count fold each on and off,
/// each against `want`.
fn asked_in_every_lane(what: &str, src: &str, want: &[Vec<Value>]) {
    for columnar in [true, false] {
        for fold in [true, false] {
            let g = estate();
            g.set_columnar_scans(columnar);
            g.set_chain_count_fold(fold);
            assert_eq!(run(&g, src), want, "{what}, columnar {columnar}, count fold {fold}: {src}");
        }
    }
}

fn ints(rows: &[&[i64]]) -> Vec<Vec<Value>> {
    rows.iter().map(|r| r.iter().map(|&i| Value::Int(i)).collect()).collect()
}

/// THE HOP AGGREGATE'S EXISTS OVER ITS TWO ENDS joins on both: only pilot 0's
/// haul of crate 0 is also a stamp. Asked as a count, the lane lifted the
/// EXISTS to "the pilot stamped any crate" and counted both of pilot 0's
/// hauls; asked for its rows, it was right.
#[test]
fn a_hop_aggregates_exists_over_its_two_ends_joins_on_both() {
    asked_in_every_lane(
        "the count",
        "MATCH (a:Pilot)-[:HAULS]->(b:Crate) WHERE EXISTS { (a)-[:STAMPED]->(b) } RETURN count(*) AS k",
        &ints(&[&[1]]),
    );
    asked_in_every_lane(
        "the rows",
        "MATCH (a:Pilot)-[:HAULS]->(b:Crate) WHERE EXISTS { (a)-[:STAMPED]->(b) } \
         RETURN a.n AS a, b.n AS b ORDER BY a, b",
        &ints(&[&[0, 0]]),
    );
}

/// A WITH FILTER OVER A NAME ITS PROJECTION INVENTS reads it after the
/// projection: of the hauled crates, 0 and 2 are stowed. Moved before the
/// projection, the EXISTS met the name unbound and held for every crate; and
/// where the name was an earlier one's, the pilot's, it was asked of the
/// pilot.
#[test]
fn a_with_filter_over_a_name_its_projection_invents_reads_it_after_the_projection() {
    asked_in_every_lane(
        "a new name",
        "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH c AS x WHERE EXISTS { (x)-[:STOWED_IN]->(:Depot) } \
         RETURN x.n AS n ORDER BY n",
        &ints(&[&[0], &[2]]),
    );
    asked_in_every_lane(
        "an earlier name taken again",
        "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH c AS p WHERE EXISTS { (p)-[:STOWED_IN]->(:Depot) } \
         RETURN p.n AS n ORDER BY n",
        &ints(&[&[0], &[2]]),
    );
}

/// A COUNT FOLDED OVER A CHAIN BESIDE AN EXISTS OVER THE CHAIN'S END keeps the
/// chain: pilot 0's crates are one stowed and one not, pilot 1's stowed and
/// pilot 2's not. Folded, the EXISTS met the crate unbound, held for every
/// pilot, and each pilot's crates were counted in one group.
#[test]
fn a_folded_count_beside_an_exists_over_the_chain_keeps_the_chain() {
    let row = |n: i64, stowed: bool, k: i64| vec![Value::Int(n), Value::Bool(stowed), Value::Int(k)];
    asked_in_every_lane(
        "the count beside the EXISTS",
        "MATCH (p:Pilot) OPTIONAL MATCH (p)-[:HAULS]->(c:Crate) \
         RETURN p.n AS n, EXISTS { (c)-[:STOWED_IN]->(:Depot) } AS stowed, count(c) AS k ORDER BY n, stowed DESC",
        &[row(0, true, 1), row(0, false, 1), row(1, true, 1), row(2, false, 1)],
    );
}

/// A SCAN AFTER A CARRIED NODE joins its subquery on that node: only crate
/// 0 is stowed in depot 10. The columnar stage after a `WITH ... LIMIT`
/// lifted the EXISTS to "the crate is stowed anywhere" and kept crate 2 as
/// well. A pattern predicate on the node in a disjunction, and one negated,
/// after a MATCH with no WITH between them, take another road and answered
/// right; they are asked here as shapes that must stay so.
#[test]
fn a_scan_after_a_carried_node_joins_its_subquery_on_that_node() {
    asked_in_every_lane(
        "an EXISTS",
        "MATCH (d:Depot {n: 10}) WITH d LIMIT 1 MATCH (c:Crate) WHERE EXISTS { (c)-[:STOWED_IN]->(d) } \
         RETURN c.n AS x ORDER BY x LIMIT 5",
        &ints(&[&[0]]),
    );
    asked_in_every_lane(
        "a pattern predicate in a disjunction",
        "MATCH (d:Depot {n: 10}) MATCH (c:Crate) WHERE (c)-[:STOWED_IN]->(d) OR c.n = -1 \
         RETURN DISTINCT c.n AS x ORDER BY x DESC LIMIT 15",
        &ints(&[&[0]]),
    );
    asked_in_every_lane(
        "a negated pattern predicate",
        "MATCH (d:Depot) WHERE d.n >= 10 MATCH (c:Crate) WHERE c.n >= 0 AND NOT (c)-[:STOWED_IN]->(d) \
         RETURN d.n AS d, c.n AS c ORDER BY d, c",
        &ints(&[&[10, 1], &[10, 2], &[10, 3], &[11, 0], &[11, 1], &[11, 3]]),
    );
}

/// A node's `n`, for a row that returns the node.
fn n_of(v: &Value) -> i64 {
    match v {
        Value::Node { props, .. } => match props.get("n") {
            Some(Value::Int(n)) => *n,
            other => panic!("a node without its n: {other:?}"),
        },
        other => panic!("not a node: {other:?}"),
    }
}

/// A TOP-K PUSHED BELOW A GROUPING KEEPS WHAT AN OPTIONAL MATCH'S EXISTS
/// READS: no crate is stowed in a voyage, so each sailing pilot collects
/// nothing. With the voyage dropped ahead of the OPTIONAL MATCH, the EXISTS
/// asked whether the crate was stowed anywhere, and pilots 0 and 1 collected
/// crates 0 and 2.
#[test]
fn a_top_k_below_a_grouping_keeps_what_an_optional_matchs_exists_reads() {
    let empty = || Value::List(Vec::new().into());
    asked_in_every_lane(
        "the collect",
        "MATCH (p:Pilot)-[:SAILED]->(v:Voyage) OPTIONAL MATCH (p)-[:HAULS]->(c:Crate) \
         WHERE EXISTS { (c)-[:STOWED_IN]->(v) } WITH p, collect(c.n) AS ns RETURN p.n AS n, ns ORDER BY p.n LIMIT 5",
        &[vec![Value::Int(0), empty()], vec![Value::Int(1), empty()]],
    );
}

/// A COMPREHENSION'S WALK PINNED TO ITS START ANSWERS EACH ROW BY ITS MAP: the
/// depot is numbered nine past the pilot's crates, so pilot 0 (two crates)
/// asks for depot 11, where crate 0 is not, and pilots 1 and 2 (one each) for
/// depot 10, where it is. The first row's walk was served to the others.
#[test]
fn a_comprehensions_pinned_walk_answers_each_row_by_its_map() {
    let row = |n: i64, ds: &[i64]| {
        let ds: Vec<Value> = ds.iter().map(|&d| Value::Int(d)).collect();
        vec![Value::Int(n), Value::List(ds.into())]
    };
    for columnar in [true, false] {
        for fold in [true, false] {
            let g = estate();
            g.set_columnar_scans(columnar);
            g.set_chain_count_fold(fold);
            let src = "MATCH (p:Pilot) RETURN p.n, \
                       [(c:Crate)-[:STOWED_IN]->(d:Depot {n: COUNT { (p)-[:HAULS]->(:Crate) } + 9}) WHERE c.n = 0 | d.n] \
                       AS ds";
            let mut rows = run(&g, src);
            rows.sort_by_key(|r| match &r[0] {
                Value::Int(n) => *n,
                other => panic!("{other:?}"),
            });
            assert_eq!(
                rows,
                [row(0, &[]), row(1, &[10]), row(2, &[10])],
                "columnar {columnar}, count fold {fold}: {src}"
            );
        }
    }
}

/// A SORT KEY READ IN A COUNT IS COMPUTED WITH THE NODE'S PROPERTIES: pilot 0
/// hauls crate 0, numbered as it is, and the others no crate numbered as they
/// are, so pilot 0 sorts last. Computed before the properties were there,
/// every key was 0.
#[test]
fn a_sort_key_read_in_a_count_is_computed_with_the_nodes_properties() {
    for columnar in [true, false] {
        for fold in [true, false] {
            let g = estate();
            g.set_columnar_scans(columnar);
            g.set_chain_count_fold(fold);
            let src = "MATCH (p:Pilot) RETURN p AS x \
                       ORDER BY COUNT { (x)-[:HAULS]->(c:Crate) WHERE c.n = x.n } ASC LIMIT 3";
            let ns: Vec<i64> = run(&g, src).iter().map(|r| n_of(&r[0])).collect();
            let mut first: Vec<i64> = ns.iter().take(2).copied().collect();
            first.sort_unstable();
            assert_eq!(
                (first, ns.get(2).copied()),
                (vec![1, 2], Some(0)),
                "columnar {columnar}, count fold {fold}: {src}: {ns:?}"
            );
        }
    }
}

/// AN ALIAS THAT SHADOWS A BOUND NAME IS THE COLUMN IN A SORT KEY'S SUBQUERY:
/// `RETURN c AS p` names the crate `p` where the row still binds `p` to its
/// pilot. Crates 0 and 2 are stowed in a depot and 1 and 3 in none, so the
/// two crates first by their stowings are 0 and 2. Read as the pilot, every
/// key was 0 and the first two rows won. A key over a variable returned under
/// its own name reads the row as before: pilot 0 hauls the most crates.
#[test]
fn an_alias_that_shadows_a_bound_name_is_the_column_in_a_sort_keys_subquery() {
    for columnar in [true, false] {
        for fold in [true, false] {
            let g = estate();
            g.set_columnar_scans(columnar);
            g.set_chain_count_fold(fold);
            let src = "MATCH (p:Pilot)-[:HAULS]->(c:Crate) RETURN c AS p \
                       ORDER BY COUNT { (p)-[:STOWED_IN]->(:Depot) } DESC LIMIT 2";
            let mut ns: Vec<i64> = run(&g, src).iter().map(|r| n_of(&r[0])).collect();
            ns.sort_unstable();
            assert_eq!(ns, vec![0, 2], "columnar {columnar}, count fold {fold}: {src}");
            let own = "MATCH (p:Pilot) RETURN p ORDER BY COUNT { (p)-[:HAULS]->(:Crate) } DESC LIMIT 1";
            let ns: Vec<i64> = run(&g, own).iter().map(|r| n_of(&r[0])).collect();
            assert_eq!(ns, vec![0], "columnar {columnar}, count fold {fold}: {own}");
        }
    }
}

/// A GROUPING KEY READ IN A PATTERN COMPREHENSION INSIDE A LIST COMPREHENSION
/// IS CARRIED WITH ITS PROPERTIES: pilot 0 (two crates) sailed voyage 5, past
/// its own number, and pilot 1 (one crate) voyage 0, short of it. Carried
/// without its properties, the pilot's number read as null and no voyage was
/// past it.
#[test]
fn a_grouping_key_read_in_a_nested_comprehension_is_carried_with_its_properties() {
    for columnar in [true, false] {
        for fold in [true, false] {
            let g = estate();
            g.set_columnar_scans(columnar);
            g.set_chain_count_fold(fold);
            let src = "MATCH (p:Pilot)-[:HAULS]->(c:Crate) WITH p, count(c) AS k \
                       RETURN k, size([y IN [(p)-[:SAILED]->(v:Voyage) WHERE v.n > p.n | v.n] | y]) AS m";
            let mut rows = run(&g, src);
            rows.sort_by_key(|r| match (&r[0], &r[1]) {
                (Value::Int(k), Value::Int(m)) => (*k, *m),
                other => panic!("{other:?}"),
            });
            assert_eq!(rows, ints(&[&[1, 0], &[1, 0], &[2, 1]]), "columnar {columnar}, count fold {fold}: {src}");
        }
    }
}
